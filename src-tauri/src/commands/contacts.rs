//! @file contacts.rs
//! @brief Usecase-003 (Add Contact) and contact management.

use libp2p::PeerId;
use tauri::State;

use crate::{
  chat::{ self, now_ms, outbound },
  dto::{ self, AddContactResult, ContactCodeDto, ContactDto, ContactPreviewDto },
  error::{ AppError, AppResult },
  events,
  network::contact_code,
  state::AppState,
  storage::{ contacts::{ self, Contact, ContactState }, messages },
};

/// @brief Our own contact code (rendered as a QR code by the UI).
#[tauri::command]
pub async fn get_my_contact_code(state: State<'_, AppState>) -> AppResult<ContactCodeDto> {
  let session = state.session().await?;
  let addrs = session.node().advertised_addrs();
  let code = chat::build_contact_code(&session.core, &addrs)?;
  Ok(ContactCodeDto { code, addrs })
}

/// @brief Validates a scanned/pasted code without saving anything (Usecase-003 step 4).
#[tauri::command]
pub async fn preview_contact_code(state: State<'_, AppState>, code: String) -> AppResult<ContactPreviewDto> {
  let session = state.session().await?;
  let parsed = contact_code::decode(&code)?;
  let peer_id = parsed.peer_id.to_string();
  let existing = session.core.db.with(|c| contacts::get(c, &peer_id))?;

  Ok(ContactPreviewDto {
    display_name: parsed.display_name,
    fingerprint: dto::fingerprint(&parsed.identity_public),
    is_self: parsed.peer_id == session.core.peer_id,
    already_contact: existing.map_or(false, |c| c.state == ContactState::Accepted),
    peer_id,
  })
}

/// @brief Saves the contact and sends the request (Usecase-003 steps 5-6).
///
/// The contact is stored even when the peer cannot be reached right now: the request is
/// retried automatically whenever the peer connects. `reachable == false` tells the UI to
/// show the reason (Usecase-004 extension 2A/3A).
#[tauri::command]
pub async fn add_contact(state: State<'_, AppState>, code: String) -> AppResult<AddContactResult> {
  let session = state.session().await?;
  let core = &session.core;
  let node = session.node();

  let parsed = contact_code::decode(&code)?;
  if parsed.peer_id == core.peer_id {
    return Err(AppError::Invalid("That is your own contact code".into()));
  }
  let peer_id = parsed.peer_id.to_string();

  match core.db.with(|c| contacts::get(c, &peer_id))? {
    Some(existing) => {
      if existing.identity_public != parsed.identity_public || existing.enc_public != parsed.enc_public {
        return Err(AppError::Invalid("The public key in this code does not match the stored key for this contact".into()));
      }
      core.db.with(|c| contacts::merge_addrs(c, &peer_id, &parsed.addrs))?;
      match existing.state {
        // Usecase-001 extension 3A: already a contact -> nothing to do.
        ContactState::Accepted => {
          let online = dto::is_online(&node, &peer_id);
          return Ok(AddContactResult { contact: dto::contact_dto(&existing, online), reachable: true, message: None });
        }
        // They asked us first; scanning their code is our consent.
        ContactState::PendingIn => core.db.with(|c| contacts::set_state(c, &peer_id, ContactState::Accepted, false))?,
        ContactState::PendingOut => {}
      }
    }
    None => {
      let contact = Contact {
        peer_id: peer_id.clone(),
        display_name: parsed.display_name,
        identity_public: parsed.identity_public,
        enc_public: parsed.enc_public,
        addrs: parsed.addrs,
        state: ContactState::PendingOut,
        accept_notified: true,
        created_at: now_ms(),
      };
      core.db.with(|c| contacts::insert(c, &contact))?;
    }
  }
  core.events.signal(events::CONTACTS_CHANGED);

  // First delivery attempt happens here so the user sees why it failed. The node retries
  // the connection 5 times, 5 seconds apart, before giving up.
  let contact = core.db.with(|c| contacts::get(c, &peer_id))?.ok_or_else(|| AppError::NotFound("Contact".into()))?;
  let accepting = contact.state == ContactState::Accepted;
  let outcome = outbound::send_contact_handshake(core, &node, &contact, accepting).await;

  let contact = core.db.with(|c| contacts::get(c, &peer_id))?.unwrap_or(contact);
  let online = dto::is_online(&node, &peer_id);
  Ok(AddContactResult {
    contact: dto::contact_dto(&contact, online),
    reachable: outcome.is_ok(),
    message: outcome.err().map(|e| e.to_string()),
  })
}

/// @brief Accepts an incoming request (Usecase-003 step 8).
#[tauri::command]
pub async fn accept_contact(state: State<'_, AppState>, peer_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let peer: PeerId = peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;

  let contact = core
    .db
    .with(|c| contacts::get(c, &peer_id))?
    .ok_or_else(|| AppError::NotFound("Contact request".into()))?;
  if contact.state != ContactState::PendingIn {
    return Err(AppError::Invalid("This request is no longer pending".into()));
  }

  // accept_notified = false: the peer has not heard about it yet; sync_peer delivers it
  // now if they are online, otherwise as soon as they connect.
  core.db.with(|c| contacts::set_state(c, &peer_id, ContactState::Accepted, false))?;
  core.events.signal(events::CONTACTS_CHANGED);
  tauri::async_runtime::spawn(chat::sync_peer(core.clone(), session.node(), peer));
  Ok(())
}

/// @brief Declines a request or deletes a contact together with the conversation.
#[tauri::command]
pub async fn remove_contact(state: State<'_, AppState>, peer_id: String) -> AppResult<()> {
  let session = state.session().await?;
  session.core.db.with_tx(|tx| {
    contacts::delete(tx, &peer_id)?;
    messages::delete_conversation(tx, &chat::dm_conv(&peer_id))
  })?;
  session.core.events.signal(events::CONTACTS_CHANGED);
  Ok(())
}

#[tauri::command]
pub async fn list_contacts(state: State<'_, AppState>) -> AppResult<Vec<ContactDto>> {
  let session = state.session().await?;
  let node = session.node();
  let list = session.core.db.with(|c| contacts::list(c))?;
  Ok(list
    .iter()
    .map(|c| dto::contact_dto(c, dto::is_online(&node, &c.peer_id)))
    .collect())
}
