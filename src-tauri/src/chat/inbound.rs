//! @file inbound.rs
//! @brief Validates and applies every request received from a peer.
//!
//! Called synchronously from the node loop. The rule of thumb: never trust the
//! envelope - keys come from our own database, the sender must equal the
//! authenticated connection peer, and every state change is checked against what
//! that sender is allowed to do.

use std::sync::Arc;

use libp2p::{ identity::PublicKey as IdentityPublic, PeerId };
use log::warn;

use super::{ dm_conv, grp_conv, member_row, now_ms };
use crate::{
  chat,
  crypto::identity,
  dto,
  error::{ AppError, AppResult },
  events,
  network::{
    contact_code::{ self, ContactCode },
    node::NodeHandle,
    protocol::{ GroupState, Payload, SealedEnvelope, WireRequest, WireResponse, MAX_MESSAGE_CHARS },
  },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self, Group },
    messages::{ self, Message, MessageStatus },
  },
};

const MAX_GROUP_NAME_CHARS: usize = 64;
const MAX_GROUP_MEMBERS: usize = 256;

/// @brief Entry point: processes one request and produces the reply.
/// @param peer The authenticated remote peer (verified by libp2p's Noise handshake).
pub fn handle(core: &Arc<Core>, node: &NodeHandle, peer: PeerId, request: WireRequest) -> WireResponse {
  let result = match request {
    WireRequest::ContactRequest { code } => on_contact_request(core, node, &peer, &code),
    WireRequest::ContactAccept { code } => on_contact_accept(core, &peer, &code),
    WireRequest::Sealed(envelope) => on_sealed(core, &peer, envelope),
  };

  match result {
    Ok(()) => WireResponse::Ack,
    Err(err) => {
      warn!("rejected request from {peer}: {err}");
      // Only validation messages are meant for the other side; hide internals.
      let reason = match err {
        AppError::Invalid(message) => message,
        _ => "The request could not be processed".to_string(),
      };
      WireResponse::Rejected(reason)
    }
  }
}

// ---------------------------------------------------------------- contact handshake

/// Refuses a contact code whose keys differ from what we stored (Usecase-004 step 4A).
fn ensure_same_keys(existing: &Contact, parsed: &ContactCode) -> AppResult<()> {
  if existing.identity_public != parsed.identity_public || existing.enc_public != parsed.enc_public {
    return Err(AppError::Invalid("The contact's public key does not match the stored key".into()));
  }
  Ok(())
}

fn on_contact_request(core: &Arc<Core>, node: &NodeHandle, peer: &PeerId, code: &str) -> AppResult<()> {
  let parsed = contact_code::decode(code)?;
  if parsed.peer_id != *peer {
    return Err(AppError::Invalid("The contact code does not belong to the sender".into()));
  }
  if parsed.peer_id == core.peer_id {
    return Err(AppError::Invalid("You cannot add yourself".into()));
  }
  let id = peer.to_string();

  match core.db.with(|c| contacts::get(c, &id))? {
    None => {
      // A stranger asked to connect: park it until the user decides (Usecase-003 step 7).
      let contact = Contact {
        peer_id: id,
        display_name: parsed.display_name,
        identity_public: parsed.identity_public,
        enc_public: parsed.enc_public,
        addrs: parsed.addrs,
        state: ContactState::PendingIn,
        accept_notified: true,
        created_at: now_ms(),
      };
      core.db.with(|c| contacts::insert(c, &contact))?;
    }
    Some(existing) => {
      ensure_same_keys(&existing, &parsed)?;
      match existing.state {
        ContactState::PendingIn => {
          core.db.with(|c| contacts::update_profile(c, &id, &parsed.display_name, &parsed.addrs))?;
        }
        // They already know us, or both sides added each other at the same time:
        // treat it as mutual consent and (re)confirm to them.
        ContactState::Accepted | ContactState::PendingOut => {
          core.db.with(|c| {
            contacts::set_state(c, &id, ContactState::Accepted, false)?;
            contacts::merge_addrs(c, &id, &parsed.addrs)
          })?;
          tauri::async_runtime::spawn(chat::sync_peer(core.clone(), node.clone(), *peer));
        }
      }
    }
  }
  core.events.signal(events::CONTACTS_CHANGED);
  Ok(())
}

fn on_contact_accept(core: &Arc<Core>, peer: &PeerId, code: &str) -> AppResult<()> {
  let parsed = contact_code::decode(code)?;
  if parsed.peer_id != *peer {
    return Err(AppError::Invalid("The contact code does not belong to the sender".into()));
  }
  let id = peer.to_string();
  let existing = core
    .db
    .with(|c| contacts::get(c, &id))?
    .ok_or_else(|| AppError::Invalid("Unknown contact".into()))?;
  ensure_same_keys(&existing, &parsed)?;

  core.db.with(|c| {
    if existing.state == ContactState::PendingOut {
      contacts::set_state(c, &id, ContactState::Accepted, true)?;
    }
    contacts::merge_addrs(c, &id, &parsed.addrs)
  })?;
  core.events.signal(events::CONTACTS_CHANGED);
  Ok(())
}

// ---------------------------------------------------------------- sealed payloads

/// Finds the identity key of a sender: contacts first, then group membership lists.
fn lookup_identity(core: &Core, peer_id: &str) -> AppResult<IdentityPublic> {
  let bytes = core.db.with(|c| {
    if let Some(contact) = contacts::get(c, peer_id)? {
      return Ok(Some(contact.identity_public));
    }
    groups::find_member_identity(c, peer_id)
  })?;
  let bytes = bytes.ok_or_else(|| AppError::Invalid("Unknown sender".into()))?;
  Ok(identity::decode_public(&bytes)?)
}

fn on_sealed(core: &Arc<Core>, peer: &PeerId, envelope: SealedEnvelope) -> AppResult<()> {
  let sender = peer.to_string();
  // No forwarding in v1: whoever signs must be the one talking to us.
  if envelope.sender != sender {
    return Err(AppError::Invalid("Sender does not match the connection".into()));
  }
  let sender_key = lookup_identity(core, &sender)?;
  let payload = chat::open(core, &envelope, &sender_key)?;

  match payload {
    Payload::Direct { id, body } => on_direct(core, &sender, id, body),
    Payload::GroupMessage { id, group_id, body } => on_group_message(core, &sender, id, group_id, body),
    Payload::ReadReceipt { ids } => on_read_receipt(core, &sender, ids),
    Payload::GroupSync { group } => on_group_sync(core, &sender, group),
    Payload::GroupLeave { group_id } => on_group_leave(core, &sender, &group_id),
  }
}

/// Validates and stores an incoming chat message, then notifies the UI.
fn store_incoming(core: &Core, id: String, conversation: String, sender: &str, body: String) -> AppResult<()> {
  if body.trim().is_empty() || body.chars().count() > MAX_MESSAGE_CHARS {
    return Err(AppError::Invalid("Message is empty or too long".into()));
  }
  if id.is_empty() || id.len() > 64 {
    return Err(AppError::Invalid("Invalid message id".into()));
  }
  let message = Message {
    id,
    conversation,
    sender: sender.to_string(),
    body,
    ts: now_ms(),
    outgoing: false,
    status: MessageStatus::Received, // counts as "unread" until the conversation is opened
  };
  // A duplicate id (sender retried) is acknowledged but not shown twice.
  if core.db.with(|c| messages::insert(c, &core.cipher, &message))? {
    core.events.emit(events::MESSAGE_NEW, dto::message_dto(core, &message));
  }
  Ok(())
}

fn on_direct(core: &Core, sender: &str, id: String, body: String) -> AppResult<()> {
  let contact = core.db.with(|c| contacts::get(c, sender))?;
  match contact {
    Some(c) if c.state == ContactState::Accepted => store_incoming(core, id, dm_conv(sender), sender, body),
    _ => Err(AppError::Invalid("You are not an accepted contact of this person".into())),
  }
}

fn on_group_message(core: &Core, sender: &str, id: String, group_id: String, body: String) -> AppResult<()> {
  let allowed = core.db.with(|c| {
    let group = groups::get(c, &group_id)?;
    let active = group.map_or(false, |g| g.active);
    Ok(active && groups::is_member(c, &group_id, sender)?)
  })?;
  if !allowed {
    return Err(AppError::Invalid("You are not a member of this group".into()));
  }
  store_incoming(core, id, grp_conv(&group_id), sender, body)
}

/// The peer read some of OUR messages -> mark them `read` (Usecase-001 step 9).
fn on_read_receipt(core: &Core, sender: &str, ids: Vec<String>) -> AppResult<()> {
  let conversation = dm_conv(sender);
  for id in ids.into_iter().take(500) {
    // Only accept receipts for our own outgoing messages in this very conversation.
    let ours = core
      .db
      .with(|c| Ok(messages::get(c, &core.cipher, &id)?.map(|m| m.outgoing && m.conversation == conversation)))?
      .unwrap_or(false);
    if ours {
      chat::update_status(core, &id, &conversation, MessageStatus::Read, None);
    }
  }
  Ok(())
}

fn clean_group_name(name: &str) -> AppResult<String> {
  let cleaned: String = name.trim().chars().filter(|c| !c.is_control()).collect();
  if cleaned.is_empty() || cleaned.chars().count() > MAX_GROUP_NAME_CHARS {
    return Err(AppError::Invalid("Invalid group name".into()));
  }
  Ok(cleaned)
}

/// Applies a group invitation or an admin's update.
///
/// - Unknown group: accepted only from an accepted contact who is the group's creator
///   and only if we are listed as a member.
/// - Known group: accepted only if its epoch is newer AND the sender is an admin in
///   OUR copy of the group (so a removed admin cannot keep editing).
fn on_group_sync(core: &Core, sender: &str, incoming: GroupState) -> AppResult<()> {
  let me = core.peer_id.to_string();
  let name = clean_group_name(&incoming.name)?;
  if incoming.members.is_empty() || incoming.members.len() > MAX_GROUP_MEMBERS || incoming.id.is_empty() || incoming.id.len() > 64 {
    return Err(AppError::Invalid("Invalid group".into()));
  }
  let rows: Vec<_> = incoming.members.iter().map(member_row).collect();
  let i_am_member = incoming.members.iter().any(|m| m.peer_id == me);

  core.db.with_tx(|tx| {
    match groups::get(tx, &incoming.id)? {
      None => {
        let inviter = contacts::get(tx, sender)?;
        if !matches!(inviter, Some(ref c) if c.state == ContactState::Accepted) {
          return Err(AppError::Invalid("Group invitations are only accepted from contacts".into()));
        }
        if incoming.created_by != sender || !i_am_member {
          return Err(AppError::Invalid("Invalid group invitation".into()));
        }
        groups::insert(tx, &Group {
          id: incoming.id.clone(),
          name: name.clone(),
          created_by: incoming.created_by.clone(),
          epoch: incoming.epoch,
          active: true,
          created_at: now_ms(),
        })?;
        groups::replace_members(tx, &incoming.id, &rows)?;
      }
      Some(existing) => {
        if incoming.epoch <= existing.epoch {
          return Ok(()); // stale or duplicate: acknowledge without changing anything
        }
        let sender_is_admin = groups::member(tx, &incoming.id, sender)?.map_or(false, |m| m.is_admin);
        if !sender_is_admin {
          return Err(AppError::Invalid("Only group admins can change a group".into()));
        }
        groups::set_name_epoch(tx, &incoming.id, &name, incoming.epoch)?;
        groups::replace_members(tx, &incoming.id, &rows)?;
        groups::set_active(tx, &incoming.id, i_am_member)?; // not listed any more = removed
      }
    }
    Ok(())
  })?;

  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}

/// A member left: drop them from our copy and make sure an admin remains.
fn on_group_leave(core: &Core, sender: &str, group_id: &str) -> AppResult<()> {
  core.db.with_tx(|tx| {
    if groups::get(tx, group_id)?.is_none() || !groups::is_member(tx, group_id, sender)? {
      return Err(AppError::Invalid("Not a member of this group".into()));
    }
    groups::remove_member(tx, group_id, sender)?;
    groups::ensure_admin(tx, group_id)
  })?;
  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}
