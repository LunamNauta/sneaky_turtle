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

use super::{ dm_conv, group_sync, grp_conv, now_ms, outbound, ratelimit };
use crate::{
  chat,
  crypto::identity,
  dto,
  error::{ AppError, AppResult },
  events,
  network::{
    contact_code::{ self, ContactCode },
    node::NodeHandle,
    protocol::{ GroupOp, Payload, SealedEnvelope, WireRequest, WireResponse, MAX_MESSAGE_CHARS },
  },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self },
    messages::{ self, Message, MessageStatus },
  },
};


/// @brief Entry point: processes one request and produces the reply.
/// @param peer The authenticated remote peer (verified by libp2p's Noise handshake).
pub fn handle(core: &Arc<Core>, node: &NodeHandle, peer: PeerId, request: WireRequest) -> WireResponse {
  let result = match request {
    WireRequest::ContactRequest { code } => on_contact_request(core, node, &peer, &code),
    WireRequest::ContactAccept { code } => on_contact_accept(core, &peer, &code),
    WireRequest::Sealed(envelope) => on_sealed(core, node, &peer, envelope),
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

/// Most unanswered contact requests we keep. Beyond this, strangers are turned away until
/// the user clears the list, so nobody can grow the database or the UI badge without bound.
const MAX_PENDING_REQUESTS: i64 = 100;

fn on_contact_request(core: &Arc<Core>, node: &NodeHandle, peer: &PeerId, code: &str) -> AppResult<()> {
  let id = peer.to_string();
  let existing = core.db.with(|c| contacts::get(c, &id))?;

  // Abuse protection. People we already added (or are adding) are exempt: they are in the
  // middle of the handshake and legitimately re-send it on every reconnect. Everybody else is
  // a stranger, and a stranger is checked BEFORE any signature work or database write.
  let mid_handshake = matches!(existing.as_ref().map(|c| c.state), Some(ContactState::Accepted | ContactState::PendingOut));
  if !mid_handshake {
    if let Err(wait) = core.limits.contact_requests.check(&id) {
      return Err(AppError::Invalid(format!(
        "Too many contact requests. Please try again in {}",
        ratelimit::describe_wait(wait)
      )));
    }
    if existing.is_none() && core.db.with(|c| contacts::count_pending_in(c))? >= MAX_PENDING_REQUESTS {
      return Err(AppError::Invalid("This person cannot accept new contact requests right now".into()));
    }
  }

  let parsed = contact_code::decode(code)?;
  if parsed.peer_id != *peer {
    return Err(AppError::Invalid("The contact code does not belong to the sender".into()));
  }
  if parsed.peer_id == core.peer_id {
    return Err(AppError::Invalid("You cannot add yourself".into()));
  }

  match existing {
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

fn on_sealed(core: &Arc<Core>, node: &NodeHandle, peer: &PeerId, envelope: SealedEnvelope) -> AppResult<()> {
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
    Payload::GroupSync { group_id, ops } => on_group_sync(core, node, &sender, &group_id, &ops),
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

/// Merges group ops from a peer (see `group_sync::merge_remote` for the acceptance rules).
fn on_group_sync(core: &Arc<Core>, node: &NodeHandle, sender: &str, group_id: &str, ops: &[GroupOp]) -> AppResult<()> {
  let me = core.peer_id.to_string();
  let changed = core.db.with_tx(|tx| group_sync::merge_remote(tx, &me, sender, group_id, ops))?;
  if changed {
    core.events.signal(events::GROUPS_CHANGED);
    // Pass the news on to everybody who has not seen it (including the sender if they lack ours).
    outbound::broadcast_group(core, node, group_id);
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testutil::test_core;

  fn request(from: &Arc<Core>) -> WireRequest {
    WireRequest::ContactRequest { code: chat::build_contact_code(from, &[]).unwrap() }
  }

  fn rejected(response: &WireResponse) -> Option<&str> {
    match response {
      WireResponse::Rejected(reason) => Some(reason),
      WireResponse::Ack => None,
    }
  }

  #[test]
  fn stranger_request_is_parked_as_pending() {
    let (me, alice) = (test_core("me"), test_core("alice"));
    let node = NodeHandle::offline();
    assert!(matches!(handle(&me, &node, alice.peer_id, request(&alice)), WireResponse::Ack));
    let stored = me.db.with(|c| contacts::get(c, &alice.peer_id.to_string())).unwrap().unwrap();
    assert_eq!(stored.state, ContactState::PendingIn);
  }

  #[test]
  fn one_stranger_cannot_flood_us() {
    let (me, spammer) = (test_core("me"), test_core("spammer"));
    let node = NodeHandle::offline();
    for _ in 0..6 {
      assert!(matches!(handle(&me, &node, spammer.peer_id, request(&spammer)), WireResponse::Ack));
    }
    let seventh = handle(&me, &node, spammer.peer_id, request(&spammer));
    assert!(rejected(&seventh).unwrap().contains("Too many contact requests"));
  }

  #[test]
  fn many_identities_hit_the_global_limit() {
    let me = test_core("me");
    let node = NodeHandle::offline();
    for _ in 0..30 {
      let stranger = test_core("s");
      assert!(matches!(handle(&me, &node, stranger.peer_id, request(&stranger)), WireResponse::Ack));
    }
    let late = test_core("late");
    assert!(rejected(&handle(&me, &node, late.peer_id, request(&late))).is_some());
  }

  #[test]
  fn full_inbox_turns_new_strangers_away_but_not_known_contacts() {
    let me = test_core("me");
    let node = NodeHandle::offline();
    me.db
      .with_tx(|tx| {
        for i in 0..MAX_PENDING_REQUESTS {
          tx.execute(
            "INSERT INTO contacts (peer_id, display_name, identity_public, enc_public, state, created_at)
             VALUES (?1, 'x', x'00', x'00', 'pending_in', 0)",
            [format!("filler-{i}")],
          )?;
        }
        Ok(())
      })
      .unwrap();

    let stranger = test_core("stranger");
    let reason = handle(&me, &node, stranger.peer_id, request(&stranger));
    assert!(rejected(&reason).unwrap().contains("cannot accept new contact requests"));

    // Someone we are already adding is never blocked by the limiter or the cap.
    let friend = test_core("friend");
    let pending_out = Contact {
      peer_id: friend.peer_id.to_string(),
      display_name: "friend".into(),
      identity_public: identity::encode_public(&friend.keypair.public()),
      enc_public: friend.enc_public.as_bytes().to_vec(),
      addrs: vec![],
      state: ContactState::PendingOut,
      accept_notified: true,
      created_at: 0,
    };
    me.db.with(|c| contacts::insert(c, &pending_out)).unwrap();
    for _ in 0..10 {
      assert!(matches!(handle(&me, &node, friend.peer_id, request(&friend)), WireResponse::Ack));
    }
  }
}
