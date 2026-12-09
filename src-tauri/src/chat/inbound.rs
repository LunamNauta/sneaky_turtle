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
    addr,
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
  let opened = chat::open(core, &envelope, |sender| lookup_identity(core, sender))?;
  // Live connection: whoever signed must be the one talking to us (no forwarding).
  if opened.sender != peer.to_string() {
    return Err(AppError::Invalid("Sender does not match the connection".into()));
  }
  apply(core, node, &opened.sender, opened.payload)
}

/// @brief Processes one envelope that came out of a relay mailbox (no live connection to its
///        author, so the signature inside is the only proof of who sent it).
///
/// Mailbox items can be replayed by whoever runs the relay, so they must be stale-proof and
/// harmless when seen twice: old ones are dropped, message ids de-duplicate, and `Addrs`
/// (which could roll an address list back) is not accepted this way at all.
pub fn on_mailbox_item(core: &Arc<Core>, node: &NodeHandle, envelope: &SealedEnvelope) -> AppResult<()> {
  let opened = chat::open(core, envelope, |sender| lookup_identity(core, sender))?;
  if now_ms() - opened.sent_at > chat::sealed::MAX_AGE_MS {
    return Err(AppError::Invalid("Message is too old".into()));
  }
  if matches!(opened.payload, Payload::Addrs { .. }) {
    return Err(AppError::Invalid("Address updates are only accepted live".into()));
  }
  apply(core, node, &opened.sender, opened.payload)
}

/// Applies a verified payload from `sender`.
fn apply(core: &Arc<Core>, node: &NodeHandle, sender: &str, payload: Payload) -> AppResult<()> {
  match payload {
    Payload::Direct { id, body } => on_direct(core, sender, id, body),
    Payload::GroupMessage { id, group_id, body } => on_group_message(core, sender, id, group_id, body),
    Payload::ReadReceipt { ids } => on_read_receipt(core, sender, ids),
    Payload::GroupSync { group_id, ops } => on_group_sync(core, node, sender, &group_id, &ops),
    Payload::Addrs { addrs } => on_addrs(core, sender, addrs),
  }
}

/// Longest address text and most addresses we accept from a contact's announcement.
const MAX_ANNOUNCED_ADDRS: usize = 8;
const MAX_ADDR_CHARS: usize = 300;

/// A contact tells us where they can be reached now. Only accepted contacts may; the list
/// replaces what we had, after dropping everything that is not a usable address.
fn on_addrs(core: &Core, sender: &str, addrs: Vec<String>) -> AppResult<()> {
  let contact = core.db.with(|c| contacts::get(c, sender))?;
  if !matches!(contact, Some(ref c) if c.state == ContactState::Accepted) {
    return Err(AppError::Invalid("You are not an accepted contact of this person".into()));
  }
  let clean: Vec<String> = addrs
    .into_iter()
    .filter(|a| a.len() <= MAX_ADDR_CHARS)
    .filter(|a| a.parse::<libp2p::Multiaddr>().map_or(false, |m| addr::is_usable(&m)))
    .take(MAX_ANNOUNCED_ADDRS)
    .collect();
  if clean.is_empty() {
    return Ok(()); // nothing usable: keep what we know rather than erase it
  }
  core.db.with(|c| contacts::set_addrs(c, sender, &clean))?;
  Ok(())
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
///
/// In a 1-1 chat the message itself becomes `read`. For a group message only that member's
/// delivery row does; the message as a whole is `read` once every current member read it.
fn on_read_receipt(core: &Core, sender: &str, ids: Vec<String>) -> AppResult<()> {
  let direct = dm_conv(sender);
  for id in ids.into_iter().take(500) {
    let Some(msg) = core.db.with(|c| messages::get(c, &core.cipher, &id))? else { continue };
    if !msg.outgoing {
      continue; // receipts only concern what we sent
    }
    if msg.conversation == direct {
      chat::update_status(core, &id, &direct, MessageStatus::Read, None);
    } else if msg.conversation.starts_with("grp:") {
      // Only people the message was addressed to may confirm it.
      let known = core.db.with(|c| messages::set_delivery(c, &id, sender, true))?;
      if known {
        chat::refresh_group_message(core, &id, &msg.conversation, None);
      }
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

  // ----------------------------------------------------- group delivery and read receipts

  use crate::{
    network::protocol::OpKind,
    storage::messages::{ Message, MessageStatus },
    testutil::group_trio,
  };

  /// An outgoing group message of `core`, addressed to the given members.
  fn group_message(core: &Core, gid: &str, to: &[&Core]) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let msg = Message {
      id: id.clone(),
      conversation: format!("grp:{gid}"),
      sender: core.peer_id.to_string(),
      body: "hello team".into(),
      ts: now_ms(),
      outgoing: true,
      status: MessageStatus::Sending,
    };
    core.db.with(|c| messages::insert(c, &core.cipher, &msg)).unwrap();
    let peers: Vec<String> = to.iter().map(|p| p.peer_id.to_string()).collect();
    core.db.with(|c| messages::init_delivery(c, &id, &peers)).unwrap();
    id
  }

  fn status_of(core: &Core, id: &str) -> MessageStatus {
    core.db.with(|c| messages::status(c, id)).unwrap().unwrap()
  }

  fn counts(core: &Core, id: &str, gid: &str) -> messages::DeliveryCounts {
    core.db.with(|c| messages::delivery_counts(c, id, gid)).unwrap().unwrap()
  }

  #[test]
  fn group_message_becomes_read_only_when_every_member_read_it() {
    let (alice, bob, carol, gid) = group_trio();
    let id = group_message(&alice, &gid, &[&bob, &carol]);
    let conv = format!("grp:{gid}");

    // Bob's phone acknowledges, Carol is offline: delivered, 1 of 2.
    alice.db.with(|c| messages::set_delivery(c, &id, &bob.peer_id.to_string(), false)).unwrap();
    chat::refresh_group_message(&alice, &id, &conv, None);
    assert_eq!(status_of(&alice, &id), MessageStatus::Delivered);
    assert_eq!((counts(&alice, &id, &gid).delivered, counts(&alice, &id, &gid).read), (1, 0));

    // Bob reads it: still only delivered overall.
    on_read_receipt(&alice, &bob.peer_id.to_string(), vec![id.clone()]).unwrap();
    assert_eq!(status_of(&alice, &id), MessageStatus::Delivered);
    assert_eq!(counts(&alice, &id, &gid).read, 1);

    // Carol reads it (a receipt also proves delivery): now everybody has.
    on_read_receipt(&alice, &carol.peer_id.to_string(), vec![id.clone()]).unwrap();
    assert_eq!(status_of(&alice, &id), MessageStatus::Read);
    assert_eq!(counts(&alice, &id, &gid), messages::DeliveryCounts { total: 2, delivered: 2, read: 2 });
  }

  #[test]
  fn receipts_from_outsiders_and_for_foreign_messages_are_ignored() {
    let (alice, bob, _carol, gid) = group_trio();
    let dave = test_core("dave");
    let id = group_message(&alice, &gid, &[&bob]);

    on_read_receipt(&alice, &dave.peer_id.to_string(), vec![id.clone()]).unwrap();
    assert_eq!(counts(&alice, &id, &gid).read, 0, "dave was never a recipient");

    let incoming = Message {
      id: "theirs".into(),
      conversation: format!("grp:{gid}"),
      sender: bob.peer_id.to_string(),
      body: "x".into(),
      ts: now_ms(),
      outgoing: false,
      status: MessageStatus::Received,
    };
    alice.db.with(|c| messages::insert(c, &alice.cipher, &incoming)).unwrap();
    on_read_receipt(&alice, &bob.peer_id.to_string(), vec!["theirs".into()]).unwrap();
    assert_eq!(status_of(&alice, "theirs"), MessageStatus::Received);
  }

  #[test]
  fn removed_members_no_longer_hold_back_the_read_state() {
    let (alice, bob, carol, gid) = group_trio();
    let id = group_message(&alice, &gid, &[&bob, &carol]);
    on_read_receipt(&alice, &bob.peer_id.to_string(), vec![id.clone()]).unwrap();
    assert_ne!(status_of(&alice, &id), MessageStatus::Read, "Carol has not read it");

    let me = alice.peer_id.to_string();
    alice
      .db
      .with_tx(|tx| group_sync::commit_local(tx, &alice.keypair, &me, &gid, OpKind::RemoveMember { peer_id: carol.peer_id.to_string() }))
      .unwrap();
    chat::refresh_group_message(&alice, &id, &format!("grp:{gid}"), None);
    assert_eq!(status_of(&alice, &id), MessageStatus::Read);
  }

  #[test]
  fn offline_member_stays_in_the_outbox_until_acknowledged() {
    let (alice, bob, carol, gid) = group_trio();
    let id = group_message(&alice, &gid, &[&bob, &carol]);
    let (bob_id, carol_id) = (bob.peer_id.to_string(), carol.peer_id.to_string());
    alice.db.with(|c| messages::set_delivery(c, &id, &bob_id, false)).unwrap();

    let owed = |peer: &str| alice.db.with(|c| messages::pending_delivery_ids(c, peer, 0)).unwrap();
    assert!(owed(&bob_id).is_empty());
    assert_eq!(owed(&carol_id), vec![id.clone()]);

    alice.db.with(|c| messages::set_delivery(c, &id, &carol_id, false)).unwrap();
    assert!(owed(&carol_id).is_empty());
  }

  #[test]
  fn reading_a_group_queues_receipts_per_sender() {
    let (alice, bob, carol, gid) = group_trio();
    let conv = format!("grp:{gid}");
    for (i, sender) in [&bob, &bob, &carol].iter().enumerate() {
      let m = Message {
        id: format!("in-{i}"),
        conversation: conv.clone(),
        sender: sender.peer_id.to_string(),
        body: "hi".into(),
        ts: now_ms(),
        outgoing: false,
        status: MessageStatus::Received,
      };
      alice.db.with(|c| messages::insert(c, &alice.cipher, &m)).unwrap();
    }
    alice.db.with(|c| messages::mark_read(c, &conv, true)).unwrap();

    let mut senders = alice.db.with(|c| messages::receipt_senders(c, &conv)).unwrap();
    senders.sort();
    let mut expected = vec![bob.peer_id.to_string(), carol.peer_id.to_string()];
    expected.sort();
    assert_eq!(senders, expected);
    assert_eq!(alice.db.with(|c| messages::pending_receipts(c, &bob.peer_id.to_string())).unwrap().len(), 2);
  }

  #[test]
  fn failed_and_stuck_direct_messages_are_retried_but_delivered_ones_are_not() {
    let (alice, bob) = (test_core("alice"), test_core("bob"));
    let conv = format!("dm:{}", bob.peer_id);
    let put = |id: &str, status: MessageStatus, ts: i64| {
      let m = Message { id: id.into(), conversation: conv.clone(), sender: alice.peer_id.to_string(), body: "x".into(), ts, outgoing: true, status };
      alice.db.with(|c| messages::insert(c, &alice.cipher, &m)).unwrap();
    };
    put("failed", MessageStatus::Failed, 1_000);
    put("stuck", MessageStatus::Sending, 1_000);
    put("fresh-sending", MessageStatus::Sending, 9_000);
    put("done", MessageStatus::Delivered, 1_000);
    put("ancient", MessageStatus::Failed, 10);

    put("left", MessageStatus::Sent, 2_000);
    let found = alice.db.with(|c| messages::retryable_direct(c, &bob.peer_id.to_string(), 100, 5_000)).unwrap();
    assert_eq!(found, vec!["failed".to_string(), "stuck".to_string()]);
    let left = alice.db.with(|c| messages::left_with_relay(c, &bob.peer_id.to_string(), 100)).unwrap();
    assert_eq!(left, vec!["left".to_string()], "only messages parked in a relay mailbox");
  }
}
