//! @file outbound.rs
//! @brief Builds and delivers everything we send to other peers.

use std::sync::Arc;

use futures::{ stream::FuturesUnordered, StreamExt };
use libp2p::PeerId;
use log::{ debug, error, warn };

use super::{ group_sync, mailbox, seal, update_status };
use crate::{
  chat,
  error::{ AppError, AppResult },
  events::{ self, StatusEvent },
  network::{
    addr,
    node::{ NetError, NodeHandle },
    protocol::{ Payload, WireRequest, WireResponse },
  },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self, GroupMemberRow, PeerRow },
    messages::{ self, Message, MessageStatus },
  },
};

/// @brief Encrypts `payload` for one peer, sends it and waits for the acknowledgement.
/// @return Ok when the peer acknowledged; otherwise an error whose text is user-presentable.
async fn send_sealed(
  core: &Core,
  node: &NodeHandle,
  peer_id: &str,
  enc_public: &[u8],
  addrs: &[String],
  payload: &Payload,
) -> AppResult<()> {
  let peer: PeerId = peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;
  let envelope = seal(core, &peer, enc_public, payload)?;
  match node.send(peer, addr::parse_all(addrs), WireRequest::Sealed(envelope)).await {
    Ok(WireResponse::Ack) => Ok(()),
    Ok(WireResponse::Rejected(reason)) => Err(AppError::Network(format!("Rejected by contact: {reason}"))),
    Err(err) => Err(AppError::Network(err.to_string())),
  }
}

/// @brief How a chat message got out of this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
  /// The contact acknowledged it.
  Acked,
  /// The contact could not be reached; the sealed message waits in a relay mailbox.
  Parked,
}

/// @brief Like `send_sealed`, but when the contact cannot be reached the sealed message is left
///        in a relay mailbox (if the user allows it) instead of failing.
///
/// Only for chat messages: receipts, address updates and group logs are retried on reconnect.
/// A contact that answered with a refusal, or runs an incompatible version, is not bypassed.
async fn send_or_park(
  core: &Core,
  node: &NodeHandle,
  peer_id: &str,
  enc_public: &[u8],
  addrs: &[String],
  payload: &Payload,
  allow_mailbox: bool,
) -> AppResult<Delivery> {
  let peer: PeerId = peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;
  let envelope = seal(core, &peer, enc_public, payload)?;
  let failure = match node.send(peer, addr::parse_all(addrs), WireRequest::Sealed(envelope.clone())).await {
    Ok(WireResponse::Ack) => return Ok(Delivery::Acked),
    Ok(WireResponse::Rejected(reason)) => return Err(AppError::Network(format!("Rejected by contact: {reason}"))),
    Err(err) => err,
  };
  if allow_mailbox && !matches!(failure, NetError::Incompatible(_) | NetError::Rejected(_)) && mailbox::enabled(core) {
    match mailbox::deposit(node, peer_id, addrs, &envelope).await {
      mailbox::Left::Stored => return Ok(Delivery::Parked),
      mailbox::Left::NotStored(why) => debug!("message for {peer_id} not parked: {why}"),
    }
  }
  Err(AppError::Network(failure.to_string()))
}

// ---------------------------------------------------------------- addresses

/// @brief Tells one accepted contact where we can currently be reached (encrypted).
pub async fn send_addresses(core: &Core, node: &NodeHandle, contact: &Contact) {
  let addrs = node.advertised_addrs();
  if addrs.is_empty() || contact.state != ContactState::Accepted {
    return;
  }
  if let Err(err) = send_sealed(core, node, &contact.peer_id, &contact.enc_public, &contact.addrs, &Payload::Addrs { addrs }).await {
    debug!("could not send our addresses to {}: {err}", contact.peer_id);
  }
}

/// @brief Pushes our current addresses to every contact that is online right now.
///
/// Called when our addresses change (new relay circuit, network switch). Contacts that are
/// offline get them when they connect (`sync_peer`).
pub async fn announce_addresses(core: Arc<Core>, node: NodeHandle) {
  let list = core.db.with(|c| contacts::list(c)).unwrap_or_default();
  for contact in list {
    let online = contact.peer_id.parse::<PeerId>().map_or(false, |p| node.is_online(&p));
    if online {
      send_addresses(&core, &node, &contact).await;
    }
  }
}

// ---------------------------------------------------------------- chat messages

/// @brief Starts delivering a stored message in the background.
///
/// The status moves `sending` -> `delivered` (peer acknowledged) or `failed`.
/// Used for new messages and for the user's "retry" action.
pub fn spawn_delivery(core: Arc<Core>, node: NodeHandle, message_id: String) {
  tauri::async_runtime::spawn(async move {
    if let Err(err) = deliver(&core, &node, &message_id, true).await {
      error!("delivery of {message_id} aborted: {err}");
    }
  });
}

async fn deliver(core: &Arc<Core>, node: &NodeHandle, id: &str, allow_mailbox: bool) -> AppResult<()> {
  let msg = core
    .db
    .with(|c| messages::get(c, &core.cipher, id))?
    .ok_or_else(|| AppError::NotFound("Message".into()))?;

  if let Some(peer_id) = msg.conversation.strip_prefix("dm:") {
    match deliver_direct(core, node, &msg, peer_id, allow_mailbox).await {
      Ok(Delivery::Acked) => update_status(core, &msg.id, &msg.conversation, MessageStatus::Delivered, None),
      // Waiting at a relay: one tick. It turns "delivered" when the contact connects (see
      // `resend_for_peer`) or "read" when they read it.
      Ok(Delivery::Parked) => update_status(core, &msg.id, &msg.conversation, MessageStatus::Sent, None),
      Err(err) => update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed, Some(err.to_string())),
    }
  } else if let Some(group_id) = msg.conversation.strip_prefix("grp:") {
    deliver_group(core, node, &msg, group_id).await;
  }
  Ok(())
}

async fn deliver_direct(core: &Core, node: &NodeHandle, msg: &Message, peer_id: &str, allow_mailbox: bool) -> AppResult<Delivery> {
  let contact = core
    .db
    .with(|c| contacts::get(c, peer_id))?
    .ok_or_else(|| AppError::NotFound("Contact".into()))?;
  if contact.state != ContactState::Accepted {
    return Err(AppError::Invalid("This contact has not accepted your request yet".into()));
  }
  let payload = Payload::Direct { id: msg.id.clone(), body: msg.body.clone() };
  send_or_park(core, node, peer_id, &contact.enc_public, &contact.addrs, &payload, allow_mailbox).await
}

/// @brief Group messages are fanned out: one separately encrypted copy per member.
///
/// Every recipient has a row in `message_delivery`. A member who is offline stays `pending`
/// and is served by `resend_for_peer` when they connect, so nobody has to resend by hand.
/// The message turns `delivered` as soon as ONE member acknowledged, `read` once all of them
/// read it, and `failed` if nobody could be reached (it then still completes later).
async fn deliver_group(core: &Arc<Core>, node: &NodeHandle, msg: &Message, group_id: &str) {
  let me = core.peer_id.to_string();
  let loaded = core.db.with(|c| Ok((groups::get(c, group_id)?, groups::members(c, group_id)?)));
  let (group, members) = match loaded {
    Ok(pair) => pair,
    Err(err) => {
      update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed, Some(err.to_string()));
      return;
    }
  };
  if !group.map_or(false, |g| g.active) {
    update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed,
      Some("You are no longer a member of this group".into()));
    return;
  }

  let targets: Vec<GroupMemberRow> = members.into_iter().filter(|m| m.peer_id != me).collect();
  if targets.is_empty() {
    update_status(core, &msg.id, &msg.conversation, MessageStatus::Sent, None); // nobody else in the group yet
    return;
  }

  // Record the recipients first, then send to the ones that have not acknowledged yet
  // (all of them for a new message, only the missing ones when the user resends).
  let ids: Vec<String> = targets.iter().map(|t| t.peer_id.clone()).collect();
  let waiting = core.db.with(|c| {
    messages::init_delivery(c, &msg.id, &ids)?;
    messages::pending_peers(c, &msg.id)
  });
  let waiting = waiting.unwrap_or(ids);

  let mut sends = FuturesUnordered::new();
  for member in targets.into_iter().filter(|m| waiting.contains(&m.peer_id)) {
    let (core, node) = (core.clone(), node.clone());
    let payload = Payload::GroupMessage { id: msg.id.clone(), group_id: group_id.to_string(), body: msg.body.clone() };
    sends.push(async move {
      let result = send_or_park(&core, &node, &member.peer_id, &member.enc_public, &member.addrs, &payload, true).await;
      (member.peer_id, result)
    });
  }

  let mut last_error: Option<String> = None;
  let mut parked = false;
  while let Some((peer_id, result)) = sends.next().await {
    match result {
      Ok(Delivery::Acked) => {
        let _ = core.db.with(|c| messages::set_delivery(c, &msg.id, &peer_id, false));
        chat::refresh_group_message(core, &msg.id, &msg.conversation, None);
      }
      // Waiting in a mailbox: that member stays "pending" so the copy is also sent directly
      // (and acknowledged) as soon as they connect. Receivers de-duplicate by id.
      Ok(Delivery::Parked) => parked = true,
      Err(err) => {
        debug!("group delivery to {peer_id} failed: {err}");
        last_error = Some(err.to_string());
      }
    }
  }
  let reached = core
    .db
    .with(|c| messages::delivery_counts(c, &msg.id, group_id))
    .ok()
    .flatten()
    .map_or(0, |counts| counts.delivered);
  if reached == 0 {
    if parked {
      update_status(core, &msg.id, &msg.conversation, MessageStatus::Sent, None);
    } else {
      update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed, last_error);
    }
  }
}

/// Messages older than this are not re-sent automatically any more.
const RESEND_WINDOW_MS: i64 = 14 * 24 * 60 * 60 * 1000;
/// A 1-1 message that has been `sending` this long was probably interrupted (e.g. app closed).
const STUCK_AFTER_MS: i64 = 2 * 60 * 1000;

/// @brief Sender-side outbox: delivers what could not be delivered while `peer_id` was offline.
///
/// There is no server that stores messages for offline people, so the sender keeps them and
/// retries whenever the recipient connects. Receivers de-duplicate by message id, so a message
/// that was in fact delivered (but whose acknowledgement got lost) is harmless.
pub async fn resend_for_peer(core: &Arc<Core>, node: &NodeHandle, peer_id: &str) {
  let since = chat::now_ms() - RESEND_WINDOW_MS;

  // Group messages this peer has not acknowledged.
  let group_ids = core.db.with(|c| messages::pending_delivery_ids(c, peer_id, since)).unwrap_or_default();
  for id in group_ids {
    if let Err(err) = resend_group_copy(core, node, &id, peer_id).await {
      debug!("could not resend group message {id} to {peer_id}: {err}");
    }
  }

  // 1-1 messages that failed. Only for accepted contacts, like a normal send.
  let accepted = matches!(core.db.with(|c| contacts::get(c, peer_id)), Ok(Some(c)) if c.state == ContactState::Accepted);
  if !accepted {
    return;
  }
  let stuck_before = chat::now_ms() - STUCK_AFTER_MS;
  let direct = core.db.with(|c| messages::retryable_direct(c, peer_id, since, stuck_before)).unwrap_or_default();
  for id in direct {
    let conversation = format!("dm:{peer_id}");
    let restarted = core.db.with(|c| messages::force_status(c, &id, MessageStatus::Sending));
    if restarted.is_ok() {
      core.events.emit(
        events::MESSAGE_STATUS,
        StatusEvent { id: id.clone(), conversation, status: MessageStatus::Sending.as_str().to_string(), error: None, delivery: None },
      );
    }
    if let Err(err) = deliver(core, node, &id, false).await {
      debug!("could not resend {id} to {peer_id}: {err}");
    }
  }

  // Messages parked in a relay mailbox: now that the contact is here, hand them over directly.
  // They acknowledge (or, if already collected from the mailbox, de-duplicate) and the tick
  // turns into "delivered".
  let parked = core.db.with(|c| messages::left_with_relay(c, peer_id, since)).unwrap_or_default();
  for id in parked {
    if let Err(err) = deliver(core, node, &id, false).await {
      debug!("could not hand over {id} to {peer_id}: {err}");
    }
  }
}

/// Sends one group message to one member who has not acknowledged it yet.
async fn resend_group_copy(core: &Arc<Core>, node: &NodeHandle, id: &str, peer_id: &str) -> AppResult<()> {
  let msg = core
    .db
    .with(|c| messages::get(c, &core.cipher, id))?
    .ok_or_else(|| AppError::NotFound("Message".into()))?;
  let group_id = msg.conversation.strip_prefix("grp:").ok_or_else(|| AppError::Invalid("Not a group message".into()))?.to_string();

  let (group, member) = core.db.with(|c| Ok((groups::get(c, &group_id)?, groups::member(c, &group_id, peer_id)?)))?;
  let Some(member) = member.filter(|_| group.map_or(false, |g| g.active)) else {
    // They left or were removed (or we did): stop trying for this recipient.
    core.db.with(|c| messages::drop_delivery(c, id, peer_id))?;
    chat::refresh_group_message(core, id, &msg.conversation, None);
    return Ok(());
  };

  let payload = Payload::GroupMessage { id: msg.id.clone(), group_id, body: msg.body.clone() };
  // The member just connected: go direct only. (A copy may already wait in a mailbox.)
  send_or_park(core, node, peer_id, &member.enc_public, &member.addrs, &payload, false).await?;
  core.db.with(|c| messages::set_delivery(c, id, peer_id, false))?;
  chat::refresh_group_message(core, id, &msg.conversation, None);
  Ok(())
}

// ---------------------------------------------------------------- contact handshake & receipts

/// @brief Sends our contact code to a peer, either as a request or as an acceptance.
/// @param accept false = `ContactRequest` (Usecase-003 step 6), true = `ContactAccept`.
/// @return Ok once the peer acknowledged; the error text explains why not.
pub async fn send_contact_handshake(core: &Core, node: &NodeHandle, contact: &Contact, accept: bool) -> AppResult<()> {
  let code = chat::build_contact_code(core, &node.advertised_addrs())?;
  let peer: PeerId = contact.peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;
  let request = if accept { WireRequest::ContactAccept { code } } else { WireRequest::ContactRequest { code } };

  match node.send(peer, addr::parse_all(&contact.addrs), request).await {
    Ok(WireResponse::Ack) => {
      if accept {
        core.db.with(|c| contacts::set_accept_notified(c, &contact.peer_id, true))?;
      }
      Ok(())
    }
    Ok(WireResponse::Rejected(reason)) => Err(AppError::Network(format!("Rejected by contact: {reason}"))),
    Err(err) => Err(AppError::Network(err.to_string())),
  }
}

/// @brief Delivers read receipts that are still owed to `peer_id` - for 1-1 chats and for
///        group messages they sent. `peer_id` may be a contact or only a fellow group member.
pub async fn flush_receipts(core: &Core, node: &NodeHandle, peer_id: &str, enc_public: &[u8], addrs: &[String]) {
  let ids = match core.db.with(|c| messages::pending_receipts(c, peer_id)) {
    Ok(ids) if !ids.is_empty() => ids,
    _ => return,
  };
  let payload = Payload::ReadReceipt { ids: ids.clone() };
  match send_sealed(core, node, peer_id, enc_public, addrs, &payload).await {
    Ok(()) => {
      if let Err(err) = core.db.with(|c| messages::clear_receipts(c, &ids)) {
        warn!("could not clear receipt flags: {err}");
      }
    }
    Err(err) => debug!("read receipts for {peer_id} not delivered: {err}"),
  }
}

// ---------------------------------------------------------------- groups

/// @brief Sends the whole op log of a group to one peer and records their acknowledgement.
///
/// The revision is read BEFORE the log, so an op committed while we are sending keeps the peer
/// marked as behind and is sent on the next round.
async fn push_group(core: &Arc<Core>, node: &NodeHandle, group_id: &str, peer: &PeerRow) -> AppResult<()> {
  let (rev, ops) = core.db.with(|c| {
    let rev = groups::get(c, group_id)?.map_or(0, |g| g.rev);
    Ok((rev, groups::ops(c, group_id)?))
  })?;
  for batch in group_sync::chunk(ops) {
    let payload = Payload::GroupSync { group_id: group_id.to_string(), ops: batch };
    send_sealed(core, node, &peer.peer_id, &peer.enc_public, &peer.addrs, &payload).await?;
  }
  core.db.with(|c| {
    groups::set_peer_synced(c, group_id, &peer.peer_id, rev)?;
    groups::prune_acked(c, group_id)
  })
}

/// @brief Pushes a group's log to everybody who is behind (fire and forget).
///
/// Failures are fine: `sync_groups_for_peer` retries whenever the peer connects, which also
/// covers members who were removed or whom we left while they were offline.
pub fn broadcast_group(core: &Arc<Core>, node: &NodeHandle, group_id: &str) {
  let me = core.peer_id.to_string();
  let targets = core.db.with(|c| match groups::get(c, group_id)? {
    Some(group) if group_sync::should_push(c, &me, &group)? => groups::unsynced_peers(c, group_id),
    _ => Ok(Vec::new()),
  });
  for peer in targets.unwrap_or_default() {
    let (core, node, group_id) = (core.clone(), node.clone(), group_id.to_string());
    tauri::async_runtime::spawn(async move {
      if let Err(err) = push_group(&core, &node, &group_id, &peer).await {
        debug!("group update for {} not delivered: {err}", peer.peer_id);
      }
    });
  }
}

/// @brief Catch-up when a peer connects: send every group log they have not acknowledged.
pub async fn sync_groups_for_peer(core: &Arc<Core>, node: &NodeHandle, peer_id: &str) {
  let me = core.peer_id.to_string();
  let behind = core.db.with(|c| groups::unsynced_for_peer(c, peer_id)).unwrap_or_default();
  for (group, peer) in behind {
    let allowed = core.db.with(|c| group_sync::should_push(c, &me, &group)).unwrap_or(false);
    if !allowed {
      continue;
    }
    if let Err(err) = push_group(core, node, &group.id, &peer).await {
      debug!("group catch-up for {peer_id} failed: {err}");
    }
  }
}
