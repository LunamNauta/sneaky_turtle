//! @file outbound.rs
//! @brief Builds and delivers everything we send to other peers.

use std::sync::Arc;

use futures::{ stream::FuturesUnordered, StreamExt };
use libp2p::PeerId;
use log::{ debug, error, warn };

use super::{ load_group_state, member_info, seal, update_status };
use crate::{
  chat,
  error::{ AppError, AppResult },
  network::{
    addr,
    node::NodeHandle,
    protocol::{ GroupState, MemberInfo, Payload, WireRequest, WireResponse },
  },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self, GroupMemberRow },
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

// ---------------------------------------------------------------- chat messages

/// @brief Starts delivering a stored message in the background.
///
/// The status moves `sending` -> `delivered` (peer acknowledged) or `failed`.
/// Used for new messages and for the user's "retry" action.
pub fn spawn_delivery(core: Arc<Core>, node: NodeHandle, message_id: String) {
  tauri::async_runtime::spawn(async move {
    if let Err(err) = deliver(&core, &node, &message_id).await {
      error!("delivery of {message_id} aborted: {err}");
    }
  });
}

async fn deliver(core: &Arc<Core>, node: &NodeHandle, id: &str) -> AppResult<()> {
  let msg = core
    .db
    .with(|c| messages::get(c, &core.cipher, id))?
    .ok_or_else(|| AppError::NotFound("Message".into()))?;

  if let Some(peer_id) = msg.conversation.strip_prefix("dm:") {
    match deliver_direct(core, node, &msg, peer_id).await {
      Ok(()) => update_status(core, &msg.id, &msg.conversation, MessageStatus::Delivered, None),
      Err(err) => update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed, Some(err.to_string())),
    }
  } else if let Some(group_id) = msg.conversation.strip_prefix("grp:") {
    deliver_group(core, node, &msg, group_id).await;
  }
  Ok(())
}

async fn deliver_direct(core: &Core, node: &NodeHandle, msg: &Message, peer_id: &str) -> AppResult<()> {
  let contact = core
    .db
    .with(|c| contacts::get(c, peer_id))?
    .ok_or_else(|| AppError::NotFound("Contact".into()))?;
  if contact.state != ContactState::Accepted {
    return Err(AppError::Invalid("This contact has not accepted your request yet".into()));
  }
  let payload = Payload::Direct { id: msg.id.clone(), body: msg.body.clone() };
  send_sealed(core, node, peer_id, &contact.enc_public, &contact.addrs, &payload).await
}

/// @brief Group messages are fanned out: one separately encrypted copy per member.
///
/// The message turns `delivered` as soon as ONE member acknowledged and `failed`
/// only if every member failed. (Per-member state is not tracked in v1.)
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

  let mut sends = FuturesUnordered::new();
  for member in targets {
    let (core, node) = (core.clone(), node.clone());
    let payload = Payload::GroupMessage { id: msg.id.clone(), group_id: group_id.to_string(), body: msg.body.clone() };
    sends.push(async move {
      send_sealed(&core, &node, &member.peer_id, &member.enc_public, &member.addrs, &payload).await
    });
  }

  let mut delivered = false;
  let mut last_error: Option<String> = None;
  while let Some(result) = sends.next().await {
    match result {
      Ok(()) if !delivered => {
        delivered = true;
        update_status(core, &msg.id, &msg.conversation, MessageStatus::Delivered, None);
      }
      Ok(()) => {}
      Err(err) => {
        debug!("group delivery to one member failed: {err}");
        last_error = Some(err.to_string());
      }
    }
  }
  if !delivered {
    update_status(core, &msg.id, &msg.conversation, MessageStatus::Failed, last_error);
  }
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

/// @brief Delivers read receipts that are still owed to `contact`.
pub async fn flush_receipts(core: &Core, node: &NodeHandle, contact: &Contact) {
  let ids = match core.db.with(|c| messages::pending_receipts(c, &contact.peer_id)) {
    Ok(ids) if !ids.is_empty() => ids,
    _ => return,
  };
  let payload = Payload::ReadReceipt { ids: ids.clone() };
  match send_sealed(core, node, &contact.peer_id, &contact.enc_public, &contact.addrs, &payload).await {
    Ok(()) => {
      if let Err(err) = core.db.with(|c| messages::clear_receipts(c, &ids)) {
        warn!("could not clear receipt flags: {err}");
      }
    }
    Err(err) => debug!("read receipts for {} not delivered: {err}", contact.peer_id),
  }
}

// ---------------------------------------------------------------- groups

async fn send_group_state(core: &Core, node: &NodeHandle, target: &MemberInfo, state: &GroupState) -> AppResult<()> {
  let payload = Payload::GroupSync { group: state.clone() };
  send_sealed(core, node, &target.peer_id, &target.enc_public, &target.addrs, &payload).await?;
  // Remember the acknowledgement so we do not resend this epoch on the next reconnect.
  core.db.with(|c| groups::set_member_synced(c, &state.id, &target.peer_id, state.epoch))
}

/// @brief Pushes a group state to all its members (fire and forget).
/// @param extra Additional recipients that are no longer in the member list, e.g. someone
///              who was just removed and needs to learn about it.
pub fn broadcast_group_state(core: &Arc<Core>, node: &NodeHandle, state: &GroupState, extra: &[MemberInfo]) {
  let me = core.peer_id.to_string();
  let mut targets: Vec<MemberInfo> = state.members.clone();
  for e in extra {
    if !targets.iter().any(|t| t.peer_id == e.peer_id) {
      targets.push(e.clone());
    }
  }
  for target in targets.into_iter().filter(|t| t.peer_id != me) {
    let (core, node, state) = (core.clone(), node.clone(), state.clone());
    tauri::async_runtime::spawn(async move {
      if let Err(err) = send_group_state(&core, &node, &target, &state).await {
        // Not fatal: `sync_groups_for_peer` retries when the member connects.
        debug!("group update for {} not delivered: {err}", target.peer_id);
      }
    });
  }
}

/// @brief Admin catch-up: send the current group state to a member that missed it.
pub async fn sync_groups_for_peer(core: &Arc<Core>, node: &NodeHandle, peer_id: &str) {
  let me = core.peer_id.to_string();
  let group_ids = core.db.with(|c| groups::unsynced_for_peer(c, &me, peer_id)).unwrap_or_default();

  for group_id in group_ids {
    let loaded = core.db.with(|c| Ok((load_group_state(c, &group_id)?, groups::member(c, &group_id, peer_id)?)));
    let Ok((state, Some(member))) = loaded else { continue };
    if let Err(err) = send_group_state(core, node, &member_info(&member), &state).await {
      debug!("group catch-up for {peer_id} failed: {err}");
    }
  }
}

/// @brief Tells every other member that we left (fire and forget).
pub fn broadcast_group_leave(core: &Arc<Core>, node: &NodeHandle, group_id: &str, members: Vec<GroupMemberRow>) {
  let me = core.peer_id.to_string();
  for member in members.into_iter().filter(|m| m.peer_id != me) {
    let (core, node, group_id) = (core.clone(), node.clone(), group_id.to_string());
    tauri::async_runtime::spawn(async move {
      let payload = Payload::GroupLeave { group_id };
      if let Err(err) = send_sealed(&core, &node, &member.peer_id, &member.enc_public, &member.addrs, &payload).await {
        debug!("leave notice for {} not delivered: {err}", member.peer_id);
      }
    });
  }
}
