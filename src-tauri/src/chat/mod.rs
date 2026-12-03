//! @file chat/mod.rs
//! @brief Messaging business logic, independent of the UI and of libp2p internals.
//!
//! - `inbound`  : validates and applies requests received from peers.
//! - `outbound` : builds and delivers requests (messages, receipts, group updates).
//!
//! This file holds the pieces both directions share: envelope sealing/opening,
//! conversation ids, and the "catch up with a peer that just came online" routine.

pub mod group_log;
pub mod group_sync;
pub mod inbound;
pub mod outbound;
pub mod ratelimit;

use std::{
  sync::Arc,
  time::{ SystemTime, UNIX_EPOCH },
};

use libp2p::{ identity::PublicKey as IdentityPublic, PeerId };
use x25519_dalek::PublicKey as X25519Public;

use crate::{
  crypto::{ encryption::{ self, EncryptedData }, identity },
  error::{ AppError, AppResult },
  events::{ self, StatusEvent },
  network::{
    contact_code,
    node::NodeHandle,
    protocol::{ MemberInfo, Payload, SealedEnvelope },
  },
  state::Core,
  storage::{
    contacts::{ self, ContactState },
    groups::{ self, GroupMemberRow },
    messages::{ self, MessageStatus },
  },
};

/// @brief Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as i64)
    .unwrap_or(0)
}

/// @brief Conversation id of a 1-1 chat.
pub fn dm_conv(peer_id: &str) -> String {
  format!("dm:{peer_id}")
}

/// @brief Conversation id of a group chat.
pub fn grp_conv(group_id: &str) -> String {
  format!("grp:{group_id}")
}

/// @brief Converts a stored key blob into a fixed 32-byte array.
pub fn key32(bytes: &[u8]) -> AppResult<[u8; 32]> {
  bytes.try_into().map_err(|_| AppError::Invalid("Stored public key has the wrong length".into()))
}

/// @brief Creates our own signed contact code (what the QR code shows).
pub fn build_contact_code(core: &Core, addrs: &[String]) -> AppResult<String> {
  contact_code::encode(&core.username, &core.keypair, &core.enc_public, addrs)
}

/// @brief Bytes covered by the envelope signature.
///
/// Includes sender and recipient so a captured envelope cannot be replayed to a
/// different person, and the whole ciphertext so it cannot be modified.
fn signing_input(sender: &str, recipient: &str, data: &EncryptedData) -> Vec<u8> {
  let mut out = b"sneaky_turtle-envelope-v1\0".to_vec();
  out.extend_from_slice(sender.as_bytes());
  out.push(0);
  out.extend_from_slice(recipient.as_bytes());
  out.push(0);
  out.extend_from_slice(&data.ephemeral_public_key);
  out.extend_from_slice(&data.nonce);
  out.extend_from_slice(&data.ciphertext);
  out
}

/// @brief Encrypts `payload` for one recipient and signs it.
/// @param recipient     Recipient PeerId.
/// @param recipient_enc Recipient's X25519 public key bytes.
pub fn seal(core: &Core, recipient: &PeerId, recipient_enc: &[u8], payload: &Payload) -> AppResult<SealedEnvelope> {
  let key = X25519Public::from(key32(recipient_enc)?);
  let plaintext = serde_json::to_vec(payload).map_err(|e| AppError::Internal(e.to_string()))?;
  let encrypted = encryption::encrypt(&plaintext, &key)?;

  let sender = core.peer_id.to_string();
  let recipient = recipient.to_string();
  let signature = identity::sign(&signing_input(&sender, &recipient, &encrypted), &core.keypair)?;
  Ok(SealedEnvelope { sender, recipient, encrypted, signature })
}

/// @brief Verifies the signature first, then decrypts (Usecase-001 step 7).
/// @param sender_key The sender's identity key as stored locally - never taken from the envelope.
pub fn open(core: &Core, envelope: &SealedEnvelope, sender_key: &IdentityPublic) -> AppResult<Payload> {
  if envelope.recipient != core.peer_id.to_string() {
    return Err(AppError::Invalid("Message was addressed to someone else".into()));
  }
  let signed = signing_input(&envelope.sender, &envelope.recipient, &envelope.encrypted);
  if !identity::verify(&signed, &envelope.signature, sender_key) {
    return Err(AppError::Invalid("Message signature is invalid".into()));
  }
  let plaintext = encryption::decrypt(&envelope.encrypted, &core.enc_secret)?;
  serde_json::from_slice(&plaintext).map_err(|_| AppError::Invalid("Malformed message".into()))
}

/// @brief Advances a message status in the database and tells the UI if it changed.
pub fn update_status(core: &Core, id: &str, conversation: &str, status: MessageStatus, error: Option<String>) {
  let changed = core.db.with(|c| messages::advance_status(c, id, status)).unwrap_or(false);
  if changed {
    core.events.emit(
      events::MESSAGE_STATUS,
      StatusEvent {
        id: id.to_string(),
        conversation: conversation.to_string(),
        status: status.as_str().to_string(),
        error,
        delivery: None,
      },
    );
  }
}

/// @brief Recomputes a group message's overall status from its per-member state and tells the UI.
///
/// Overall status: `read` once every current member read it, `delivered` once at least one
/// acknowledged it. Never moves backwards. The UI event always carries the fresh counts, so
/// "3 of 5 delivered" updates even when the overall status stays `delivered`.
pub fn refresh_group_message(core: &Core, id: &str, conversation: &str, error: Option<String>) {
  let Some(group_id) = conversation.strip_prefix("grp:") else { return };
  let snapshot = core.db.with(|c| {
    let Some(counts) = messages::delivery_counts(c, id, group_id)? else { return Ok(None) };
    if counts.read == counts.total {
      messages::advance_status(c, id, MessageStatus::Read)?;
    } else if counts.delivered > 0 {
      messages::advance_status(c, id, MessageStatus::Delivered)?;
    }
    Ok(messages::status(c, id)?.map(|status| (status, counts)))
  });
  if let Ok(Some((status, counts))) = snapshot {
    core.events.emit(
      events::MESSAGE_STATUS,
      StatusEvent { id: id.to_string(), conversation: conversation.to_string(), status: status.as_str().to_string(), error, delivery: Some(counts) },
    );
  }
}

// ---------------------------------------------------------------- group state helpers

pub fn member_info(row: &GroupMemberRow) -> MemberInfo {
  MemberInfo {
    peer_id: row.peer_id.clone(),
    name: row.display_name.clone(),
    identity_public: row.identity_public.clone(),
    enc_public: row.enc_public.clone(),
    addrs: row.addrs.clone(),
    is_admin: row.is_admin,
  }
}

pub fn member_row(info: &MemberInfo) -> GroupMemberRow {
  GroupMemberRow {
    peer_id: info.peer_id.clone(),
    display_name: info.name.clone(),
    identity_public: info.identity_public.clone(),
    enc_public: info.enc_public.clone(),
    addrs: info.addrs.clone(),
    is_admin: info.is_admin,
    synced_epoch: 0,
  }
}

// ---------------------------------------------------------------- reconnect catch-up

/// @brief Runs whenever a peer connects: resend whatever could not be delivered while it was offline.
///
/// - pending contact request  -> send it again
/// - accepted but not told    -> send the acceptance
/// - read receipts            -> deliver them (1-1 and group)
/// - undelivered messages     -> resend them (the sender-side outbox)
/// - group changes            -> send the group op log to whoever is behind
///
/// Every step is idempotent on the receiving side.
pub async fn sync_peer(core: Arc<Core>, node: NodeHandle, peer: PeerId) {
  let peer_id = peer.to_string();
  let contact = core.db.with(|c| contacts::get(c, &peer_id)).ok().flatten();

  if let Some(contact) = contact {
    match contact.state {
      ContactState::PendingOut => {
        if let Err(err) = outbound::send_contact_handshake(&core, &node, &contact, false).await {
          log::debug!("contact request to {peer_id} not delivered: {err}");
        }
      }
      ContactState::Accepted => {
        if !contact.accept_notified {
          if let Err(err) = outbound::send_contact_handshake(&core, &node, &contact, true).await {
            log::debug!("contact acceptance to {peer_id} not delivered: {err}");
          }
        }
        outbound::flush_receipts(&core, &node, &contact.peer_id, &contact.enc_public, &contact.addrs).await;
      }
      ContactState::PendingIn => {}
    }
  } else if let Some(member) = core.db.with(|c| groups::find_member(c, &peer_id)).ok().flatten() {
    // Not a contact, but someone from one of our groups: they may be owed read receipts.
    outbound::flush_receipts(&core, &node, &member.peer_id, &member.enc_public, &member.addrs).await;
  }
  outbound::resend_for_peer(&core, &node, &peer_id).await;
  outbound::sync_groups_for_peer(&core, &node, &peer_id).await;
}
