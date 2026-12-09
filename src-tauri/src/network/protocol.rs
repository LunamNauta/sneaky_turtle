//! @file protocol.rs
//! @brief Types exchanged between peers over the `/sneakyturtle/1.0.0` protocol.
//!
//! libp2p `request_response` gives us one reply per request, which we use as the
//! delivery acknowledgement ("sending" -> "delivered").
//!
//! Layers of protection on every chat message:
//!   1. libp2p Noise: encrypts and authenticates the connection itself.
//!   2. `SealedEnvelope.encrypted`: sender, signature and payload, padded and encrypted to the
//!      recipient's X25519 key ("sealed sender", see `chat::sealed`).
//!   3. Inside it, an Ed25519 signature by the sender over (sender, recipient, time, payload).
//!
//! Contact requests are not sealed because the receiver does not know the sender yet;
//! they carry a self-signed contact code instead.

use serde::{ Deserialize, Serialize };

use crate::crypto::encryption::EncryptedData;

/// libp2p protocol identifier. Bump the version on breaking wire changes.
pub const PROTOCOL_NAME: &str = "/sneakyturtle/1.2.0";
/// Upper bound from the use case: "up to 4000 characters".
pub const MAX_MESSAGE_CHARS: usize = 4000;

/// @brief A request sent to a peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireRequest {
  /// "Please add me" - carries the sender's contact code.
  ContactRequest { code: String },
  /// "I accepted your request" - carries the accepter's contact code.
  ContactAccept { code: String },
  /// Encrypted + signed chat traffic.
  Sealed(SealedEnvelope),
}

/// @brief The peer's answer. `Ack` means "received and processed".
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireResponse {
  Ack,
  /// Refused, with a human readable reason (shown to the sender).
  Rejected(String),
}

/// @brief The only thing that travels for a chat message: one encrypted blob.
///
/// It names neither sender nor recipient (both are inside, see `chat::sealed`), and its size is
/// padded to a bucket. Whoever carries it - a relay, a mailbox, a network observer - learns
/// nothing about who talks to whom or how long the message is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedEnvelope {
  pub encrypted: EncryptedData,
}

/// First byte of the compact form (`SealedEnvelope::to_bytes`).
const BLOB_VERSION: u8 = 2;

impl SealedEnvelope {
  /// @brief Compact binary form used in relay mailboxes: `version | ephemeral key | nonce | ciphertext`.
  ///
  /// (JSON would write every byte as a decimal number and roughly quadruple the size.)
  pub fn to_bytes(&self) -> Vec<u8> {
    let data = &self.encrypted;
    let mut out = Vec::with_capacity(1 + 32 + 24 + data.ciphertext.len());
    out.push(BLOB_VERSION);
    out.extend_from_slice(&data.ephemeral_public_key);
    out.extend_from_slice(&data.nonce);
    out.extend_from_slice(&data.ciphertext);
    out
  }

  /// @brief Parses `to_bytes` output; `None` for anything else (wrong version, too short).
  pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
    let (&version, rest) = bytes.split_first()?;
    if version != BLOB_VERSION || rest.len() < 32 + 24 + 16 {
      return None; // 16 = the AEAD tag: nothing shorter can be a valid ciphertext
    }
    Some(Self {
      encrypted: EncryptedData {
        ephemeral_public_key: rest[..32].try_into().ok()?,
        nonce: rest[32..56].try_into().ok()?,
        ciphertext: rest[56..].to_vec(),
      },
    })
  }
}

/// @brief What an envelope contains after decryption (JSON encoded before encryption).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Payload {
  /// 1-1 text message.
  Direct { id: String, body: String },
  /// Group text message; the sender sends one copy per member.
  GroupMessage { id: String, group_id: String, body: String },
  /// The listed messages (sent by the receiver of this payload) were read.
  ReadReceipt { ids: Vec<String> },
  /// A batch of signed group ops. Anyone who holds ops the receiver may lack sends them:
  /// admins after an edit, leavers to announce they left, members to catch peers up.
  GroupSync { group_id: String, ops: Vec<GroupOp> },
  /// "Reach me here": the sender's current addresses. They travel inside the encrypted
  /// payload so that only contacts learn them (the connection handshake no longer reveals
  /// them to strangers and relays).
  Addrs { addrs: Vec<String> },
}

/// @brief A group member together with everything needed to talk to them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberInfo {
  pub peer_id: String,
  pub name: String,
  pub identity_public: Vec<u8>,
  pub enc_public: Vec<u8>,
  pub addrs: Vec<String>,
  pub is_admin: bool,
}

/// @brief One signed change to a group (see `chat::group_log`).
///
/// A group is the result of replaying all its ops in `(lamport, id)` order, so every device
/// that holds the same ops ends up with the same group - no matter in which order they
/// arrived or which admins edited concurrently.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupOp {
  /// Random id; also the tie-breaker when two ops share a Lamport time.
  pub id: String,
  pub group_id: String,
  /// Lamport time: one more than the highest value the author knew about.
  pub lamport: i64,
  /// PeerId of the author. Must have been a member when the op is replayed.
  pub actor: String,
  /// JSON of an `OpKind`. Kept as bytes so the signature covers exactly what was sent.
  pub body: Vec<u8>,
  /// Ed25519 signature by `actor` over `chat::group_log::signing_input`.
  pub signature: Vec<u8>,
}

/// @brief What a `GroupOp` does.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum OpKind {
  /// First op of every group. `members` must contain the author, who becomes the only admin.
  Create { name: String, members: Vec<MemberInfo> },
  Rename { name: String },
  AddMember { member: MemberInfo },
  RemoveMember { peer_id: String },
  SetAdmin { peer_id: String, is_admin: bool },
  /// The author leaves the group.
  Leave,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_compact_form_round_trips_and_rejects_junk() {
    let envelope = SealedEnvelope {
      encrypted: EncryptedData { ephemeral_public_key: [1; 32], nonce: [2; 24], ciphertext: vec![3; 100] },
    };
    let bytes = envelope.to_bytes();
    assert_eq!(bytes.len(), 1 + 32 + 24 + 100, "no overhead beyond the three fields");
    let back = SealedEnvelope::from_bytes(&bytes).unwrap();
    assert_eq!(back.encrypted.ephemeral_public_key, [1; 32]);
    assert_eq!(back.encrypted.nonce, [2; 24]);
    assert_eq!(back.encrypted.ciphertext, vec![3; 100]);

    assert!(SealedEnvelope::from_bytes(&[]).is_none());
    assert!(SealedEnvelope::from_bytes(&bytes[..60]).is_none(), "too short to hold a tag");
    let mut other_version = bytes.clone();
    other_version[0] = 9;
    assert!(SealedEnvelope::from_bytes(&other_version).is_none());
  }
}
