//! @file protocol.rs
//! @brief Types exchanged between peers over the `/sneakyturtle/1.0.0` protocol.
//!
//! libp2p `request_response` gives us one reply per request, which we use as the
//! delivery acknowledgement ("sending" -> "delivered").
//!
//! Layers of protection on every chat message:
//!   1. libp2p Noise: encrypts and authenticates the connection itself.
//!   2. `SealedEnvelope.encrypted`: payload encrypted to the recipient's X25519 key.
//!   3. `SealedEnvelope.signature`: Ed25519 signature by the sender over the ciphertext.
//!
//! Contact requests are not sealed because the receiver does not know the sender yet;
//! they carry a self-signed contact code instead.

use serde::{ Deserialize, Serialize };

use crate::crypto::encryption::EncryptedData;

/// libp2p protocol identifier. Bump the version on breaking wire changes.
pub const PROTOCOL_NAME: &str = "/sneakyturtle/1.0.0";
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

/// @brief Encrypted, signed container for a `Payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedEnvelope {
  /// Sender PeerId (must equal the authenticated connection peer).
  pub sender: String,
  /// Intended recipient PeerId. Signed, so a captured envelope cannot be replayed to someone else.
  pub recipient: String,
  pub encrypted: EncryptedData,
  /// Ed25519 signature over `chat::signing_input`.
  pub signature: Vec<u8>,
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
  /// Full group state pushed by an admin (creation, rename, membership change).
  GroupSync { group: GroupState },
  /// The sender left the group.
  GroupLeave { group_id: String },
}

/// @brief Complete description of a group, as distributed between members.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupState {
  pub id: String,
  pub name: String,
  pub created_by: String,
  /// Strictly increasing; receivers ignore states that are not newer than theirs.
  pub epoch: i64,
  pub members: Vec<MemberInfo>,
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
