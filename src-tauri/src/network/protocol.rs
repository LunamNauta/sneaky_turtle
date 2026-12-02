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
pub const PROTOCOL_NAME: &str = "/sneakyturtle/1.1.0";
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
  /// A batch of signed group ops. Anyone who holds ops the receiver may lack sends them:
  /// admins after an edit, leavers to announce they left, members to catch peers up.
  GroupSync { group_id: String, ops: Vec<GroupOp> },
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
