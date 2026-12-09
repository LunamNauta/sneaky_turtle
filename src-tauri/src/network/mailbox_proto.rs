//! @file mailbox_proto.rs
//! @brief Wire types of the relay mailbox (`/sneakyturtle/mailbox/1.0.0`).
//!
//! A relay that has its mailbox switched on keeps encrypted envelopes for people who are
//! offline. This file is DUPLICATED in `relay/src/mailbox_proto.rs` (the relay is a separate
//! crate without the Tauri app); both carry the same test vectors so they cannot drift apart.
//!
//! What the relay can see, and what it cannot:
//!  * can: the PeerId of whoever connects to deposit or fetch (libp2p authenticates every
//!    connection), the mailbox tag, the size bucket of a blob and the timing;
//!  * cannot: the message, or who wrote it (sender and signature are inside the sealed blob).
//!    The relay keeps no record of the depositor next to the blob, but an operator who writes
//!    connection logs could still correlate a deposit with a connection by timing. Switch
//!    `log_peers` off (the default) and the relay writes nothing down.
//!
//! The tag is a hash of the recipient's PeerId. Anyone who knows a PeerId can compute it; the
//! relay only learns it for people who connect to it. Fetching and deleting always apply to
//! the mailbox of the *connected* peer, which libp2p has authenticated: nobody can read or
//! delete another person's mailbox.

use serde::{ Deserialize, Serialize };
use sha2::{ Digest, Sha256 };

/// libp2p protocol identifier of the mailbox.
pub const MAILBOX_PROTOCOL: &str = "/sneakyturtle/mailbox/1.0.0";
/// Largest blob a relay accepts. Messages are at most ~20 KiB after padding.
pub const MAX_BLOB_BYTES: usize = 64 * 1024;
/// A `Fetch` answer carries at most this many bytes of blobs; the rest follows after `Delete`.
pub const MAX_FETCH_BYTES: usize = 2 * 1024 * 1024;

/// @brief What the app asks of the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxRequest {
  /// Put `blob` into the mailbox with tag `to` (see `mailbox_tag`).
  Deposit { to: String, blob: Vec<u8> },
  /// Hand over what is waiting in MY mailbox (the connected peer's).
  Fetch,
  /// Remove these items from MY mailbox.
  Delete { ids: Vec<String> },
}

/// @brief The relay's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailboxResponse {
  Stored,
  /// `more` is true when the answer was cut at `MAX_FETCH_BYTES`.
  Items { items: Vec<MailboxItem>, more: bool },
  Deleted { count: u32 },
  /// Not done, with a reason fit for the user ("mailbox is full", "turned off", ...).
  Refused(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxItem {
  pub id: String,
  pub blob: Vec<u8>,
}

/// @brief Mailbox tag of a recipient: 128 bits of SHA-256 over a domain string and the PeerId.
pub fn mailbox_tag(peer_id: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(b"sneakyturtle-mailbox-v1\0");
  hasher.update(peer_id.as_bytes());
  hasher.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// @brief True for a well-formed tag (32 lowercase hex characters).
pub fn is_tag(text: &str) -> bool {
  text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The same literals appear in `relay/src/mailbox_proto.rs`.
  #[test]
  fn the_wire_format_and_tag_are_pinned() {
    assert_eq!(mailbox_tag("12D3KooWExample"), "f19c3287bc9a9aa499e6dbb4663fbc0b");
    let req = MailboxRequest::Deposit { to: "ab".repeat(16), blob: vec![1, 2] };
    assert_eq!(serde_json::to_string(&req).unwrap(), format!(r#"{{"Deposit":{{"to":"{}","blob":[1,2]}}}}"#, "ab".repeat(16)));
    assert_eq!(serde_json::to_string(&MailboxRequest::Fetch).unwrap(), r#""Fetch""#);
    assert_eq!(serde_json::to_string(&MailboxResponse::Deleted { count: 3 }).unwrap(), r#"{"Deleted":{"count":3}}"#);
    assert_eq!(serde_json::to_string(&MailboxResponse::Refused("full".into())).unwrap(), r#"{"Refused":"full"}"#);
  }

  #[test]
  fn tags_are_stable_distinct_and_well_formed() {
    assert_eq!(mailbox_tag("a"), mailbox_tag("a"));
    assert_ne!(mailbox_tag("a"), mailbox_tag("b"));
    assert!(is_tag(&mailbox_tag("a")));
    assert!(!is_tag("../etc/passwd"));
    assert!(!is_tag(&"A".repeat(32)));
    assert!(!is_tag(""));
  }
}
