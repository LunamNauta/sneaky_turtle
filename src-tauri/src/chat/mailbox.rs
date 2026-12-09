//! @file mailbox.rs
//! @brief Store-and-forward through relay mailboxes: leaving messages for offline contacts and
//!        collecting the ones that were left for us.
//!
//! * **Leaving.** When a message cannot be delivered directly, the sealed envelope (see
//!   `chat::sealed`) is deposited at a relay: first the relays our contact is reachable
//!   through (we know them from their addresses, and they will look there), then our own.
//!   The relay stores an unreadable blob under a tag derived from the recipient's PeerId.
//! * **Collecting.** Whenever a relay connects, a reservation is granted and every few
//!   minutes, we ask each relay for the blobs addressed to us, process them like live
//!   messages, and tell the relay to delete what we handled.
//!
//! What a relay learns: that somebody left something for this PeerId, when, and how large
//! it is (a size bucket). Not the sender, not the content. See `network::mailbox_proto`.

use std::sync::Arc;

use libp2p::{ Multiaddr, PeerId };
use log::{ debug, info, warn };

use super::inbound;
use crate::{
  error::AppError,
  network::{
    addr,
    mailbox_proto::{ mailbox_tag, MailboxRequest, MailboxResponse, MAX_BLOB_BYTES },
    node::{ NetError, NodeHandle },
    protocol::SealedEnvelope,
    relays::{ relay_from_circuit, relay_peer },
  },
  state::Core,
  storage::settings,
};

/// Relays tried for one deposit.
const MAX_RELAYS_TRIED: usize = 3;
/// Rounds of "fetch, process, delete" for one relay (each round carries up to 2 MiB).
const MAX_ROUNDS: usize = 20;

/// @brief Result of leaving a message at a relay.
#[derive(Debug, PartialEq, Eq)]
pub enum Left {
  Stored,
  /// Not stored; the text says why (shown nowhere by default, logged for diagnosis).
  NotStored(String),
}

/// @brief True unless the user switched mailboxes off in Settings.
pub fn enabled(core: &Core) -> bool {
  core.db.with(|c| settings::load(c)).map_or(true, |s| s.use_mailbox)
}

/// @brief Relays worth trying for `recipient`, best first, without duplicates.
///
/// The relays in the contact's own addresses come first: they hold a reservation there, so
/// they are certain to be connected to it again later and to look in that mailbox.
pub fn candidates(node: &NodeHandle, recipient_addrs: &[String]) -> Vec<(PeerId, Multiaddr)> {
  let mut out: Vec<(PeerId, Multiaddr)> = Vec::new();
  let theirs = addr::parse_all(recipient_addrs).into_iter().filter_map(|a| relay_from_circuit(&a));
  for relay in theirs.chain(node.relay_targets().into_iter().map(|(_, a)| a)) {
    if let Some(peer) = relay_peer(&relay) {
      if !out.iter().any(|(p, _)| *p == peer) {
        out.push((peer, relay));
      }
    }
  }
  out.truncate(MAX_RELAYS_TRIED);
  out
}

/// @brief Leaves `envelope` (sealed for `recipient`) in a mailbox.
pub async fn deposit(node: &NodeHandle, recipient: &str, recipient_addrs: &[String], envelope: &SealedEnvelope) -> Left {
  let blob = envelope.to_bytes();
  if blob.len() > MAX_BLOB_BYTES {
    return Left::NotStored("message too large for a mailbox".into());
  }
  let relays = candidates(node, recipient_addrs);
  if relays.is_empty() {
    return Left::NotStored("no relay known".into());
  }
  let mut last = String::new();
  for (peer, addr) in relays {
    let request = MailboxRequest::Deposit { to: mailbox_tag(recipient), blob: blob.clone() };
    match node.mailbox(peer, vec![addr], request).await {
      Ok(MailboxResponse::Stored) => return Left::Stored,
      Ok(MailboxResponse::Refused(reason)) => last = reason,
      Ok(other) => last = format!("unexpected answer {other:?}"),
      Err(err) => last = err.to_string(),
    }
    debug!("mailbox at {peer} did not take the message: {last}");
  }
  Left::NotStored(last)
}

/// @brief Collects what was left for us at every relay we use.
pub async fn fetch_all(core: Arc<Core>, node: NodeHandle) {
  if !enabled(&core) {
    return;
  }
  let mut done: Vec<PeerId> = Vec::new();
  for (peer, addr) in node.relay_targets() {
    if done.contains(&peer) {
      continue;
    }
    done.push(peer);
    fetch_from(&core, &node, peer, addr).await;
  }
}

/// @brief One relay: fetch, process, acknowledge by deleting, repeat while there is more.
pub async fn fetch_from(core: &Arc<Core>, node: &NodeHandle, relay: PeerId, addr: Multiaddr) {
  let mut handled = 0usize;
  for _ in 0..MAX_ROUNDS {
    let (items, more) = match node.mailbox(relay, vec![addr.clone()], MailboxRequest::Fetch).await {
      Ok(MailboxResponse::Items { items, more }) => (items, more),
      Ok(MailboxResponse::Refused(reason)) => {
        debug!("mailbox at {relay}: {reason}");
        break;
      }
      Ok(_) => break,
      Err(NetError::NoRoute | NetError::Unreachable | NetError::TimedOut | NetError::Stopped) => break,
      Err(err) => {
        debug!("mailbox at {relay} not asked: {err}");
        break;
      }
    };
    if items.is_empty() {
      break;
    }

    let mut delete = Vec::with_capacity(items.len());
    for item in &items {
      match process(core, node, &item.blob) {
        // Done, or never going to work (damaged, unknown sender, too old): either way it must
        // not come back every time.
        Ok(()) | Err(AppError::Invalid(_)) => {
          delete.push(item.id.clone());
          handled += 1;
        }
        // Our own database failed: keep the item, try again next time.
        Err(err) => warn!("could not store a message from the mailbox, keeping it: {err}"),
      }
    }
    if !delete.is_empty() {
      if let Err(err) = node.mailbox(relay, vec![addr.clone()], MailboxRequest::Delete { ids: delete }).await {
        debug!("could not clear the mailbox at {relay}: {err}");
        break; // do not fetch the same items again right away
      }
    }
    if !more {
      break;
    }
  }
  if handled > 0 {
    info!("collected {handled} message(s) from the relay mailbox");
  }
}

/// Opens and applies one blob. `Invalid` means "this will never work".
fn process(core: &Arc<Core>, node: &NodeHandle, blob: &[u8]) -> Result<(), AppError> {
  let envelope = SealedEnvelope::from_bytes(blob).ok_or_else(|| AppError::Invalid("Malformed message".into()))?;
  inbound::on_mailbox_item(core, node, &envelope)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn circuit(relay: &PeerId) -> String {
    format!("/ip4/203.0.113.7/tcp/41337/p2p/{relay}/p2p-circuit")
  }

  #[test]
  fn the_relay_a_contact_sits_behind_is_tried_first_without_duplicates() {
    let (a, b) = (libp2p::identity::Keypair::generate_ed25519().public().to_peer_id(), libp2p::identity::Keypair::generate_ed25519().public().to_peer_id());
    let node = NodeHandle::offline();
    let addrs = vec![circuit(&a), circuit(&b), circuit(&a), "/ip4/198.51.100.1/tcp/1".to_string()];
    let found = candidates(&node, &addrs);
    assert_eq!(found.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![a, b]);
    assert!(found[0].1.to_string().ends_with(&a.to_string()), "the relay itself, not the circuit address");
    assert!(candidates(&node, &["/ip4/198.51.100.1/tcp/1".to_string()]).is_empty(), "plain addresses are no mailbox");
  }

  #[tokio::test]
  async fn without_any_relay_nothing_is_left_behind() {
    let core = crate::testutil::test_core("alice");
    let other = crate::testutil::test_core("bob");
    let envelope = crate::chat::seal(&core, &other.peer_id, other.enc_public.as_bytes(), &crate::network::protocol::Payload::Direct { id: "m".into(), body: "x".into() }).unwrap();
    let left = deposit(&NodeHandle::offline(), &other.peer_id.to_string(), &[], &envelope).await;
    assert_eq!(left, Left::NotStored("no relay known".into()));
  }
}
