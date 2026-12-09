//! @file path.rs
//! @brief What kind of route a connection uses, and plain-language reasons for failures.
//!
//! The UI shows the route next to every contact ("same Wi-Fi", "direct", "via relay") and the
//! "Test connection" button explains failures with `explain_failure`. Both are pure functions
//! of addresses and error texts, so they are unit-tested without any network.

use libp2p::{ multiaddr::Protocol, Multiaddr };
use serde::Serialize;

/// @brief How traffic to a peer travels. Ordered from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PathKind {
  /// Same local network (private address): fastest, never leaves the building.
  Lan,
  /// Direct over the internet (public address, hole punching, Tailscale).
  Direct,
  /// Forwarded by a relay: works everywhere, but slower and limited in duration and size.
  Relayed,
}

impl PathKind {
  pub fn as_str(self) -> &'static str {
    match self {
      PathKind::Lan => "lan",
      PathKind::Direct => "direct",
      PathKind::Relayed => "relay",
    }
  }
}

/// @brief Classifies the remote address of a connection.
pub fn classify(addr: &Multiaddr, relayed: bool) -> PathKind {
  if relayed || addr.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
    return PathKind::Relayed;
  }
  match addr.iter().next() {
    Some(Protocol::Ip4(ip)) => {
      let tailscale = ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64;
      if !tailscale && (ip.is_private() || ip.is_loopback() || ip.is_link_local()) { PathKind::Lan } else { PathKind::Direct }
    }
    Some(Protocol::Ip6(ip)) => {
      let seg = ip.segments()[0];
      // fc00::/7 unique local, fe80::/10 link local
      if ip.is_loopback() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80 { PathKind::Lan } else { PathKind::Direct }
    }
    _ => PathKind::Direct,
  }
}

/// @brief Turns a raw libp2p dial error into one sentence a person can act on.
///
/// libp2p's own text lists every address it tried and is far too long for a toast. The
/// matching is deliberately loose: the wording is not a stable API, so unknown errors fall
/// through to a generic sentence instead of being guessed at.
pub fn explain_failure(raw: &str, tried_relay: bool) -> String {
  let text = raw.to_lowercase();
  let has = |needle: &str| text.contains(needle);

  if has("noreservation") || has("no reservation") {
    return "The contact is not reachable through the relay right now (they have no active reservation on it)".into();
  }
  if has("resourcelimitexceeded") || has("resource limit") {
    return "The relay is full or refused the connection (resource limit)".into();
  }
  if has("permissiondenied") || has("permission denied") {
    return "The relay does not allow this connection (it may use an allow-list)".into();
  }
  if has("connection refused") {
    return "Nothing is listening at the contact's address (connection refused)".into();
  }
  if has("network is unreachable") || has("no route to host") {
    return "This device has no route to the contact's network. Check your internet connection".into();
  }
  if has("timed out") || has("timeout") {
    return if tried_relay {
      "No answer in time. The contact may be offline, or the relay is slow or unreachable".into()
    } else {
      "No answer in time. The contact may be offline or behind a firewall; try adding a relay".into()
    };
  }
  if has("wrong peer id") || has("peer id mismatch") {
    return "The address answered, but it belongs to a different peer (the contact's address changed)".into();
  }
  if has("no addresses") {
    return "No address is known for this contact".into();
  }
  "Could not connect. The contact may be offline".into()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn ma(s: &str) -> Multiaddr {
    s.parse().unwrap()
  }

  #[test]
  fn classifies_by_address() {
    assert_eq!(classify(&ma("/ip4/192.168.1.20/tcp/1"), false), PathKind::Lan);
    assert_eq!(classify(&ma("/ip4/10.0.0.5/udp/1/quic-v1"), false), PathKind::Lan);
    assert_eq!(classify(&ma("/ip4/127.0.0.1/tcp/1"), false), PathKind::Lan);
    assert_eq!(classify(&ma("/ip4/8.8.8.8/tcp/1"), false), PathKind::Direct);
    assert_eq!(classify(&ma("/ip4/100.64.1.2/tcp/1"), false), PathKind::Direct); // Tailscale
    assert_eq!(classify(&ma("/ip6/fd00::1/tcp/1"), false), PathKind::Lan);
    assert_eq!(classify(&ma("/ip6/2001:db8::1/tcp/1"), false), PathKind::Direct);
    assert_eq!(classify(&ma("/dns4/example.org/tcp/1"), false), PathKind::Direct);
  }

  #[test]
  fn relayed_wins_over_everything() {
    assert_eq!(classify(&ma("/ip4/192.168.1.20/tcp/1"), true), PathKind::Relayed);
    let circuit = ma("/ip4/8.8.8.8/tcp/1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN/p2p-circuit");
    assert_eq!(classify(&circuit, false), PathKind::Relayed);
  }

  #[test]
  fn better_paths_sort_first() {
    let mut list = vec![PathKind::Relayed, PathKind::Lan, PathKind::Direct];
    list.sort();
    assert_eq!(list, vec![PathKind::Lan, PathKind::Direct, PathKind::Relayed]);
  }

  #[test]
  fn failures_get_a_plain_sentence() {
    assert!(explain_failure("Connection refused (os error 111)", false).contains("connection refused"));
    assert!(explain_failure("NoReservation", true).contains("reservation"));
    assert!(explain_failure("dial timed out", false).contains("relay"));
    assert!(explain_failure("dial timed out", true).contains("relay is slow"));
    assert!(explain_failure("Network is unreachable", false).contains("internet"));
    assert!(explain_failure("something new and strange", false).starts_with("Could not connect"));
  }

  #[test]
  fn explanations_never_echo_addresses() {
    let raw = "Failed to negotiate transport protocol(s): [(/ip4/192.168.1.20/tcp/41337: Connection refused)]";
    assert!(!explain_failure(raw, false).contains("192.168"));
  }
}
