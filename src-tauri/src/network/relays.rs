//! @file relays.rs
//! @brief Keeps track of the relays we want a reservation on, and retries failed ones.
//!
//! A relay reservation is what makes a device behind NAT reachable: the relay holds the
//! door open and forwards connections. Before this module, the app asked for each reservation
//! exactly once at start-up. If the relay was down, the phone changed network, or the relay
//! restarted, the device silently stayed unreachable until the user restarted the network.
//!
//! `RelayBook` is the state machine for that, kept free of libp2p's swarm so it can be tested
//! with plain values: the node asks it what to do (`plan`) and tells it what happened
//! (`attach`, `mark_reserved`, `mark_failed`, ...).
//!
//! Lines in the settings that share a relay peer id (for example its QUIC and TCP address)
//! form ONE relay. Only one reservation per relay is held; if an address fails the next one is
//! tried right away, and only a full round of failures triggers the exponential wait.

use std::time::{ Duration, Instant };

use libp2p::{ core::transport::ListenerId, multiaddr::Protocol, Multiaddr, PeerId };
use serde::Serialize;

use super::backoff;

const RETRY_BASE: Duration = Duration::from_secs(5);
const RETRY_CAP: Duration = Duration::from_secs(300);
/// Pause before trying the next address of the same relay.
const NEXT_ADDRESS_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
  /// Not requested (yet, or because we are reachable without a relay).
  Idle,
  /// `listen_on` was issued; waiting for the relay to accept.
  Reserving,
  Reserved,
  /// Failed; try again at `retry_at`.
  Waiting,
}

struct Entry {
  peer: PeerId,
  /// Dialable addresses, each ending in `/p2p/<relay>`, QUIC before TCP.
  addrs: Vec<Multiaddr>,
  cursor: usize,
  state: State,
  /// Failed rounds in a row (a round = every address tried once).
  rounds: u32,
  retry_at: Instant,
  error: String,
  listener: Option<ListenerId>,
  standby: bool,
}

/// @brief What the UI shows for one relay.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RelayInfo {
  pub peer_id: String,
  pub addr: String,
  /// `reserved` | `connecting` | `waiting` | `standby`
  pub state: &'static str,
  /// Last error (state `waiting`) or the reason for standby.
  pub detail: String,
}

/// @brief A reservation the node should start now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
  pub peer: PeerId,
  /// The relay address to dial (ends in `/p2p/<relay>`); the node appends `/p2p-circuit`.
  pub addr: Multiaddr,
}

/// @brief Splits a relay address into its peer id; `None` if it has no `/p2p/<id>` part.
pub fn relay_peer(addr: &Multiaddr) -> Option<PeerId> {
  addr.iter().filter_map(|p| if let Protocol::P2p(id) = p { Some(id) } else { None }).last()
}

/// @brief The relay behind a circuit address: `/ip4/R/tcp/P/p2p/ID/p2p-circuit` -> `/ip4/R/tcp/P/p2p/ID`.
///
/// Contact codes of people behind NAT contain such addresses; they show which relay a
/// contact uses, so the app can offer it to us too.
pub fn relay_from_circuit(addr: &Multiaddr) -> Option<Multiaddr> {
  let mut out = Multiaddr::empty();
  let mut seen_circuit = false;
  for p in addr.iter() {
    if matches!(p, Protocol::P2pCircuit) {
      seen_circuit = true;
      break;
    }
    out.push(p);
  }
  (seen_circuit && relay_peer(&out).is_some()).then_some(out)
}

/// QUIC first (it also hole-punches better), then TCP.
fn transport_rank(addr: &Multiaddr) -> u8 {
  if addr.iter().any(|p| matches!(p, Protocol::QuicV1)) {
    0
  } else if addr.iter().any(|p| matches!(p, Protocol::Tcp(_))) {
    1
  } else {
    2
  }
}

#[derive(Default)]
pub struct RelayBook {
  entries: Vec<Entry>,
}

impl RelayBook {
  pub fn new() -> Self {
    Self::default()
  }

  /// @brief Replaces the wanted relays. Relays that stay keep their state.
  /// @return Listeners of removed relays, which the node must close.
  pub fn set(&mut self, list: &[Multiaddr], now: Instant) -> Vec<ListenerId> {
    let mut wanted: Vec<(PeerId, Vec<Multiaddr>)> = Vec::new();
    for addr in list {
      let Some(peer) = relay_peer(addr) else { continue };
      match wanted.iter_mut().find(|(p, _)| *p == peer) {
        Some((_, addrs)) => {
          if !addrs.contains(addr) {
            addrs.push(addr.clone());
          }
        }
        None => wanted.push((peer, vec![addr.clone()])),
      }
    }
    for (_, addrs) in wanted.iter_mut() {
      addrs.sort_by_key(transport_rank);
    }

    let mut closed = Vec::new();
    self.entries.retain_mut(|entry| {
      if wanted.iter().any(|(p, _)| *p == entry.peer) {
        true
      } else {
        closed.extend(entry.listener.take());
        false
      }
    });
    for (peer, addrs) in wanted {
      match self.entries.iter_mut().find(|e| e.peer == peer) {
        Some(existing) => {
          if existing.addrs != addrs {
            existing.addrs = addrs;
            existing.cursor = 0;
          }
        }
        None => self.entries.push(Entry {
          peer,
          addrs,
          cursor: 0,
          state: State::Idle,
          rounds: 0,
          retry_at: now,
          error: String::new(),
          listener: None,
          standby: false,
        }),
      }
    }
    closed
  }

  /// @brief Reservations to start now. Does nothing while `wanted` is false.
  pub fn plan(&mut self, now: Instant, wanted: bool) -> Vec<Start> {
    if !wanted {
      return Vec::new();
    }
    let mut out = Vec::new();
    for entry in self.entries.iter_mut() {
      let due = match entry.state {
        State::Idle => true,
        State::Waiting => entry.retry_at <= now,
        State::Reserving | State::Reserved => false,
      };
      if due {
        entry.state = State::Reserving;
        entry.standby = false;
        out.push(Start { peer: entry.peer, addr: entry.addrs[entry.cursor % entry.addrs.len()].clone() });
      }
    }
    out
  }

  /// @brief Remembers the listener of a started reservation.
  pub fn attach(&mut self, peer: PeerId, listener: ListenerId) {
    if let Some(entry) = self.entries.iter_mut().find(|e| e.peer == peer) {
      entry.listener = Some(listener);
    }
  }

  pub fn peer_of(&self, listener: ListenerId) -> Option<PeerId> {
    self.entries.iter().find(|e| e.listener == Some(listener)).map(|e| e.peer)
  }

  pub fn is_relay(&self, peer: &PeerId) -> bool {
    self.entries.iter().any(|e| e.peer == *peer)
  }

  /// @brief The relay accepted our reservation.
  pub fn mark_reserved(&mut self, peer: PeerId) {
    if let Some(entry) = self.entries.iter_mut().find(|e| e.peer == peer) {
      entry.state = State::Reserved;
      entry.rounds = 0;
      entry.error.clear();
    }
  }

  /// @brief The reservation failed or was lost; schedule the next try.
  pub fn mark_failed(&mut self, peer: PeerId, reason: &str, now: Instant) {
    let Some(entry) = self.entries.iter_mut().find(|e| e.peer == peer) else { return };
    entry.listener = None;
    entry.error = reason.to_string();
    entry.state = State::Waiting;
    entry.cursor = (entry.cursor + 1) % entry.addrs.len();
    let delay = if entry.cursor != 0 {
      NEXT_ADDRESS_DELAY // the relay has another address we have not tried this round
    } else {
      entry.rounds += 1;
      backoff::delay(entry.rounds, RETRY_BASE, RETRY_CAP)
    };
    entry.retry_at = now + delay;
  }

  /// @brief The connection to a relay was lost. Schedules a retry and hands back the old
  ///        listener (if still tracked) so the node can remove it before reserving again.
  pub fn lose(&mut self, peer: PeerId, reason: &str, now: Instant) -> Option<ListenerId> {
    let listener = self.entries.iter().find(|e| e.peer == peer)?.listener;
    if self.entries.iter().any(|e| e.peer == peer && matches!(e.state, State::Reserving | State::Reserved)) {
      self.mark_failed(peer, reason, now);
    }
    listener
  }

  /// @brief A listener ended. Returns the relay it belonged to, if any.
  pub fn listener_closed(&mut self, listener: ListenerId, reason: &str, now: Instant) -> Option<PeerId> {
    let peer = self.peer_of(listener)?;
    self.mark_failed(peer, reason, now);
    Some(peer)
  }

  /// @brief The network changed (Wi-Fi to mobile data, VPN on/off): retry waiting relays now.
  pub fn network_changed(&mut self, now: Instant) {
    for entry in self.entries.iter_mut().filter(|e| e.state == State::Waiting) {
      entry.retry_at = now;
      entry.rounds = 0;
    }
  }

  /// @brief We are reachable without relays: give every reservation back.
  /// @return Listeners the node must close.
  pub fn stand_down(&mut self) -> Vec<ListenerId> {
    let mut closed = Vec::new();
    for entry in self.entries.iter_mut() {
      if entry.state != State::Idle || entry.listener.is_some() {
        closed.extend(entry.listener.take());
        entry.state = State::Idle;
        entry.standby = true;
      }
    }
    closed
  }

  pub fn reserved_count(&self) -> usize {
    self.entries.iter().filter(|e| e.state == State::Reserved).count()
  }

  pub fn snapshot(&self) -> Vec<RelayInfo> {
    self.entries
      .iter()
      .map(|e| {
        let (state, detail) = match (e.state, e.standby) {
          (State::Reserved, _) => ("reserved", String::new()),
          (State::Reserving, _) => ("connecting", String::new()),
          (State::Waiting, _) => ("waiting", e.error.clone()),
          (State::Idle, true) => ("standby", "Not needed: this device is reachable directly".to_string()),
          (State::Idle, false) => ("connecting", String::new()),
        };
        RelayInfo { peer_id: e.peer.to_string(), addr: e.addrs[e.cursor % e.addrs.len()].to_string(), state, detail }
      })
      .collect()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const PEER: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
  const OTHER: &str = "12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRcw3UERE";

  fn ma(s: &str) -> Multiaddr {
    s.parse().unwrap()
  }
  fn tcp() -> Multiaddr {
    ma(&format!("/ip4/203.0.113.7/tcp/41337/p2p/{PEER}"))
  }
  fn quic() -> Multiaddr {
    ma(&format!("/ip4/203.0.113.7/udp/41337/quic-v1/p2p/{PEER}"))
  }
  fn peer() -> PeerId {
    PEER.parse().unwrap()
  }
  fn listener(n: usize) -> ListenerId {
    // ListenerId has no public constructor; mint distinct ids the supported way.
    (0..=n).map(|_| ListenerId::next()).last().unwrap()
  }

  #[test]
  fn the_relay_is_recovered_from_a_circuit_address() {
    let circuit = ma(&format!("/ip4/203.0.113.7/tcp/41337/p2p/{PEER}/p2p-circuit"));
    assert_eq!(relay_from_circuit(&circuit), Some(tcp()));
    // with the target's own peer id appended, as in contact codes of dialable circuits
    let full = ma(&format!("/ip4/203.0.113.7/tcp/41337/p2p/{PEER}/p2p-circuit/p2p/{OTHER}"));
    assert_eq!(relay_from_circuit(&full), Some(tcp()));
    assert_eq!(relay_from_circuit(&tcp()), None, "not a circuit address");
    assert_eq!(relay_from_circuit(&ma("/ip4/1.2.3.4/tcp/1/p2p-circuit")), None, "no relay id");
  }

  #[test]
  fn addresses_without_a_peer_id_are_ignored_and_groups_prefer_quic() {
    let mut book = RelayBook::new();
    let now = Instant::now();
    book.set(&[ma("/ip4/1.2.3.4/tcp/1"), tcp(), quic()], now);
    let started = book.plan(now, true);
    assert_eq!(started, vec![Start { peer: peer(), addr: quic() }], "one relay, QUIC first");
  }

  #[test]
  fn nothing_starts_while_not_wanted_and_each_reservation_starts_once() {
    let mut book = RelayBook::new();
    let now = Instant::now();
    book.set(&[tcp()], now);
    assert!(book.plan(now, false).is_empty());
    assert_eq!(book.plan(now, true).len(), 1);
    assert!(book.plan(now, true).is_empty(), "already connecting");
    book.mark_reserved(peer());
    assert!(book.plan(now + Duration::from_secs(999), true).is_empty(), "already reserved");
    assert_eq!(book.reserved_count(), 1);
  }

  #[test]
  fn failures_back_off_exponentially_and_recover() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    book.set(&[tcp()], t0);
    book.plan(t0, true);

    book.mark_failed(peer(), "refused", t0);
    assert!(book.plan(t0 + Duration::from_secs(4), true).is_empty());
    assert_eq!(book.plan(t0 + Duration::from_secs(5), true).len(), 1, "first retry after 5 s");

    book.mark_failed(peer(), "refused", t0);
    assert!(book.plan(t0 + Duration::from_secs(9), true).is_empty());
    assert_eq!(book.plan(t0 + Duration::from_secs(10), true).len(), 1, "then 10 s");

    book.mark_reserved(peer());
    book.listener_closed(listener(1), "x", t0); // unknown listener: ignored
    assert_eq!(book.reserved_count(), 1);
  }

  #[test]
  fn a_second_address_is_tried_straight_away() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    book.set(&[tcp(), quic()], t0);
    assert_eq!(book.plan(t0, true)[0].addr, quic());
    book.mark_failed(peer(), "quic blocked", t0);
    let next = book.plan(t0 + Duration::from_secs(1), true);
    assert_eq!(next[0].addr, tcp(), "falls back to TCP after one second");
    book.mark_failed(peer(), "tcp blocked", t0);
    assert!(book.plan(t0 + Duration::from_secs(4), true).is_empty(), "full round failed: back-off applies");
    assert_eq!(book.plan(t0 + Duration::from_secs(5), true)[0].addr, quic(), "and the round starts over");
  }

  #[test]
  fn listener_closing_means_the_reservation_is_lost() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    book.set(&[tcp()], t0);
    book.plan(t0, true);
    let id = ListenerId::next();
    book.attach(peer(), id);
    book.mark_reserved(peer());
    assert_eq!(book.listener_closed(id, "relay went away", t0), Some(peer()));
    assert_eq!(book.reserved_count(), 0);
    let info = book.snapshot();
    assert_eq!(info[0].state, "waiting");
    assert_eq!(info[0].detail, "relay went away");
    assert_eq!(book.plan(t0 + Duration::from_secs(5), true).len(), 1);
  }

  #[test]
  fn a_network_change_retries_immediately() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    book.set(&[tcp()], t0);
    book.plan(t0, true);
    for _ in 0..4 {
      book.mark_failed(peer(), "offline", t0);
    }
    assert!(book.plan(t0 + Duration::from_secs(10), true).is_empty(), "long back-off by now");
    book.network_changed(t0 + Duration::from_secs(10));
    assert_eq!(book.plan(t0 + Duration::from_secs(10), true).len(), 1);
  }

  #[test]
  fn standing_down_releases_everything_and_resuming_reserves_again() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    book.set(&[tcp()], t0);
    book.plan(t0, true);
    let id = ListenerId::next();
    book.attach(peer(), id);
    book.mark_reserved(peer());

    assert_eq!(book.stand_down(), vec![id]);
    assert_eq!(book.snapshot()[0].state, "standby");
    assert!(book.plan(t0, false).is_empty());
    assert_eq!(book.plan(t0, true).len(), 1, "needed again (we became private)");
  }

  #[test]
  fn replacing_the_list_closes_removed_relays_and_keeps_the_others() {
    let mut book = RelayBook::new();
    let t0 = Instant::now();
    let other = ma(&format!("/ip4/203.0.113.9/tcp/41337/p2p/{OTHER}"));
    book.set(&[tcp(), other.clone()], t0);
    book.plan(t0, true);
    let a = ListenerId::next();
    let b = ListenerId::next();
    book.attach(peer(), a);
    book.attach(OTHER.parse().unwrap(), b);
    book.mark_reserved(peer());

    assert_eq!(book.set(&[tcp()], t0), vec![b]);
    assert_eq!(book.snapshot().len(), 1);
    assert_eq!(book.snapshot()[0].state, "reserved", "kept relays keep their reservation");
    assert!(book.is_relay(&peer()));
    assert!(!book.is_relay(&OTHER.parse().unwrap()));
  }
}
