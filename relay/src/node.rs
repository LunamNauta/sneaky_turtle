//! @file node.rs
//! @brief The libp2p side of the relay: builds the swarm, serves relay v2 and tracks activity.
//!
//! ### How settings are applied
//! libp2p fixes the relay limits when the behaviour is created, so most settings can only
//! change by building a fresh swarm. [`run`] therefore owns a supervisor loop:
//!
//! * **Live**: only the peer list of an already-enabled allowlist changed. Applied in place,
//!   nobody is disconnected except peers that were removed.
//! * **Restart**: anything else. The swarm is dropped and rebuilt with the new settings.
//!   Clients notice within seconds and re-reserve (the app's presence loop redials).
//!
//! The peer ID never changes because the keypair is owned by [`run`], not by the swarm.

use std::{ collections::HashMap, path::PathBuf, sync::Arc, time::{ Duration, Instant, SystemTime, UNIX_EPOCH } };

use futures::StreamExt;
use libp2p::{
  autonat,
  allow_block_list::{ self, AllowedPeers },
  connection_limits::{ self, ConnectionLimits },
  identify,
  identity::Keypair,
  multiaddr::Protocol,
  noise, ping, relay, request_response,
  swarm::{ behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent },
  tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};
use tokio::sync::watch;

use crate::{
  config::RelayConfig,
  mailbox::Mailbox,
  mailbox_proto::{ mailbox_tag, MailboxRequest, MailboxResponse, MAILBOX_PROTOCOL },
  state::{ now_secs, PeerInfo, Shared },
};

/// Identify protocol string. Distinct from the app's `/sneakyturtle/x.y.z` messaging protocol
/// because the relay does not speak the chat protocol.
const IDENTIFY_PROTOCOL: &str = "/sneakyturtle-relay/1.0.0";

/// Connections stay open while idle: a relay client's reservation lives exactly as long as its
/// connection to us, so closing idle connections would silently drop reservations.
const IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Pause before retrying when the swarm cannot be built or no listener could be opened.
const RETRY_DELAY: Duration = Duration::from_secs(10);

/// @brief The combined behaviour. The derive generates `RelayBehaviourEvent`.
#[derive(NetworkBehaviour)]
struct RelayBehaviour {
  /// Present only when the allowlist is enabled. Rejects unknown peers during the handshake.
  allow: Toggle<allow_block_list::Behaviour<AllowedPeers>>,
  limits: connection_limits::Behaviour,
  /// Lets clients learn the public address we see them at, which is what makes NAT traversal work.
  identify: identify::Behaviour,
  /// Detects dead clients so their reservations are freed quickly.
  ping: ping::Behaviour,
  relay: relay::Behaviour,
  /// Tells apps whether they are reachable without a relay (they then give their reservation
  /// back). Only the server half is used: this relay never probes anybody itself.
  autonat: autonat::Behaviour,
  /// Store-and-forward for offline contacts (always present; refuses while switched off).
  mailbox: request_response::cbor::Behaviour<MailboxRequest, MailboxResponse>,
}

/// Deposits one peer may make per minute. A flood of deposits could otherwise fill a victim's
/// mailbox; the per-mailbox quota is the second line of defence.
const DEPOSITS_PER_MINUTE: u32 = 60;
/// Housekeeping runs this often: the dashboard numbers are recounted if something changed, and
/// expired messages are swept every `SWEEP_EVERY` rounds (10 minutes).
const HOUSEKEEPING: Duration = Duration::from_secs(2);
const SWEEP_EVERY: u32 = 300;

fn now_ms() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// @brief True if `new` cannot be applied to a running swarm.
/// @details Used by the dashboard to tell the operator whether saving causes a brief reconnect.
pub fn restart_needed(old: &RelayConfig, new: &RelayConfig) -> bool {
  let mut a = old.clone();
  let mut b = new.clone();
  // The peer list and the public hosts are applied in place (see `Session::apply_live`).
  a.allowlist.clear();
  b.allowlist.clear();
  a.public_hosts.clear();
  b.public_hosts.clear();
  a.log_peers = b.log_peers;
  // Mailbox limits are read on every request.
  a.mailbox_enabled = b.mailbox_enabled;
  a.mailbox_ttl_hours = b.mailbox_ttl_hours;
  a.mailbox_max_items = b.mailbox_max_items;
  a.mailbox_max_bytes = b.mailbox_max_bytes;
  a.mailbox_total_bytes = b.mailbox_total_bytes;
  a != b
}

fn build_swarm(keypair: &Keypair, cfg: &RelayConfig) -> Result<Swarm<RelayBehaviour>, String> {
  let swarm = SwarmBuilder::with_existing_identity(keypair.clone())
    .with_tokio()
    .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
    .map_err(|e| e.to_string())?
    .with_quic()
    .with_behaviour(|key| {
      let local = key.public().to_peer_id();

      let mut relay_cfg = relay::Config::default();
      relay_cfg.max_reservations = cfg.max_reservations;
      relay_cfg.max_reservations_per_peer = cfg.max_reservations_per_peer;
      relay_cfg.reservation_duration = Duration::from_secs(cfg.reservation_duration_secs);
      relay_cfg.max_circuits = cfg.max_circuits;
      relay_cfg.max_circuits_per_peer = cfg.max_circuits_per_peer;
      relay_cfg.max_circuit_duration = Duration::from_secs(cfg.max_circuit_duration_secs);
      relay_cfg.max_circuit_bytes = cfg.max_circuit_bytes; // 0 = unlimited in libp2p

      let allow = if cfg.allowlist_enabled {
        let mut list = allow_block_list::Behaviour::<AllowedPeers>::default();
        for peer in cfg.allowed_peers() {
          list.allow_peer(peer);
        }
        Some(list)
      } else {
        None
      };

      Ok(RelayBehaviour {
        allow: Toggle::from(allow),
        limits: connection_limits::Behaviour::new(
          ConnectionLimits::default().with_max_established(Some(cfg.max_connections))
        ),
        identify: identify::Behaviour::new(
          // No version string: every scanner that connects gets an identify answer.
          identify::Config::new(IDENTIFY_PROTOCOL.to_string(), key.public()).with_agent_version(String::new())
        ),
        ping: ping::Behaviour::new(ping::Config::new()),
        relay: relay::Behaviour::new(local, relay_cfg),
        autonat: autonat::Behaviour::new(
          local,
          autonat::Config {
            use_connected: false, // server only
            // Probing a client at a private address proves nothing, except in tests where
            // every node is on loopback.
            only_global_ips: !cfg!(test),
            ..Default::default()
          }
        ),
        mailbox: request_response::cbor::Behaviour::new(
          [(libp2p::StreamProtocol::new(MAILBOX_PROTOCOL), request_response::ProtocolSupport::Inbound)],
          request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
        ),
      })
    })
    .map_err(|e| e.to_string())?
    .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_TIMEOUT))
    .build();
  Ok(swarm)
}

/// @brief Opens TCP and QUIC listeners on IPv4 and IPv6.
/// @return Number of listeners that started. IPv6 failures are expected on IPv4-only hosts.
fn listen_all(swarm: &mut Swarm<RelayBehaviour>, port: u16, shared: &Shared) -> usize {
  let addrs = [
    format!("/ip4/0.0.0.0/tcp/{port}"),
    format!("/ip4/0.0.0.0/udp/{port}/quic-v1"),
    format!("/ip6/::/tcp/{port}"),
    format!("/ip6/::/udp/{port}/quic-v1"),
  ];
  let mut started = 0;
  for text in addrs {
    let addr: Multiaddr = text.parse().expect("static multiaddr");
    match swarm.listen_on(addr) {
      Ok(_) => {
        started += 1;
      }
      Err(err) if text.starts_with("/ip6/") => {
        // Normal on hosts without IPv6; not worth an alarming "error" entry.
        shared.log("listen", format!("IPv6 listener skipped ({text}): {err}"));
      }
      Err(err) => shared.log("error", format!("cannot listen on {text}: {err}")),
    }
  }
  started
}

/// @brief Why [`Session::run`] returned.
enum Outcome {
  Restart,
  Stop,
}

/// @brief Supervisor: (re)builds the swarm until asked to stop.
/// @param keypair  Persistent identity of this relay.
/// @param cfg_rx   Receives every saved configuration.
/// @param stop_rx  Flips to `true` on SIGINT/SIGTERM.
pub async fn run(
  keypair: Keypair,
  mut cfg_rx: watch::Receiver<RelayConfig>,
  mut stop_rx: watch::Receiver<bool>,
  shared: Arc<Shared>,
  mailbox_dir: PathBuf
) {
  loop {
    let cfg = cfg_rx.borrow_and_update().clone();
    shared.reset_network_state();

    let started = build_swarm(&keypair, &cfg).and_then(|mut swarm| {
      if listen_all(&mut swarm, cfg.listen_port, &shared) == 0 {
        Err(format!("no listener could be opened on port {}", cfg.listen_port))
      } else {
        Ok(swarm)
      }
    });

    match started {
      Ok(swarm) => {
        shared.with(|s| {
          s.last_error = None;
        });
        let store = match Mailbox::open(&mailbox_dir, cfg.mailbox_limits()) {
          Ok(store) => Some(store),
          Err(err) => {
            shared.log("error", format!("mailbox unavailable ({}): {err}", mailbox_dir.display()));
            None
          }
        };
        let mut session = Session { swarm, cfg: cfg.clone(), shared: shared.clone(), store, deposits: HashMap::new(), stats_dirty: true };
        session.announce_hosts(&[], &session.cfg.public_hosts.clone());
        if session.cfg.public_hosts.is_empty() {
          shared.log(
            "config",
            "no public host configured: clients cannot reserve until you add one in the dashboard"
          );
        }
        match session.run(&mut cfg_rx, &mut stop_rx).await {
          Outcome::Stop => {
            return;
          }
          Outcome::Restart => {
            shared.with(|s| {
              s.counters.restarts += 1;
            });
            shared.log("config", "settings changed: restarting network (clients reconnect automatically)");
          }
        }
      }
      Err(err) => {
        shared.with(|s| {
          s.last_error = Some(err.clone());
        });
        shared.log("error", format!("relay not running: {err}. Retrying in {}s", RETRY_DELAY.as_secs()));
        // Wake early if the operator fixes the setting (e.g. picks another port) or we are stopped.
        tokio::select! {
          _ = tokio::time::sleep(RETRY_DELAY) => {}
          _ = cfg_rx.changed() => {}
          _ = stop_rx.changed() => { return; }
        }
      }
    }
  }
}

/// One running swarm together with the configuration it was built from.
struct Session {
  swarm: Swarm<RelayBehaviour>,
  cfg: RelayConfig,
  shared: Arc<Shared>,
  /// `None` when the directory could not be opened; deposits are then refused.
  store: Option<Mailbox>,
  /// Recent deposits per peer: (start of the current minute, count).
  deposits: HashMap<PeerId, (Instant, u32)>,
  /// The mailbox changed since the dashboard numbers were last counted.
  stats_dirty: bool,
}

impl Session {
  /// How a peer is named in the log: in full only if the operator asked for it.
  fn who(&self, peer: &PeerId) -> String {
    label(peer, self.cfg.log_peers)
  }

  async fn run(
    &mut self,
    cfg_rx: &mut watch::Receiver<RelayConfig>,
    stop_rx: &mut watch::Receiver<bool>
  ) -> Outcome {
    let mut housekeeping = tokio::time::interval(HOUSEKEEPING);
    let mut rounds = 0u32;
    loop {
      tokio::select! {
        event = self.swarm.select_next_some() => self.on_event(event),
        _ = housekeeping.tick() => {
          self.housekeeping(rounds % SWEEP_EVERY == 0);
          rounds = rounds.wrapping_add(1);
        }
        changed = cfg_rx.changed() => {
          if changed.is_err() {
            // Sender dropped: the dashboard is gone, which only happens during shutdown.
            return Outcome::Stop;
          }
          let new = cfg_rx.borrow_and_update().clone();
          if restart_needed(&self.cfg, &new) {
            return Outcome::Restart;
          }
          self.apply_live(new);
        }
        _ = stop_rx.changed() => {
          if *stop_rx.borrow() { return Outcome::Stop; }
        }
      }
    }
  }

  /// Applies a change that does not need a new swarm (allowlist members, display hosts).
  fn apply_live(&mut self, new: RelayConfig) {
    if let Some(list) = self.swarm.behaviour_mut().allow.as_mut() {
      let wanted = new.allowed_peers();
      let current: Vec<PeerId> = list.allowed_peers().iter().copied().collect();
      for peer in &current {
        if !wanted.contains(peer) {
          // Also closes the peer's existing connections.
          list.disallow_peer(*peer);
          self.shared.log("config", format!("peer {peer} removed from allowlist and disconnected"));
        }
      }
      for peer in wanted {
        if !current.contains(&peer) {
          list.allow_peer(peer);
          self.shared.log("config", format!("peer {peer} added to allowlist"));
        }
      }
    }
    if let Some(store) = self.store.as_mut() {
      store.set_limits(new.mailbox_limits());
    }
    if new.public_hosts != self.cfg.public_hosts {
      self.announce_hosts(&self.cfg.public_hosts.clone(), &new.public_hosts);
    }
    self.cfg = new;
    self.housekeeping(false);
  }

  /// Replaces the announced external addresses of `old` hosts with those of `new` hosts.
  fn announce_hosts(&mut self, old: &[String], new: &[String]) {
    let port = self.cfg.listen_port;
    for host in old {
      for addr in public_addrs(host, port) {
        self.swarm.remove_external_address(&addr);
      }
    }
    for host in new {
      for addr in public_addrs(host, port) {
        self.swarm.add_external_address(addr);
      }
    }
  }

  fn on_event(&mut self, event: SwarmEvent<RelayBehaviourEvent>) {
    match event {
      SwarmEvent::NewListenAddr { address, .. } => {
        let text = address.to_string();
        self.shared.with(|s| {
          if !s.listen_addrs.contains(&text) {
            s.listen_addrs.push(text);
          }
        });
      }
      SwarmEvent::ExpiredListenAddr { address, .. } => {
        let text = address.to_string();
        self.shared.with(|s| s.listen_addrs.retain(|a| *a != text));
      }
      SwarmEvent::ListenerError { error, .. } => {
        self.shared.log("error", format!("listener error: {error}"));
      }
      SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
        // The remote address is an IP address: only recorded if the operator wants that.
        let addr = if self.cfg.log_peers { endpoint.get_remote_address().to_string() } else { String::new() };
        let shown = self.who(&peer_id);
        let id = peer_id.to_string();
        self.shared.with(|s| {
          s.counters.connections += 1;
          s.peers
            .entry(id.clone())
            .or_insert_with(|| PeerInfo {
              peer_id: shown,
              agent: String::new(),
              addr,
              since: now_secs(),
              has_reservation: false,
            });
        });
      }
      SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
        if num_established == 0 {
          let id = peer_id.to_string();
          self.shared.with(|s| {
            s.peers.remove(&id);
            // The relay drops a peer's reservation when its last connection closes.
            s.reservations.remove(&id);
          });
        }
      }
      SwarmEvent::Behaviour(RelayBehaviourEvent::Identify(identify::Event::Received {
        peer_id,
        info,
        ..
      })) => {
        let id = peer_id.to_string();
        self.shared.with(|s| {
          if let Some(peer) = s.peers.get_mut(&id) {
            peer.agent = info.agent_version.clone();
          }
          // The address the peer sees us at; used to suggest our public IP in the dashboard.
          *s.observed.entry(info.observed_addr.to_string()).or_insert(0) += 1;
        });
      }
      SwarmEvent::Behaviour(RelayBehaviourEvent::Relay(event)) => self.on_relay_event(event),
      SwarmEvent::Behaviour(RelayBehaviourEvent::Mailbox(request_response::Event::Message {
        peer,
        message: request_response::Message::Request { request, channel, .. },
        ..
      })) => {
        let response = self.on_mailbox_request(peer, request);
        let _ = self.swarm.behaviour_mut().mailbox.send_response(channel, response);
      }
      _ => {}
    }
  }

  // --------------------------------------------------------------- mailbox

  /// Answers one mailbox request. `peer` is authenticated by the connection, so `Fetch` and
  /// `Delete` can only ever touch the caller's own mailbox.
  fn on_mailbox_request(&mut self, peer: PeerId, request: MailboxRequest) -> MailboxResponse {
    if !self.cfg.mailbox_enabled {
      return MailboxResponse::Refused("this relay does not keep messages for offline contacts".into());
    }
    if let MailboxRequest::Deposit { .. } = request {
      if !self.deposit_allowed(peer) {
        return MailboxResponse::Refused("too many messages at once, try again in a minute".into());
      }
    }
    let Some(store) = self.store.as_mut() else {
      return MailboxResponse::Refused("the relay's message storage is not available".into());
    };
    let now = now_ms();
    self.stats_dirty = true;
    match request {
      MailboxRequest::Deposit { to, blob } => match store.deposit(&to, &blob, now) {
        Ok(_) => MailboxResponse::Stored,
        Err(refusal) => MailboxResponse::Refused(refusal.0.to_string()),
      },
      MailboxRequest::Fetch => {
        let (items, more) = store.fetch(&mailbox_tag(&peer.to_string()), now);
        MailboxResponse::Items { items, more }
      }
      MailboxRequest::Delete { ids } => {
        MailboxResponse::Deleted { count: store.delete(&mailbox_tag(&peer.to_string()), &ids) }
      }
    }
  }

  fn deposit_allowed(&mut self, peer: PeerId) -> bool {
    let now = Instant::now();
    if self.deposits.len() > 4096 {
      self.deposits.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
    }
    let entry = self.deposits.entry(peer).or_insert((now, 0));
    if now.duration_since(entry.0) >= Duration::from_secs(60) {
      *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 <= DEPOSITS_PER_MINUTE
  }

  /// Refreshes the dashboard numbers and, now and then, deletes messages past their lifetime.
  fn housekeeping(&mut self, sweep: bool) {
    let Some(store) = self.store.as_mut() else { return };
    if sweep {
      let removed = store.sweep(now_ms());
      if removed > 0 {
        self.shared.log("mailbox", format!("{removed} expired message(s) deleted"));
      }
      self.stats_dirty = true;
    }
    if self.stats_dirty {
      self.stats_dirty = false;
      let stats = store.stats();
      self.shared.with(|s| s.mailbox = stats);
    }
  }

  // Several relay::Event variants are deprecated upstream (they only report failures that
  // libp2p now logs itself), so everything not listed here is ignored on purpose.
  #[allow(deprecated)]
  fn on_relay_event(&mut self, event: relay::Event) {
    match event {
      relay::Event::ReservationReqAccepted { src_peer_id, renewed } => {
        let id = src_peer_id.to_string();
        self.shared.with(|s| {
          s.reservations.insert(id.clone());
          if let Some(peer) = s.peers.get_mut(&id) {
            peer.has_reservation = true;
          }
          if !renewed {
            s.counters.reservations_accepted += 1;
          }
        });
        if !renewed {
          self.shared.log("reservation", format!("{} reserved a slot", self.who(&src_peer_id)));
        }
      }
      relay::Event::ReservationReqDenied { src_peer_id } => {
        self.shared.with(|s| {
          s.counters.reservations_denied += 1;
        });
        self.shared.log("reservation", format!("{} denied (limit reached)", self.who(&src_peer_id)));
      }
      relay::Event::ReservationTimedOut { src_peer_id } => {
        let id = src_peer_id.to_string();
        self.shared.with(|s| {
          s.reservations.remove(&id);
          if let Some(peer) = s.peers.get_mut(&id) {
            peer.has_reservation = false;
          }
        });
        self.shared.log("reservation", format!("{} reservation expired", self.who(&src_peer_id)));
      }
      relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id } => {
        self.shared.with(|s| {
          s.counters.circuits_accepted += 1;
          s.open_circuits += 1;
        });
        self.shared.log("circuit", format!("{} -> {} opened", self.who(&src_peer_id), self.who(&dst_peer_id)));
      }
      relay::Event::CircuitReqDenied { src_peer_id, dst_peer_id } => {
        self.shared.with(|s| {
          s.counters.circuits_denied += 1;
        });
        self.shared.log("circuit", format!("{} -> {} denied", self.who(&src_peer_id), self.who(&dst_peer_id)));
      }
      relay::Event::CircuitClosed { src_peer_id, dst_peer_id, error } => {
        self.shared.with(|s| {
          s.open_circuits = s.open_circuits.saturating_sub(1);
        });
        let why = match error {
          Some(e) => format!("closed ({e})"),
          None => "closed".to_string(),
        };
        self.shared.log("circuit", format!("{} -> {} {why}", self.who(&src_peer_id), self.who(&dst_peer_id)));
      }
      _ => {}
    }
  }
}

/// @brief A peer as shown to the operator: the full id, or only the first characters.
///
/// Short enough that a log line is not a record of who talks to whom, long enough to tell
/// two peers apart while debugging.
pub fn label(peer: &PeerId, full: bool) -> String {
  let text = peer.to_string();
  if full { text } else { format!("{}…", &text[..text.len().min(12)]) }
}

/// @brief `/ip4|ip6|dns4/<host>` for a configured public host.
fn host_prefix(host: &str) -> String {
  match host.parse::<std::net::IpAddr>() {
    Ok(std::net::IpAddr::V4(_)) => format!("/ip4/{host}"),
    Ok(std::net::IpAddr::V6(_)) => format!("/ip6/{host}"),
    Err(_) => format!("/dns4/{host}"),
  }
}

/// @brief The TCP and QUIC addresses clients can reach `host` at (without the `/p2p/` suffix).
/// @details These are what the relay announces as its external addresses. libp2p copies them
///          into every reservation answer; a client rejects an answer that has none
///          (`NoAddressesInReservation`), so a relay without them cannot serve anybody.
fn public_addrs(host: &str, port: u16) -> Vec<Multiaddr> {
  let head = host_prefix(host);
  [format!("{head}/tcp/{port}"), format!("{head}/udp/{port}/quic-v1")]
    .iter()
    .filter_map(|text| text.parse().ok())
    .collect()
}

/// @brief Builds `<public addr>/p2p/<peer>` strings for the dashboard.
/// @details These are exactly what the app's Settings -> Relay nodes field expects.
pub fn shareable_addrs(host: &str, port: u16, peer: &str) -> Vec<String> {
  public_addrs(host, port).into_iter().map(|a| format!("{a}/p2p/{peer}")).collect()
}

/// @brief Extracts public IPs from identify's observed addresses, most frequently seen first.
/// @details Private, loopback and link-local ranges are skipped: they are never a usable relay host.
pub fn detected_hosts(observed: &std::collections::BTreeMap<String, u32>) -> Vec<String> {
  let mut counts: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
  for (text, hits) in observed {
    let Ok(addr) = text.parse::<Multiaddr>() else {
      continue;
    };
    let ip = addr.iter().find_map(|p| match p {
      Protocol::Ip4(ip) if is_public_v4(&ip) => Some(ip.to_string()),
      Protocol::Ip6(ip) if is_public_v6(&ip) => Some(ip.to_string()),
      _ => None,
    });
    if let Some(ip) = ip {
      *counts.entry(ip).or_insert(0) += hits;
    }
  }
  let mut list: Vec<(String, u32)> = counts.into_iter().collect();
  list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  list.into_iter().map(|(ip, _)| ip).collect()
}

fn is_public_v4(ip: &std::net::Ipv4Addr) -> bool {
  !(ip.is_private() ||
    ip.is_loopback() ||
    ip.is_link_local() ||
    ip.is_unspecified() ||
    ip.is_broadcast() ||
    // Carrier-grade NAT range 100.64.0.0/10 (also used by Tailscale).
    (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 0x40))
}

fn is_public_v6(ip: &std::net::Ipv6Addr) -> bool {
  let first = ip.segments()[0];
  // Loopback/unspecified, unique-local fc00::/7 and link-local fe80::/10.
  !(ip.is_loopback() || ip.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn addresses_match_what_the_app_expects() {
    let a = shareable_addrs("203.0.113.7", 41337, "12D3KooWabc");
    assert_eq!(a[0], "/ip4/203.0.113.7/tcp/41337/p2p/12D3KooWabc");
    assert_eq!(a[1], "/ip4/203.0.113.7/udp/41337/quic-v1/p2p/12D3KooWabc");
    let d = shareable_addrs("relay.example.org", 1, "X");
    assert!(d[0].starts_with("/dns4/relay.example.org/tcp/1/"));
    // Every produced string must parse as a multiaddr, or the app rejects it.
    for text in a.iter().chain(d.iter()) {
      let valid = text.replace("12D3KooWabc", "12D3KooWDpJ7As7BWAwRMfu1VU2WCvWJC4Fuvh1QvUiKbjEXMNsK").replace("/p2p/X", "");
      assert!(valid.parse::<Multiaddr>().is_ok(), "{valid}");
    }
  }

  #[test]
  fn peers_are_only_named_in_full_when_the_operator_asks() {
    let peer = PeerId::random();
    let full = peer.to_string();
    let short = label(&peer, false);
    assert!(short.len() < full.len() && full.starts_with(short.trim_end_matches('…')));
    assert_eq!(label(&peer, true), full);
  }

  #[test]
  fn switching_peer_logging_does_not_restart_the_network() {
    let a = RelayConfig::default();
    let b = RelayConfig { log_peers: true, ..Default::default() };
    assert!(!restart_needed(&a, &b));
  }

  #[test]
  fn detects_only_public_hosts() {
    let mut seen = std::collections::BTreeMap::new();
    seen.insert("/ip4/192.168.1.5/tcp/41337".to_string(), 9);
    seen.insert("/ip4/100.64.1.2/tcp/41337".to_string(), 9);
    seen.insert("/ip4/203.0.113.7/tcp/41337".to_string(), 2);
    seen.insert("/ip4/203.0.113.7/udp/41337/quic-v1".to_string(), 1);
    assert_eq!(detected_hosts(&seen), vec!["203.0.113.7".to_string()]);
  }

  #[test]
  fn only_the_peer_list_is_applied_live() {
    let base = RelayConfig::default();
    let mut peers = base.clone();
    peers.allowlist = vec!["x".into()];
    peers.public_hosts = vec!["h".into()];
    assert!(!restart_needed(&base, &peers));
    let mut limits = base.clone();
    limits.max_circuits += 1;
    assert!(restart_needed(&base, &limits));
  }

  // -------------------------------------------------------------------------------------------
  // End-to-end: a real relay plus two real libp2p clients configured like the SneakyTurtle app
  // (relay client + identify + ping over TCP/Noise/Yamux).
  // -------------------------------------------------------------------------------------------

  #[derive(NetworkBehaviour)]
  struct TestClient {
    relay: relay::client::Behaviour,
    ping: ping::Behaviour,
    identify: identify::Behaviour,
    mailbox: request_response::cbor::Behaviour<MailboxRequest, MailboxResponse>,
  }

  fn client_swarm_with(keypair: Keypair) -> Swarm<TestClient> {
    SwarmBuilder::with_existing_identity(keypair)
      .with_tokio()
      .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_relay_client(noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_behaviour(|key, relay| TestClient {
        relay,
        ping: ping::Behaviour::default(),
        identify: identify::Behaviour::new(identify::Config::new("/test/1".into(), key.public())),
        mailbox: request_response::cbor::Behaviour::new(
          [(libp2p::StreamProtocol::new(MAILBOX_PROTOCOL), request_response::ProtocolSupport::Outbound)],
          request_response::Config::default().with_request_timeout(Duration::from_secs(10)),
        ),
      })
      .unwrap()
      .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
      .build()
  }

  fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
  }

  /// Handles to a relay started inside the test.
  struct TestRelay {
    peer_id: PeerId,
    shared: Arc<Shared>,
    cfg_tx: watch::Sender<RelayConfig>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    mailbox_dir: PathBuf,
  }

  impl TestRelay {
    async fn start(cfg: RelayConfig) -> Self {
      let keypair = Keypair::generate_ed25519();
      let peer_id = keypair.public().to_peer_id();
      let shared = Arc::new(Shared::new(peer_id.to_string()));
      let (cfg_tx, cfg_rx) = watch::channel(cfg);
      let (stop_tx, stop_rx) = watch::channel(false);
      let mailbox_dir = std::env::temp_dir().join(format!("st-relay-mailbox-{}", rand::random::<u64>()));
      let task = tokio::spawn(run(keypair, cfg_rx, stop_rx, shared.clone(), mailbox_dir.clone()));
      let relay = Self { peer_id, shared, cfg_tx, stop_tx, task, mailbox_dir };
      relay.wait_listening().await;
      relay
    }

    async fn wait_listening(&self) {
      for _ in 0..100 {
        if self.shared.with(|s| s.listen_addrs.iter().any(|a| a.contains("/tcp/"))) {
          return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
      }
      panic!("relay never started listening");
    }

    fn addr(&self, port: u16) -> Multiaddr {
      format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", self.peer_id).parse().unwrap()
    }

    async fn stop(self) {
      self.stop_tx.send(true).unwrap();
      let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
  }

  /// Client A reserves a slot, client B reaches A through the relay and pings it.
  async fn reach_through_relay(relay_addr: Multiaddr, relay_id: PeerId) -> Result<(), String> {
    reach_with(relay_addr, relay_id, Keypair::generate_ed25519(), Keypair::generate_ed25519(), 10).await
  }

  /// Same, with chosen identities (for allowlist tests) and a custom wait for the reservation.
  async fn reach_with(
    relay_addr: Multiaddr,
    relay_id: PeerId,
    a_key: Keypair,
    b_key: Keypair,
    reserve_wait_secs: u64
  ) -> Result<(), String> {
    let mut a = client_swarm_with(a_key);
    let a_id = *a.local_peer_id();
    a.listen_on(relay_addr.clone().with(Protocol::P2pCircuit)).map_err(|e| e.to_string())?;

    let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel();
    let mut reserved_tx = Some(reserved_tx);
    let a_task = tokio::spawn(async move {
      loop {
        let ev = a.select_next_some().await;
        if let SwarmEvent::Behaviour(TestClientEvent::Relay(
          relay::client::Event::ReservationReqAccepted { .. },
        )) = ev {
          if let Some(tx) = reserved_tx.take() {
            let _ = tx.send(());
          }
        }
      }
    });
    tokio::time::timeout(Duration::from_secs(reserve_wait_secs), reserved_rx)
      .await
      .map_err(|_| format!("no reservation within {reserve_wait_secs}s"))?
      .map_err(|e| e.to_string())?;

    let mut b = client_swarm_with(b_key);
    b.dial(relay_addr.with(Protocol::P2pCircuit).with(Protocol::P2p(a_id))).map_err(|e| e.to_string())?;
    let result = tokio::time::timeout(Duration::from_secs(15), async {
      loop {
        match b.select_next_some().await {
          SwarmEvent::Behaviour(TestClientEvent::Ping(ping::Event { peer, result: Ok(_), .. }))
            if peer == a_id => return Ok(()),
          SwarmEvent::OutgoingConnectionError { error, peer_id, .. } if peer_id != Some(relay_id) =>
            return Err(format!("dial failed: {error}")),
          _ => {}
        }
      }
    })
    .await
    .unwrap_or_else(|_| Err("no ping through the relay within 15s".into()));
    a_task.abort();
    result
  }

  #[tokio::test]
  async fn clients_reach_each_other_through_the_relay() {
    let port = free_port();
    let relay = TestRelay::start(RelayConfig { listen_port: port, public_hosts: vec!["127.0.0.1".into()], ..Default::default() }).await;

    reach_through_relay(relay.addr(port), relay.peer_id).await.unwrap();

    let (reservations, accepted) = relay.shared.with(|s| (s.counters.reservations_accepted, s.counters.circuits_accepted));
    assert_eq!(reservations, 1);
    assert_eq!(accepted, 1);
    relay.stop().await;
  }

  /// A client that only asks the relay whether it is reachable (AutoNAT), like the app does.
  #[derive(NetworkBehaviour)]
  struct NatProbe {
    identify: identify::Behaviour,
    autonat: autonat::Behaviour,
  }

  #[tokio::test]
  async fn the_relay_tells_clients_whether_they_are_reachable_directly() {
    let port = free_port();
    let relay = TestRelay::start(RelayConfig { listen_port: port, public_hosts: vec!["127.0.0.1".into()], ..Default::default() }).await;

    let keypair = Keypair::generate_ed25519();
    let mut client = SwarmBuilder::with_existing_identity(keypair)
      .with_tokio()
      .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_behaviour(|key| NatProbe {
        identify: identify::Behaviour::new(identify::Config::new("/test/1".into(), key.public())),
        autonat: autonat::Behaviour::new(
          key.public().to_peer_id(),
          autonat::Config {
            use_connected: false,
            boot_delay: Duration::from_millis(200),
            retry_interval: Duration::from_millis(500),
            only_global_ips: false,
            ..Default::default()
          }
        ),
      })
      .unwrap()
      .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
      .build();
    client.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let relay_addr = relay.addr(port);
    client.behaviour_mut().autonat.add_server(relay.peer_id, Some(relay_addr.clone()));
    client.dial(relay_addr).unwrap();

    let verdict = tokio::time::timeout(Duration::from_secs(20), async {
      loop {
        match client.select_next_some().await {
          SwarmEvent::NewListenAddr { address, .. } => client.add_external_address(address),
          SwarmEvent::Behaviour(NatProbeEvent::Autonat(autonat::Event::StatusChanged { new, .. })) => break new,
          _ => {}
        }
      }
    })
    .await
    .expect("no AutoNAT verdict from the relay");
    assert!(verdict.is_public(), "a client listening on a reachable address should be told so: {verdict:?}");
    relay.stop().await;
  }

  #[tokio::test]
  async fn changing_the_port_restarts_the_network_layer() {
    let (first, second) = (free_port(), free_port());
    let relay = TestRelay::start(RelayConfig { listen_port: first, public_hosts: vec!["127.0.0.1".into()], ..Default::default() }).await;

    relay.cfg_tx.send_replace(RelayConfig { listen_port: second, public_hosts: vec!["127.0.0.1".into()], ..Default::default() });
    let mut moved = false;
    for _ in 0..100 {
      if relay.shared.with(|s| s.listen_addrs.iter().any(|a| a.contains(&format!("/tcp/{second}")))) {
        moved = true;
        break;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(moved, "relay did not move to the new port");
    assert_eq!(relay.shared.with(|s| s.counters.restarts), 1);
    // The identity survives a restart, so the relay keeps its address.
    reach_through_relay(relay.addr(second), relay.peer_id).await.unwrap();
    relay.stop().await;
  }

  #[tokio::test]
  async fn allowlist_blocks_unknown_peers() {
    let port = free_port();
    let stranger = Keypair::generate_ed25519().public().to_peer_id();
    let cfg = RelayConfig {
      listen_port: port,
      public_hosts: vec!["127.0.0.1".into()],
      allowlist_enabled: true,
      allowlist: vec![stranger.to_string()],
      ..Default::default()
    };
    let relay = TestRelay::start(cfg).await;

    // Neither client is on the list, so the relay must refuse to serve them.
    let outcome = reach_through_relay(relay.addr(port), relay.peer_id).await;
    assert!(outcome.is_err(), "unlisted peers must not get a reservation");
    assert_eq!(relay.shared.with(|s| s.counters.reservations_accepted), 0);
    relay.stop().await;
  }

  #[tokio::test]
  async fn allowlist_admits_listed_peers() {
    let port = free_port();
    let (a_key, b_key) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let cfg = RelayConfig {
      listen_port: port,
      public_hosts: vec!["127.0.0.1".into()],
      allowlist_enabled: true,
      allowlist: vec![a_key.public().to_peer_id().to_string(), b_key.public().to_peer_id().to_string()],
      ..Default::default()
    };
    let relay = TestRelay::start(cfg).await;
    reach_with(relay.addr(port), relay.peer_id, a_key, b_key, 10).await.unwrap();
    relay.stop().await;
  }

  #[tokio::test]
  async fn adding_peers_to_the_allowlist_takes_effect_without_a_restart() {
    let port = free_port();
    let (a_key, b_key) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let stranger = Keypair::generate_ed25519().public().to_peer_id().to_string();
    let mut cfg = RelayConfig {
      listen_port: port,
      public_hosts: vec!["127.0.0.1".into()],
      allowlist_enabled: true,
      allowlist: vec![stranger.clone()],
      ..Default::default()
    };
    let relay = TestRelay::start(cfg.clone()).await;

    // Not listed yet: refused.
    let before = reach_with(relay.addr(port), relay.peer_id, a_key.clone(), b_key.clone(), 4).await;
    assert!(before.is_err());

    // The operator adds both peers in the dashboard.
    cfg.allowlist.push(a_key.public().to_peer_id().to_string());
    cfg.allowlist.push(b_key.public().to_peer_id().to_string());
    relay.cfg_tx.send_replace(cfg);
    tokio::time::sleep(Duration::from_millis(300)).await;

    reach_with(relay.addr(port), relay.peer_id, a_key, b_key, 10).await.unwrap();
    assert_eq!(relay.shared.with(|s| s.counters.restarts), 0, "allowlist edits must not restart the network layer");
    relay.stop().await;
  }

  #[tokio::test]
  async fn the_port_is_reported_busy_instead_of_crashing() {
    let busy = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let keypair = Keypair::generate_ed25519();
    let shared = Arc::new(Shared::new(keypair.public().to_peer_id().to_string()));
    let (cfg_tx, cfg_rx) = watch::channel(RelayConfig { listen_port: port, ..Default::default() });
    let (stop_tx, stop_rx) = watch::channel(false);
    let dir = std::env::temp_dir().join(format!("st-relay-mailbox-{}", rand::random::<u64>()));
    let task = tokio::spawn(run(keypair, cfg_rx, stop_rx, shared.clone(), dir));

    // The TCP listener cannot bind, but QUIC (UDP) on the same number can, so at least the
    // relay keeps running in a degraded state rather than panicking. Either way no crash:
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!task.is_finished(), "the supervisor must keep running");
    let logged_bind_error = shared.with(|s| s.events.iter().any(|e| e.message.contains("cannot listen")));
    assert!(logged_bind_error, "the operator must be told why TCP is missing");

    drop(cfg_tx);
    stop_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
  }

  // -------------------------------------------------------------------------------------------
  // Mailbox over real libp2p connections
  // -------------------------------------------------------------------------------------------

  /// Connects as `key`, sends one mailbox request and returns the relay's answer.
  async fn mailbox_call(relay: &TestRelay, port: u16, key: Keypair, request: MailboxRequest) -> Result<MailboxResponse, String> {
    let mut client = client_swarm_with(key);
    client.dial(relay.addr(port)).map_err(|e| e.to_string())?;
    let mut sent = false;
    tokio::time::timeout(Duration::from_secs(15), async {
      loop {
        match client.select_next_some().await {
          SwarmEvent::ConnectionEstablished { peer_id, .. } if !sent && peer_id == relay.peer_id => {
            sent = true;
            client.behaviour_mut().mailbox.send_request(&peer_id, request.clone());
          }
          SwarmEvent::Behaviour(TestClientEvent::Mailbox(request_response::Event::Message {
            message: request_response::Message::Response { response, .. },
            ..
          })) => return Ok(response),
          SwarmEvent::Behaviour(TestClientEvent::Mailbox(request_response::Event::OutboundFailure { error, .. })) => {
            return Err(error.to_string());
          }
          _ => {}
        }
      }
    })
    .await
    .map_err(|_| "no answer".to_string())?
  }

  async fn started_relay() -> (TestRelay, u16) {
    let port = free_port();
    let relay = TestRelay::start(RelayConfig { listen_port: port, ..Default::default() }).await;
    (relay, port)
  }

  #[tokio::test]
  async fn a_message_left_for_an_offline_contact_is_collected_once_and_only_by_them() {
    let (relay, port) = started_relay().await;
    let (alice, bob, carol) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let bob_tag = mailbox_tag(&bob.public().to_peer_id().to_string());

    // Alice drops a sealed blob for Bob while he is away.
    let stored = mailbox_call(&relay, port, alice, MailboxRequest::Deposit { to: bob_tag, blob: vec![7; 2048] }).await.unwrap();
    assert_eq!(stored, MailboxResponse::Stored);

    // Carol asks for "her" mailbox: it is empty, Bob's is not reachable for her.
    match mailbox_call(&relay, port, carol, MailboxRequest::Fetch).await.unwrap() {
      MailboxResponse::Items { items, .. } => assert!(items.is_empty()),
      other => panic!("{other:?}"),
    }

    // Bob comes online, fetches, acknowledges by deleting.
    let items = match mailbox_call(&relay, port, bob.clone(), MailboxRequest::Fetch).await.unwrap() {
      MailboxResponse::Items { items, more } => {
        assert!(!more);
        items
      }
      other => panic!("{other:?}"),
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].blob, vec![7; 2048]);
    let ids = vec![items[0].id.clone()];
    assert_eq!(mailbox_call(&relay, port, bob.clone(), MailboxRequest::Delete { ids }).await.unwrap(), MailboxResponse::Deleted { count: 1 });
    match mailbox_call(&relay, port, bob, MailboxRequest::Fetch).await.unwrap() {
      MailboxResponse::Items { items, .. } => assert!(items.is_empty(), "gone after the acknowledgement"),
      other => panic!("{other:?}"),
    }
    relay.stop().await;
  }

  #[tokio::test]
  async fn switching_the_mailbox_off_and_on_needs_no_restart() {
    let (relay, port) = started_relay().await;
    let bob = Keypair::generate_ed25519();
    let deposit = || MailboxRequest::Deposit { to: mailbox_tag(&bob.public().to_peer_id().to_string()), blob: vec![1; 100] };

    relay.cfg_tx.send(RelayConfig { listen_port: port, mailbox_enabled: false, ..Default::default() }).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    match mailbox_call(&relay, port, Keypair::generate_ed25519(), deposit()).await.unwrap() {
      MailboxResponse::Refused(reason) => assert!(reason.contains("does not keep messages"), "{reason}"),
      other => panic!("{other:?}"),
    }

    relay.cfg_tx.send(RelayConfig { listen_port: port, ..Default::default() }).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mailbox_call(&relay, port, Keypair::generate_ed25519(), deposit()).await.unwrap(), MailboxResponse::Stored);
    assert_eq!(relay.shared.with(|s| s.counters.restarts), 0);
    relay.stop().await;
  }

  #[tokio::test]
  async fn the_mailbox_quota_and_a_deposit_flood_are_refused_with_a_reason() {
    let port = free_port();
    let cfg = RelayConfig { listen_port: port, mailbox_max_items: 2, ..Default::default() };
    let relay = TestRelay::start(cfg).await;
    let tag = mailbox_tag("12D3KooWsomeone");
    let spammer = Keypair::generate_ed25519();
    let put = |n: u8| MailboxRequest::Deposit { to: tag.clone(), blob: vec![n; 10] };

    assert_eq!(mailbox_call(&relay, port, spammer.clone(), put(1)).await.unwrap(), MailboxResponse::Stored);
    assert_eq!(mailbox_call(&relay, port, spammer.clone(), put(2)).await.unwrap(), MailboxResponse::Stored);
    match mailbox_call(&relay, port, spammer, put(3)).await.unwrap() {
      MailboxResponse::Refused(reason) => assert!(reason.contains("full"), "{reason}"),
      other => panic!("{other:?}"),
    }
    relay.stop().await;
  }

  #[tokio::test]
  async fn the_dashboard_numbers_and_the_files_on_disk_agree() {
    let (relay, port) = started_relay().await;
    let bob = mailbox_tag("12D3KooWbob");
    mailbox_call(&relay, port, Keypair::generate_ed25519(), MailboxRequest::Deposit { to: bob.clone(), blob: vec![5; 300] }).await.unwrap();
    assert!(relay.mailbox_dir.join(&bob).is_dir(), "stored below the data directory");

    // Statistics refresh on the housekeeping tick.
    let mut seen = 0;
    for _ in 0..80 {
      seen = relay.shared.with(|s| s.mailbox.items);
      if seen == 1 {
        break;
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen, 1);
    assert_eq!(relay.shared.with(|s| s.mailbox.bytes), 300);
    relay.stop().await;
  }

  #[test]
  fn mailbox_settings_apply_without_a_restart() {
    let base = RelayConfig::default();
    let changed = RelayConfig { mailbox_enabled: false, mailbox_ttl_hours: 5, mailbox_max_items: 3, ..Default::default() };
    assert!(!restart_needed(&base, &changed));
  }
}
