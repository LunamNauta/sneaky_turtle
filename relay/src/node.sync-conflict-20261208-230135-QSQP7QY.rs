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

use std::{ sync::Arc, time::Duration };

use futures::StreamExt;
use libp2p::{
  allow_block_list::{ self, AllowedPeers },
  connection_limits::{ self, ConnectionLimits },
  identify,
  identity::Keypair,
  multiaddr::Protocol,
  noise, ping, relay,
  swarm::{ behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent },
  tcp, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};
use tokio::sync::watch;

use crate::{ config::RelayConfig, state::{ now_secs, PeerInfo, Shared } };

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
          identify::Config::new(IDENTIFY_PROTOCOL.to_string(), key.public()).with_agent_version(
            format!("sneakyturtle-relay/{}", env!("CARGO_PKG_VERSION"))
          )
        ),
        ping: ping::Behaviour::new(ping::Config::new()),
        relay: relay::Behaviour::new(local, relay_cfg),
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
  shared: Arc<Shared>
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
        let mut session = Session { swarm, cfg: cfg.clone(), shared: shared.clone() };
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
}

impl Session {
  async fn run(
    &mut self,
    cfg_rx: &mut watch::Receiver<RelayConfig>,
    stop_rx: &mut watch::Receiver<bool>
  ) -> Outcome {
    loop {
      tokio::select! {
        event = self.swarm.select_next_some() => self.on_event(event),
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
    if new.public_hosts != self.cfg.public_hosts {
      self.announce_hosts(&self.cfg.public_hosts.clone(), &new.public_hosts);
    }
    self.cfg = new;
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
        let addr = endpoint.get_remote_address().to_string();
        let id = peer_id.to_string();
        self.shared.with(|s| {
          s.counters.connections += 1;
          s.peers
            .entry(id.clone())
            .or_insert_with(|| PeerInfo {
              peer_id: id.clone(),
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
      _ => {}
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
          self.shared.log("reservation", format!("{src_peer_id} reserved a slot"));
        }
      }
      relay::Event::ReservationReqDenied { src_peer_id } => {
        self.shared.with(|s| {
          s.counters.reservations_denied += 1;
        });
        self.shared.log("reservation", format!("{src_peer_id} denied (limit reached)"));
      }
      relay::Event::ReservationTimedOut { src_peer_id } => {
        let id = src_peer_id.to_string();
        self.shared.with(|s| {
          s.reservations.remove(&id);
          if let Some(peer) = s.peers.get_mut(&id) {
            peer.has_reservation = false;
          }
        });
        self.shared.log("reservation", format!("{src_peer_id} reservation expired"));
      }
      relay::Event::CircuitReqAccepted { src_peer_id, dst_peer_id } => {
        self.shared.with(|s| {
          s.counters.circuits_accepted += 1;
          s.open_circuits += 1;
        });
        self.shared.log("circuit", format!("{src_peer_id} -> {dst_peer_id} opened"));
      }
      relay::Event::CircuitReqDenied { src_peer_id, dst_peer_id } => {
        self.shared.with(|s| {
          s.counters.circuits_denied += 1;
        });
        self.shared.log("circuit", format!("{src_peer_id} -> {dst_peer_id} denied"));
      }
      relay::Event::CircuitClosed { src_peer_id, dst_peer_id, error } => {
        self.shared.with(|s| {
          s.open_circuits = s.open_circuits.saturating_sub(1);
        });
        let why = match error {
          Some(e) => format!("closed ({e})"),
          None => "closed".to_string(),
        };
        self.shared.log("circuit", format!("{src_peer_id} -> {dst_peer_id} {why}"));
      }
      _ => {}
    }
  }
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
  }

  fn client_swarm() -> Swarm<TestClient> {
    SwarmBuilder::with_new_identity()
      .with_tokio()
      .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_relay_client(noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_behaviour(|key, relay| TestClient {
        relay,
        ping: ping::Behaviour::default(),
        identify: identify::Behaviour::new(identify::Config::new("/test/1".into(), key.public())),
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
  }

  impl TestRelay {
    async fn start(cfg: RelayConfig) -> Self {
      let keypair = Keypair::generate_ed25519();
      let peer_id = keypair.public().to_peer_id();
      let shared = Arc::new(Shared::new(peer_id.to_string()));
      let (cfg_tx, cfg_rx) = watch::channel(cfg);
      let (stop_tx, stop_rx) = watch::channel(false);
      let task = tokio::spawn(run(keypair, cfg_rx, stop_rx, shared.clone()));
      let relay = Self { peer_id, shared, cfg_tx, stop_tx, task };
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
    let mut a = client_swarm();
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
    tokio::time::timeout(Duration::from_secs(10), reserved_rx)
      .await
      .map_err(|_| "no reservation within 10s".to_string())?
      .map_err(|e| e.to_string())?;

    let mut b = client_swarm();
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
}
