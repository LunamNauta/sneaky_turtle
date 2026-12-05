//! @file node.rs
//! @brief The libp2p event loop and the `NodeHandle` the rest of the app talks to.
//!
//! One Tokio task owns the `Swarm`. Everything else communicates with it through
//! `NodeHandle` (commands in) and Tauri events (notifications out), so no locks are
//! needed around libp2p state.
//!
//! Connection strategy (Usecase-004):
//!  - Sending to an offline peer dials it and retries `RETRY_COUNT` times, every
//!    `RETRY_INTERVAL`. If all attempts fail the send fails with `Unreachable`.
//!  - Every `PRESENCE_INTERVAL` the loop redials contacts we are not connected to
//!    (a single attempt each), so the "online" indicator recovers by itself.
//!  - mDNS discoveries of contacts on the local network trigger an immediate dial.

use std::{
  collections::{ HashMap, HashSet },
  sync::{ Arc, RwLock, RwLockReadGuard, RwLockWriteGuard },
  time::Duration,
};

use futures::StreamExt;
use libp2p::{
  identify, mdns,
  multiaddr::Protocol,
  request_response::{ self, OutboundFailure, OutboundRequestId },
  swarm::{ dial_opts::{ DialOpts, PeerCondition }, SwarmEvent },
  Multiaddr, PeerId, Swarm,
};
use log::{ debug, info, warn };
use thiserror::Error;
use tokio::{ sync::{ mpsc, oneshot }, time::Instant };

use super::{
  addr,
  behaviour::{ self, Behaviour, BehaviourEvent },
  protocol::{ WireRequest, WireResponse, PROTOCOL_NAME },
};
use crate::{
  chat,
  events::{ self, PresenceEvent },
  state::Core,
  storage::{ contacts::{ self, ContactState }, settings::AppSettings },
};

/// Extra attempts after the first failed dial ("at least 5 times").
const RETRY_COUNT: u32 = 5;
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const PRESENCE_INTERVAL: Duration = Duration::from_secs(30);
/// Keeps contact codes (and therefore QR codes) small enough to scan reliably.
const MAX_ADVERTISED_ADDRS: usize = 8;

/// @brief Why a send failed. The `Display` text is shown to the user.
#[derive(Debug, Clone, Error)]
pub enum NetError {
  #[error("No routing information for this contact")]
  NoRoute,
  #[error("Contact is offline or unreachable")]
  Unreachable,
  #[error("Connection timed out")]
  TimedOut,
  #[error("Rejected by contact: {0}")]
  Rejected(String),
  #[error("The network is not running")]
  Stopped,
  /// The contact answered, but speaks a different messaging protocol version. Both sides need
  /// the same app build; the text names both versions so the mismatch is visible.
  #[error("Contact runs an incompatible app version ({0})")]
  Incompatible(String),
  #[error("Network error: {0}")]
  Other(String),
}

/// @brief Commands accepted by the node task.
pub enum NodeCommand {
  /// Deliver `request` to `peer` (dialing first if needed) and report the reply.
  Send {
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    request: WireRequest,
    reply: oneshot::Sender<Result<WireResponse, NetError>>,
  },
  /// Stop the loop; the optional sender is signalled once the swarm has been dropped
  /// (and therefore the listening ports are free again).
  Shutdown(Option<oneshot::Sender<()>>),
}

/// State readable from any thread without going through the task.
#[derive(Default)]
struct NodeShared {
  listen: RwLock<Vec<Multiaddr>>,
  external: RwLock<Vec<Multiaddr>>,
  connected: RwLock<HashSet<PeerId>>,
}

// Poisoned locks only happen if a thread panicked mid-update; the data is still usable.
fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
  lock.read().unwrap_or_else(|e| e.into_inner())
}
fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
  lock.write().unwrap_or_else(|e| e.into_inner())
}
fn push_unique(lock: &RwLock<Vec<Multiaddr>>, address: Multiaddr) {
  let mut list = write(lock);
  if !list.contains(&address) {
    list.push(address);
  }
}

/// @brief Cheap, clonable handle to the running node.
#[derive(Clone)]
pub struct NodeHandle {
  tx: mpsc::UnboundedSender<NodeCommand>,
  shared: Arc<NodeShared>,
}

impl NodeHandle {
  /// @brief A handle to a node that is not running. Every `send` fails with `NetError::Stopped`.
  ///
  /// Used when the swarm could not be built, so the user can still log in and read their
  /// history; "Save and restart network" in Settings tries again with a real node.
  pub fn offline() -> Self {
    let (tx, _rx) = mpsc::unbounded_channel();
    // `_rx` is dropped when this function returns, so the channel is closed.
    Self { tx, shared: Arc::new(NodeShared::default()) }
  }

  /// @brief Sends a request and waits for the peer's reply.
  /// @param addrs Known addresses of the peer (merged into the node's address book).
  pub async fn send(&self, peer: PeerId, addrs: Vec<Multiaddr>, request: WireRequest) -> Result<WireResponse, NetError> {
    let (reply, wait) = oneshot::channel();
    self.tx
      .send(NodeCommand::Send { peer, addrs, request, reply })
      .map_err(|_| NetError::Stopped)?;
    match wait.await {
      Ok(result) => result,
      Err(_) => Err(NetError::Stopped),
    }
  }

  /// @brief True while at least one connection to `peer` is open.
  pub fn is_online(&self, peer: &PeerId) -> bool {
    read(&self.shared.connected).contains(peer)
  }

  pub fn connected_count(&self) -> usize {
    read(&self.shared.connected).len()
  }

  pub fn listen_addrs(&self) -> Vec<String> {
    read(&self.shared.listen).iter().map(|a| a.to_string()).collect()
  }

  pub fn external_addrs(&self) -> Vec<String> {
    read(&self.shared.external).iter().map(|a| a.to_string()).collect()
  }

  /// @brief Addresses to put into our contact code, best first: manually configured / confirmed
  ///        external addresses, then listeners ranked by `addr::priority` (relay, Tailscale,
  ///        public, home LAN, bridges), TCP before QUIC. The cap would otherwise cut off the
  ///        useful addresses on machines with many interfaces.
  pub fn advertised_addrs(&self) -> Vec<String> {
    let external = read(&self.shared.external).clone();
    let mut found = read(&self.shared.listen).clone();
    found.sort_by_key(|a| (addr::priority(a), !addr::is_tcp(a)));

    let mut out: Vec<String> = Vec::new();
    for a in external.iter().chain(found.iter()) {
      if !addr::is_usable(a) {
        continue;
      }
      let text = a.to_string();
      if !out.contains(&text) {
        out.push(text);
      }
      if out.len() >= MAX_ADVERTISED_ADDRS {
        break;
      }
    }
    out
  }

  /// @brief Asks the node to stop (does not wait).
  pub fn shutdown(&self) {
    let _ = self.tx.send(NodeCommand::Shutdown(None));
  }

  /// @brief Stops the node and waits until its sockets are closed.
  pub async fn shutdown_and_wait(&self) {
    let (ack, done) = oneshot::channel();
    if self.tx.send(NodeCommand::Shutdown(Some(ack))).is_ok() {
      let _ = done.await;
    }
  }
}

/// A send waiting for a connection to come up.
struct PendingSend {
  request: WireRequest,
  reply: oneshot::Sender<Result<WireResponse, NetError>>,
}

/// Progress of connecting to one peer.
struct DialState {
  attempts: u32,
  /// A user action (message, contact request) is waiting -> retry. Background dials give up after one try.
  foreground: bool,
  /// When to try again; `None` while an attempt is in flight.
  next_at: Option<Instant>,
  last_error: String,
}

/// State owned by the node task.
struct Node {
  swarm: Swarm<Behaviour>,
  core: Arc<Core>,
  shared: Arc<NodeShared>,
  /// Our own handle, passed to code that needs to send follow-up requests.
  handle: NodeHandle,
  pending: HashMap<PeerId, Vec<PendingSend>>,
  dials: HashMap<PeerId, DialState>,
  inflight: HashMap<OutboundRequestId, oneshot::Sender<Result<WireResponse, NetError>>>,
  /// Addresses learned from contact codes, mDNS and identify (kept in memory).
  addr_book: HashMap<PeerId, HashSet<Multiaddr>>,
  /// Messaging protocol each connected peer announced via identify (`protocol_version`).
  /// Only used to explain "remote supports none of the requested protocols" errors.
  peer_versions: HashMap<PeerId, String>,
}

/// @brief Starts the networking task.
/// @param core     Keys, database and event sink of the logged-in account.
/// @param settings Network preferences.
/// @return Handle to the running node, or an error string if the swarm could not be built.
pub fn spawn(core: Arc<Core>, settings: &AppSettings) -> Result<NodeHandle, String> {
  let swarm = behaviour::build_swarm(core.keypair.clone(), settings)?;
  let (tx, rx) = mpsc::unbounded_channel();
  let shared = Arc::new(NodeShared::default());
  let handle = NodeHandle { tx, shared: shared.clone() };

  let mut node = Node {
    swarm,
    core,
    shared,
    handle: handle.clone(),
    pending: HashMap::new(),
    dials: HashMap::new(),
    inflight: HashMap::new(),
    addr_book: HashMap::new(),
    peer_versions: HashMap::new(),
  };
  node.bootstrap(settings);
  tauri::async_runtime::spawn(node.run(rx));
  Ok(handle)
}

/// @brief Listens on TCP and QUIC (IPv4 + IPv6) on `port`.
/// @return Number of listeners that started.
fn listen_all(swarm: &mut Swarm<Behaviour>, port: u16) -> usize {
  [
    format!("/ip4/0.0.0.0/tcp/{port}"),
    format!("/ip4/0.0.0.0/udp/{port}/quic-v1"),
    format!("/ip6/::/tcp/{port}"),
    format!("/ip6/::/udp/{port}/quic-v1"),
  ]
  .iter()
  .filter(|text| match text.parse::<Multiaddr>() {
    Ok(address) => match swarm.listen_on(address) {
      Ok(_) => true,
      Err(err) => {
        // e.g. IPv6 disabled, port in use, or (Android) interface enumeration denied.
        warn!("cannot listen on {text}: {err}");
        false
      }
    },
    Err(_) => false,
  })
  .count()
}

impl Node {
  /// @brief Opens listeners, registers manual external addresses and relay reservations.
  fn bootstrap(&mut self, settings: &AppSettings) {
    let mut started = listen_all(&mut self.swarm, settings.listen_port);
    if started == 0 && settings.listen_port != 0 {
      // Port probably taken (second instance, another app): fall back to any free port.
      warn!("port {} unavailable, using a random port", settings.listen_port);
      started = listen_all(&mut self.swarm, 0);
    }
    info!("{started} listeners started for {}", self.core.peer_id);

    for text in &settings.external_addrs {
      if let Ok(address) = text.parse::<Multiaddr>() {
        self.swarm.add_external_address(address.clone());
        push_unique(&self.shared.external, address);
      }
    }

    // Listening on ".../p2p-circuit" makes the relay client reserve a slot on that relay.
    for text in &settings.relay_nodes {
      if let Ok(address) = text.parse::<Multiaddr>() {
        if let Err(err) = self.swarm.listen_on(address.with(Protocol::P2pCircuit)) {
          warn!("relay reservation on {text} failed: {err}");
        }
      }
    }
  }

  /// @brief Main loop. Ends on `Shutdown`.
  async fn run(mut self, mut rx: mpsc::UnboundedReceiver<NodeCommand>) {
    let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
    let mut presence_tick = tokio::time::interval(PRESENCE_INTERVAL);
    let mut shutdown_ack: Option<oneshot::Sender<()>> = None;

    loop {
      tokio::select! {
        event = self.swarm.select_next_some() => self.on_swarm_event(event),
        command = rx.recv() => match command {
          Some(NodeCommand::Send { peer, addrs, request, reply }) => self.on_send(peer, addrs, request, reply),
          Some(NodeCommand::Shutdown(ack)) => { shutdown_ack = ack; break; }
          None => break,
        },
        _ = retry_tick.tick() => self.retry_due_dials(),
        _ = presence_tick.tick() => self.maintain_connections(),
      }
    }

    self.fail_everything();
    drop(self); // closes the sockets
    if let Some(ack) = shutdown_ack {
      let _ = ack.send(());
    }
  }

  // --------------------------------------------------------------- commands

  fn on_send(
    &mut self,
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    request: WireRequest,
    reply: oneshot::Sender<Result<WireResponse, NetError>>,
  ) {
    self.remember_addrs(peer, &addrs);

    if self.swarm.is_connected(&peer) {
      self.dispatch(peer, request, reply);
      return;
    }
    if !self.has_route(&peer) {
      let _ = reply.send(Err(NetError::NoRoute));
      return;
    }
    self.pending.entry(peer).or_default().push(PendingSend { request, reply });
    self.start_dial(peer, true);
  }

  /// Hands a request to the request/response behaviour and remembers who awaits the answer.
  fn dispatch(&mut self, peer: PeerId, request: WireRequest, reply: oneshot::Sender<Result<WireResponse, NetError>>) {
    let id = self.swarm.behaviour_mut().messaging.send_request(&peer, request);
    self.inflight.insert(id, reply);
  }

  fn fail_everything(&mut self) {
    for (_, list) in self.pending.drain() {
      for p in list {
        let _ = p.reply.send(Err(NetError::Stopped));
      }
    }
    for (_, reply) in self.inflight.drain() {
      let _ = reply.send(Err(NetError::Stopped));
    }
  }

  // ---------------------------------------------------------------- dialing

  fn remember_addrs(&mut self, peer: PeerId, addrs: &[Multiaddr]) {
    let book = self.addr_book.entry(peer).or_default();
    for a in addrs {
      if addr::is_usable(a) {
        book.insert(a.clone());
      }
    }
  }

  fn has_route(&self, peer: &PeerId) -> bool {
    self.addr_book.get(peer).map_or(false, |set| !set.is_empty())
  }

  fn start_dial(&mut self, peer: PeerId, foreground: bool) {
    if let Some(state) = self.dials.get_mut(&peer) {
      state.foreground |= foreground; // a dial is already running or scheduled
      return;
    }
    self.dials.insert(peer, DialState { attempts: 0, foreground, next_at: None, last_error: String::new() });
    self.try_dial(peer);
  }

  fn try_dial(&mut self, peer: PeerId) {
    let addrs: Vec<Multiaddr> = self
      .addr_book
      .get(&peer)
      .map(|set| set.iter().cloned().collect())
      .unwrap_or_default();
    if let Some(state) = self.dials.get_mut(&peer) {
      state.next_at = None;
    }
    let opts = DialOpts::peer_id(peer)
      .condition(PeerCondition::DisconnectedAndNotDialing)
      .addresses(addrs)
      .build();
    if let Err(err) = self.swarm.dial(opts) {
      debug!("dial to {peer} rejected immediately: {err}");
      self.on_dial_failed(peer, err.to_string());
    }
  }

  fn on_dial_failed(&mut self, peer: PeerId, reason: String) {
    let Some(state) = self.dials.get_mut(&peer) else { return };
    state.attempts += 1;
    state.last_error = reason;

    if state.foreground && state.attempts <= RETRY_COUNT {
      state.next_at = Some(Instant::now() + RETRY_INTERVAL);
      return;
    }
    // Out of attempts. libp2p error text is not stable API, so classify loosely.
    let timed_out = state.last_error.to_lowercase().contains("time");
    self.dials.remove(&peer);
    self.fail_pending(peer, if timed_out { NetError::TimedOut } else { NetError::Unreachable });
  }

  fn fail_pending(&mut self, peer: PeerId, error: NetError) {
    if let Some(list) = self.pending.remove(&peer) {
      for p in list {
        let _ = p.reply.send(Err(error.clone()));
      }
    }
  }

  fn retry_due_dials(&mut self) {
    let now = Instant::now();
    let due: Vec<PeerId> = self
      .dials
      .iter()
      .filter(|(_, s)| s.next_at.map_or(false, |t| t <= now))
      .map(|(p, _)| *p)
      .collect();
    for peer in due {
      if self.swarm.is_connected(&peer) {
        self.dials.remove(&peer);
      } else {
        self.try_dial(peer);
      }
    }
  }

  /// @brief Periodically reconnects to contacts so presence stays accurate.
  fn maintain_connections(&mut self) {
    let list = match self.core.db.with(|c| contacts::list(c)) {
      Ok(list) => list,
      Err(err) => {
        warn!("cannot list contacts for presence: {err}");
        return;
      }
    };
    for contact in list.into_iter().filter(|c| c.state != ContactState::PendingIn) {
      let Ok(peer) = contact.peer_id.parse::<PeerId>() else { continue };
      if self.swarm.is_connected(&peer) || self.dials.contains_key(&peer) {
        continue;
      }
      self.remember_addrs(peer, &addr::parse_all(&contact.addrs));
      if self.has_route(&peer) {
        self.start_dial(peer, false);
      }
    }
  }

  fn is_contact(&self, peer: &PeerId) -> bool {
    self.core
      .db
      .with(|c| contacts::get(c, &peer.to_string()))
      .ok()
      .flatten()
      .is_some()
  }

  // ---------------------------------------------------------------- events

  fn on_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
    match event {
      SwarmEvent::NewListenAddr { address, .. } => {
        info!("listening on {address}");
        push_unique(&self.shared.listen, address);
      }
      SwarmEvent::ExpiredListenAddr { address, .. } => {
        write(&self.shared.listen).retain(|a| a != &address);
      }
      // Emitted e.g. when UPnP successfully mapped a port on the router.
      SwarmEvent::ExternalAddrConfirmed { address } => {
        info!("external address confirmed: {address}");
        push_unique(&self.shared.external, address);
      }
      SwarmEvent::ExternalAddrExpired { address } => {
        write(&self.shared.external).retain(|a| a != &address);
      }
      SwarmEvent::ConnectionEstablished { peer_id, num_established, .. } => {
        self.on_connected(peer_id, num_established.get() == 1);
      }
      SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
        if num_established == 0 {
          write(&self.shared.connected).remove(&peer_id);
          self.core.events.emit(events::PRESENCE, PresenceEvent { peer_id: peer_id.to_string(), online: false });
        }
      }
      SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), error, .. } => {
        self.on_dial_failed(peer, error.to_string());
      }
      SwarmEvent::Behaviour(event) => self.on_behaviour_event(event),
      _ => {}
    }
  }

  fn on_connected(&mut self, peer: PeerId, first_connection: bool) {
    write(&self.shared.connected).insert(peer);
    self.dials.remove(&peer);

    // Flush sends that were waiting for this connection.
    if let Some(list) = self.pending.remove(&peer) {
      for p in list {
        self.dispatch(peer, p.request, p.reply);
      }
    }

    if first_connection {
      self.core.events.emit(events::PRESENCE, PresenceEvent { peer_id: peer.to_string(), online: true });
      // Retry handshakes, receipts and group updates that could not be delivered while offline.
      tauri::async_runtime::spawn(chat::sync_peer(self.core.clone(), self.handle.clone(), peer));
    }
  }

  fn on_behaviour_event(&mut self, event: BehaviourEvent) {
    match event {
      BehaviourEvent::Messaging(event) => self.on_messaging_event(event),
      BehaviourEvent::Mdns(mdns::Event::Discovered(found)) => {
        for (peer, address) in found {
          if self.is_contact(&peer) {
            self.remember_addrs(peer, &[address]);
            if !self.swarm.is_connected(&peer) {
              self.start_dial(peer, false);
            }
          }
        }
      }
      BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
        self.on_identify(peer_id, info);
      }
      _ => {}
    }
  }

  /// Stores the addresses a peer reports about itself so we can find it again later.
  fn on_identify(&mut self, peer: PeerId, info: identify::Info) {
    if info.protocol_version != PROTOCOL_NAME {
      warn!("peer {peer} announces protocol {} (we speak {PROTOCOL_NAME})", info.protocol_version);
    }
    self.peer_versions.insert(peer, info.protocol_version.clone());
    let addrs: Vec<Multiaddr> = info.listen_addrs.into_iter().filter(|a| addr::is_usable(a)).collect();
    if addrs.is_empty() {
      return;
    }
    self.remember_addrs(peer, &addrs);
    let texts: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
    let id = peer.to_string();
    if let Err(err) = self.core.db.with(|c| contacts::merge_addrs(c, &id, &texts)) {
      debug!("could not store addresses of {id}: {err}");
    }
  }

  fn on_messaging_event(&mut self, event: request_response::Event<WireRequest, WireResponse>) {
    match event {
      request_response::Event::Message { peer, message, .. } => match message {
        request_response::Message::Request { request, channel, .. } => {
          // All validation, decryption and persistence happens here (synchronously).
          let response = chat::inbound::handle(&self.core, &self.handle, peer, request);
          if self.swarm.behaviour_mut().messaging.send_response(channel, response).is_err() {
            debug!("peer {peer} closed before our response was sent");
          }
        }
        request_response::Message::Response { request_id, response } => {
          if let Some(reply) = self.inflight.remove(&request_id) {
            let _ = reply.send(Ok(response));
          }
        }
      },
      request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
        if let Some(reply) = self.inflight.remove(&request_id) {
          let net_error = match error {
            OutboundFailure::Timeout => NetError::TimedOut,
            OutboundFailure::DialFailure => NetError::Unreachable,
            OutboundFailure::UnsupportedProtocols => {
              let theirs = self.peer_versions.get(&peer).map(String::as_str).unwrap_or("unknown");
              NetError::Incompatible(format!("theirs: {theirs}, yours: {PROTOCOL_NAME}"))
            }
            other => NetError::Other(other.to_string()),
          };
          let _ = reply.send(Err(net_error));
        }
      }
      _ => {}
    }
  }
}
