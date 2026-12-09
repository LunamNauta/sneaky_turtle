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
//!  - Contacts we are not connected to are redialed in the background, one attempt at a
//!    time, with exponential back-off per contact (`REDIAL_*`). A contact whose connection
//!    just ended is retried after one second, and a short grace period (`OFFLINE_GRACE`)
//!    keeps the indicator from flickering while that happens.
//!  - mDNS discoveries of contacts on the local network trigger an immediate dial.
//!
//! Reachability:
//!  - Relay reservations are owned by `RelayBook`: failed or lost reservations are retried
//!    with back-off, and immediately after the network changed.
//!  - AutoNAT (asked only of our own relays) tells whether we are reachable without a
//!    relay; if so the reservations are handed back.
//!  - Every connection is classified (same network / direct / relay) for the UI, and hole
//!    punching (DCUtR) results are recorded so "why is this slow" can be answered.

use std::{
  collections::{ HashMap, HashSet },
  sync::{ Arc, RwLock, RwLockReadGuard, RwLockWriteGuard },
  time::{ Duration, Instant },
};

use futures::StreamExt;
use libp2p::{
  autonat, dcutr, identify, mdns,
  multiaddr::Protocol,
  ping, relay,
  request_response::{ self, OutboundFailure, OutboundRequestId },
  swarm::{ dial_opts::{ DialOpts, PeerCondition }, ConnectionId, SwarmEvent },
  Multiaddr, PeerId, Swarm,
};
use log::{ debug, info, warn };
use thiserror::Error;
use tokio::sync::{ mpsc, oneshot };

use super::{
  addr, backoff,
  behaviour::{ self, Behaviour, BehaviourEvent },
  path::{ self, PathKind },
  mailbox_proto::{ MailboxRequest, MailboxResponse },
  protocol::{ WireRequest, WireResponse, PROTOCOL_NAME },
  relays::{ relay_peer, RelayBook, RelayInfo },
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
/// How often the contact list is checked for people we should be connected to.
const MAINTAIN_INTERVAL: Duration = Duration::from_secs(10);
/// Background redial back-off: 15 s after the first failure, doubling up to 10 minutes.
const REDIAL_BASE: Duration = Duration::from_secs(15);
const REDIAL_CAP: Duration = Duration::from_secs(600);
/// A connection that just closed is retried after this long (relay circuits end on schedule).
const REDIAL_AFTER_CLOSE: Duration = Duration::from_secs(1);
/// "Offline" is only announced if the contact has not come back within this time.
const OFFLINE_GRACE: Duration = Duration::from_secs(4);
/// Interface changes arrive in bursts; wait for them to settle before reacting.
const NET_CHANGE_SETTLE: Duration = Duration::from_secs(2);
/// Our addresses are pushed to contacts at most this often.
const ADDR_PUSH_MIN_GAP: Duration = Duration::from_secs(30);
/// Relay mailboxes are asked for waiting messages at least this often while the app runs
/// (in addition to every time a relay connects or a reservation is granted).
const MAILBOX_POLL: Duration = Duration::from_secs(3 * 60);
/// ...but never more often than this, however many triggers arrive.
const MAILBOX_MIN_GAP: Duration = Duration::from_secs(20);
/// How long "Test connection" waits for an answer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(40);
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
  /// Ask a relay's mailbox something (dialing the relay first if needed).
  Mailbox {
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    request: MailboxRequest,
    reply: oneshot::Sender<Result<MailboxResponse, NetError>>,
  },
  /// Connect to `peer` (once, no retries) and report how, for the "Test connection" button.
  Probe {
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    reply: oneshot::Sender<Result<ProbeReport, String>>,
  },
  /// Replace the relays we keep a reservation on (takes effect without a restart).
  SetRelays(Vec<Multiaddr>),
  /// Tests only: pretend AutoNAT reached this verdict.
  #[cfg(test)]
  ForceNat(NatState),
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
  /// Best route of every connected peer.
  paths: RwLock<HashMap<PeerId, PathKind>>,
  /// Latest ping round-trip time.
  rtt: RwLock<HashMap<PeerId, Duration>>,
  relays: RwLock<Vec<RelayInfo>>,
  nat: RwLock<NatState>,
  /// Outcome of the latest hole-punch attempt per peer, as a sentence.
  punch: RwLock<HashMap<PeerId, String>>,
}

/// @brief Whether other devices can reach us directly (from AutoNAT).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NatState {
  #[default]
  Unknown,
  /// Reachable from the internet: no relay needed.
  Public,
  /// Behind a NAT or firewall: relays (and hole punching) are needed.
  Private,
}

impl NatState {
  pub fn as_str(self) -> &'static str {
    match self {
      NatState::Unknown => "unknown",
      NatState::Public => "public",
      NatState::Private => "private",
    }
  }
}

/// @brief Result of "Test connection".
#[derive(Clone, Debug)]
pub struct ProbeReport {
  pub path: PathKind,
  pub rtt_ms: Option<u64>,
  /// Latest hole-punch outcome, if one was attempted (only meaningful for relayed paths).
  pub hole_punch: Option<String>,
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

  /// @brief Sends a mailbox request to a relay and waits for its answer.
  pub async fn mailbox(&self, peer: PeerId, addrs: Vec<Multiaddr>, request: MailboxRequest) -> Result<MailboxResponse, NetError> {
    let (reply, wait) = oneshot::channel();
    self.tx.send(NodeCommand::Mailbox { peer, addrs, request, reply }).map_err(|_| NetError::Stopped)?;
    wait.await.unwrap_or(Err(NetError::Stopped))
  }

  /// @brief The relays we are configured to use, with the address each was added by.
  pub fn relay_targets(&self) -> Vec<(PeerId, Multiaddr)> {
    read(&self.shared.relays)
      .iter()
      .filter_map(|info| Some((info.peer_id.parse().ok()?, info.addr.parse().ok()?)))
      .collect()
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
  ///        public, home LAN, bridges), QUIC before TCP. The cap would otherwise cut off the
  ///        useful addresses on machines with many interfaces.
  pub fn advertised_addrs(&self) -> Vec<String> {
    let external = read(&self.shared.external).clone();
    let mut found = read(&self.shared.listen).clone();
    // QUIC first: it connects faster, survives network changes and hole-punches better.
    found.sort_by_key(|a| (addr::priority(a), addr::is_tcp(a)));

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

  /// @brief How we currently reach `peer`; `None` while not connected.
  pub fn path_of(&self, peer: &PeerId) -> Option<PathKind> {
    read(&self.shared.paths).get(peer).copied()
  }

  /// @brief Relay reservations and their state.
  pub fn relay_infos(&self) -> Vec<RelayInfo> {
    read(&self.shared.relays).clone()
  }

  pub fn nat_state(&self) -> NatState {
    *read(&self.shared.nat)
  }

  /// @brief Tests only: acts as if AutoNAT had just reported `state`.
  #[cfg(test)]
  pub fn force_nat(&self, state: NatState) {
    let _ = self.tx.send(NodeCommand::ForceNat(state));
  }

  /// @brief Replaces the relays in use without restarting the node.
  pub fn set_relays(&self, relays: Vec<Multiaddr>) {
    let _ = self.tx.send(NodeCommand::SetRelays(relays));
  }

  /// @brief Connects to `peer` once and explains the result in plain words.
  /// @return How the peer is reached, or a one-sentence reason it is not.
  pub async fn probe(&self, peer: PeerId, addrs: Vec<Multiaddr>) -> Result<ProbeReport, String> {
    let tried_relay = addrs.iter().any(addr::is_relayed);
    let (reply, wait) = oneshot::channel();
    self.tx
      .send(NodeCommand::Probe { peer, addrs, reply })
      .map_err(|_| NetError::Stopped.to_string())?;
    match tokio::time::timeout(PROBE_TIMEOUT, wait).await {
      Ok(Ok(result)) => result,
      Ok(Err(_)) => Err(NetError::Stopped.to_string()),
      Err(_) => Err(path::explain_failure("timed out", tried_relay)),
    }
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

/// A mailbox request waiting for the connection to its relay.
struct PendingMailbox {
  request: MailboxRequest,
  reply: oneshot::Sender<Result<MailboxResponse, NetError>>,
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

/// When to next try reaching a contact we are not connected to.
struct Redial {
  fails: u32,
  next_at: Instant,
}

type ProbeReply = oneshot::Sender<Result<ProbeReport, String>>;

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
  pending_mailbox: HashMap<PeerId, Vec<PendingMailbox>>,
  mailbox_inflight: HashMap<OutboundRequestId, oneshot::Sender<Result<MailboxResponse, NetError>>>,
  /// When the mailboxes were last asked for waiting messages.
  last_mailbox_fetch: Option<Instant>,
  /// Addresses learned from contact codes, mDNS and identify (kept in memory).
  addr_book: HashMap<PeerId, HashSet<Multiaddr>>,
  /// Messaging protocol each connected peer announced via identify (`protocol_version`).
  /// Only used to explain "remote supports none of the requested protocols" errors.
  peer_versions: HashMap<PeerId, String>,
  relays: RelayBook,
  nat: NatState,
  /// Route of every open connection; the best one per peer is published in `shared.paths`.
  conns: HashMap<PeerId, HashMap<ConnectionId, PathKind>>,
  redial: HashMap<PeerId, Redial>,
  /// Peers whose last connection closed; they are announced offline when the time is up.
  offline_at: HashMap<PeerId, Instant>,
  probes: HashMap<PeerId, Vec<ProbeReply>>,
  /// Set when an interface appeared or disappeared; the reaction waits for things to settle.
  net_changed_at: Option<Instant>,
  last_addr_push: Option<Instant>,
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
    pending_mailbox: HashMap::new(),
    mailbox_inflight: HashMap::new(),
    last_mailbox_fetch: None,
    addr_book: HashMap::new(),
    peer_versions: HashMap::new(),
    relays: RelayBook::new(),
    nat: NatState::Unknown,
    conns: HashMap::new(),
    redial: HashMap::new(),
    offline_at: HashMap::new(),
    probes: HashMap::new(),
    net_changed_at: None,
    last_addr_push: None,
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

    self.apply_relays(addr::parse_all(&settings.relay_nodes));
  }

  /// @brief Makes `list` the set of relays to reserve on (adding and removing live).
  fn apply_relays(&mut self, list: Vec<Multiaddr>) {
    for id in self.relays.set(&list, Instant::now()) {
      self.swarm.remove_listener(id);
    }
    // Only these relays may probe us (see `behaviour::build`).
    for address in &list {
      if let Some(peer) = relay_peer(address) {
        self.swarm.behaviour_mut().autonat.add_server(peer, Some(address.clone()));
      }
    }
    self.drive_relays();
  }

  /// @brief Starts every reservation that is due. Called every second and after any change.
  ///
  /// Listening on ".../p2p-circuit" makes the relay client reserve a slot on that relay.
  fn drive_relays(&mut self) {
    let now = Instant::now();
    // A publicly reachable device does not need (and should not bother) a relay.
    let wanted = self.nat != NatState::Public;
    for start in self.relays.plan(now, wanted) {
      match self.swarm.listen_on(start.addr.clone().with(Protocol::P2pCircuit)) {
        Ok(id) => {
          debug!("reserving a slot on relay {}", start.addr);
          self.relays.attach(start.peer, id);
        }
        Err(err) => {
          warn!("relay reservation on {} failed: {err}", start.addr);
          self.relays.mark_failed(start.peer, &err.to_string(), now);
        }
      }
    }
    let snapshot = self.relays.snapshot();
    if *read(&self.shared.relays) != snapshot {
      *write(&self.shared.relays) = snapshot;
    }
  }

  /// @brief Main loop. Ends on `Shutdown`.
  async fn run(mut self, mut rx: mpsc::UnboundedReceiver<NodeCommand>) {
    let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
    let mut maintain_tick = tokio::time::interval(MAINTAIN_INTERVAL);
    let mut shutdown_ack: Option<oneshot::Sender<()>> = None;

    loop {
      tokio::select! {
        event = self.swarm.select_next_some() => self.on_swarm_event(event),
        command = rx.recv() => match command {
          Some(NodeCommand::Send { peer, addrs, request, reply }) => self.on_send(peer, addrs, request, reply),
          Some(NodeCommand::Mailbox { peer, addrs, request, reply }) => self.on_mailbox(peer, addrs, request, reply),
          Some(NodeCommand::Probe { peer, addrs, reply }) => self.on_probe(peer, addrs, reply),
          Some(NodeCommand::SetRelays(list)) => self.apply_relays(list),
          #[cfg(test)]
          Some(NodeCommand::ForceNat(state)) => self.set_nat(state),
          Some(NodeCommand::Shutdown(ack)) => { shutdown_ack = ack; break; }
          None => break,
        },
        _ = retry_tick.tick() => self.on_second(),
        _ = maintain_tick.tick() => self.maintain_connections(),
      }
    }

    self.fail_everything();
    drop(self); // closes the sockets
    if let Some(ack) = shutdown_ack {
      let _ = ack.send(());
    }
  }

  /// Everything that is driven by the clock.
  fn on_second(&mut self) {
    self.retry_due_dials();
    self.redial_due();
    self.expire_offline();
    self.drive_relays();
    if self.net_changed_at.map_or(false, |at| at <= Instant::now()) {
      self.net_changed_at = None;
      self.on_network_changed();
    }
    if self.last_mailbox_fetch.map_or(true, |at| at.elapsed() >= MAILBOX_POLL) {
      self.fetch_mailboxes();
    }
  }

  /// Asks every relay we use for messages that were left for us while we were away.
  /// Triggered when a relay connects, when a reservation is granted, and every few minutes.
  fn fetch_mailboxes(&mut self) {
    if self.last_mailbox_fetch.map_or(false, |at| at.elapsed() < MAILBOX_MIN_GAP) {
      return;
    }
    if self.handle.relay_targets().is_empty() {
      return;
    }
    self.last_mailbox_fetch = Some(Instant::now());
    tauri::async_runtime::spawn(chat::mailbox::fetch_all(self.core.clone(), self.handle.clone()));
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

  fn on_mailbox(
    &mut self,
    peer: PeerId,
    addrs: Vec<Multiaddr>,
    request: MailboxRequest,
    reply: oneshot::Sender<Result<MailboxResponse, NetError>>,
  ) {
    self.remember_addrs(peer, &addrs);
    if self.swarm.is_connected(&peer) {
      let id = self.swarm.behaviour_mut().mailbox.send_request(&peer, request);
      self.mailbox_inflight.insert(id, reply);
      return;
    }
    if !self.has_route(&peer) {
      let _ = reply.send(Err(NetError::NoRoute));
      return;
    }
    self.pending_mailbox.entry(peer).or_default().push(PendingMailbox { request, reply });
    self.start_dial(peer, true);
  }

  /// "Test connection": one dial, answered with the route or a plain reason.
  fn on_probe(&mut self, peer: PeerId, addrs: Vec<Multiaddr>, reply: ProbeReply) {
    self.remember_addrs(peer, &addrs);
    if self.swarm.is_connected(&peer) {
      let _ = reply.send(Ok(self.probe_report(&peer)));
      return;
    }
    if !self.has_route(&peer) {
      let _ = reply.send(Err(path::explain_failure("no addresses", false)));
      return;
    }
    self.probes.entry(peer).or_default().push(reply);
    self.start_dial(peer, false);
  }

  fn probe_report(&self, peer: &PeerId) -> ProbeReport {
    ProbeReport {
      path: read(&self.shared.paths).get(peer).copied().unwrap_or(PathKind::Relayed),
      rtt_ms: read(&self.shared.rtt).get(peer).map(|d| d.as_millis() as u64),
      hole_punch: read(&self.shared.punch).get(peer).cloned(),
    }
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
    for (_, list) in self.pending_mailbox.drain() {
      for p in list {
        let _ = p.reply.send(Err(NetError::Stopped));
      }
    }
    for (_, reply) in self.mailbox_inflight.drain() {
      let _ = reply.send(Err(NetError::Stopped));
    }
    for (_, list) in self.probes.drain() {
      for reply in list {
        let _ = reply.send(Err(NetError::Stopped.to_string()));
      }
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
    // Direct addresses first in the list; libp2p dials them concurrently anyway, but the
    // order decides which one is tried first when the dial concurrency limit applies.
    let mut addrs: Vec<Multiaddr> = self
      .addr_book
      .get(&peer)
      .map(|set| set.iter().cloned().collect())
      .unwrap_or_default();
    addrs.sort_by_key(|a| (addr::priority(a) == 0, addr::is_tcp(a)));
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
    let tried_relay = self.addr_book.get(&peer).map_or(false, |set| set.iter().any(addr::is_relayed));
    // Whoever is testing the connection wants the first answer, not the last.
    if let Some(list) = self.probes.remove(&peer) {
      let sentence = path::explain_failure(&reason, tried_relay);
      for reply in list {
        let _ = reply.send(Err(sentence.clone()));
      }
    }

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
    // A contact that keeps failing is tried less and less often (it may simply be off).
    if let Some(entry) = self.redial.get_mut(&peer) {
      entry.fails += 1;
      entry.next_at = Instant::now() + backoff::delay(entry.fails, REDIAL_BASE, REDIAL_CAP);
    }
    self.fail_pending(peer, if timed_out { NetError::TimedOut } else { NetError::Unreachable });
  }

  fn fail_pending(&mut self, peer: PeerId, error: NetError) {
    if let Some(list) = self.pending.remove(&peer) {
      for p in list {
        let _ = p.reply.send(Err(error.clone()));
      }
    }
    if let Some(list) = self.pending_mailbox.remove(&peer) {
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

  /// @brief Background reconnection of contacts, spaced by per-contact back-off.
  fn redial_due(&mut self) {
    let now = Instant::now();
    let due: Vec<PeerId> = self.redial.iter().filter(|(_, r)| r.next_at <= now).map(|(p, _)| *p).collect();
    for peer in due {
      if self.swarm.is_connected(&peer) {
        self.redial.remove(&peer);
      } else if self.has_route(&peer) && !self.dials.contains_key(&peer) {
        // Push the next try out already; a failure then lengthens it, a success removes it.
        if let Some(entry) = self.redial.get_mut(&peer) {
          entry.next_at = now + backoff::delay(entry.fails.max(1), REDIAL_BASE, REDIAL_CAP);
        }
        self.start_dial(peer, false);
      }
    }
  }

  /// @brief Makes sure every contact we are not connected to is on the redial list.
  fn maintain_connections(&mut self) {
    let list = match self.core.db.with(|c| contacts::list(c)) {
      Ok(list) => list,
      Err(err) => {
        warn!("cannot list contacts for presence: {err}");
        return;
      }
    };
    let now = Instant::now();
    for contact in list.into_iter().filter(|c| c.state != ContactState::PendingIn) {
      let Ok(peer) = contact.peer_id.parse::<PeerId>() else { continue };
      if self.swarm.is_connected(&peer) {
        self.redial.remove(&peer);
        continue;
      }
      self.remember_addrs(peer, &addr::parse_all(&contact.addrs));
      self.redial.entry(peer).or_insert(Redial { fails: 0, next_at: now });
    }
  }

  /// Retry everything that was waiting for a better moment: the network just changed.
  fn on_network_changed(&mut self) {
    info!("network changed: retrying relays and contacts");
    let now = Instant::now();
    self.relays.network_changed(now);
    for entry in self.redial.values_mut() {
      entry.fails = 0;
      entry.next_at = now;
    }
    self.drive_relays();
    self.push_addresses();
  }

  /// Tells connected contacts our current addresses (encrypted; identify no longer does it).
  fn push_addresses(&mut self) {
    let now = Instant::now();
    if self.last_addr_push.map_or(false, |at| now.duration_since(at) < ADDR_PUSH_MIN_GAP) {
      return;
    }
    self.last_addr_push = Some(now);
    tauri::async_runtime::spawn(chat::outbound::announce_addresses(self.core.clone(), self.handle.clone()));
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
        self.note_interface_change(&address);
        push_unique(&self.shared.listen, address);
      }
      SwarmEvent::ExpiredListenAddr { address, .. } => {
        self.note_interface_change(&address);
        write(&self.shared.listen).retain(|a| a != &address);
      }
      SwarmEvent::ListenerClosed { listener_id, reason, .. } => {
        let why = match reason {
          Ok(()) => "the relay closed the reservation".to_string(),
          Err(err) => err.to_string(),
        };
        if let Some(relay) = self.relays.listener_closed(listener_id, &why, Instant::now()) {
          warn!("relay reservation on {relay} ended: {why}");
          self.drive_relays();
        }
      }
      // Emitted e.g. when UPnP successfully mapped a port on the router.
      SwarmEvent::ExternalAddrConfirmed { address } => {
        info!("external address confirmed: {address}");
        push_unique(&self.shared.external, address);
      }
      SwarmEvent::ExternalAddrExpired { address } => {
        write(&self.shared.external).retain(|a| a != &address);
      }
      SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, num_established, .. } => {
        let kind = path::classify(endpoint.get_remote_address(), endpoint.is_relayed());
        self.conns.entry(peer_id).or_default().insert(connection_id, kind);
        self.on_connected(peer_id, num_established.get() == 1);
        self.publish_path(peer_id);
      }
      SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, .. } => {
        if let Some(map) = self.conns.get_mut(&peer_id) {
          map.remove(&connection_id);
          if map.is_empty() {
            self.conns.remove(&peer_id);
          }
        }
        if num_established == 0 {
          self.on_disconnected(peer_id);
        } else {
          self.publish_path(peer_id);
        }
      }
      SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), error, .. } => {
        self.on_dial_failed(peer, error.to_string());
      }
      SwarmEvent::Behaviour(event) => self.on_behaviour_event(event),
      _ => {}
    }
  }

  /// An interface address came or went (not a relay address): the network probably changed.
  fn note_interface_change(&mut self, address: &Multiaddr) {
    if !addr::is_relayed(address) {
      self.net_changed_at = Some(Instant::now() + NET_CHANGE_SETTLE);
    }
  }

  /// Publishes the best route to `peer` and tells the UI when it changed.
  fn publish_path(&mut self, peer: PeerId) {
    let best = self.conns.get(&peer).and_then(|map| map.values().min().copied());
    let before = match best {
      Some(kind) => write(&self.shared.paths).insert(peer, kind),
      None => write(&self.shared.paths).remove(&peer),
    };
    if before != best && best.is_some() && read(&self.shared.connected).contains(&peer) {
      self.core.events.emit(events::PRESENCE, PresenceEvent {
        peer_id: peer.to_string(),
        online: true,
        path: best.map(|k| k.as_str().to_string()),
      });
    }
  }

  fn on_connected(&mut self, peer: PeerId, first_connection: bool) {
    let was_online = !write(&self.shared.connected).insert(peer);
    self.dials.remove(&peer);
    self.redial.remove(&peer);
    self.offline_at.remove(&peer);

    if let Some(list) = self.probes.remove(&peer) {
      self.publish_path(peer); // so the report below sees this connection
      let report = self.probe_report(&peer);
      for reply in list {
        let _ = reply.send(Ok(report.clone()));
      }
    }

    // Flush sends that were waiting for this connection.
    if let Some(list) = self.pending.remove(&peer) {
      for p in list {
        self.dispatch(peer, p.request, p.reply);
      }
    }
    if let Some(list) = self.pending_mailbox.remove(&peer) {
      for p in list {
        let id = self.swarm.behaviour_mut().mailbox.send_request(&peer, p.request);
        self.mailbox_inflight.insert(id, p.reply);
      }
    }
    if first_connection && self.relays.is_relay(&peer) {
      self.fetch_mailboxes(); // we may have been away: see what was left for us
    }

    if first_connection {
      if !was_online {
        let kind = self.conns.get(&peer).and_then(|m| m.values().min()).map(|k| k.as_str().to_string());
        self.core.events.emit(events::PRESENCE, PresenceEvent { peer_id: peer.to_string(), online: true, path: kind });
      }
      // Retry handshakes, receipts and group updates that could not be delivered while offline.
      tauri::async_runtime::spawn(chat::sync_peer(self.core.clone(), self.handle.clone(), peer));
    }
  }

  fn on_disconnected(&mut self, peer: PeerId) {
    write(&self.shared.paths).remove(&peer);
    if self.relays.is_relay(&peer) {
      // The reservation went with the connection; the listener-closed event follows, but do
      // not depend on it arriving.
      if let Some(id) = self.relays.lose(peer, "connection to the relay closed", Instant::now()) {
        self.swarm.remove_listener(id);
      }
    }
    if self.is_contact(&peer) {
      // Circuits end on schedule and Wi-Fi blips are short: reconnect right away and only
      // announce "offline" if that does not work within the grace period.
      let now = Instant::now();
      self.offline_at.insert(peer, now + OFFLINE_GRACE);
      self.redial.insert(peer, Redial { fails: 0, next_at: now + REDIAL_AFTER_CLOSE });
    } else {
      self.announce_offline(peer);
    }
  }

  fn announce_offline(&mut self, peer: PeerId) {
    write(&self.shared.connected).remove(&peer);
    self.core.events.emit(events::PRESENCE, PresenceEvent { peer_id: peer.to_string(), online: false, path: None });
  }

  fn expire_offline(&mut self) {
    let now = Instant::now();
    let due: Vec<PeerId> = self.offline_at.iter().filter(|(_, at)| **at <= now).map(|(p, _)| *p).collect();
    for peer in due {
      self.offline_at.remove(&peer);
      if !self.swarm.is_connected(&peer) {
        self.announce_offline(peer);
      }
    }
  }

  fn set_nat(&mut self, new: NatState) {
    if self.nat == new {
      return;
    }
    info!("reachability: {} -> {}", self.nat.as_str(), new.as_str());
    self.nat = new;
    *write(&self.shared.nat) = new;
    if new == NatState::Public {
      for id in self.relays.stand_down() {
        self.swarm.remove_listener(id);
      }
    }
    self.drive_relays();
  }

  fn on_behaviour_event(&mut self, event: BehaviourEvent) {
    match event {
      BehaviourEvent::Messaging(event) => self.on_messaging_event(event),
      BehaviourEvent::Mailbox(event) => self.on_mailbox_event(event),
      BehaviourEvent::Mdns(mdns::Event::Discovered(found)) => {
        for (peer, address) in found {
          if self.is_contact(&peer) {
            self.remember_addrs(peer, &[address]);
            if !self.swarm.is_connected(&peer) {
              self.redial.insert(peer, Redial { fails: 0, next_at: Instant::now() });
            }
          }
        }
      }
      BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
        self.on_identify(peer_id, info);
      }
      BehaviourEvent::Ping(ping::Event { peer, result: Ok(rtt), .. }) => {
        write(&self.shared.rtt).insert(peer, rtt);
      }
      BehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted { relay_peer_id, renewal, .. }) => {
        if !renewal {
          info!("relay {relay_peer_id} accepted our reservation");
          self.push_addresses(); // our circuit address is new: tell the contacts
        }
        self.relays.mark_reserved(relay_peer_id);
        self.drive_relays();
        self.fetch_mailboxes();
      }
      BehaviourEvent::Dcutr(dcutr::Event { remote_peer_id, result }) => {
        let text = match result {
          Ok(_) => {
            info!("hole punching to {remote_peer_id} succeeded");
            "Hole punching worked: the connection went direct".to_string()
          }
          Err(err) => {
            info!("hole punching to {remote_peer_id} failed: {err}");
            format!("Hole punching failed, staying on the relay ({err})")
          }
        };
        write(&self.shared.punch).insert(remote_peer_id, text);
      }
      BehaviourEvent::Autonat(autonat::Event::StatusChanged { new, .. }) => match new {
        autonat::NatStatus::Public(address) => {
          self.swarm.add_external_address(address.clone());
          push_unique(&self.shared.external, address);
          self.set_nat(NatState::Public);
        }
        autonat::NatStatus::Private => self.set_nat(NatState::Private),
        autonat::NatStatus::Unknown => self.set_nat(NatState::Unknown),
      },
      _ => {}
    }
  }

  /// Notes which messaging protocol the peer speaks (to explain version mismatches).
  ///
  /// Identify no longer carries listen addresses (see `behaviour::build`), so contacts' addresses
  /// come from contact codes and from `Payload::Addrs`. Peers that still send them (older
  /// versions) are handled as before.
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

  fn on_mailbox_event(&mut self, event: request_response::Event<MailboxRequest, MailboxResponse>) {
    match event {
      request_response::Event::Message { message: request_response::Message::Response { request_id, response }, .. } => {
        if let Some(reply) = self.mailbox_inflight.remove(&request_id) {
          let _ = reply.send(Ok(response));
        }
      }
      request_response::Event::OutboundFailure { request_id, error, .. } => {
        if let Some(reply) = self.mailbox_inflight.remove(&request_id) {
          let net_error = match error {
            OutboundFailure::Timeout => NetError::TimedOut,
            OutboundFailure::DialFailure => NetError::Unreachable,
            OutboundFailure::UnsupportedProtocols => NetError::Other("this relay does not keep messages".into()),
            other => NetError::Other(other.to_string()),
          };
          let _ = reply.send(Err(net_error));
        }
      }
      _ => {}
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
