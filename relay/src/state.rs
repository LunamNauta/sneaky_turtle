//! @file state.rs
//! @brief Live status shared between the libp2p task (writer) and the dashboard (reader).
//!
//! Everything is behind one `std::sync::Mutex`. The lock is only ever held for a few
//! assignments and never across an `.await`, so it cannot stall either side.

use std::{
  collections::{ BTreeMap, HashMap, HashSet, VecDeque },
  sync::Mutex,
  time::{ Instant, SystemTime, UNIX_EPOCH },
};

use serde::Serialize;

/// How many log lines the dashboard can show.
const MAX_EVENTS: usize = 200;

/// @brief One line of the dashboard's activity log.
#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
  /// Unix time in seconds.
  pub ts: u64,
  /// Short category such as `reservation`, `circuit`, `connection`, `config`, `error`.
  pub kind: &'static str,
  pub message: String,
}

/// @brief A currently connected peer.
#[derive(Debug, Clone, Serialize)]
pub struct PeerInfo {
  pub peer_id: String,
  /// Software the peer announced via identify, empty until known.
  pub agent: String,
  /// Remote address of the connection.
  pub addr: String,
  /// Unix time the first connection was established.
  pub since: u64,
  pub has_reservation: bool,
}

/// @brief Counters since the process started.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Counters {
  pub connections: u64,
  pub reservations_accepted: u64,
  pub reservations_denied: u64,
  pub circuits_accepted: u64,
  pub circuits_denied: u64,
  /// Times the network task was rebuilt because a setting needed it.
  pub restarts: u64,
}

/// Mutable data guarded by [`Shared`].
#[derive(Default)]
pub struct Inner {
  pub peer_id: String,
  pub listen_addrs: Vec<String>,
  /// Addresses other peers report seeing us at (identify `observed_addr`), with a hit count.
  pub observed: BTreeMap<String, u32>,
  pub peers: HashMap<String, PeerInfo>,
  pub reservations: HashSet<String>,
  pub open_circuits: usize,
  pub counters: Counters,
  pub events: VecDeque<LogEvent>,
  /// Set while the swarm could not be started (e.g. port in use); cleared on success.
  pub last_error: Option<String>,
  /// What waits in the mailbox right now (refreshed every 30 s).
  pub mailbox: crate::mailbox::Stats,
}

/// @brief Thread-safe handle to the relay's live status.
pub struct Shared {
  pub started: Instant,
  inner: Mutex<Inner>,
}

impl Shared {
  pub fn new(peer_id: String) -> Self {
    Self { started: Instant::now(), inner: Mutex::new(Inner { peer_id, ..Default::default() }) }
  }

  /// Runs `f` with the lock held. A poisoned lock is recovered: status data is
  /// informational, so a panic elsewhere must not take the dashboard down with it.
  pub fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut guard)
  }

  /// @brief Appends a line to the activity log (oldest lines are dropped).
  pub fn log(&self, kind: &'static str, message: impl Into<String>) {
    let message = message.into();
    log::info!("[{kind}] {message}");
    self.with(|s| {
      if s.events.len() >= MAX_EVENTS {
        s.events.pop_front();
      }
      s.events.push_back(LogEvent { ts: now_secs(), kind, message });
    });
  }

  /// @brief Forget everything tied to the previous swarm (called when it is rebuilt).
  pub fn reset_network_state(&self) {
    self.with(|s| {
      s.listen_addrs.clear();
      s.peers.clear();
      s.reservations.clear();
      s.open_circuits = 0;
    });
  }
}

/// @brief Current Unix time in whole seconds.
pub fn now_secs() -> u64 {
  SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
