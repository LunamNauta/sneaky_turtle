//! @file config.rs
//! @brief Relay settings: the data model, validation and on-disk persistence.
//!
//! The settings live in `<data-dir>/config.json` and are edited through the dashboard.
//! Everything in [`RelayConfig`] is safe to expose over the API. Secrets (the dashboard token
//! and the identity key) are deliberately kept in separate files and never serialised here.

use std::{
  fs,
  io::Write,
  path::{ Path, PathBuf },
};

use libp2p::PeerId;
use serde::{ Deserialize, Serialize };

/// @brief Settings the operator can change from the dashboard.
///
/// `#[serde(default)]` lets older config files keep working when new fields are added later.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
  /// Port used for both TCP and QUIC (UDP). Open it in the firewall for both protocols.
  pub listen_port: u16,
  /// Public IPs or DNS names clients reach this server at. Only used to build the
  /// shareable addresses shown in the dashboard; the relay itself listens on all interfaces.
  pub public_hosts: Vec<String>,

  /// Total number of clients that may hold a reservation at the same time.
  pub max_reservations: usize,
  /// Reservations a single peer may hold.
  pub max_reservations_per_peer: usize,
  /// How long a reservation lasts before the client has to renew it.
  pub reservation_duration_secs: u64,

  /// Number of relayed connections that may be open at the same time.
  pub max_circuits: usize,
  /// Relayed connections a single peer may have open.
  pub max_circuits_per_peer: usize,
  /// A relayed connection is closed after this long (clients then reconnect or hole-punch).
  pub max_circuit_duration_secs: u64,
  /// A relayed connection is closed after carrying this many bytes. 0 means unlimited.
  pub max_circuit_bytes: u64,

  /// Hard cap on simultaneous TCP/QUIC connections of any kind.
  pub max_connections: u32,

  /// When enabled, only the peer IDs in `allowlist` may connect at all.
  pub allowlist_enabled: bool,
  /// Peer IDs (the `12D3KooW...` strings shown in the SneakyTurtle app) that may use this relay.
  pub allowlist: Vec<String>,

  /// Show full peer IDs and addresses of clients in the dashboard and the log.
  ///
  /// Off by default: a relay has to know who connects to forward traffic, but it does not
  /// have to write down who talks to whom. With this off the dashboard shows only counts and
  /// short ids, and the activity log says "a client" instead of naming peers.
  pub log_peers: bool,

  /// Keep encrypted messages for contacts who are offline (store-and-forward).
  pub mailbox_enabled: bool,
  /// How long a waiting message is kept before it is deleted.
  pub mailbox_ttl_hours: u64,
  /// Most messages waiting for one person.
  pub mailbox_max_items: usize,
  /// Most bytes waiting for one person.
  pub mailbox_max_bytes: u64,
  /// Most bytes waiting on this relay for everybody together.
  pub mailbox_total_bytes: u64,
}

impl Default for RelayConfig {
  fn default() -> Self {
    Self {
      listen_port: 41337,
      public_hosts: vec![],
      max_reservations: 128,
      max_reservations_per_peer: 4,
      reservation_duration_secs: 60 * 60,
      max_circuits: 64,
      max_circuits_per_peer: 8,
      // libp2p's own defaults (2 min / 128 KiB) are meant for hole-punch coordination only.
      // A chat that stays on the relay for longer needs more room.
      max_circuit_duration_secs: 30 * 60,
      max_circuit_bytes: 8 * 1024 * 1024,
      max_connections: 1024,
      allowlist_enabled: false,
      allowlist: vec![],
      log_peers: false,
      mailbox_enabled: true,
      mailbox_ttl_hours: 7 * 24,
      mailbox_max_items: 500,
      mailbox_max_bytes: 16 * 1024 * 1024,
      mailbox_total_bytes: 512 * 1024 * 1024,
    }
  }
}

impl RelayConfig {
  /// @brief Checks every field and normalises the lists (trim, drop blanks, de-duplicate).
  /// @return `Err` with a message meant to be shown to the operator, so it names the field.
  pub fn validate(&mut self) -> Result<(), String> {
    if self.listen_port == 0 {
      return Err("listen_port must be between 1 and 65535".into());
    }
    check_range("max_reservations", self.max_reservations as u64, 1, 100_000)?;
    check_range("max_reservations_per_peer", self.max_reservations_per_peer as u64, 1, 1_000)?;
    check_range("reservation_duration_secs", self.reservation_duration_secs, 30, 7 * 24 * 3600)?;
    check_range("max_circuits", self.max_circuits as u64, 1, 100_000)?;
    check_range("max_circuits_per_peer", self.max_circuits_per_peer as u64, 1, 1_000)?;
    check_range("max_circuit_duration_secs", self.max_circuit_duration_secs, 10, 24 * 3600)?;
    check_range("max_connections", self.max_connections as u64, 1, 1_000_000)?;

    check_range("mailbox_ttl_hours", self.mailbox_ttl_hours, 1, 90 * 24)?;
    check_range("mailbox_max_items", self.mailbox_max_items as u64, 1, 100_000)?;
    check_range("mailbox_max_bytes", self.mailbox_max_bytes, 64 * 1024, 4 * 1024 * 1024 * 1024)?;
    check_range("mailbox_total_bytes", self.mailbox_total_bytes, 1024 * 1024, 1024 * 1024 * 1024 * 1024)?;
    if self.mailbox_max_bytes > self.mailbox_total_bytes {
      return Err("mailbox_max_bytes cannot be larger than mailbox_total_bytes".into());
    }

    self.public_hosts = normalise(&self.public_hosts);
    for host in &self.public_hosts {
      // Anything that is not a plain IP or host name would produce a broken multiaddr.
      let ok = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
      if !ok || host.len() > 253 {
        return Err(format!("public_hosts: \"{host}\" is not a valid IP address or host name"));
      }
    }

    self.allowlist = normalise(&self.allowlist);
    for id in &self.allowlist {
      if id.parse::<PeerId>().is_err() {
        return Err(format!("allowlist: \"{id}\" is not a valid peer ID"));
      }
    }
    if self.allowlist_enabled && self.allowlist.is_empty() {
      return Err("allowlist is enabled but empty; nobody could connect. Add a peer ID first".into());
    }
    Ok(())
  }

  /// @brief The mailbox limits in the form the store uses.
  pub fn mailbox_limits(&self) -> crate::mailbox::Limits {
    crate::mailbox::Limits {
      ttl_ms: self.mailbox_ttl_hours * 3_600_000,
      max_items: self.mailbox_max_items,
      max_bytes: self.mailbox_max_bytes,
      total_bytes: self.mailbox_total_bytes,
    }
  }

  /// @brief The allowlist as parsed peer IDs. Call after [`validate`](Self::validate).
  pub fn allowed_peers(&self) -> Vec<PeerId> {
    self.allowlist.iter().filter_map(|s| s.parse().ok()).collect()
  }
}

fn check_range(name: &str, value: u64, min: u64, max: u64) -> Result<(), String> {
  if value < min || value > max {
    return Err(format!("{name} must be between {min} and {max}"));
  }
  Ok(())
}

/// Trims entries, removes blanks and duplicates while keeping the original order.
fn normalise(items: &[String]) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  for item in items {
    let item = item.trim().to_string();
    if !item.is_empty() && !out.contains(&item) {
      out.push(item);
    }
  }
  out
}

/// @brief Loads and saves the config file. Cheap to clone the path, not meant to be shared mutably.
pub struct ConfigStore {
  path: PathBuf,
}

impl ConfigStore {
  pub fn new(data_dir: &Path) -> Self {
    Self { path: data_dir.join("config.json") }
  }

  /// @brief Reads the config, or creates a file with defaults on first start.
  pub fn load_or_create(&self) -> Result<RelayConfig, String> {
    match fs::read_to_string(&self.path) {
      Ok(text) => {
        let mut cfg: RelayConfig = serde_json
          ::from_str(&text)
          .map_err(|e| format!("{} is not valid JSON: {e}", self.path.display()))?;
        cfg.validate().map_err(|e| format!("{}: {e}", self.path.display()))?;
        Ok(cfg)
      }
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        let cfg = RelayConfig::default();
        self.save(&cfg)?;
        Ok(cfg)
      }
      Err(e) => Err(format!("cannot read {}: {e}", self.path.display())),
    }
  }

  /// @brief Writes the config atomically (temp file + rename) so a crash can't leave half a file.
  pub fn save(&self, cfg: &RelayConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_private(&self.path, json.as_bytes())
  }
}

/// @brief Writes `bytes` to `path` atomically; on Unix the file is readable by the owner only.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
  let tmp = path.with_extension("tmp");
  let result = (|| -> std::io::Result<()> {
    let mut file = fs::File::create(&tmp)?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
  })();
  result.map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn defaults_are_valid() {
    assert!(RelayConfig::default().validate().is_ok());
  }

  #[test]
  fn rejects_bad_peer_id_and_empty_allowlist() {
    let mut cfg = RelayConfig { allowlist: vec!["not-a-peer".into()], ..Default::default() };
    assert!(cfg.validate().is_err());
    let mut cfg = RelayConfig { allowlist_enabled: true, ..Default::default() };
    assert!(cfg.validate().is_err());
  }

  #[test]
  fn normalises_hosts() {
    let mut cfg = RelayConfig {
      public_hosts: vec![" relay.example.org ".into(), "".into(), "relay.example.org".into()],
      ..Default::default()
    };
    cfg.validate().unwrap();
    assert_eq!(cfg.public_hosts, vec!["relay.example.org".to_string()]);
    let mut bad = RelayConfig { public_hosts: vec!["a/b".into()], ..Default::default() };
    assert!(bad.validate().is_err());
  }

  #[test]
  fn old_files_missing_fields_still_load() {
    let cfg: RelayConfig = serde_json::from_str(r#"{"listen_port": 5000}"#).unwrap();
    assert_eq!(cfg.listen_port, 5000);
    assert_eq!(cfg.max_circuits, RelayConfig::default().max_circuits);
  }

  fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relay-cfg-{:016x}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    dir
  }

  #[test]
  fn first_start_creates_the_file_and_later_starts_read_it() {
    let dir = scratch_dir();
    let store = ConfigStore::new(&dir);
    assert!(!dir.join("config.json").exists());
    assert_eq!(store.load_or_create().unwrap(), RelayConfig::default());
    assert!(dir.join("config.json").exists());

    let mut changed = RelayConfig { listen_port: 5555, max_circuits: 9, ..Default::default() };
    changed.validate().unwrap();
    store.save(&changed).unwrap();
    assert_eq!(ConfigStore::new(&dir).load_or_create().unwrap(), changed, "survives a restart");
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn a_corrupt_or_invalid_file_is_reported_not_overwritten() {
    let dir = scratch_dir();
    let store = ConfigStore::new(&dir);
    fs::write(dir.join("config.json"), "{ nope").unwrap();
    let err = store.load_or_create().unwrap_err();
    assert!(err.contains("config.json"), "{err}");
    assert_eq!(fs::read_to_string(dir.join("config.json")).unwrap(), "{ nope", "operator's file must not be replaced");

    fs::write(dir.join("config.json"), r#"{"listen_port":0}"#).unwrap();
    assert!(store.load_or_create().is_err(), "an invalid value is refused at start-up too");
    let _ = fs::remove_dir_all(&dir);
  }

  #[cfg(unix)]
  #[test]
  fn secrets_are_written_for_the_owner_only_and_atomically() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir();
    let path = dir.join("identity.key");
    write_private(&path, b"secret").unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!path.with_extension("tmp").exists(), "no temp file left behind");
    write_private(&path, b"newer").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"newer");
    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn mailbox_settings_are_checked() {
    let mut cfg = RelayConfig::default();
    assert!(cfg.mailbox_enabled, "on by default, with small limits");
    assert!(cfg.validate().is_ok());
    for (what, change) in [
      ("ttl", (|c: &mut RelayConfig| c.mailbox_ttl_hours = 0) as fn(&mut RelayConfig)),
      ("items", |c| c.mailbox_max_items = 0),
      ("bytes", |c| c.mailbox_max_bytes = 10),
      ("total", |c| c.mailbox_total_bytes = 10),
      ("per-box above total", |c| { c.mailbox_max_bytes = 600 * 1024 * 1024; }),
    ] {
      let mut cfg = RelayConfig::default();
      change(&mut cfg);
      assert!(cfg.validate().is_err(), "{what} should be refused");
    }
  }

  #[test]
  fn limits_are_checked_at_both_edges() {
    let ok = |f: fn(&mut RelayConfig)| {
      let mut c = RelayConfig::default();
      f(&mut c);
      c.validate()
    };
    assert!(ok(|c| c.listen_port = 65535).is_ok());
    assert!(ok(|c| c.max_circuits = 100_000).is_ok());
    assert!(ok(|c| c.max_circuits = 100_001).is_err());
    assert!(ok(|c| c.reservation_duration_secs = 29).is_err());
    assert!(ok(|c| c.reservation_duration_secs = 30).is_ok());
    assert!(ok(|c| c.max_circuit_bytes = 0).is_ok(), "0 means unlimited");
  }

  #[test]
  fn allowlist_entries_are_normalised_and_parsed() {
    let id = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvWJC4Fuvh1QvUiKbjEXMNsK";
    let mut cfg = RelayConfig {
      allowlist_enabled: true,
      allowlist: vec![format!("  {id}  "), id.to_string(), "".into()],
      ..Default::default()
    };
    cfg.validate().unwrap();
    assert_eq!(cfg.allowlist, vec![id.to_string()]);
    assert_eq!(cfg.allowed_peers().len(), 1);
  }
}
