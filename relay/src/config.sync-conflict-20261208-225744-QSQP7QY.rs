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
}
