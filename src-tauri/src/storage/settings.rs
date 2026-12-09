//! @file settings.rs
//! @brief User-configurable network settings, stored as one JSON document.

use rusqlite::{ params, Connection, OptionalExtension };
use serde::{ Deserialize, Serialize };

use crate::error::{ AppError, AppResult };

const KEY: &str = "app_settings";

/// @brief Network preferences. Changing them restarts the network node.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
  /// TCP and UDP(QUIC) port to listen on. A fixed port makes router port-forwarding
  /// possible; 0 picks a random free port.
  pub listen_port: u16,
  /// Addresses others can reach us on, e.g. `/ip4/203.0.113.7/tcp/41337` or
  /// `/dns4/home.example.org/tcp/41337`. Added to contact codes.
  pub external_addrs: Vec<String>,
  /// Relay peers of the form `/ip4/.../tcp/.../p2p/<relay-peer-id>`. Lets contacts
  /// behind NAT reach us (and hole-punch via DCUtR). Any SneakyTurtle user with a
  /// public address can act as one - no central server involved.
  pub relay_nodes: Vec<String>,
  /// Offer this device as a relay for other people.
  pub act_as_relay: bool,
  /// Announce ourselves on the local network (mDNS) so contacts on the same Wi-Fi are found
  /// without any server. The announcement is visible to everybody on that network, so people
  /// on shared or public Wi-Fi may prefer to switch it off.
  pub lan_discovery: bool,
  /// Leave messages for offline contacts in a relay's mailbox, and collect ours there.
  /// Messages stay end-to-end encrypted; the relay learns only that *someone* left something
  /// for *you* (see `chat::mailbox`).
  pub use_mailbox: bool,
}

impl Default for AppSettings {
  fn default() -> Self {
    Self { listen_port: 41337, external_addrs: vec![], relay_nodes: vec![], act_as_relay: false, lan_discovery: true, use_mailbox: true }
  }
}

pub fn load(conn: &Connection) -> AppResult<AppSettings> {
  let json: Option<String> = conn
    .query_row("SELECT value FROM settings WHERE key = ?1", [KEY], |r| r.get(0))
    .optional()?;
  Ok(json.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default())
}

pub fn save(conn: &Connection, settings: &AppSettings) -> AppResult<()> {
  let json = serde_json::to_string(settings).map_err(|e| AppError::Internal(e.to_string()))?;
  conn.execute(
    "INSERT INTO settings (key, value) VALUES (?1, ?2)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    params![KEY, json],
  )?;
  Ok(())
}
