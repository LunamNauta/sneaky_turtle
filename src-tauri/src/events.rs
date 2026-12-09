//! @file events.rs
//! @brief Backend -> frontend notifications.
//!
//! The network task runs independently of the UI, so it pushes changes through
//! Tauri events. The matching names are mirrored in `src/api/events.ts`.

use serde::Serialize;

use crate::storage::messages::DeliveryCounts;
use tauri::{ AppHandle, Emitter };

/// A message entered history (payload: `MessageDto`).
pub const MESSAGE_NEW: &str = "message:new";
/// A message changed delivery status (payload: `StatusEvent`).
pub const MESSAGE_STATUS: &str = "message:status";
/// A contact went online/offline (payload: `PresenceEvent`).
pub const PRESENCE: &str = "presence";
/// Contact list or contact requests changed (no payload).
pub const CONTACTS_CHANGED: &str = "contacts:changed";
/// Groups or group membership changed (no payload).
pub const GROUPS_CHANGED: &str = "groups:changed";

/// @brief Payload of `MESSAGE_STATUS`.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusEvent {
  pub id: String,
  pub conversation: String,
  pub status: String,
  /// Human readable reason when `status == "failed"`.
  pub error: Option<String>,
  /// Per-member progress of a group message (None for 1-1 messages).
  pub delivery: Option<DeliveryCounts>,
}

/// @brief Payload of `PRESENCE`.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresenceEvent {
  pub peer_id: String,
  pub online: bool,
  /// How we reach the contact right now: `lan` | `direct` | `relay`; `None` when offline.
  pub path: Option<String>,
}

/// @brief Thin wrapper around the Tauri `AppHandle` used to emit events.
#[derive(Clone)]
pub struct Events {
  /// `None` only in unit tests, where there is no running Tauri app.
  app: Option<AppHandle>,
}

impl Events {
  pub fn new(app: AppHandle) -> Self {
    Self { app: Some(app) }
  }

  /// @brief An event sink that drops everything (unit tests).
  #[cfg(test)]
  pub fn disabled() -> Self {
    Self { app: None }
  }

  /// @brief Emits an event; failures are only logged because the UI may be closed.
  pub fn emit<S: Serialize + Clone>(&self, event: &str, payload: S) {
    let Some(app) = &self.app else { return };
    if let Err(err) = app.emit(event, payload) {
      log::warn!("could not emit '{event}': {err}");
    }
  }

  /// @brief Emits an event that carries no data.
  pub fn signal(&self, event: &str) {
    self.emit(event, ());
  }
}
