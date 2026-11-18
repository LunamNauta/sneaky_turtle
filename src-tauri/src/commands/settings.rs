//! @file settings.rs
//! @brief Network settings and status.

use libp2p::{ multiaddr::Protocol, Multiaddr };
use tauri::State;

use crate::{
  dto::NetworkStatusDto,
  error::{ AppError, AppResult },
  state::AppState,
  storage::settings::{ self as store, AppSettings },
};

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> AppResult<AppSettings> {
  state.db.with(|c| store::load(c))
}

/// @brief Validates and saves the settings, then restarts the network node so they take effect.
#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> AppResult<AppSettings> {
  let session = state.session().await?;

  let clean = |list: &[String]| -> Vec<String> {
    list.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
  };
  let cleaned = AppSettings {
    listen_port: settings.listen_port,
    external_addrs: clean(&settings.external_addrs),
    relay_nodes: clean(&settings.relay_nodes),
    act_as_relay: settings.act_as_relay,
  };

  for text in cleaned.external_addrs.iter().chain(cleaned.relay_nodes.iter()) {
    text.parse::<Multiaddr>().map_err(|_| AppError::Invalid(format!("Not a valid address: {text}")))?;
  }
  for text in &cleaned.relay_nodes {
    let has_peer_id = text.parse::<Multiaddr>().map_or(false, |a| a.iter().any(|p| matches!(p, Protocol::P2p(_))));
    if !has_peer_id {
      return Err(AppError::Invalid(format!("A relay address must end with /p2p/<peer id>: {text}")));
    }
  }

  state.db.with(|c| store::save(c, &cleaned))?;
  session.restart_node(&cleaned).await?;
  Ok(cleaned)
}

#[tauri::command]
pub async fn network_status(state: State<'_, AppState>) -> AppResult<NetworkStatusDto> {
  let session = state.session().await?;
  let node = session.node();
  Ok(NetworkStatusDto {
    peer_id: session.core.peer_id.to_string(),
    listen_addrs: node.listen_addrs(),
    external_addrs: node.external_addrs(),
    advertised_addrs: node.advertised_addrs(),
    connected_peers: node.connected_count(),
  })
}
