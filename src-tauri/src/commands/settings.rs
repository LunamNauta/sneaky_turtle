//! @file settings.rs
//! @brief Network settings, relays, status and the connection test.

use std::collections::HashSet;

use libp2p::{ multiaddr::Protocol, Multiaddr, PeerId };
use tauri::State;

use crate::{
  dto::{ ConnectionTestDto, NetworkStatusDto, SuggestedRelayDto },
  error::{ AppError, AppResult },
  network::{
    addr, path,
    relay_invite,
    relays::{ relay_from_circuit, relay_peer },
  },
  state::AppState,
  storage::{ contacts::{ self, ContactState }, settings::{ self as store, AppSettings } },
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
    lan_discovery: settings.lan_discovery,
    use_mailbox: settings.use_mailbox,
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

/// @brief Adds a relay from an invite (`STR1:...`) or a plain address. No restart needed.
#[tauri::command]
pub async fn add_relay(state: State<'_, AppState>, invite: String) -> AppResult<AppSettings> {
  let session = state.session().await?;
  let fresh = relay_invite::parse(&invite)?;

  let mut settings = state.db.with(|c| store::load(c))?;
  settings.relay_nodes = merge_relays(&settings.relay_nodes, &fresh);
  state.db.with(|c| store::save(c, &settings))?;
  session.node().set_relays(addr::parse_all(&settings.relay_nodes));
  Ok(settings)
}

/// @brief Stops using a relay (all of its addresses).
#[tauri::command]
pub async fn remove_relay(state: State<'_, AppState>, peer_id: String) -> AppResult<AppSettings> {
  let session = state.session().await?;
  let target: PeerId = peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;

  let mut settings = state.db.with(|c| store::load(c))?;
  settings.relay_nodes.retain(|text| text.parse::<Multiaddr>().ok().and_then(|a| relay_peer(&a)) != Some(target));
  state.db.with(|c| store::save(c, &settings))?;
  session.node().set_relays(addr::parse_all(&settings.relay_nodes));
  Ok(settings)
}

/// Existing relay lines plus the new ones, without duplicates.
fn merge_relays(existing: &[String], fresh: &[Multiaddr]) -> Vec<String> {
  let mut out: Vec<String> = existing.to_vec();
  for address in fresh {
    let text = address.to_string();
    if !out.contains(&text) {
      out.push(text);
    }
  }
  out
}

/// Relays that contacts use (visible in their contact codes as circuit addresses) and that we
/// do not use yet.
fn suggest_relays(contact_addrs: &[(String, Vec<String>)], configured: &[String]) -> Vec<SuggestedRelayDto> {
  let known: HashSet<PeerId> = configured.iter().filter_map(|t| t.parse::<Multiaddr>().ok()).filter_map(|a| relay_peer(&a)).collect();
  let mut seen = known;
  let mut out = Vec::new();
  for (name, addrs) in contact_addrs {
    for text in addrs {
      let Some(relay) = text.parse::<Multiaddr>().ok().and_then(|a| relay_from_circuit(&a)) else { continue };
      let Some(peer) = relay_peer(&relay) else { continue };
      if !seen.insert(peer) {
        continue;
      }
      if let Some(invite) = relay_invite::encode(&[relay.to_string()]) {
        out.push(SuggestedRelayDto { from: name.clone(), invite });
      }
    }
  }
  out
}

#[tauri::command]
pub async fn network_status(state: State<'_, AppState>) -> AppResult<NetworkStatusDto> {
  let session = state.session().await?;
  let node = session.node();
  let settings = state.db.with(|c| store::load(c))?;
  let contact_addrs: Vec<(String, Vec<String>)> = session
    .core
    .db
    .with(|c| contacts::list(c))?
    .into_iter()
    .filter(|c| c.state != ContactState::PendingIn)
    .map(|c| (c.display_name, c.addrs))
    .collect();
  Ok(NetworkStatusDto {
    peer_id: session.core.peer_id.to_string(),
    listen_addrs: node.listen_addrs(),
    external_addrs: node.external_addrs(),
    advertised_addrs: node.advertised_addrs(),
    connected_peers: node.connected_count(),
    reachability: node.nat_state().as_str().to_string(),
    relays: node.relay_infos(),
    suggested_relays: suggest_relays(&contact_addrs, &settings.relay_nodes),
  })
}

/// @brief "Test connection": connects to a contact once and says how, or why not.
#[tauri::command]
pub async fn test_connection(state: State<'_, AppState>, peer_id: String) -> AppResult<ConnectionTestDto> {
  let session = state.session().await?;
  let peer: PeerId = peer_id.parse().map_err(|_| AppError::Invalid("Invalid peer id".into()))?;
  let contact = session
    .core
    .db
    .with(|c| contacts::get(c, &peer_id))?
    .ok_or_else(|| AppError::NotFound("Contact".into()))?;

  Ok(match session.node().probe(peer, addr::parse_all(&contact.addrs)).await {
    Ok(report) => ConnectionTestDto {
      ok: true,
      path: Some(report.path.as_str().to_string()),
      rtt_ms: report.rtt_ms,
      message: success_message(report.path, report.hole_punch.as_deref()),
    },
    Err(reason) => ConnectionTestDto { ok: false, path: None, rtt_ms: None, message: reason },
  })
}

fn success_message(kind: path::PathKind, hole_punch: Option<&str>) -> String {
  match kind {
    path::PathKind::Lan => "Connected on the same network.".into(),
    path::PathKind::Direct => "Connected directly over the internet.".into(),
    path::PathKind::Relayed => match hole_punch {
      Some(note) => format!("Connected through a relay. {note}."),
      None => "Connected through a relay. A direct connection is still being tried.".into(),
    },
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  const R1: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
  const R2: &str = "12D3KooWRBhwfeP2Y4TCx1SM6s9rUoHhR5STiGwxBhgFRcw3UERE";

  fn circuit(relay: &str, ip: &str) -> String {
    format!("/ip4/{ip}/tcp/41337/p2p/{relay}/p2p-circuit")
  }

  #[test]
  fn contacts_relays_are_suggested_once_and_only_when_new() {
    let contacts = vec![
      ("Alice".to_string(), vec![circuit(R1, "203.0.113.7"), "/ip4/192.168.1.5/tcp/41337".into()]),
      ("Bob".to_string(), vec![circuit(R1, "203.0.113.7"), circuit(R2, "203.0.113.9")]),
    ];
    let suggested = suggest_relays(&contacts, &[]);
    assert_eq!(suggested.len(), 2, "R1 is shared by both contacts but suggested once");
    assert_eq!(suggested[0].from, "Alice");
    assert_eq!(suggested[1].from, "Bob");

    let using_r1 = vec![format!("/ip4/203.0.113.7/tcp/41337/p2p/{R1}")];
    let suggested = suggest_relays(&contacts, &using_r1);
    assert_eq!(suggested.len(), 1);
    assert_eq!(suggested[0].from, "Bob");
  }

  #[test]
  fn a_suggestion_is_a_valid_invite() {
    let contacts = vec![("Alice".to_string(), vec![circuit(R1, "203.0.113.7")])];
    let invite = &suggest_relays(&contacts, &[])[0].invite;
    let parsed = relay_invite::parse(invite).unwrap();
    assert_eq!(relay_peer(&parsed[0]).unwrap().to_string(), R1);
  }

  #[test]
  fn adding_a_relay_twice_changes_nothing() {
    let a: Multiaddr = format!("/ip4/203.0.113.7/tcp/41337/p2p/{R1}").parse().unwrap();
    let once = merge_relays(&[], &[a.clone()]);
    assert_eq!(merge_relays(&once, &[a]), once);
  }

  #[test]
  fn success_messages_explain_the_route() {
    assert!(success_message(path::PathKind::Lan, None).contains("same network"));
    assert!(success_message(path::PathKind::Relayed, Some("Hole punching failed")).contains("Hole punching failed"));
    assert!(success_message(path::PathKind::Relayed, None).contains("still being tried"));
  }
}
