//! @file dashboard.rs
//! @brief HTTP dashboard: a static page plus a small token-protected JSON API.
//!
//! | route              | auth | purpose                                         |
//! |--------------------|------|-------------------------------------------------|
//! | `GET /`            | no   | the single-page UI (it asks for the token)       |
//! | `GET /api/status`  | yes  | live status, addresses and activity log          |
//! | `GET /api/config`  | yes  | current settings                                 |
//! | `PUT /api/config`  | yes  | validate, persist and apply new settings         |
//!
//! ### Security model
//! The token travels in an `Authorization: Bearer` header, never in a cookie, so a malicious
//! web page cannot make the browser send authenticated requests (no CSRF). The server speaks
//! plain HTTP; bind it to localhost and use an SSH tunnel, or put a TLS reverse proxy in front.

use std::{ sync::Arc, time::Duration };

use axum::{
  extract::State,
  http::{ header, HeaderMap, HeaderValue, StatusCode },
  response::{ Html, IntoResponse, Response },
  routing::get,
  Json, Router,
};
use serde::Serialize;
use tokio::sync::watch;

use crate::{
  config::{ ConfigStore, RelayConfig },
  node::{ detected_hosts, restart_needed, shareable_addrs },
  state::{ Counters, LogEvent, PeerInfo, Shared },
};

/// The page is compiled into the binary so the relay is a single file to deploy.
const INDEX_HTML: &str = include_str!("../dashboard/index.html");

/// Scripts and styles are inline in that one file, so the policy allows them but nothing external.
const CONTENT_SECURITY_POLICY: &str =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Delay added to every rejected request, which makes guessing the token impractical.
const AUTH_FAILURE_DELAY: Duration = Duration::from_millis(500);

/// @brief Everything the handlers need. Cloned per request (all fields are cheap handles).
#[derive(Clone)]
pub struct AppState {
  pub shared: Arc<Shared>,
  pub store: Arc<ConfigStore>,
  /// Sending here applies the settings: the node task listens on the receiving end.
  pub cfg_tx: Arc<watch::Sender<RelayConfig>>,
  pub token: Arc<String>,
}

/// @brief Builds the router. Kept separate from `serve` so it can be unit-tested.
pub fn router(state: AppState) -> Router {
  Router::new()
    .route("/", get(index))
    .route("/api/status", get(status))
    .route("/api/config", get(get_config).put(put_config))
    .with_state(state)
}

/// @brief Serves the dashboard until the process exits.
pub async fn serve(bind: std::net::SocketAddr, state: AppState) -> std::io::Result<()> {
  let listener = tokio::net::TcpListener::bind(bind).await?;
  log::info!("dashboard listening on http://{bind}");
  axum::serve(listener, router(state)).await
}

// ---------------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------------

/// Compares two strings without returning early at the first difference, so response timing
/// does not reveal how many leading characters of a guess were right.
fn constant_time_eq(a: &str, b: &str) -> bool {
  let (a, b) = (a.as_bytes(), b.as_bytes());
  if a.len() != b.len() {
    return false;
  }
  a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// @brief Accepts the request only if it carries `Authorization: Bearer <token>`.
async fn authorise(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
  let given = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "))
    .unwrap_or("");
  if constant_time_eq(given, &state.token) {
    Ok(())
  } else {
    tokio::time::sleep(AUTH_FAILURE_DELAY).await;
    Err(ApiError::new(StatusCode::UNAUTHORIZED, "missing or wrong token"))
  }
}

/// @brief Error type for handlers: a status code plus `{ "error": "..." }`.
pub struct ApiError {
  status: StatusCode,
  message: String,
}

impl ApiError {
  fn new(status: StatusCode, message: impl Into<String>) -> Self {
    Self { status, message: message.into() }
  }
}

impl IntoResponse for ApiError {
  fn into_response(self) -> Response {
    (self.status, Json(serde_json::json!({ "error": self.message }))).into_response()
  }
}

// ---------------------------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------------------------

async fn index() -> Response {
  let mut response = Html(INDEX_HTML).into_response();
  let h = response.headers_mut();
  h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CONTENT_SECURITY_POLICY));
  h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
  h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
  h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
  response
}

/// JSON returned by `GET /api/status`.
#[derive(Serialize)]
struct StatusBody {
  peer_id: String,
  uptime_secs: u64,
  version: &'static str,
  /// Set when the swarm could not start (port in use, ...). Everything else is stale then.
  error: Option<String>,
  listen_addrs: Vec<String>,
  /// Ready-to-paste values for the app's Settings -> Relay nodes.
  shareable: Vec<String>,
  /// Public IPs that clients report seeing us at, offered as one-click suggestions.
  detected_hosts: Vec<String>,
  connected: usize,
  reservations: usize,
  open_circuits: usize,
  counters: Counters,
  peers: Vec<PeerInfo>,
  /// Newest first.
  events: Vec<LogEvent>,
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
  authorise(&headers, &state).await?;
  let cfg = state.cfg_tx.borrow().clone();

  let body = state.shared.with(|s| {
    let mut peers: Vec<PeerInfo> = s.peers.values().cloned().collect();
    peers.sort_by(|a, b| a.since.cmp(&b.since).then(a.peer_id.cmp(&b.peer_id)));
    let shareable = cfg.public_hosts
      .iter()
      .flat_map(|host| shareable_addrs(host, cfg.listen_port, &s.peer_id))
      .collect();
    StatusBody {
      peer_id: s.peer_id.clone(),
      uptime_secs: state.shared.started.elapsed().as_secs(),
      version: env!("CARGO_PKG_VERSION"),
      error: s.last_error.clone(),
      listen_addrs: s.listen_addrs.clone(),
      shareable,
      detected_hosts: detected_hosts(&s.observed),
      connected: s.peers.len(),
      reservations: s.reservations.len(),
      open_circuits: s.open_circuits,
      counters: s.counters.clone(),
      peers,
      events: s.events.iter().rev().cloned().collect(),
    }
  });
  Ok(Json(body).into_response())
}

async fn get_config(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<RelayConfig>, ApiError> {
  authorise(&headers, &state).await?;
  let cfg = state.cfg_tx.borrow().clone();
  Ok(Json(cfg))
}

/// JSON returned by `PUT /api/config`.
#[derive(Serialize)]
struct SaveBody {
  config: RelayConfig,
  /// True if applying the change reconnects clients briefly.
  restarted: bool,
}

async fn put_config(
  State(state): State<AppState>,
  headers: HeaderMap,
  Json(mut new): Json<RelayConfig>
) -> Result<Json<SaveBody>, ApiError> {
  authorise(&headers, &state).await?;
  new.validate().map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;

  let old = state.cfg_tx.borrow().clone();
  if new == old {
    return Ok(Json(SaveBody { config: new, restarted: false }));
  }
  // Persist first: if the disk write fails nothing changes, so file and running state never diverge.
  state.store
    .save(&new)
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e))?;

  let restarted = restart_needed(&old, &new);
  state.shared.log("config", "settings saved from the dashboard");
  state.cfg_tx.send_replace(new.clone());
  Ok(Json(SaveBody { config: new, restarted }))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn token_comparison() {
    assert!(constant_time_eq("abc", "abc"));
    assert!(!constant_time_eq("abc", "abd"));
    assert!(!constant_time_eq("abc", "abcd"));
    assert!(!constant_time_eq("", "x"));
  }
}
