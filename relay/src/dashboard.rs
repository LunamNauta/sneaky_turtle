//! @file dashboard.rs
//! @brief HTTP dashboard: a static page plus a small token-protected JSON API.
//!
//! | route              | auth | purpose                                         |
//! |--------------------|------|-------------------------------------------------|
//! | `GET /`            | no   | the single-page UI (it asks for the token)       |
//! | `GET /api/status`  | yes  | live status, addresses and activity log          |
//! | `GET /api/invite.svg` | yes | QR code of the invite (needs a public host)   |
//! | `GET /api/config`  | yes  | current settings                                 |
//! | `PUT /api/config`  | yes  | validate, persist and apply new settings. Send a JSON object; settings left out keep their current value |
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
  invite,
  node::{ detected_hosts, restart_needed, shareable_addrs },
  state::{ Counters, LogEvent, PeerInfo, Shared },
};

/// The page is compiled into the binary so the relay is a single file to deploy.
const INDEX_HTML: &str = include_str!("../dashboard/index.html");

/// Scripts and styles are inline in that one file, so the policy allows them but nothing external.
const CONTENT_SECURITY_POLICY: &str =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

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
    .route("/api/invite.svg", get(invite_svg))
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
  /// One text (and QR code, see `/api/invite.svg`) that adds this relay in the app.
  invite: Option<String>,
  /// Public IPs that clients report seeing us at, offered as one-click suggestions.
  detected_hosts: Vec<String>,
  connected: usize,
  reservations: usize,
  open_circuits: usize,
  counters: Counters,
  /// Messages waiting for offline contacts (counts only; the relay cannot read them).
  mailbox: crate::mailbox::Stats,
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
    let shareable: Vec<String> = cfg.public_hosts
      .iter()
      .flat_map(|host| shareable_addrs(host, cfg.listen_port, &s.peer_id))
      .collect();
    StatusBody {
      invite: invite::encode(&shareable),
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
      mailbox: s.mailbox.clone(),
      peers,
      events: s.events.iter().rev().cloned().collect(),
    }
  });
  Ok(Json(body).into_response())
}

/// The invite as a QR code. An `<img>` cannot send the token header, so the page fetches this
/// with `fetch` and shows the result through a blob URL.
async fn invite_svg(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
  authorise(&headers, &state).await?;
  let cfg = state.cfg_tx.borrow().clone();
  let peer_id = state.shared.with(|s| s.peer_id.clone());
  let addrs: Vec<String> = cfg.public_hosts.iter().flat_map(|host| shareable_addrs(host, cfg.listen_port, &peer_id)).collect();
  let svg = invite::encode(&addrs)
    .and_then(|text| invite::qr_svg(&text))
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "set a public host first: there is nothing to put in the invite"))?;
  let mut response = svg.into_response();
  let h = response.headers_mut();
  h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
  h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
  h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
  Ok(response)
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

/// @brief Overlays the keys of `patch` onto `current`.
/// @details A body must be a JSON object, and every key must be a known setting. Without
///          this, serde would also accept a bare array (`[]` -> all defaults) or silently
///          ignore a mistyped key, both of which would hide mistakes from the operator.
///          Keys that are left out keep their current value.
fn merge_settings(current: &RelayConfig, patch: serde_json::Value) -> Result<RelayConfig, ApiError> {
  let bad = |message: String| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message);
  let serde_json::Value::Object(patch) = patch else {
    return Err(bad("the body must be a JSON object of settings".into()));
  };
  let mut merged = serde_json::to_value(current).map_err(|e| bad(e.to_string()))?;
  let fields = merged.as_object_mut().expect("RelayConfig serialises to an object");
  for (key, value) in patch {
    if !fields.contains_key(&key) {
      return Err(bad(format!("unknown setting \"{key}\"")));
    }
    fields.insert(key, value);
  }
  serde_json::from_value(merged).map_err(|e| bad(format!("invalid settings: {e}")))
}

async fn put_config(
  State(state): State<AppState>,
  headers: HeaderMap,
  Json(patch): Json<serde_json::Value>
) -> Result<Json<SaveBody>, ApiError> {
  authorise(&headers, &state).await?;
  let old = state.cfg_tx.borrow().clone();
  let mut new = merge_settings(&old, patch)?;
  new.validate().map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;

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
  use axum::{ body::Body, http::Request };
  use http_body_util::BodyExt;
  use tower::ServiceExt;

  const TOKEN: &str = "test-token-0123456789abcdef";
  const PEER: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCvWJC4Fuvh1QvUiKbjEXMNsK";

  /// A router backed by a scratch data directory, plus the receiving end of the config channel.
  struct Harness {
    app: Router,
    dir: std::path::PathBuf,
    cfg_rx: watch::Receiver<RelayConfig>,
  }

  impl Harness {
    fn new() -> Self {
      let dir = std::env::temp_dir().join(format!("relay-test-{:016x}", rand::random::<u64>()));
      std::fs::create_dir_all(&dir).unwrap();
      let store = Arc::new(ConfigStore::new(&dir));
      let cfg = store.load_or_create().unwrap();
      let (cfg_tx, cfg_rx) = watch::channel(cfg);
      let state = AppState {
        shared: Arc::new(Shared::new(PEER.to_string())),
        store,
        cfg_tx: Arc::new(cfg_tx),
        token: Arc::new(TOKEN.to_string()),
      };
      Self { app: router(state), dir, cfg_rx }
    }

    /// Sends one request and returns the status plus the body as text.
    async fn call(&self, method: &str, uri: &str, auth: Option<&str>, body: Option<&str>) -> (StatusCode, String, HeaderMap) {
      let mut request = Request::builder().method(method).uri(uri);
      if let Some(value) = auth {
        request = request.header(header::AUTHORIZATION, value);
      }
      if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
      }
      let request = request.body(Body::from(body.unwrap_or("").to_string())).unwrap();
      let response = self.app.clone().oneshot(request).await.unwrap();
      let (parts, body) = response.into_parts();
      let bytes = body.collect().await.unwrap().to_bytes();
      (parts.status, String::from_utf8_lossy(&bytes).to_string(), parts.headers)
    }

    async fn authed(&self, method: &str, uri: &str, body: Option<&str>) -> (StatusCode, serde_json::Value) {
      let bearer = format!("Bearer {TOKEN}");
      let (status, text, _) = self.call(method, uri, Some(&bearer), body).await;
      (status, serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
    }
  }

  impl Drop for Harness {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.dir);
    }
  }

  #[test]
  fn token_comparison() {
    assert!(constant_time_eq("abc", "abc"));
    assert!(!constant_time_eq("abc", "abd"));
    assert!(!constant_time_eq("abc", "abcd"));
    assert!(!constant_time_eq("", "x"));
  }

  #[tokio::test]
  async fn the_page_is_public_and_sent_with_security_headers() {
    let h = Harness::new();
    let (status, body, headers) = h.call("GET", "/", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("SneakyTurtle Relay"));
    let csp = headers.get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
  }

  #[tokio::test]
  async fn the_api_rejects_missing_and_wrong_tokens() {
    let h = Harness::new();
    for auth in [None, Some("Bearer wrong"), Some(TOKEN), Some("Basic abc"), Some("Bearer ")] {
      for uri in ["/api/status", "/api/config", "/api/invite.svg"] {
        let (status, body, _) = h.call("GET", uri, auth, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} with {auth:?}");
        assert!(!body.contains(PEER), "an unauthorised response must not leak data");
      }
    }
    let (status, _, _) = h.call("PUT", "/api/config", None, Some("{}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "writes need the token too");
  }

  #[tokio::test]
  async fn status_reports_identity_and_empty_state() {
    let h = Harness::new();
    let (status, json) = h.authed("GET", "/api/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["peer_id"], PEER);
    assert_eq!(json["connected"], 0);
    assert_eq!(json["shareable"].as_array().unwrap().len(), 0, "no public host yet, so nothing to share");
    assert!(json["error"].is_null());
  }

  #[tokio::test]
  async fn the_mailbox_is_on_by_default_shows_counts_and_its_settings_apply_live() {
    let h = Harness::new();
    let (_, json) = h.authed("GET", "/api/status", None).await;
    assert_eq!(json["mailbox"], serde_json::json!({ "mailboxes": 0, "items": 0, "bytes": 0 }));
    let (_, config) = h.authed("GET", "/api/config", None).await;
    assert_eq!(config["mailbox_enabled"], true);

    let (status, json) = h.authed("PUT", "/api/config", Some(r#"{"mailbox_enabled":false,"mailbox_ttl_hours":24}"#)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["restarted"], false, "mailbox settings do not disturb connected apps");
    assert!(!h.cfg_rx.borrow().mailbox_enabled);

    let (status, json) = h.authed("PUT", "/api/config", Some(r#"{"mailbox_ttl_hours":0}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(json["error"].as_str().unwrap().contains("mailbox_ttl_hours"), "{json}");
  }

  #[tokio::test]
  async fn saving_public_hosts_applies_live_and_builds_shareable_addresses() {
    let h = Harness::new();
    let (status, json) = h.authed("PUT", "/api/config", Some(r#"{"public_hosts":[" relay.example.org ","203.0.113.7"]}"#)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["restarted"], false, "hosts are applied without a restart");
    assert_eq!(json["config"]["public_hosts"], serde_json::json!(["relay.example.org", "203.0.113.7"]), "trimmed");

    // The running node sees it, and it is on disk.
    assert_eq!(h.cfg_rx.borrow().public_hosts.len(), 2);
    let on_disk = std::fs::read_to_string(h.dir.join("config.json")).unwrap();
    assert!(on_disk.contains("relay.example.org"));

    let (_, status_json) = h.authed("GET", "/api/status", None).await;
    let shareable: Vec<String> = status_json["shareable"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    assert_eq!(shareable.len(), 4, "TCP + QUIC for each host");
    assert!(shareable.contains(&format!("/dns4/relay.example.org/tcp/41337/p2p/{PEER}")));
    assert!(shareable.contains(&format!("/ip4/203.0.113.7/udp/41337/quic-v1/p2p/{PEER}")));
  }

  #[tokio::test]
  async fn the_invite_appears_with_the_first_public_host_and_has_a_qr_code() {
    let h = Harness::new();
    let (_, json) = h.authed("GET", "/api/status", None).await;
    assert!(json["invite"].is_null(), "nothing to invite to yet");
    let (status, _) = h.authed("GET", "/api/invite.svg", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    h.authed("PUT", "/api/config", Some(r#"{"public_hosts":["203.0.113.7"]}"#)).await;
    let (_, json) = h.authed("GET", "/api/status", None).await;
    let invite = json["invite"].as_str().expect("invite offered").to_string();
    assert!(invite.starts_with("STR1:"));
    assert!(!invite.contains(TOKEN), "the dashboard token must never be in the invite");

    let (status, body, headers) = h.call("GET", "/api/invite.svg", Some(&format!("Bearer {TOKEN}")), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "image/svg+xml");
    assert!(body.contains("<svg"));
  }

  #[tokio::test]
  async fn changing_limits_reports_that_the_network_restarts() {
    let h = Harness::new();
    let (_, json) = h.authed("PUT", "/api/config", Some(r#"{"max_circuits":10}"#)).await;
    assert_eq!(json["restarted"], true);
    assert_eq!(h.cfg_rx.borrow().max_circuits, 10);

    // Saving the identical settings again is a no-op.
    let (_, again) = h.authed("PUT", "/api/config", Some(r#"{"max_circuits":10}"#)).await;
    assert_eq!(again["restarted"], false);
  }

  #[tokio::test]
  async fn invalid_settings_are_refused_and_change_nothing() {
    let h = Harness::new();
    let before = std::fs::read_to_string(h.dir.join("config.json")).unwrap();
    let cases = [
      (r#"{"listen_port":0}"#, "listen_port"),
      (r#"{"max_circuits":0}"#, "max_circuits"),
      (r#"{"reservation_duration_secs":1}"#, "reservation_duration_secs"),
      (r#"{"public_hosts":["not a host"]}"#, "public_hosts"),
      (r#"{"public_hosts":["a/b"]}"#, "public_hosts"),
      (r#"{"allowlist":["definitely-not-a-peer"]}"#, "allowlist"),
      (r#"{"allowlist_enabled":true}"#, "allowlist"),
    ];
    for (body, field) in cases {
      let (status, json) = h.authed("PUT", "/api/config", Some(body)).await;
      assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
      assert!(json["error"].as_str().unwrap().contains(field), "{body} -> {json}");
    }
    assert_eq!(std::fs::read_to_string(h.dir.join("config.json")).unwrap(), before, "file untouched");
    assert_eq!(*h.cfg_rx.borrow(), RelayConfig::default(), "running settings untouched");
  }

  #[tokio::test]
  async fn malformed_bodies_are_client_errors_not_crashes() {
    let h = Harness::new();
    for body in ["not json", "[]", "[41337]", "null", "42", r#"{"listen_port":"abc"}"#, r#"{"listen_port":70000}"#, r#"{"max_circuits":-1}"#] {
      let (status, _) = h.authed("PUT", "/api/config", Some(body)).await;
      assert!(status.is_client_error(), "{body} -> {status}");
    }
    let (status, _) = h.authed("GET", "/api/config", None).await;
    assert_eq!(status, StatusCode::OK, "the server still works");
  }

  #[tokio::test]
  async fn settings_left_out_keep_their_value_and_typos_are_reported() {
    let h = Harness::new();
    h.authed("PUT", "/api/config", Some(r#"{"public_hosts":["relay.example.org"]}"#)).await;
    let (_, json) = h.authed("PUT", "/api/config", Some(r#"{"max_circuits":10}"#)).await;
    assert_eq!(json["config"]["public_hosts"], serde_json::json!(["relay.example.org"]), "earlier setting kept");
    assert_eq!(json["config"]["max_circuits"], 10);

    let (status, json) = h.authed("PUT", "/api/config", Some(r#"{"max_circuit":5}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(json["error"].as_str().unwrap().contains("max_circuit"), "{json}");
    assert_eq!(h.cfg_rx.borrow().max_circuits, 10, "nothing applied");
  }

  #[tokio::test]
  async fn unknown_routes_and_methods_are_not_found() {
    let h = Harness::new();
    let (status, _, _) = h.call("GET", "/api/secret", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = h.call("DELETE", "/api/config", Some(&format!("Bearer {TOKEN}")), None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
  }
}
