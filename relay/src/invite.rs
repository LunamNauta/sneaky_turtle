//! @file invite.rs
//! @brief The relay invite shown on the dashboard: a text the app accepts, and its QR code.
//!
//! Format (shared with the app, see `src-tauri/src/network/relay_invite.rs`):
//!   `STR1:` + base64url( JSON{ "v": 1, "a": [multiaddr, ...] } )
//!
//! The invite lists the relay's public addresses with its peer id. It contains no secret; the
//! dashboard token is never part of it.

use base64::{ engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _ };
use qrcode::{ render::svg, EcLevel, QrCode };
use serde::Serialize;

pub const PREFIX: &str = "STR1:";
/// The app refuses invites with more addresses than this.
const MAX_ADDRS: usize = 8;

#[derive(Serialize)]
struct Wire<'a> {
  v: u8,
  a: &'a [String],
}

/// @brief Builds the invite for the relay's shareable addresses, `None` if there are none.
pub fn encode(addrs: &[String]) -> Option<String> {
  if addrs.is_empty() {
    return None;
  }
  let limited = &addrs[..addrs.len().min(MAX_ADDRS)];
  let json = serde_json::to_vec(&Wire { v: 1, a: limited }).ok()?;
  Some(format!("{PREFIX}{}", B64.encode(json)))
}

/// @brief Renders `text` as an SVG QR code (dark on white, with the quiet zone QR readers need).
pub fn qr_svg(text: &str) -> Option<String> {
  let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M).ok()?;
  Some(
    code
      .render::<svg::Color>()
      .min_dimensions(256, 256)
      .quiet_zone(true)
      .dark_color(svg::Color("#000000"))
      .light_color(svg::Color("#ffffff"))
      .build()
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  const ADDR: &str = "/ip4/203.0.113.7/tcp/41337/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

  #[test]
  fn invite_wraps_the_addresses() {
    let invite = encode(&[ADDR.to_string()]).unwrap();
    let body = invite.strip_prefix(PREFIX).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&B64.decode(body).unwrap()).unwrap();
    assert_eq!(json["v"], 1);
    assert_eq!(json["a"][0], ADDR);
  }

  #[test]
  fn nothing_to_share_means_no_invite() {
    assert!(encode(&[]).is_none());
  }

  #[test]
  fn an_invite_never_lists_more_addresses_than_the_app_accepts() {
    let many: Vec<String> = (0..20).map(|_| ADDR.to_string()).collect();
    let invite = encode(&many).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&B64.decode(invite.strip_prefix(PREFIX).unwrap()).unwrap()).unwrap();
    assert_eq!(json["a"].as_array().unwrap().len(), MAX_ADDRS);
  }

  #[test]
  fn qr_code_is_a_self_contained_svg() {
    let svg = qr_svg(&encode(&[ADDR.to_string()]).unwrap()).unwrap();
    assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"));
    assert!(svg.contains("<svg") && svg.contains("</svg>"));
    assert!(!svg.contains("<script"), "an SVG served by the dashboard must not carry scripts");
  }
}
