//! @file relay_invite.rs
//! @brief The text a relay operator hands out so friends can use their relay with one paste or scan.
//!
//! Format:  `STR1:` + base64url( JSON{ v, a } )   with `a` = the relay's multiaddrs.
//!
//! Every address ends in `/p2p/<relay peer id>` and all of them name the SAME relay (for
//! example its QUIC and its TCP address). The invite holds no secret: it is exactly what a
//! relay already tells every client that connects to it. The dashboard token is never part
//! of it.
//!
//! The app also accepts a plain multiaddr (what the settings box took before), so old
//! instructions keep working: `parse` handles both.

use base64::{ engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _ };
use libp2p::Multiaddr;
use serde::{ Deserialize, Serialize };

use super::relays::relay_peer;
use crate::error::{ AppError, AppResult };

pub const PREFIX: &str = "STR1:";
const VERSION: u8 = 1;
/// A relay has a handful of addresses (IPv4/IPv6 x TCP/QUIC); more is a malformed invite.
const MAX_ADDRS: usize = 8;
const MAX_TEXT: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Wire {
  v: u8,
  a: Vec<String>,
}

/// @brief Builds an invite from the relay's shareable addresses.
/// @return `None` if there is nothing valid to share (no address with a peer id).
pub fn encode(addrs: &[String]) -> Option<String> {
  let valid: Vec<String> = addrs
    .iter()
    .filter(|a| a.parse::<Multiaddr>().ok().and_then(|m| relay_peer(&m)).is_some())
    .take(MAX_ADDRS)
    .cloned()
    .collect();
  if valid.is_empty() {
    return None;
  }
  let json = serde_json::to_vec(&Wire { v: VERSION, a: valid }).ok()?;
  Some(format!("{PREFIX}{}", B64.encode(json)))
}

/// @brief Reads an invite OR one or more plain multiaddrs (separated by whitespace/newlines).
/// @return The relay's addresses, all naming one relay peer for an invite.
pub fn parse(text: &str) -> AppResult<Vec<Multiaddr>> {
  let text = text.trim();
  if text.is_empty() || text.len() > MAX_TEXT {
    return Err(AppError::Invalid("That is not a relay invite".into()));
  }
  let addrs = match text.strip_prefix(PREFIX) {
    Some(body) => decode_invite(body)?,
    None => text
      .split_whitespace()
      .map(|part| part.parse::<Multiaddr>().map_err(|_| AppError::Invalid(format!("Not a valid relay address: {part}"))))
      .collect::<AppResult<Vec<_>>>()?,
  };
  check(&addrs)?;
  Ok(addrs)
}

fn decode_invite(body: &str) -> AppResult<Vec<Multiaddr>> {
  let bytes = B64.decode(body.trim()).map_err(|_| AppError::Invalid("The relay invite is damaged".into()))?;
  let wire: Wire = serde_json::from_slice(&bytes).map_err(|_| AppError::Invalid("The relay invite is damaged".into()))?;
  if wire.v != VERSION {
    return Err(AppError::Invalid("This relay invite needs a newer version of the app".into()));
  }
  wire.a
    .iter()
    .map(|a| a.parse::<Multiaddr>().map_err(|_| AppError::Invalid("The relay invite contains an invalid address".into())))
    .collect()
}

/// A usable relay: 1-8 addresses, each with a peer id, all the same peer id for an invite.
fn check(addrs: &[Multiaddr]) -> AppResult<()> {
  if addrs.is_empty() || addrs.len() > MAX_ADDRS {
    return Err(AppError::Invalid("A relay needs between 1 and 8 addresses".into()));
  }
  for addr in addrs {
    if relay_peer(addr).is_none() {
      return Err(AppError::Invalid(format!("A relay address must end with /p2p/<peer id>: {addr}")));
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  const A: &str = "/ip4/203.0.113.7/tcp/41337/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
  const B: &str = "/ip4/203.0.113.7/udp/41337/quic-v1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

  #[test]
  fn round_trip_keeps_every_address() {
    let invite = encode(&[A.into(), B.into()]).unwrap();
    assert!(invite.starts_with(PREFIX));
    let back: Vec<String> = parse(&invite).unwrap().iter().map(|a| a.to_string()).collect();
    assert_eq!(back, vec![A, B]);
  }

  #[test]
  fn plain_addresses_and_surrounding_whitespace_are_accepted() {
    assert_eq!(parse(&format!("  {A}\n")).unwrap().len(), 1);
    assert_eq!(parse(&format!("{A}\n{B}")).unwrap().len(), 2);
  }

  #[test]
  fn addresses_without_a_peer_id_are_not_invites() {
    assert!(encode(&["/ip4/203.0.113.7/tcp/41337".into()]).is_none());
    assert!(parse("/ip4/203.0.113.7/tcp/41337").is_err());
  }

  #[test]
  fn garbage_and_damaged_invites_are_refused() {
    for bad in ["", "   ", "hello", "STR1:", "STR1:@@@", "STR1:e30", &format!("{PREFIX}{}", B64.encode("{\"v\":2,\"a\":[]}"))] {
      assert!(parse(bad).is_err(), "{bad:?} should be refused");
    }
    assert!(parse(&"x".repeat(MAX_TEXT + 1)).is_err());
  }

  #[test]
  fn an_invite_never_exceeds_eight_addresses() {
    let many: Vec<String> = (1..=20).map(|i| format!("/ip4/203.0.113.{i}/tcp/1/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN")).collect();
    assert_eq!(parse(&encode(&many).unwrap()).unwrap().len(), 8);
  }
}
