//! @file contact_code.rs
//! @brief The text encoded in a contact QR code ("contact code").
//!
//! Format:  `ST1:` + base64url( JSON{ v, n, pk, xk, a, s } )
//!
//! | field | meaning                                         |
//! |-------|-------------------------------------------------|
//! | v     | format version (1)                              |
//! | n     | display name                                    |
//! | pk    | libp2p public key (protobuf) - the PeerId is derived from it |
//! | xk    | X25519 public key used to encrypt messages      |
//! | a     | multiaddrs where the person can currently be reached |
//! | s     | Ed25519 signature over all other fields         |
//!
//! The signature makes the code self-authenticating: nobody can swap the
//! encryption key or the addresses without invalidating it. It does NOT stop a
//! stranger from handing you their own code and claiming to be someone else, so
//! the UI shows a short key fingerprint contacts can compare out loud.

use base64::{ engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _ };
use libp2p::{ identity::Keypair, PeerId };
use serde::{ Deserialize, Serialize };
use x25519_dalek::PublicKey as X25519Public;

use crate::{ crypto::identity, error::{ AppError, AppResult } };

pub const PREFIX: &str = "ST1:";
const VERSION: u8 = 1;
const MAX_NAME_CHARS: usize = 64;
const MAX_ADDRS: usize = 16;

#[derive(Serialize, Deserialize)]
struct Wire {
  v: u8,
  n: String,
  pk: String,
  xk: String,
  a: Vec<String>,
  s: String,
}

/// @brief A verified, decoded contact code.
#[derive(Clone, Debug)]
pub struct ContactCode {
  pub display_name: String,
  pub peer_id: PeerId,
  pub identity_public: Vec<u8>,
  pub enc_public: Vec<u8>,
  pub addrs: Vec<String>,
}

/// @brief Canonical bytes covered by the signature.
fn signing_input(name: &str, pk: &[u8], xk: &[u8], addrs: &[String]) -> Vec<u8> {
  let mut out = b"sneaky_turtle-contact-v1\0".to_vec();
  out.extend_from_slice(name.as_bytes());
  out.push(0);
  out.extend_from_slice(pk);
  out.extend_from_slice(xk);
  for a in addrs {
    out.push(0);
    out.extend_from_slice(a.as_bytes());
  }
  out
}

/// @brief Creates our own signed contact code.
/// @param addrs Multiaddrs as strings (see `NodeHandle::advertised_addrs`).
pub fn encode(name: &str, keypair: &Keypair, enc_public: &X25519Public, addrs: &[String]) -> AppResult<String> {
  let pk = identity::encode_public(&keypair.public());
  let xk = enc_public.as_bytes().to_vec();
  let signature = identity::sign(&signing_input(name, &pk, &xk, addrs), keypair)?;

  let wire = Wire {
    v: VERSION,
    n: name.to_string(),
    pk: B64.encode(&pk),
    xk: B64.encode(&xk),
    a: addrs.to_vec(),
    s: B64.encode(&signature),
  };
  let json = serde_json::to_vec(&wire).map_err(|e| AppError::Internal(e.to_string()))?;
  Ok(format!("{PREFIX}{}", B64.encode(json)))
}

/// @brief Parses and verifies a contact code (Usecase-003 step 4).
/// @return The code's contents, or a user-facing `Invalid` error.
pub fn decode(text: &str) -> AppResult<ContactCode> {
  let invalid = || AppError::Invalid("The contact code is invalid".to_string());

  let body = text.trim().strip_prefix(PREFIX).ok_or_else(invalid)?;
  let json = B64.decode(body).map_err(|_| invalid())?;
  let wire: Wire = serde_json::from_slice(&json).map_err(|_| invalid())?;

  if wire.v != VERSION {
    return Err(AppError::Invalid("This contact code was created by a different version of SneakyTurtle".into()));
  }

  let name: String = wire.n.trim().chars().filter(|c| !c.is_control()).collect();
  if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || wire.a.len() > MAX_ADDRS {
    return Err(invalid());
  }

  let pk = B64.decode(&wire.pk).map_err(|_| invalid())?;
  let xk = B64.decode(&wire.xk).map_err(|_| invalid())?;
  let signature = B64.decode(&wire.s).map_err(|_| invalid())?;
  if xk.len() != 32 {
    return Err(invalid());
  }

  let public = identity::decode_public(&pk).map_err(|_| invalid())?;
  if !identity::verify(&signing_input(&wire.n, &pk, &xk, &wire.a), &signature, &public) {
    return Err(AppError::Invalid("The contact code failed signature verification".into()));
  }

  Ok(ContactCode {
    display_name: name,
    peer_id: public.to_peer_id(),
    identity_public: pk,
    enc_public: xk,
    addrs: wire.a,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::crypto::encryption::generate_encryption_keys;

  #[test]
  fn round_trip() {
    let keypair = identity::generate();
    let (_, xpub) = generate_encryption_keys();
    let addrs = vec!["/ip4/192.168.1.20/tcp/41337".to_string()];
    let code = encode("Alice", &keypair, &xpub, &addrs).unwrap();

    let decoded = decode(&code).unwrap();
    assert_eq!(decoded.display_name, "Alice");
    assert_eq!(decoded.peer_id, keypair.public().to_peer_id());
    assert_eq!(decoded.addrs, addrs);
  }

  #[test]
  fn tampered_code_is_rejected() {
    let keypair = identity::generate();
    let (_, xpub) = generate_encryption_keys();
    let code = encode("Alice", &keypair, &xpub, &[]).unwrap();

    // Re-encode the JSON with a different name but the old signature.
    let json = B64.decode(code.strip_prefix(PREFIX).unwrap()).unwrap();
    let mut wire: Wire = serde_json::from_slice(&json).unwrap();
    wire.n = "Mallory".into();
    let forged = format!("{PREFIX}{}", B64.encode(serde_json::to_vec(&wire).unwrap()));
    assert!(decode(&forged).is_err());
  }

  #[test]
  fn garbage_is_rejected() {
    assert!(decode("hello").is_err());
    assert!(decode("ST1:!!!").is_err());
  }

  fn forge(f: impl FnOnce(&mut Wire)) -> String {
    let keypair = identity::generate();
    let (_, xpub) = generate_encryption_keys();
    let code = encode("Alice", &keypair, &xpub, &["/ip4/10.0.0.1/tcp/1".to_string()]).unwrap();
    let mut wire: Wire = serde_json::from_slice(&B64.decode(code.strip_prefix(PREFIX).unwrap()).unwrap()).unwrap();
    f(&mut wire);
    format!("{PREFIX}{}", B64.encode(serde_json::to_vec(&wire).unwrap()))
  }

  fn fresh_code(name: &str, addrs: &[String]) -> (Keypair, String) {
    let keypair = identity::generate();
    let (_, xpub) = generate_encryption_keys();
    let code = encode(name, &keypair, &xpub, addrs).unwrap();
    (keypair, code)
  }

  #[test]
  fn changing_an_address_invalidates_the_signature() {
    let forged = forge(|w| w.a = vec!["/ip4/6.6.6.6/tcp/666".into()]);
    assert!(decode(&forged).is_err());
  }

  #[test]
  fn swapping_in_another_encryption_key_is_detected() {
    // The classic attack: keep the victim's identity and signature, substitute your own X25519 key.
    let (_, attacker_key) = generate_encryption_keys();
    let forged = forge(|w| w.xk = B64.encode(attacker_key.as_bytes()));
    let err = decode(&forged).unwrap_err().to_string();
    assert!(err.contains("signature"), "{err}");
  }

  #[test]
  fn another_identity_cannot_reuse_a_signature() {
    let other = identity::generate();
    let forged = forge(|w| w.pk = B64.encode(identity::encode_public(&other.public())));
    assert!(decode(&forged).is_err());
  }

  #[test]
  fn wrong_prefix_and_version_are_refused() {
    let (_, code) = fresh_code("Alice", &[]);
    assert!(decode(&code.replacen("ST1:", "ST2:", 1)).is_err());
    assert!(decode(code.strip_prefix(PREFIX).unwrap()).is_err(), "prefix is mandatory");

    let future = forge(|w| w.v = VERSION + 1);
    let err = decode(&future).unwrap_err().to_string();
    assert!(err.contains("different version"), "{err}");
  }

  #[test]
  fn name_rules_are_enforced() {
    // Signing happens over the raw name, so these codes are validly signed: the limits must catch them.
    let (_, empty) = fresh_code("   ", &[]);
    assert!(decode(&empty).is_err());
    let (_, long) = fresh_code(&"x".repeat(MAX_NAME_CHARS + 1), &[]);
    assert!(decode(&long).is_err());
    let (_, max) = fresh_code(&"x".repeat(MAX_NAME_CHARS), &[]);
    assert!(decode(&max).is_ok());
  }

  #[test]
  fn display_name_is_cleaned_but_still_verifies() {
    let (_, code) = fresh_code("  Al\u{7}ice \n", &[]);
    assert_eq!(decode(&code).unwrap().display_name, "Alice");
  }

  #[test]
  fn unicode_names_are_kept() {
    let (_, code) = fresh_code("Zoë 🐢", &[]);
    assert_eq!(decode(&code).unwrap().display_name, "Zoë 🐢");
  }

  #[test]
  fn too_many_addresses_are_refused() {
    let many: Vec<String> = (0..=MAX_ADDRS).map(|i| format!("/ip4/10.0.0.1/tcp/{}", 1000 + i)).collect();
    let (_, code) = fresh_code("Alice", &many);
    assert!(decode(&code).is_err());
    let ok: Vec<String> = many.into_iter().take(MAX_ADDRS).collect();
    let (_, code) = fresh_code("Alice", &ok);
    assert_eq!(decode(&code).unwrap().addrs.len(), MAX_ADDRS);
  }

  #[test]
  fn encryption_key_must_be_32_bytes() {
    let forged = forge(|w| w.xk = B64.encode([1u8; 31]));
    assert!(decode(&forged).is_err());
  }

  #[test]
  fn surrounding_whitespace_is_ignored_and_peer_id_matches_the_key() {
    let (keypair, code) = fresh_code("Alice", &[]);
    let decoded = decode(&format!("  {code}\n")).unwrap();
    assert_eq!(decoded.peer_id, keypair.public().to_peer_id());
  }

  #[test]
  fn relay_circuit_addresses_survive_the_round_trip() {
    let relay = "/dns4/relay.example.org/tcp/41337/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCvWJC4Fuvh1QvUiKbjEXMNsK/p2p-circuit".to_string();
    let (_, code) = fresh_code("Alice", &[relay.clone()]);
    assert_eq!(decode(&code).unwrap().addrs, vec![relay]);
  }
}
