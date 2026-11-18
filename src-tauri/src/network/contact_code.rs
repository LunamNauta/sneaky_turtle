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
}
