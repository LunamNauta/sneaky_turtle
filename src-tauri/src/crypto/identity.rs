//! @file identity.rs
//! @brief Long-term Ed25519 identity (a libp2p `Keypair`).
//!
//! The PeerId used for networking is derived from this key, so the same key proves
//! who we are on the wire (Noise handshake) and signs our message envelopes.
//!
//! The app stores the key inside the password-encrypted vault (`crypto::vault`), so it
//! uses `generate` / `encode_keypair` / `decode_keypair` below. The file-based helpers
//! (`create`, `load`, `load_or_create`) are kept from the original module for tools
//! and tests, but the app never calls `load_or_create`: silently minting a new
//! identity because a read failed would destroy the user's contact relationships.

use std::{ fs, path::Path };
use thiserror::Error;
use libp2p::identity::{Keypair, PublicKey};

/// @brief Identity related failures.
#[derive(Debug, Error)]
pub enum IdentityError {
  #[error("Failed to access identity file")]
  Io(#[from] std::io::Error),
  #[error("Failed to decode identity key: {0}")]
  InvalidKey(#[from] libp2p::identity::DecodingError),
  #[error("Failed to sign data with given key: {0}")]
  Signing(#[from] libp2p::identity::SigningError),
}

/// @brief Creates a new identity and writes it (unencrypted!) to `path`.
/// @param path Destination file.
pub fn create(path: &Path) -> Result<Keypair, IdentityError> {
  let keypair = Keypair::generate_ed25519();
  let bytes = keypair.to_protobuf_encoding()?;
  fs::write(path, bytes)?;
  Ok(keypair)
}

/// @brief Loads an identity file written by `create`.
pub fn load(path: &Path) -> Result<Keypair, IdentityError> {
  let bytes = fs::read(path)?;
  let keypair = Keypair::from_protobuf_encoding(&bytes)?;
  Ok(keypair)
}

/// @brief Loads the identity or creates one if loading fails.
/// @warning Not used by the app. See the module note above.
pub fn load_or_create(path: &Path) -> Result<Keypair, IdentityError> {
  // This should be made more robust
  // It should figure out why load failed before falling back to create
  // If, for instance, the drive is unavailable for whatever reason, we
  // shouldn't try to create a new keypair immediately. We should wait, try again,
  // and if it fails again (maybe 3 times), try to create a new one.
  load(path).or_else(|_| create(path))
}

/// @brief Signs `data` with the identity key.
pub fn sign(data: &[u8], keypair: &Keypair) -> Result<Vec<u8>, IdentityError> {
  Ok(keypair.sign(data)?)
}

/// @brief Verifies a signature produced by `sign`.
pub fn verify(data: &[u8], signature: &[u8], public_key: &PublicKey) -> bool {
  public_key.verify(data, signature)
}

/// @brief Generates a fresh identity in memory (nothing is written to disk).
pub fn generate() -> Keypair {
  Keypair::generate_ed25519()
}

/// @brief Serializes a keypair (private key included) for storage in the vault.
pub fn encode_keypair(keypair: &Keypair) -> Result<Vec<u8>, IdentityError> {
  Ok(keypair.to_protobuf_encoding()?)
}

/// @brief Restores a keypair serialized by `encode_keypair`.
pub fn decode_keypair(bytes: &[u8]) -> Result<Keypair, IdentityError> {
  Ok(Keypair::from_protobuf_encoding(bytes)?)
}

/// @brief Serializes a public key (this is what contact codes and the DB store).
pub fn encode_public(public: &PublicKey) -> Vec<u8> {
  public.encode_protobuf()
}

/// @brief Parses a public key serialized by `encode_public`.
pub fn decode_public(bytes: &[u8]) -> Result<PublicKey, IdentityError> {
  Ok(PublicKey::try_decode_protobuf(bytes)?)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// A unique scratch file path; the file is removed by the test.
  fn temp_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("sneakyturtle-test-{tag}-{}", uuid::Uuid::new_v4()))
  }

  #[test]
  fn signature_verifies_for_the_signer_only() {
    let alice = generate();
    let mallory = generate();
    let sig = sign(b"pay bob", &alice).unwrap();
    assert!(verify(b"pay bob", &sig, &alice.public()));
    assert!(!verify(b"pay bob", &sig, &mallory.public()), "wrong key");
    assert!(!verify(b"pay eve", &sig, &alice.public()), "modified data");
  }

  #[test]
  fn damaged_or_empty_signatures_fail() {
    let key = generate();
    let mut sig = sign(b"data", &key).unwrap();
    sig[0] ^= 1;
    assert!(!verify(b"data", &sig, &key.public()));
    assert!(!verify(b"data", &[], &key.public()));
  }

  #[test]
  fn keypair_encoding_keeps_the_peer_id() {
    let key = generate();
    let restored = decode_keypair(&encode_keypair(&key).unwrap()).unwrap();
    assert_eq!(restored.public().to_peer_id(), key.public().to_peer_id());
  }

  #[test]
  fn public_key_encoding_round_trips() {
    let key = generate();
    let restored = decode_public(&encode_public(&key.public())).unwrap();
    assert_eq!(restored.to_peer_id(), key.public().to_peer_id());
  }

  #[test]
  fn garbage_keys_are_rejected() {
    assert!(decode_keypair(&[1, 2, 3]).is_err());
    assert!(decode_public(&[1, 2, 3]).is_err());
    assert!(decode_public(&[]).is_err());
  }

  #[test]
  fn identity_file_round_trip() {
    let path = temp_path("identity");
    let created = create(&path).unwrap();
    let loaded = load(&path).unwrap();
    assert_eq!(created.public().to_peer_id(), loaded.public().to_peer_id());
    // load_or_create must reuse an existing identity, never replace it.
    assert_eq!(load_or_create(&path).unwrap().public().to_peer_id(), created.public().to_peer_id());
    let _ = fs::remove_file(&path);
  }

  #[test]
  fn loading_a_missing_or_corrupt_file_fails() {
    let missing = temp_path("missing");
    assert!(matches!(load(&missing), Err(IdentityError::Io(_))));

    let corrupt = temp_path("corrupt");
    fs::write(&corrupt, b"not a key").unwrap();
    assert!(matches!(load(&corrupt), Err(IdentityError::InvalidKey(_))));
    let _ = fs::remove_file(&corrupt);
  }
}
