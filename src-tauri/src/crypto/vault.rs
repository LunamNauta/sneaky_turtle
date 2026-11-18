//! @file vault.rs
//! @brief Protects data at rest with a key derived from the user's password.
//!
//! Pipeline:  password --Argon2id(salt)--> master --HKDF--> { vault_key, db_key }
//!
//! - `vault_key` seals the private keys stored in the `account` table.
//! - `db_key`    seals message bodies (field-level encryption in SQLite).
//!
//! A wrong password makes the AEAD tag check fail, which doubles as password
//! verification, so no password hash is stored anywhere.
//!
//! @note Only message bodies are encrypted in SQLite; metadata (timestamps, peer
//!       IDs, contact names) is plain. Moving to SQLCipher later would not change
//!       any caller, since all access goes through `storage::*`.

use argon2::Argon2;
use base64::{ engine::general_purpose::STANDARD as B64, Engine as _ };
use chacha20poly1305::{
  aead::{ rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng, Payload },
  XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use serde::{ Deserialize, Serialize };
use sha2::Sha256;

use crate::error::{ AppError, AppResult };

/// Length of the random Argon2 salt in bytes.
pub const SALT_LEN: usize = 16;
/// XChaCha20 nonce length in bytes (prepended to every sealed blob).
const NONCE_LEN: usize = 24;

/// @brief Keys derived from the password. Held in memory only while logged in.
pub struct DerivedKeys {
  pub vault_key: [u8; 32],
  pub db_key: [u8; 32],
}

/// @brief Private material stored (encrypted) in the account row.
#[derive(Serialize, Deserialize)]
pub struct Secrets {
  /// Base64 of the protobuf-encoded libp2p keypair.
  pub identity: String,
  /// Base64 of the raw 32-byte X25519 secret.
  pub x25519: String,
}

impl Secrets {
  /// @brief Builds the serializable form from raw bytes.
  pub fn new(identity: &[u8], x25519: &[u8; 32]) -> Self {
    Self { identity: B64.encode(identity), x25519: B64.encode(x25519) }
  }

  /// @brief Decodes the base64 fields back to raw bytes.
  pub fn decode(&self) -> AppResult<(Vec<u8>, [u8; 32])> {
    let corrupt = || AppError::Internal("account vault is corrupted".into());
    let identity = B64.decode(&self.identity).map_err(|_| corrupt())?;
    let x25519: [u8; 32] = B64.decode(&self.x25519)
      .map_err(|_| corrupt())?
      .try_into()
      .map_err(|_| corrupt())?;
    Ok((identity, x25519))
  }
}

/// @brief Random salt for a new account.
pub fn random_salt() -> [u8; SALT_LEN] {
  let mut salt = [0u8; SALT_LEN];
  OsRng.fill_bytes(&mut salt);
  salt
}

/// @brief Derives the vault and database keys from the password.
/// @note  Argon2id with default parameters takes ~50-200 ms. Call it from
///        `spawn_blocking`, never directly on the async runtime.
pub fn derive_keys(password: &str, salt: &[u8]) -> AppResult<DerivedKeys> {
  let kdf_err = |what: &str| AppError::Internal(format!("key derivation failed ({what})"));

  let mut master = [0u8; 32];
  Argon2::default()
    .hash_password_into(password.as_bytes(), salt, &mut master)
    .map_err(|_| kdf_err("argon2"))?;

  let hkdf = Hkdf::<Sha256>::new(Some(b"sneaky_turtle-master-v1"), &master);
  let mut vault_key = [0u8; 32];
  let mut db_key = [0u8; 32];
  hkdf.expand(b"vault", &mut vault_key).map_err(|_| kdf_err("vault"))?;
  hkdf.expand(b"database", &mut db_key).map_err(|_| kdf_err("database"))?;
  Ok(DerivedKeys { vault_key, db_key })
}

/// @brief Authenticated encryption for individual database fields.
pub struct FieldCipher {
  cipher: XChaCha20Poly1305,
}

impl FieldCipher {
  /// @brief Creates a cipher from a 32-byte key.
  pub fn new(key: &[u8; 32]) -> Self {
    Self { cipher: XChaCha20Poly1305::new(key.into()) }
  }

  /// @brief Encrypts `plaintext`. Output layout: nonce(24) || ciphertext+tag.
  /// @param aad Additional authenticated data (e.g. the message id) so a blob
  ///            cannot be copied into another row without detection.
  pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = self.cipher
      .encrypt(&nonce, Payload { msg: plaintext, aad })
      .map_err(|_| AppError::Internal("field encryption failed".into()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
  }

  /// @brief Reverses `seal`. Fails if the key, AAD or data do not match.
  pub fn open(&self, blob: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
    if blob.len() < NONCE_LEN {
      return Err(AppError::Internal("sealed blob too short".into()));
    }
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    self.cipher
      .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
      .map_err(|_| AppError::Internal("field decryption failed".into()))
  }
}

/// @brief Encrypts the account secrets with the vault key.
pub fn seal_secrets(vault_key: &[u8; 32], secrets: &Secrets) -> AppResult<Vec<u8>> {
  let json = serde_json::to_vec(secrets).map_err(|e| AppError::Internal(e.to_string()))?;
  FieldCipher::new(vault_key).seal(&json, b"vault")
}

/// @brief Decrypts the account secrets.
/// @return `WrongPassword` if the AEAD check fails (wrong key).
pub fn open_secrets(vault_key: &[u8; 32], blob: &[u8]) -> AppResult<Secrets> {
  let json = FieldCipher::new(vault_key)
    .open(blob, b"vault")
    .map_err(|_| AppError::WrongPassword)?;
  serde_json::from_slice(&json).map_err(|_| AppError::Internal("account vault is corrupted".into()))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn vault_round_trip_and_wrong_password() {
    let salt = random_salt();
    let good = derive_keys("correct horse", &salt).unwrap();
    let bad = derive_keys("battery staple", &salt).unwrap();
    let secrets = Secrets::new(b"id-bytes", &[7u8; 32]);

    let blob = seal_secrets(&good.vault_key, &secrets).unwrap();
    let opened = open_secrets(&good.vault_key, &blob).unwrap();
    assert_eq!(opened.decode().unwrap().1, [7u8; 32]);
    assert!(matches!(open_secrets(&bad.vault_key, &blob), Err(AppError::WrongPassword)));
  }

  #[test]
  fn field_cipher_binds_aad() {
    let cipher = FieldCipher::new(&[1u8; 32]);
    let blob = cipher.seal(b"hi", b"msg-1").unwrap();
    assert_eq!(cipher.open(&blob, b"msg-1").unwrap(), b"hi");
    assert!(cipher.open(&blob, b"msg-2").is_err());
  }
}
