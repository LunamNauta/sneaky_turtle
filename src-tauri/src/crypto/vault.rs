//! @file vault.rs
//! @brief Protects data at rest with a key derived from the user's password.
//!
//! Pipeline:  password --Argon2id(salt)--> master --HKDF--> { vault_key, db_key }
//!
//! - `vault_key` seals the private keys stored in the `account` table.
//! - `db_key`    seals message bodies (field-level encryption in SQLite) - but only for
//!               accounts created before the data key existed (see below).
//!
//! The message key is really a random *data key* kept inside the vault, so changing the
//! password only re-seals the vault and never touches message rows. Legacy vaults without
//! a data key keep using the password-derived `db_key`; `change_password` copies that key
//! into the vault so the history stays readable afterwards.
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
  /// Base64 of the random 32-byte key that seals message bodies. Absent in legacy vaults.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub data_key: Option<String>,
}

impl Secrets {
  /// @brief Builds the serializable form from raw bytes.
  pub fn new(identity: &[u8], x25519: &[u8; 32]) -> Self {
    Self { identity: B64.encode(identity), x25519: B64.encode(x25519), data_key: None }
  }

  /// @brief Attaches the message-encryption key.
  pub fn with_data_key(mut self, key: &[u8; 32]) -> Self {
    self.data_key = Some(B64.encode(key));
    self
  }

  /// @brief The message-encryption key, if this vault has one.
  pub fn data_key(&self) -> AppResult<Option<[u8; 32]>> {
    let Some(text) = &self.data_key else { return Ok(None) };
    let corrupt = || AppError::Internal("account vault is corrupted".into());
    let bytes: [u8; 32] = B64.decode(text).map_err(|_| corrupt())?.try_into().map_err(|_| corrupt())?;
    Ok(Some(bytes))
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

/// @brief Random 32-byte key for sealing message bodies.
pub fn random_data_key() -> [u8; 32] {
  let mut key = [0u8; 32];
  OsRng.fill_bytes(&mut key);
  key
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

/// @brief Re-protects a vault with a new password.
///
/// Verifies `old_password` (by opening the vault), makes sure the message key is stored in
/// the vault, then seals everything under a fresh salt and the new password. Nothing is
/// written here: the caller stores the returned pair in one statement, so a failure leaves
/// the old password working.
/// @return (new salt, new vault blob)
/// @note CPU heavy (two Argon2 runs): call from `spawn_blocking`.
pub fn change_password(old_password: &str, new_password: &str, salt: &[u8], blob: &[u8]) -> AppResult<(Vec<u8>, Vec<u8>)> {
  let old = derive_keys(old_password, salt)?;
  let mut secrets = open_secrets(&old.vault_key, blob)?; // WrongPassword if the old one is wrong
  if secrets.data_key()?.is_none() {
    // Legacy account: the password-derived key encrypted the messages, so pin it.
    secrets = secrets.with_data_key(&old.db_key);
  }
  let new_salt = random_salt();
  let new = derive_keys(new_password, &new_salt)?;
  Ok((new_salt.to_vec(), seal_secrets(&new.vault_key, &secrets)?))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn password_change_keeps_the_message_key() {
    let salt = random_salt();
    let keys = derive_keys("old password", &salt).unwrap();
    let data_key = random_data_key();
    let secrets = Secrets::new(b"id", &[3u8; 32]).with_data_key(&data_key);
    let blob = seal_secrets(&keys.vault_key, &secrets).unwrap();

    assert!(matches!(change_password("nope nope", "new password", &salt, &blob), Err(AppError::WrongPassword)));
    let (new_salt, new_blob) = change_password("old password", "new password", &salt, &blob).unwrap();
    assert_ne!(new_salt, salt.to_vec());

    let new_keys = derive_keys("new password", &new_salt).unwrap();
    let opened = open_secrets(&new_keys.vault_key, &new_blob).unwrap();
    assert_eq!(opened.data_key().unwrap(), Some(data_key));
    // The old password no longer opens the new vault.
    assert!(open_secrets(&keys.vault_key, &new_blob).is_err());
  }

  #[test]
  fn legacy_vault_gets_its_derived_key_pinned() {
    let salt = random_salt();
    let keys = derive_keys("old password", &salt).unwrap();
    let blob = seal_secrets(&keys.vault_key, &Secrets::new(b"id", &[3u8; 32])).unwrap();
    assert!(open_secrets(&keys.vault_key, &blob).unwrap().data_key().unwrap().is_none());

    let (new_salt, new_blob) = change_password("old password", "new password", &salt, &blob).unwrap();
    let new_keys = derive_keys("new password", &new_salt).unwrap();
    let opened = open_secrets(&new_keys.vault_key, &new_blob).unwrap();
    assert_eq!(opened.data_key().unwrap(), Some(keys.db_key));
  }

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

  #[test]
  fn key_derivation_is_deterministic_and_salt_and_password_sensitive() {
    let salt = [5u8; SALT_LEN];
    let a = derive_keys("pw", &salt).unwrap();
    let again = derive_keys("pw", &salt).unwrap();
    assert_eq!((a.vault_key, a.db_key), (again.vault_key, again.db_key));
    assert_ne!(a.vault_key, a.db_key, "vault and database keys are domain separated");

    let other_pw = derive_keys("pw2", &salt).unwrap();
    assert_ne!(a.vault_key, other_pw.vault_key);
    let other_salt = derive_keys("pw", &[6u8; SALT_LEN]).unwrap();
    assert_ne!(a.vault_key, other_salt.vault_key);
  }

  #[test]
  fn random_salts_and_data_keys_are_unique() {
    assert_ne!(random_salt(), random_salt());
    assert_ne!(random_data_key(), random_data_key());
  }

  #[test]
  fn field_cipher_rejects_wrong_key_short_and_modified_blobs() {
    let cipher = FieldCipher::new(&[1u8; 32]);
    let blob = cipher.seal(b"secret text", b"id-1").unwrap();

    assert!(FieldCipher::new(&[2u8; 32]).open(&blob, b"id-1").is_err(), "wrong key");
    assert!(cipher.open(&blob[..NONCE_LEN - 1], b"id-1").is_err(), "shorter than a nonce");
    assert!(cipher.open(&[], b"id-1").is_err(), "empty blob");

    let mut flipped = blob.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(cipher.open(&flipped, b"id-1").is_err(), "modified ciphertext");
  }

  #[test]
  fn field_cipher_output_is_randomised_and_does_not_leak_the_text() {
    let cipher = FieldCipher::new(&[1u8; 32]);
    let a = cipher.seal(b"same text", b"id").unwrap();
    let b = cipher.seal(b"same text", b"id").unwrap();
    assert_ne!(a, b, "fresh nonce per call");
    assert!(!a.windows(9).any(|w| w == b"same text"));
    assert_eq!(a.len(), NONCE_LEN + 9 + 16);
  }

  #[test]
  fn field_cipher_handles_empty_text() {
    let cipher = FieldCipher::new(&[1u8; 32]);
    let blob = cipher.seal(b"", b"id").unwrap();
    assert_eq!(cipher.open(&blob, b"id").unwrap(), Vec::<u8>::new());
  }

  #[test]
  fn corrupted_vault_is_reported() {
    let salt = random_salt();
    let keys = derive_keys("pw", &salt).unwrap();
    let blob = seal_secrets(&keys.vault_key, &Secrets::new(b"id", &[1u8; 32])).unwrap();
    let mut damaged = blob.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0xff;
    // An authentication failure is indistinguishable from a wrong password, by design.
    assert!(matches!(open_secrets(&keys.vault_key, &damaged), Err(AppError::WrongPassword)));
  }

  #[test]
  fn empty_password_still_derives_distinct_keys() {
    // The UI enforces a minimum length; the primitive itself must not misbehave on edge input.
    let salt = random_salt();
    let keys = derive_keys("", &salt).unwrap();
    assert_ne!(keys.vault_key, [0u8; 32]);
  }
}
