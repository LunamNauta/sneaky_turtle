//! @file encryption.rs
//! @brief Application-layer end-to-end encryption ("sealed box").
//!
//! libp2p's Noise transport already encrypts every connection hop. This layer sits
//! on top so message *contents* stay encrypted to the recipient's key even if a
//! relay or a future transport is involved. Each message uses a fresh ephemeral
//! X25519 key, so a leaked long-term key of the sender never exposes past traffic.
//!
//! Sender authenticity is NOT provided here; the envelope signature (see
//! `chat::seal`) covers that using the Ed25519 identity key.

use chacha20poly1305::{
  aead::{ Aead, AeadCore, KeyInit, OsRng },
  XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use serde::{ Deserialize, Serialize };
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{ EphemeralSecret, PublicKey, StaticSecret };

/// @brief Failures of the sealed-box operations.
#[derive(Debug, Error)]
pub enum EncryptionError {
  #[error("Encryption failed")]
  Encryption,
  #[error("Decryption failed: Invalid key or modified ciphertext")]
  Decryption,
  #[error("Key derivation failed")]
  KeyDerivation,
}

/// @brief Everything the recipient needs (besides its own secret key) to decrypt.
/// @note  Serializable because it travels inside the network envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedData {
  /// Sender's one-time X25519 public key.
  pub ephemeral_public_key: [u8; 32],
  /// 192-bit XChaCha nonce (random, safe to generate per message).
  pub nonce: [u8; 24],
  /// AEAD ciphertext including the 16-byte Poly1305 tag.
  pub ciphertext: Vec<u8>,
}

/// @brief Turns a raw X25519 shared secret into a 256-bit AEAD key via HKDF-SHA256.
/// @param shared_secret Output of the Diffie-Hellman exchange.
/// @return 32-byte symmetric key bound to this protocol version.
fn derive_ephemeral_key(shared_secret: &[u8]) -> Result<[u8; 32], EncryptionError> {
  let mut key = [0u8; 32];

  // Salt and info strings domain-separate this key from any other use of the secret.
  let hkdf = Hkdf::<Sha256>::new(
    Some(b"sneaky_turtle-encryption-v1"),
    shared_secret,
  );
  hkdf.expand(b"xchacha20poly1305-key", &mut key)
    .map_err(|_| EncryptionError::KeyDerivation)?;

  Ok(key)
}

/// @brief Generates a long-term X25519 key pair for receiving encrypted messages.
/// @return (secret, public). The secret must only ever be stored encrypted.
pub fn generate_encryption_keys() -> (StaticSecret, PublicKey) {
  let secret = StaticSecret::random_from_rng(OsRng);
  let public = PublicKey::from(&secret);
  (secret, public)
}

/// @brief Encrypts `data` so only the holder of `recipient_public_key` can read it.
/// @param data                 Plaintext bytes.
/// @param recipient_public_key Recipient's long-term X25519 public key.
/// @return Ephemeral key + nonce + ciphertext.
pub fn encrypt(data: &[u8], recipient_public_key: &PublicKey) -> Result<EncryptedData, EncryptionError> {
  let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
  let ephemeral_public_key = PublicKey::from(&ephemeral_secret);

  let shared_secret = ephemeral_secret.diffie_hellman(recipient_public_key);
  // An all-zero result means the peer supplied a low-order point; refuse it.
  if shared_secret.as_bytes() == &[0u8; 32] {
    return Err(EncryptionError::KeyDerivation);
  }

  let key = derive_ephemeral_key(shared_secret.as_bytes())?;
  let cipher = XChaCha20Poly1305::new((&key).into());

  let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
  let mut nonce_bytes = [0u8; 24];
  nonce_bytes.copy_from_slice(&nonce);

  let ciphertext = cipher.encrypt(&nonce, data)
    .map_err(|_| EncryptionError::Encryption)?;

  Ok(EncryptedData {
    ephemeral_public_key: *ephemeral_public_key.as_bytes(),
    nonce: nonce_bytes,
    ciphertext,
  })
}

/// @brief Decrypts data produced by `encrypt`.
/// @param data                 Encrypted payload.
/// @param recipient_secret_key Our long-term X25519 secret.
/// @return Plaintext, or `Decryption` if the key is wrong or the data was tampered with.
pub fn decrypt(data: &EncryptedData, recipient_secret_key: &StaticSecret) -> Result<Vec<u8>, EncryptionError> {
  let ephemeral_public_key = PublicKey::from(data.ephemeral_public_key);

  let shared_secret = recipient_secret_key.diffie_hellman(&ephemeral_public_key);
  if shared_secret.as_bytes() == &[0u8; 32] {
    return Err(EncryptionError::KeyDerivation);
  }

  let key = derive_ephemeral_key(shared_secret.as_bytes())?;
  let cipher = XChaCha20Poly1305::new((&key).into());

  cipher.decrypt(
    XNonce::from_slice(data.nonce.as_slice()),
    data.ciphertext.as_ref(),
  ).map_err(|_| EncryptionError::Decryption)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn round_trip() {
    let (secret, public) = generate_encryption_keys();
    let sealed = encrypt(b"hello turtle", &public).unwrap();
    assert_eq!(decrypt(&sealed, &secret).unwrap(), b"hello turtle");
  }

  #[test]
  fn tampering_is_detected() {
    let (secret, public) = generate_encryption_keys();
    let mut sealed = encrypt(b"hello turtle", &public).unwrap();
    sealed.ciphertext[0] ^= 1;
    assert!(decrypt(&sealed, &secret).is_err());
  }

  #[test]
  fn wrong_recipient_cannot_read() {
    let (_, public) = generate_encryption_keys();
    let (other_secret, _) = generate_encryption_keys();
    let sealed = encrypt(b"secret", &public).unwrap();
    assert!(decrypt(&sealed, &other_secret).is_err());
  }

  // ------------------------------------------------------------------------------------------
  // The three documented test cases (see the project's test plan, section "Test cases").
  // ------------------------------------------------------------------------------------------

  /// TC-1: a normal message survives the round trip and has the documented sizes.
  #[test]
  fn tc1_normal_message_round_trip() {
    let (secret, public) = generate_encryption_keys();
    let sealed = encrypt(b"hello turtle", &public).expect("encrypt must succeed");

    assert_eq!(sealed.ciphertext.len(), 12 + 16, "plaintext length + 16-byte Poly1305 tag");
    assert_eq!(sealed.nonce.len(), 24);
    assert_ne!(sealed.ephemeral_public_key, *public.as_bytes(), "must use a one-time key, not the long-term one");
    assert!(
      !sealed.ciphertext.windows(12).any(|w| w == b"hello turtle"),
      "plaintext must not appear in the ciphertext"
    );
    assert_eq!(decrypt(&sealed, &secret).expect("decrypt"), b"hello turtle");
  }

  /// TC-2: every call uses fresh randomness, so identical messages never look identical.
  #[test]
  fn tc2_each_message_uses_fresh_randomness() {
    let (secret, public) = generate_encryption_keys();
    let a = encrypt(b"hello turtle", &public).unwrap();
    let b = encrypt(b"hello turtle", &public).unwrap();

    assert_ne!(a.ephemeral_public_key, b.ephemeral_public_key);
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_eq!(decrypt(&a, &secret).unwrap(), b"hello turtle");
    assert_eq!(decrypt(&b, &secret).unwrap(), b"hello turtle");
  }

  /// TC-3: a low-order (all-zero) recipient key is refused instead of producing a weak key.
  #[test]
  fn tc3_low_order_recipient_key_is_rejected() {
    let zero_key = PublicKey::from([0u8; 32]);
    let result = encrypt(b"hello turtle", &zero_key);
    assert!(matches!(result, Err(EncryptionError::KeyDerivation)), "got {result:?}");
  }

  // ------------------------------------------------------------------------------------------
  // More cases
  // ------------------------------------------------------------------------------------------

  #[test]
  fn empty_plaintext_round_trips() {
    let (secret, public) = generate_encryption_keys();
    let sealed = encrypt(b"", &public).unwrap();
    assert_eq!(sealed.ciphertext.len(), 16, "only the tag");
    assert_eq!(decrypt(&sealed, &secret).unwrap(), Vec::<u8>::new());
  }

  #[test]
  fn large_plaintext_round_trips() {
    let (secret, public) = generate_encryption_keys();
    let data: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    let sealed = encrypt(&data, &public).unwrap();
    assert_eq!(sealed.ciphertext.len(), data.len() + 16);
    assert_eq!(decrypt(&sealed, &secret).unwrap(), data);
  }

  #[test]
  fn unicode_text_round_trips() {
    let (secret, public) = generate_encryption_keys();
    let text = "héllo 🐢 مرحبا 你好";
    let sealed = encrypt(text.as_bytes(), &public).unwrap();
    assert_eq!(String::from_utf8(decrypt(&sealed, &secret).unwrap()).unwrap(), text);
  }

  #[test]
  fn every_modified_field_is_detected() {
    let (secret, public) = generate_encryption_keys();
    let good = encrypt(b"hello turtle", &public).unwrap();

    let mut bad_nonce = good.clone();
    bad_nonce.nonce[0] ^= 0x80;
    assert!(matches!(decrypt(&bad_nonce, &secret), Err(EncryptionError::Decryption)));

    // A different (valid) one-time key derives a different shared secret.
    let mut bad_key = good.clone();
    bad_key.ephemeral_public_key = *generate_encryption_keys().1.as_bytes();
    assert!(matches!(decrypt(&bad_key, &secret), Err(EncryptionError::Decryption)));

    let mut truncated = good.clone();
    truncated.ciphertext.pop();
    assert!(decrypt(&truncated, &secret).is_err());

    let mut extended = good.clone();
    extended.ciphertext.push(0);
    assert!(decrypt(&extended, &secret).is_err());

    let mut empty = good.clone();
    empty.ciphertext.clear();
    assert!(decrypt(&empty, &secret).is_err());

    // The untouched original still works: the checks above did not damage anything shared.
    assert!(decrypt(&good, &secret).is_ok());
  }

  #[test]
  fn low_order_ephemeral_key_is_rejected_on_decrypt() {
    let (secret, public) = generate_encryption_keys();
    let mut sealed = encrypt(b"x", &public).unwrap();
    sealed.ephemeral_public_key = [0u8; 32];
    assert!(matches!(decrypt(&sealed, &secret), Err(EncryptionError::KeyDerivation)));
  }

  #[test]
  fn wire_format_survives_json() {
    // EncryptedData travels inside the network envelope, so it must serialise losslessly.
    let (secret, public) = generate_encryption_keys();
    let sealed = encrypt(b"over the wire", &public).unwrap();
    let json = serde_json::to_vec(&sealed).unwrap();
    let back: EncryptedData = serde_json::from_slice(&json).unwrap();
    assert_eq!(decrypt(&back, &secret).unwrap(), b"over the wire");
  }

  #[test]
  fn generated_keys_are_unique_and_consistent() {
    let (s1, p1) = generate_encryption_keys();
    let (_, p2) = generate_encryption_keys();
    assert_ne!(p1.as_bytes(), p2.as_bytes());
    assert_eq!(PublicKey::from(&s1).as_bytes(), p1.as_bytes());
  }

  #[test]
  fn key_derivation_is_deterministic_and_input_sensitive() {
    let a = derive_ephemeral_key(&[1u8; 32]).unwrap();
    assert_eq!(a, derive_ephemeral_key(&[1u8; 32]).unwrap());
    assert_ne!(a, derive_ephemeral_key(&[2u8; 32]).unwrap());
    assert_ne!(a, [0u8; 32]);
  }
}
