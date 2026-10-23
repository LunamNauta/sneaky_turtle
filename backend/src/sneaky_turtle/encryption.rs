use chacha20poly1305::{
  aead::{ Aead, AeadCore, KeyInit, OsRng },
  XChaCha20Poly1305, XNonce,
};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use hkdf::Hkdf;
use sha2::Sha256;

#[derive(Debug, Error)]
pub enum EncryptionError {
  #[error("Encryption failed")]
  Encryption,
  #[error("Decryption failed: Invalid key or modified ciphertext")]
  Decryption,
  #[error("Key derivation failed")]
  KeyDerivation,
}

pub struct EncryptedData {
  pub ephemeral_public_key: [u8; 32],
  pub nonce: [u8; 24],
  pub ciphertext: Vec<u8>,
}

fn derive_ephemeral_key(shared_secret: &[u8]) -> Result<[u8; 32], EncryptionError> {
  let mut key = [0u8; 32];

  let hkdf = Hkdf::<Sha256>::new(
    Some(b"sneaky_turtle-encryption-v1"),
    shared_secret,
  );
  hkdf.expand(b"xchacha20poly1305-key", &mut key)
    .map_err(|_| EncryptionError::KeyDerivation)?;

  Ok(key)
}

pub fn generate_encryption_keys() -> (StaticSecret, PublicKey) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (secret, public)
}

pub fn encrypt(data: &[u8], recipient_public_key: &PublicKey) -> Result<EncryptedData, EncryptionError> {
  let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
  let ephemeral_public_key = PublicKey::from(&ephemeral_secret);

  let shared_secret = ephemeral_secret.diffie_hellman(recipient_public_key);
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

pub fn decrypt(data: &EncryptedData, recipient_secret_key: &StaticSecret,) -> Result<Vec<u8>, EncryptionError> {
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
