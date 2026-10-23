use std::{ fs, path::Path };
use thiserror::Error;
use libp2p::identity::{Keypair, PublicKey};

#[derive(Debug, Error)]
pub enum IdentityError {
  #[error("Failed to access identity file")]
  Io(#[from] std::io::Error),
  #[error("Failed to decode identity key: {0}")]
  InvalidKey(#[from] libp2p::identity::DecodingError),
  #[error("Failed to sign data with given key: {0}")]
  Signing(#[from] libp2p::identity::SigningError),
}

pub fn create(path: &Path) -> Result<Keypair, IdentityError> {
  let keypair = Keypair::generate_ed25519();
  let bytes = keypair.to_protobuf_encoding()?;
  fs::write(path, bytes)?;
  Ok(keypair)
}

pub fn load(path: &Path) -> Result<Keypair, IdentityError> {
  let bytes = fs::read(path)?;
  let keypair = Keypair::from_protobuf_encoding(&bytes)?;
  Ok(keypair)
}

pub fn load_or_create(path: &Path) -> Result<Keypair, IdentityError> {
  // This should be made more robust
  // It should figure out why load failed before falling back to create
  // If, for instance, the drive is unavailable for whatever reason, we
  // shouldn't try to create a new keypair immediately. We should wait, try again,
  // and if it fails again (maybe 3 times), try to create a new one.
  load(path).or_else(|_| create(path))
}

pub fn sign(data: &[u8], keypair: &Keypair) -> Result<Vec<u8>, IdentityError> {
  Ok(keypair.sign(data)?)
}

pub fn verify(data: &[u8], signature: &[u8], public_key: &PublicKey) -> bool {
  public_key.verify(data, signature)
}
