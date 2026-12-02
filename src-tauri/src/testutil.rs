//! @file testutil.rs
//! @brief Helpers for unit tests: complete in-memory accounts that need no Tauri app or network.

use std::sync::Arc;

use crate::{
  chat::ratelimit::Limits,
  crypto::{ encryption, identity, vault::FieldCipher },
  events::Events,
  state::Core,
  storage::Db,
};

/// @brief A fresh account with its own keys and an in-memory database.
pub fn test_core(name: &str) -> Arc<Core> {
  let keypair = identity::generate();
  let (enc_secret, enc_public) = encryption::generate_encryption_keys();
  Arc::new(Core {
    db: Db::open_in_memory().expect("in-memory database"),
    cipher: FieldCipher::new(&[9u8; 32]),
    peer_id: keypair.public().to_peer_id(),
    keypair,
    enc_secret,
    enc_public,
    username: name.to_string(),
    events: Events::disabled(),
    limits: Limits::default(),
  })
}
