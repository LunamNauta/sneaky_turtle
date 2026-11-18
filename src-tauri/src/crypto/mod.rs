//! @file crypto/mod.rs
//! @brief Cryptographic building blocks.
//!
//! - `identity`   : Ed25519 identity (libp2p keypair) - signing and verification.
//! - `encryption` : X25519 + XChaCha20-Poly1305 "sealed box" for message bodies.
//! - `vault`      : password-derived keys that protect secrets and messages at rest.

pub mod encryption;
pub mod identity;
pub mod vault;
