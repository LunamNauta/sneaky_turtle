//! @file error.rs
//! @brief Application-wide error type.
//!
//! Every Tauri command returns `AppResult<T>`. The error is serialized to a plain
//! string so the React side can show `error.message` directly in a toast.

use serde::{ Serialize, Serializer };
use thiserror::Error;

use crate::crypto::{ encryption::EncryptionError, identity::IdentityError };

/// @brief All failures that can reach the UI.
#[derive(Debug, Error)]
pub enum AppError {
  /// User-facing validation problem. The message is shown verbatim.
  #[error("{0}")]
  Invalid(String),
  /// A command needing an unlocked account ran while logged out.
  #[error("You are not logged in")]
  Locked,
  #[error("An account already exists on this device")]
  AccountExists,
  #[error("No account exists on this device")]
  NoAccount,
  #[error("Wrong password")]
  WrongPassword,
  #[error("{0} not found")]
  NotFound(String),
  #[error("Database error: {0}")]
  Db(#[from] rusqlite::Error),
  #[error("Storage error: {0}")]
  Io(#[from] std::io::Error),
  #[error("Identity error: {0}")]
  Identity(#[from] IdentityError),
  #[error("Encryption error: {0}")]
  Encryption(#[from] EncryptionError),
  /// Connectivity problem (unreachable, timed out, rejected by peer...).
  #[error("{0}")]
  Network(String),
  /// A bug or corrupted state; not actionable by the user.
  #[error("Internal error: {0}")]
  Internal(String),
}

impl Serialize for AppError {
  fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&self.to_string())
  }
}

/// @brief Shorthand used throughout the backend.
pub type AppResult<T> = Result<T, AppError>;
