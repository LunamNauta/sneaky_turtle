//! @file state.rs
//! @brief Application state shared between Tauri commands and the network task.
//!
//! Layout:
//!   AppState  - lives for the whole process (database + optional session)
//!    └ Session - exists only while an account is unlocked
//!       ├ Core  - keys, database, event sink (no networking)
//!       └ node  - handle to the libp2p task (replaceable, see `restart_node`)

use std::sync::{ Arc, RwLock };

use libp2p::{ identity::Keypair, PeerId };
use tauri::AppHandle;
use x25519_dalek::{ PublicKey as X25519Public, StaticSecret };

use crate::{
  chat::ratelimit::Limits,
  crypto::vault::FieldCipher,
  error::{ AppError, AppResult },
  events::Events,
  network::node::{ self, NodeHandle },
  storage::{ settings::AppSettings, Db },
};

/// @brief Everything the logged-in account needs that does not depend on the network.
///        Shared (`Arc`) between UI commands and the node task.
pub struct Core {
  pub db: Db,
  /// Encrypts message bodies in the database.
  pub cipher: FieldCipher,
  /// Ed25519 identity: signs envelopes, authenticates us to peers.
  pub keypair: Keypair,
  /// X25519 secret: decrypts messages addressed to us.
  pub enc_secret: StaticSecret,
  pub enc_public: X25519Public,
  pub peer_id: PeerId,
  pub username: String,
  pub events: Events,
  /// Abuse protection for requests from strangers.
  pub limits: Limits,
}

/// @brief An unlocked account together with its running network node.
pub struct Session {
  pub core: Arc<Core>,
  node: RwLock<NodeHandle>,
}

impl Session {
  pub fn new(core: Arc<Core>, node: NodeHandle) -> Self {
    Self { core, node: RwLock::new(node) }
  }

  /// @brief Current node handle (cloned, so no lock is held by the caller).
  pub fn node(&self) -> NodeHandle {
    self.node.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  /// @brief Stops the node and starts a new one with `settings`.
  pub async fn restart_node(&self, settings: &AppSettings) -> AppResult<()> {
    self.node().shutdown_and_wait().await;
    let fresh = node::spawn(self.core.clone(), settings).map_err(AppError::Network)?;
    *self.node.write().unwrap_or_else(|e| e.into_inner()) = fresh;
    Ok(())
  }
}

/// @brief Process-wide state registered with `app.manage(..)`.
pub struct AppState {
  /// Opened at startup so we can tell whether an account exists before login.
  pub db: Db,
  pub app: AppHandle,
  pub session: tokio::sync::RwLock<Option<Arc<Session>>>,
}

impl AppState {
  pub fn new(db: Db, app: AppHandle) -> Self {
    Self { db, app, session: tokio::sync::RwLock::new(None) }
  }

  /// @brief The active session, or `Locked` if nobody is logged in.
  pub async fn session(&self) -> AppResult<Arc<Session>> {
    self.session.read().await.clone().ok_or(AppError::Locked)
  }
}
