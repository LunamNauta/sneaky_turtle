//! @file account.rs
//! @brief Usecase-002 (Account Creation) and login/logout.

use std::sync::Arc;

use libp2p::identity::Keypair;
use tauri::State;
use x25519_dalek::{ PublicKey as X25519Public, StaticSecret };

use crate::{
  chat::{ now_ms, ratelimit::Limits },
  crypto::{ encryption, identity, vault::{ self, FieldCipher, Secrets } },
  dto::{ self, AccountInfo, AccountStatus },
  error::{ AppError, AppResult },
  events::Events,
  network::node::{ self, NodeHandle },
  state::{ AppState, Core, Session },
  storage::{ accounts::{ self, AccountRow }, settings },
};

/// Key material that exists only in memory while logged in.
struct Unlocked {
  keypair: Keypair,
  enc_secret: StaticSecret,
  db_key: [u8; 32],
}

fn validate_username(name: &str) -> AppResult<String> {
  let name = name.trim();
  let len = name.chars().count();
  if !(2..=32).contains(&len) {
    return Err(AppError::Invalid("Username must be 2 to 32 characters long".into()));
  }
  if !name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.')) {
    return Err(AppError::Invalid("Username may only contain letters, numbers, spaces and _ - .".into()));
  }
  Ok(name.to_string())
}

fn validate_password(password: &str) -> AppResult<()> {
  let len = password.chars().count();
  if !(8..=128).contains(&len) {
    return Err(AppError::Invalid("Password must be 8 to 128 characters long".into()));
  }
  Ok(())
}

/// Generates keys and the encrypted account row (CPU heavy: run via `spawn_blocking`).
/// Nothing is persisted here, so a failure leaves no partial account behind.
fn build_account(username: String, password: String) -> AppResult<(AccountRow, Unlocked)> {
  let keypair = identity::generate();
  let (enc_secret, enc_public) = encryption::generate_encryption_keys();

  let salt = vault::random_salt();
  let keys = vault::derive_keys(&password, &salt)?;
  let data_key = vault::random_data_key();
  let secrets = Secrets::new(&identity::encode_keypair(&keypair)?, &enc_secret.to_bytes()).with_data_key(&data_key);
  let vault_blob = vault::seal_secrets(&keys.vault_key, &secrets)?;

  let public = keypair.public();
  let row = AccountRow {
    username,
    peer_id: public.to_peer_id().to_string(),
    identity_public: identity::encode_public(&public),
    enc_public: enc_public.as_bytes().to_vec(),
    kdf_salt: salt.to_vec(),
    vault: vault_blob,
    created_at: now_ms(),
  };
  Ok((row, Unlocked { keypair, enc_secret, db_key: data_key }))
}

/// Decrypts the vault with the password (CPU heavy: run via `spawn_blocking`).
fn unlock(row: &AccountRow, password: &str) -> AppResult<Unlocked> {
  let keys = vault::derive_keys(password, &row.kdf_salt)?;
  let secrets = vault::open_secrets(&keys.vault_key, &row.vault)?; // WrongPassword on failure
  let (identity_bytes, x25519) = secrets.decode()?;
  // Legacy vaults have no data key: the password-derived key sealed their messages.
  let db_key = secrets.data_key()?.unwrap_or(keys.db_key);
  let keypair = identity::decode_keypair(&identity_bytes)?;

  if keypair.public().to_peer_id().to_string() != row.peer_id {
    return Err(AppError::Internal("account data is inconsistent".into()));
  }
  Ok(Unlocked { keypair, enc_secret: StaticSecret::from(x25519), db_key })
}

/// Builds the `Core`, starts the network node and stores the session.
async fn start_session(state: &AppState, row: &AccountRow, unlocked: Unlocked) -> AppResult<AccountInfo> {
  let public = unlocked.keypair.public();
  let enc_public = X25519Public::from(&unlocked.enc_secret);

  let core = Arc::new(Core {
    db: state.db.clone(),
    cipher: FieldCipher::new(&unlocked.db_key),
    peer_id: public.to_peer_id(),
    keypair: unlocked.keypair,
    enc_secret: unlocked.enc_secret,
    enc_public,
    username: row.username.clone(),
    events: Events::new(state.app.clone()),
    limits: Limits::default(),
  });

  let net_settings = state.db.with(|c| settings::load(c))?;
  // A network problem must never lock the user out of their own account (the account row
  // is already saved at this point). Continue with an offline handle and report the reason.
  let (node, network_error) = match node::spawn(core.clone(), &net_settings) {
    Ok(node) => (node, None),
    Err(reason) => {
      log::error!("network could not start: {reason}");
      (NodeHandle::offline(), Some(reason))
    }
  };

  let mut info = dto::account_info(&core);
  info.network_error = network_error;
  *state.session.write().await = Some(Arc::new(Session::new(core, node)));
  Ok(info)
}

/// @brief Tells the UI which screen to show first.
#[tauri::command]
pub async fn account_status(state: State<'_, AppState>) -> AppResult<AccountStatus> {
  let row = state.db.with(|c| accounts::get(c))?;
  let unlocked = state.session.read().await.is_some();
  Ok(AccountStatus { exists: row.is_some(), unlocked, username: row.map(|r| r.username) })
}

/// @brief Info about the unlocked account (used when the UI reloads while the backend keeps running).
#[tauri::command]
pub async fn account_info(state: State<'_, AppState>) -> AppResult<AccountInfo> {
  let session = state.session().await?;
  Ok(dto::account_info(&session.core))
}

/// @brief Usecase-002: validates input, generates keys, stores the encrypted account, logs in.
#[tauri::command]
pub async fn create_account(state: State<'_, AppState>, username: String, password: String) -> AppResult<AccountInfo> {
  let username = validate_username(&username)?;
  validate_password(&password)?;
  if state.db.with(|c| accounts::get(c))?.is_some() {
    return Err(AppError::AccountExists);
  }

  let (row, unlocked) = tokio::task::spawn_blocking(move || build_account(username, password))
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

  state.db.with(|c| accounts::insert(c, &row))?;
  start_session(&state, &row, unlocked).await
}

/// @brief Usecase-001 alternative 1A: unlock an existing account.
#[tauri::command]
pub async fn login(state: State<'_, AppState>, password: String) -> AppResult<AccountInfo> {
  if let Some(session) = state.session.read().await.clone() {
    return Ok(dto::account_info(&session.core)); // already unlocked
  }
  let row = state.db.with(|c| accounts::get(c))?.ok_or(AppError::NoAccount)?;

  let row_for_task = row.clone();
  let unlocked = tokio::task::spawn_blocking(move || unlock(&row_for_task, &password))
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

  start_session(&state, &row, unlocked).await
}

/// @brief Stops the network and wipes the keys from memory (by dropping the session).
#[tauri::command]
pub async fn logout(state: State<'_, AppState>) -> AppResult<()> {
  if let Some(session) = state.session.write().await.take() {
    session.node().shutdown_and_wait().await;
  }
  Ok(())
}

/// @brief Changes the password. The old one must be correct; messages are not re-encrypted
///        because they are sealed with the vault's data key, not with the password.
#[tauri::command]
pub async fn change_password(state: State<'_, AppState>, old_password: String, new_password: String) -> AppResult<()> {
  state.session().await?; // must be logged in
  validate_password(&new_password)?;
  if old_password == new_password {
    return Err(AppError::Invalid("The new password must be different from the current one".into()));
  }
  let row = state.db.with(|c| accounts::get(c))?.ok_or(AppError::NoAccount)?;

  let (salt, vault_blob) = tokio::task::spawn_blocking(move || {
    vault::change_password(&old_password, &new_password, &row.kdf_salt, &row.vault)
  })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

  state.db.with(|c| accounts::update_vault(c, &salt, &vault_blob))
}
