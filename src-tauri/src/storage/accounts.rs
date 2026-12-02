//! @file accounts.rs
//! @brief The single local account row.

use rusqlite::{ params, Connection, OptionalExtension };

use crate::error::AppResult;

/// @brief Stored account. Private keys are only present inside the encrypted `vault`.
#[derive(Clone, Debug)]
pub struct AccountRow {
  pub username: String,
  pub peer_id: String,
  pub identity_public: Vec<u8>,
  pub enc_public: Vec<u8>,
  pub kdf_salt: Vec<u8>,
  pub vault: Vec<u8>,
  pub created_at: i64,
}

/// @brief Loads the account, if one exists.
pub fn get(conn: &Connection) -> AppResult<Option<AccountRow>> {
  let row = conn
    .query_row(
      "SELECT username, peer_id, identity_public, enc_public, kdf_salt, vault, created_at
       FROM account WHERE id = 1",
      [],
      |r| {
        Ok(AccountRow {
          username: r.get(0)?,
          peer_id: r.get(1)?,
          identity_public: r.get(2)?,
          enc_public: r.get(3)?,
          kdf_salt: r.get(4)?,
          vault: r.get(5)?,
          created_at: r.get(6)?,
        })
      },
    )
    .optional()?;
  Ok(row)
}

/// @brief Replaces the salt and vault in one statement (password change).
pub fn update_vault(conn: &Connection, salt: &[u8], vault: &[u8]) -> AppResult<()> {
  conn.execute("UPDATE account SET kdf_salt = ?1, vault = ?2 WHERE id = 1", params![salt, vault])?;
  Ok(())
}

/// @brief Stores the account. Fails if one already exists (primary key).
pub fn insert(conn: &Connection, row: &AccountRow) -> AppResult<()> {
  conn.execute(
    "INSERT INTO account (id, username, peer_id, identity_public, enc_public, kdf_salt, vault, created_at)
     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    params![
      row.username, row.peer_id, row.identity_public, row.enc_public,
      row.kdf_salt, row.vault, row.created_at
    ],
  )?;
  Ok(())
}
