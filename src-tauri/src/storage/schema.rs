//! @file schema.rs
//! @brief Database schema and migrations.
//!
//! The version is kept in SQLite's `PRAGMA user_version`. To change the schema:
//! add a `V2` constant, extend `migrate` with `if version < 2 { ... }` and bump
//! `LATEST_VERSION`. Never edit an already released version.

use rusqlite::Connection;

/// Schema version this build expects.
pub const LATEST_VERSION: i64 = 1;

const V1: &str = r#"
BEGIN;

-- Exactly one account per device (id is pinned to 1).
CREATE TABLE account (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  username        TEXT    NOT NULL,
  peer_id         TEXT    NOT NULL,
  identity_public BLOB    NOT NULL,  -- libp2p public key, protobuf encoded
  enc_public      BLOB    NOT NULL,  -- X25519 public key
  kdf_salt        BLOB    NOT NULL,  -- Argon2 salt
  vault           BLOB    NOT NULL,  -- encrypted private keys (see crypto::vault)
  created_at      INTEGER NOT NULL
);

CREATE TABLE contacts (
  peer_id         TEXT    PRIMARY KEY,
  display_name    TEXT    NOT NULL,
  identity_public BLOB    NOT NULL,
  enc_public      BLOB    NOT NULL,
  addrs           TEXT    NOT NULL DEFAULT '[]',   -- JSON array of multiaddrs
  state           TEXT    NOT NULL,                -- pending_out | pending_in | accepted
  accept_notified INTEGER NOT NULL DEFAULT 1,      -- 0 = we accepted but the peer has not been told yet
  created_at      INTEGER NOT NULL
);

CREATE TABLE groups (
  id         TEXT    PRIMARY KEY,
  name       TEXT    NOT NULL,
  created_by TEXT    NOT NULL,
  epoch      INTEGER NOT NULL DEFAULT 1,           -- bumped on every admin change
  active     INTEGER NOT NULL DEFAULT 1,           -- 0 once we left or were removed
  created_at INTEGER NOT NULL
);

CREATE TABLE group_members (
  group_id        TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  peer_id         TEXT    NOT NULL,
  display_name    TEXT    NOT NULL,
  identity_public BLOB    NOT NULL,
  enc_public      BLOB    NOT NULL,
  addrs           TEXT    NOT NULL DEFAULT '[]',
  is_admin        INTEGER NOT NULL DEFAULT 0,
  synced_epoch    INTEGER NOT NULL DEFAULT 0,      -- last group epoch this member acknowledged
  PRIMARY KEY (group_id, peer_id)
);

CREATE TABLE messages (
  id              TEXT    PRIMARY KEY,             -- UUID chosen by the sender; used for de-duplication
  conversation    TEXT    NOT NULL,                -- 'dm:<peer_id>' or 'grp:<group_id>'
  sender          TEXT    NOT NULL,                -- peer id
  body            BLOB    NOT NULL,                -- encrypted at rest
  ts              INTEGER NOT NULL,                -- local time in ms
  outgoing        INTEGER NOT NULL,
  status          TEXT    NOT NULL,                -- sending|sent|delivered|read|failed|received
  receipt_pending INTEGER NOT NULL DEFAULT 0       -- incoming message read locally, receipt not delivered yet
);
CREATE INDEX idx_messages_conversation ON messages (conversation, ts);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

COMMIT;
"#;

/// @brief Brings the database up to `LATEST_VERSION`.
pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
  let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
  if version < 1 {
    conn.execute_batch(V1)?;
  }
  // if version < 2 { conn.execute_batch(V2)?; }
  conn.pragma_update(None, "user_version", LATEST_VERSION)?;
  Ok(())
}
