//! @file schema.rs
//! @brief Database schema and migrations.
//!
//! The version is kept in SQLite's `PRAGMA user_version`. To change the schema:
//! add a `V2` constant, extend `migrate` with `if version < 2 { ... }` and bump
//! `LATEST_VERSION`. Never edit an already released version.

use rusqlite::Connection;

/// Schema version this build expects.
pub const LATEST_VERSION: i64 = 3;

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

/// V2: groups become a signed op log (see `chat::group_log`).
///  - `groups.rev`   counts local changes of the log; `group_peers.synced_rev` records the
///                   `rev` a peer last acknowledged, so we know whom we still owe an update.
///  - `groups.hidden` the user deleted the group but leave/removal notices are still owed.
///  - `group_peers`  everybody who must hear about changes: current members AND people who were
///                   removed (or whom we left) until they acknowledged it.
///  - Groups from V1 have no signed history, so they are frozen: readable, no longer synced.
const V2: &str = r#"
BEGIN;
ALTER TABLE groups ADD COLUMN rev    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
UPDATE groups SET active = 0;

CREATE TABLE group_ops (
  group_id  TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  op_id     TEXT    NOT NULL,
  lamport   INTEGER NOT NULL,
  actor     TEXT    NOT NULL,
  body      BLOB    NOT NULL,   -- JSON of OpKind, exactly as signed
  signature BLOB    NOT NULL,
  PRIMARY KEY (group_id, op_id)
);

CREATE TABLE group_peers (
  group_id   TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  peer_id    TEXT    NOT NULL,
  enc_public BLOB    NOT NULL,
  addrs      TEXT    NOT NULL DEFAULT '[]',
  synced_rev INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (group_id, peer_id)
);
COMMIT;
"#;

/// V3: per-recipient delivery state of outgoing group messages. A row exists for every member
/// a message was addressed to; `pending` rows are re-sent when that member reconnects.
const V3: &str = r#"
BEGIN;
CREATE TABLE message_delivery (
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  peer_id    TEXT NOT NULL,
  state      TEXT NOT NULL DEFAULT 'pending',  -- pending | delivered | read
  PRIMARY KEY (message_id, peer_id)
);
CREATE INDEX idx_delivery_peer ON message_delivery (peer_id, state);
COMMIT;
"#;

/// @brief Brings the database up to `LATEST_VERSION`.
pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
  let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
  if version < 1 {
    conn.execute_batch(V1)?;
  }
  if version < 2 {
    conn.execute_batch(V2)?;
  }
  if version < 3 {
    conn.execute_batch(V3)?;
  }
  // if version < 4 { conn.execute_batch(V4)?; }
  conn.pragma_update(None, "user_version", LATEST_VERSION)?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn upgrading_a_v1_database_freezes_its_groups_and_adds_the_log_tables() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(V1).unwrap();
    conn.pragma_update(None, "user_version", 1).unwrap();
    conn.execute("INSERT INTO groups (id, name, created_by, epoch, active, created_at) VALUES ('g', 'Old', 'p', 3, 1, 0)", []).unwrap();

    migrate(&conn).unwrap();

    let (active, rev): (i64, i64) = conn.query_row("SELECT active, rev FROM groups WHERE id = 'g'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((active, rev), (0, 0), "a V1 group has no signed history, so it is read-only");
    conn.execute("INSERT INTO group_ops VALUES ('g', 'o', 1, 'p', x'00', x'00')", []).unwrap();
    conn.execute("INSERT INTO group_peers (group_id, peer_id, enc_public) VALUES ('g', 'q', x'00')", []).unwrap();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(version, LATEST_VERSION);
  }
}
