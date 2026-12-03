//! @file groups.rs
//! @brief Group metadata, membership and the signed op log behind it.
//!
//! Groups have no server. Every device keeps the full op log of each of its groups
//! (`group_ops`) and derives name and member list from it (`chat::group_log::fold`).
//! `groups` and `group_members` are that derived state, rewritten by
//! `chat::group_sync::materialize` whenever the log changes. `group_peers` remembers whom we
//! still owe the log to.

use rusqlite::{ params, Connection, OptionalExtension, Row };

use crate::{ error::AppResult, network::protocol::GroupOp };

#[derive(Clone, Debug)]
pub struct Group {
  pub id: String,
  pub name: String,
  pub created_by: String,
  /// Highest Lamport time in the log (informational).
  pub epoch: i64,
  /// False after we leave or are removed; history stays readable.
  pub active: bool,
  pub created_at: i64,
  /// Local change counter of the op log (see `group_peers.synced_rev`).
  pub rev: i64,
  /// Deleted by the user; kept only until pending leave notices are delivered.
  pub hidden: bool,
}

#[derive(Clone, Debug)]
pub struct GroupMemberRow {
  pub peer_id: String,
  pub display_name: String,
  pub identity_public: Vec<u8>,
  pub enc_public: Vec<u8>,
  pub addrs: Vec<String>,
  pub is_admin: bool,
  /// Unused since V2 (kept because SQLite cannot cheaply drop the column).
  pub synced_epoch: i64,
}

/// @brief Someone who must receive the group's op log.
#[derive(Clone, Debug)]
pub struct PeerRow {
  pub peer_id: String,
  pub enc_public: Vec<u8>,
  pub addrs: Vec<String>,
  pub synced_rev: i64,
}

fn read_group(row: &Row<'_>) -> rusqlite::Result<Group> {
  Ok(Group {
    id: row.get(0)?,
    name: row.get(1)?,
    created_by: row.get(2)?,
    epoch: row.get(3)?,
    active: row.get::<_, i64>(4)? != 0,
    created_at: row.get(5)?,
    rev: row.get(6)?,
    hidden: row.get::<_, i64>(7)? != 0,
  })
}

fn read_member(row: &Row<'_>) -> rusqlite::Result<GroupMemberRow> {
  let addrs: String = row.get(4)?;
  Ok(GroupMemberRow {
    peer_id: row.get(0)?,
    display_name: row.get(1)?,
    identity_public: row.get(2)?,
    enc_public: row.get(3)?,
    addrs: serde_json::from_str(&addrs).unwrap_or_default(),
    is_admin: row.get::<_, i64>(5)? != 0,
    synced_epoch: row.get(6)?,
  })
}

const GROUP_COLS: &str = "id, name, created_by, epoch, active, created_at, rev, hidden";
const MEMBER_COLS: &str = "peer_id, display_name, identity_public, enc_public, addrs, is_admin, synced_epoch";

pub fn insert(conn: &Connection, g: &Group) -> AppResult<()> {
  conn.execute(
    &format!("INSERT INTO groups ({GROUP_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
    params![g.id, g.name, g.created_by, g.epoch, g.active as i64, g.created_at, g.rev, g.hidden as i64],
  )?;
  Ok(())
}

pub fn get(conn: &Connection, id: &str) -> AppResult<Option<Group>> {
  Ok(conn
    .query_row(&format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"), [id], read_group)
    .optional()?)
}

pub fn list(conn: &Connection) -> AppResult<Vec<Group>> {
  let mut stmt = conn.prepare(&format!("SELECT {GROUP_COLS} FROM groups WHERE hidden = 0 ORDER BY name COLLATE NOCASE"))?;
  let rows = stmt.query_map([], read_group)?.collect::<Result<Vec<_>, _>>()?;
  Ok(rows)
}

/// @brief Deletes the group, its members (cascade) and its messages.
pub fn delete(conn: &Connection, id: &str) -> AppResult<()> {
  conn.execute("DELETE FROM messages WHERE conversation = ?1", [format!("grp:{id}")])?;
  conn.execute("DELETE FROM groups WHERE id = ?1", [id])?;
  Ok(())
}

pub fn members(conn: &Connection, group_id: &str) -> AppResult<Vec<GroupMemberRow>> {
  let mut stmt = conn.prepare(&format!(
    "SELECT {MEMBER_COLS} FROM group_members WHERE group_id = ?1 ORDER BY display_name COLLATE NOCASE"
  ))?;
  let rows = stmt.query_map([group_id], read_member)?.collect::<Result<Vec<_>, _>>()?;
  Ok(rows)
}

pub fn member(conn: &Connection, group_id: &str, peer_id: &str) -> AppResult<Option<GroupMemberRow>> {
  Ok(conn
    .query_row(
      &format!("SELECT {MEMBER_COLS} FROM group_members WHERE group_id = ?1 AND peer_id = ?2"),
      params![group_id, peer_id],
      read_member,
    )
    .optional()?)
}

pub fn is_member(conn: &Connection, group_id: &str, peer_id: &str) -> AppResult<bool> {
  Ok(member(conn, group_id, peer_id)?.is_some())
}

pub fn add_member(conn: &Connection, group_id: &str, m: &GroupMemberRow) -> AppResult<()> {
  conn.execute(
    &format!("INSERT OR REPLACE INTO group_members (group_id, {MEMBER_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"),
    params![
      group_id, m.peer_id, m.display_name, m.identity_public, m.enc_public,
      serde_json::to_string(&m.addrs).unwrap_or_else(|_| "[]".into()),
      m.is_admin as i64, m.synced_epoch
    ],
  )?;
  Ok(())
}

pub fn remove_member(conn: &Connection, group_id: &str, peer_id: &str) -> AppResult<()> {
  conn.execute(
    "DELETE FROM group_members WHERE group_id = ?1 AND peer_id = ?2",
    params![group_id, peer_id],
  )?;
  Ok(())
}

/// @brief Replaces the whole member list (used when applying an admin's update).
pub fn replace_members(conn: &Connection, group_id: &str, rows: &[GroupMemberRow]) -> AppResult<()> {
  conn.execute("DELETE FROM group_members WHERE group_id = ?1", [group_id])?;
  for m in rows {
    add_member(conn, group_id, m)?;
  }
  Ok(())
}

/// @brief Identity key of a peer known only through a group (not a contact).
pub fn find_member_identity(conn: &Connection, peer_id: &str) -> AppResult<Option<Vec<u8>>> {
  Ok(conn
    .query_row(
      "SELECT identity_public FROM group_members WHERE peer_id = ?1 LIMIT 1",
      [peer_id],
      |r| r.get(0),
    )
    .optional()?)
}

/// @brief Any group record of a peer (used to reach people we only know through a group).
pub fn find_member(conn: &Connection, peer_id: &str) -> AppResult<Option<GroupMemberRow>> {
  Ok(conn
    .query_row(&format!("SELECT {MEMBER_COLS} FROM group_members WHERE peer_id = ?1 LIMIT 1"), [peer_id], read_member)
    .optional()?)
}

pub fn find_member_name(conn: &Connection, peer_id: &str) -> AppResult<Option<String>> {
  Ok(conn
    .query_row(
      "SELECT display_name FROM group_members WHERE peer_id = ?1 LIMIT 1",
      [peer_id],
      |r| r.get(0),
    )
    .optional()?)
}


// ------------------------------------------------------------------ op log

/// @brief All ops of a group, in no particular order (`group_log::fold` sorts them).
pub fn ops(conn: &Connection, group_id: &str) -> AppResult<Vec<GroupOp>> {
  let mut stmt = conn.prepare("SELECT op_id, lamport, actor, body, signature FROM group_ops WHERE group_id = ?1")?;
  let rows = stmt.query_map([group_id], |r| {
    Ok(GroupOp {
      id: r.get(0)?,
      group_id: group_id.to_string(),
      lamport: r.get(1)?,
      actor: r.get(2)?,
      body: r.get(3)?,
      signature: r.get(4)?,
    })
  })?;
  Ok(rows.collect::<Result<_, _>>()?)
}

/// @return true if the op was new.
pub fn insert_op(conn: &Connection, op: &GroupOp) -> AppResult<bool> {
  let n = conn.execute(
    "INSERT OR IGNORE INTO group_ops (group_id, op_id, lamport, actor, body, signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    params![op.group_id, op.id, op.lamport, op.actor, op.body, op.signature],
  )?;
  Ok(n > 0)
}

pub fn max_lamport(conn: &Connection, group_id: &str) -> AppResult<i64> {
  Ok(conn.query_row("SELECT COALESCE(MAX(lamport), 0) FROM group_ops WHERE group_id = ?1", [group_id], |r| r.get(0))?)
}

/// @brief Stores the state derived from the log.
pub fn set_state(conn: &Connection, id: &str, name: &str, epoch: i64, active: bool) -> AppResult<()> {
  conn.execute("UPDATE groups SET name = ?2, epoch = ?3, active = ?4 WHERE id = ?1", params![id, name, epoch, active as i64])?;
  Ok(())
}

/// @brief Marks the log as changed; everybody in `group_peers` is behind until they ack.
/// @return the new revision.
pub fn bump_rev(conn: &Connection, id: &str) -> AppResult<i64> {
  conn.execute("UPDATE groups SET rev = rev + 1 WHERE id = ?1", [id])?;
  Ok(conn.query_row("SELECT rev FROM groups WHERE id = ?1", [id], |r| r.get(0))?)
}

// ---------------------------------------------------------------- audience

fn read_peer(r: &Row) -> rusqlite::Result<PeerRow> {
  let addrs: String = r.get(2)?;
  Ok(PeerRow {
    peer_id: r.get(0)?,
    enc_public: r.get(1)?,
    addrs: serde_json::from_str(&addrs).unwrap_or_default(),
    synced_rev: r.get(3)?,
  })
}

/// @brief Adds or refreshes someone who must hear about changes. Keeps their `synced_rev`.
pub fn upsert_peer(conn: &Connection, group_id: &str, peer_id: &str, enc_public: &[u8], addrs: &[String]) -> AppResult<()> {
  conn.execute(
    "INSERT INTO group_peers (group_id, peer_id, enc_public, addrs) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(group_id, peer_id) DO UPDATE SET enc_public = excluded.enc_public, addrs = excluded.addrs",
    params![group_id, peer_id, enc_public, serde_json::to_string(addrs).unwrap_or_else(|_| "[]".into())],
  )?;
  Ok(())
}

pub fn peers(conn: &Connection, group_id: &str) -> AppResult<Vec<PeerRow>> {
  let mut stmt = conn.prepare("SELECT peer_id, enc_public, addrs, synced_rev FROM group_peers WHERE group_id = ?1")?;
  let rows = stmt.query_map([group_id], read_peer)?;
  Ok(rows.collect::<Result<_, _>>()?)
}

/// @brief Peers that have not acknowledged the current revision.
pub fn unsynced_peers(conn: &Connection, group_id: &str) -> AppResult<Vec<PeerRow>> {
  let mut stmt = conn.prepare(
    "SELECT p.peer_id, p.enc_public, p.addrs, p.synced_rev FROM group_peers p
       JOIN groups g ON g.id = p.group_id
      WHERE p.group_id = ?1 AND p.synced_rev < g.rev",
  )?;
  let rows = stmt.query_map([group_id], read_peer)?;
  Ok(rows.collect::<Result<_, _>>()?)
}

/// @brief Groups for which `peer_id` is behind, together with their row.
pub fn unsynced_for_peer(conn: &Connection, peer_id: &str) -> AppResult<Vec<(Group, PeerRow)>> {
  let mut stmt = conn.prepare(
    "SELECT p.group_id, p.peer_id, p.enc_public, p.addrs, p.synced_rev FROM group_peers p
       JOIN groups g ON g.id = p.group_id
      WHERE p.peer_id = ?1 AND p.synced_rev < g.rev",
  )?;
  let found: Vec<(String, PeerRow)> = stmt
    .query_map([peer_id], |r| {
      let addrs: String = r.get(3)?;
      Ok((
        r.get::<_, String>(0)?,
        PeerRow {
          peer_id: r.get(1)?,
          enc_public: r.get(2)?,
          addrs: serde_json::from_str(&addrs).unwrap_or_default(),
          synced_rev: r.get(4)?,
        },
      ))
    })?
    .collect::<Result<_, _>>()?;
  let mut out = Vec::new();
  for (gid, peer) in found {
    if let Some(group) = get(conn, &gid)? {
      out.push((group, peer));
    }
  }
  Ok(out)
}

/// @brief Records that `peer_id` acknowledged revision `rev` (never moves backwards).
pub fn set_peer_synced(conn: &Connection, group_id: &str, peer_id: &str, rev: i64) -> AppResult<()> {
  conn.execute(
    "UPDATE group_peers SET synced_rev = MAX(synced_rev, ?3) WHERE group_id = ?1 AND peer_id = ?2",
    params![group_id, peer_id, rev],
  )?;
  Ok(())
}

/// @brief Declares everybody up to date (used when we are out of the group and owe nobody anything).
pub fn mark_all_synced(conn: &Connection, group_id: &str, rev: i64) -> AppResult<()> {
  conn.execute("UPDATE group_peers SET synced_rev = ?2 WHERE group_id = ?1", params![group_id, rev])?;
  Ok(())
}

/// @brief Housekeeping after acknowledgements: forgets removed peers that have been told, and
///        finishes the deletion of a group the user already deleted.
pub fn prune_acked(conn: &Connection, group_id: &str) -> AppResult<()> {
  conn.execute(
    "DELETE FROM group_peers
      WHERE group_id = ?1
        AND synced_rev >= (SELECT rev FROM groups WHERE id = ?1)
        AND peer_id NOT IN (SELECT peer_id FROM group_members WHERE group_id = ?1)",
    [group_id],
  )?;
  if let Some(group) = get(conn, group_id)? {
    if group.hidden && unsynced_peers(conn, group_id)?.is_empty() {
      delete(conn, group_id)?;
    }
  }
  Ok(())
}

/// @brief The user's "delete group": removes it now, or hides it until leave notices are delivered.
pub fn discard(conn: &Connection, group_id: &str) -> AppResult<()> {
  conn.execute("DELETE FROM messages WHERE conversation = ?1", [format!("grp:{group_id}")])?;
  if unsynced_peers(conn, group_id)?.is_empty() {
    delete(conn, group_id)
  } else {
    conn.execute("UPDATE groups SET hidden = 1 WHERE id = ?1", [group_id])?;
    Ok(())
  }
}
