//! @file groups.rs
//! @brief Group metadata and membership.
//!
//! Groups have no server. Every member keeps its own copy of the member list
//! (including public keys), and admins push changes to everyone with a bumped
//! `epoch` (see `chat::inbound` for how receivers validate them).

use rusqlite::{ params, Connection, OptionalExtension, Row };

use crate::error::AppResult;

#[derive(Clone, Debug)]
pub struct Group {
  pub id: String,
  pub name: String,
  pub created_by: String,
  pub epoch: i64,
  /// False after we leave or are removed; history stays readable.
  pub active: bool,
  pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct GroupMemberRow {
  pub peer_id: String,
  pub display_name: String,
  pub identity_public: Vec<u8>,
  pub enc_public: Vec<u8>,
  pub addrs: Vec<String>,
  pub is_admin: bool,
  /// Highest group epoch this member has acknowledged (only meaningful on admins' devices).
  pub synced_epoch: i64,
}

fn read_group(row: &Row<'_>) -> rusqlite::Result<Group> {
  Ok(Group {
    id: row.get(0)?,
    name: row.get(1)?,
    created_by: row.get(2)?,
    epoch: row.get(3)?,
    active: row.get::<_, i64>(4)? != 0,
    created_at: row.get(5)?,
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

const GROUP_COLS: &str = "id, name, created_by, epoch, active, created_at";
const MEMBER_COLS: &str = "peer_id, display_name, identity_public, enc_public, addrs, is_admin, synced_epoch";

pub fn insert(conn: &Connection, g: &Group) -> AppResult<()> {
  conn.execute(
    &format!("INSERT INTO groups ({GROUP_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"),
    params![g.id, g.name, g.created_by, g.epoch, g.active as i64, g.created_at],
  )?;
  Ok(())
}

pub fn get(conn: &Connection, id: &str) -> AppResult<Option<Group>> {
  Ok(conn
    .query_row(&format!("SELECT {GROUP_COLS} FROM groups WHERE id = ?1"), [id], read_group)
    .optional()?)
}

pub fn list(conn: &Connection) -> AppResult<Vec<Group>> {
  let mut stmt = conn.prepare(&format!("SELECT {GROUP_COLS} FROM groups ORDER BY name COLLATE NOCASE"))?;
  let rows = stmt.query_map([], read_group)?.collect::<Result<Vec<_>, _>>()?;
  Ok(rows)
}

pub fn set_name_epoch(conn: &Connection, id: &str, name: &str, epoch: i64) -> AppResult<()> {
  conn.execute("UPDATE groups SET name = ?2, epoch = ?3 WHERE id = ?1", params![id, name, epoch])?;
  Ok(())
}

/// @brief Increments the epoch and returns the new value.
pub fn bump_epoch(conn: &Connection, id: &str) -> AppResult<i64> {
  conn.execute("UPDATE groups SET epoch = epoch + 1 WHERE id = ?1", [id])?;
  Ok(conn.query_row("SELECT epoch FROM groups WHERE id = ?1", [id], |r| r.get(0))?)
}

pub fn rename(conn: &Connection, id: &str, name: &str) -> AppResult<()> {
  conn.execute("UPDATE groups SET name = ?2 WHERE id = ?1", params![id, name])?;
  Ok(())
}

pub fn set_active(conn: &Connection, id: &str, active: bool) -> AppResult<()> {
  conn.execute("UPDATE groups SET active = ?2 WHERE id = ?1", params![id, active as i64])?;
  Ok(())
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

pub fn set_admin(conn: &Connection, group_id: &str, peer_id: &str, is_admin: bool) -> AppResult<()> {
  conn.execute(
    "UPDATE group_members SET is_admin = ?3 WHERE group_id = ?1 AND peer_id = ?2",
    params![group_id, peer_id, is_admin as i64],
  )?;
  Ok(())
}

/// @brief Guarantees the group has an admin after someone left.
///
/// Deterministic rule so every device reaches the same result without talking to
/// each other: the member with the lexicographically smallest peer id is promoted.
pub fn ensure_admin(conn: &Connection, group_id: &str) -> AppResult<()> {
  let admins: i64 = conn.query_row(
    "SELECT COUNT(*) FROM group_members WHERE group_id = ?1 AND is_admin = 1",
    [group_id],
    |r| r.get(0),
  )?;
  if admins == 0 {
    conn.execute(
      "UPDATE group_members SET is_admin = 1
       WHERE group_id = ?1
         AND peer_id = (SELECT MIN(peer_id) FROM group_members WHERE group_id = ?1)",
      [group_id],
    )?;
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

pub fn find_member_name(conn: &Connection, peer_id: &str) -> AppResult<Option<String>> {
  Ok(conn
    .query_row(
      "SELECT display_name FROM group_members WHERE peer_id = ?1 LIMIT 1",
      [peer_id],
      |r| r.get(0),
    )
    .optional()?)
}

/// @brief Records that `peer_id` acknowledged group state `epoch`.
pub fn set_member_synced(conn: &Connection, group_id: &str, peer_id: &str, epoch: i64) -> AppResult<()> {
  conn.execute(
    "UPDATE group_members SET synced_epoch = MAX(synced_epoch, ?3) WHERE group_id = ?1 AND peer_id = ?2",
    params![group_id, peer_id, epoch],
  )?;
  Ok(())
}

/// @brief Groups where we are admin and `peer_id` has not yet acknowledged the latest state.
pub fn unsynced_for_peer(conn: &Connection, me: &str, peer_id: &str) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT g.id FROM groups g
       JOIN group_members m ON m.group_id = g.id AND m.peer_id = ?2
       JOIN group_members a ON a.group_id = g.id AND a.peer_id = ?1 AND a.is_admin = 1
      WHERE g.active = 1 AND m.synced_epoch < g.epoch",
  )?;
  let ids = stmt.query_map(params![me, peer_id], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}
