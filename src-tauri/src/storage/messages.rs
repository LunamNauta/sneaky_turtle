//! @file messages.rs
//! @brief Message history. Bodies are encrypted with the password-derived key.

use rusqlite::{ params, Connection, OptionalExtension, Row };

use crate::{ crypto::vault::FieldCipher, error::AppResult };

/// @brief Delivery state of a message (Usecase-001 steps 6-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageStatus {
  Sending,
  Sent,
  Delivered,
  Read,
  Failed,
  /// Incoming and not yet opened by the user (counts as "unread").
  Received,
}

impl MessageStatus {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Sending => "sending",
      Self::Sent => "sent",
      Self::Delivered => "delivered",
      Self::Read => "read",
      Self::Failed => "failed",
      Self::Received => "received",
    }
  }

  pub fn parse(s: &str) -> Self {
    match s {
      "sending" => Self::Sending,
      "sent" => Self::Sent,
      "delivered" => Self::Delivered,
      "read" => Self::Read,
      "failed" => Self::Failed,
      _ => Self::Received,
    }
  }

  /// Ordering used to make sure a status never moves backwards.
  fn rank(self) -> u8 {
    match self {
      Self::Sent => 1,
      Self::Delivered => 2,
      Self::Read => 3,
      _ => 0,
    }
  }
}

/// @brief A decrypted message.
#[derive(Clone, Debug)]
pub struct Message {
  pub id: String,
  /// `dm:<peer_id>` or `grp:<group_id>`.
  pub conversation: String,
  pub sender: String,
  pub body: String,
  /// Local timestamp in milliseconds. Incoming messages use the receive time so a
  /// wrong clock on the sender's device cannot scramble the timeline.
  pub ts: i64,
  pub outgoing: bool,
  pub status: MessageStatus,
}

struct Raw {
  id: String,
  conversation: String,
  sender: String,
  body: Vec<u8>,
  ts: i64,
  outgoing: bool,
  status: String,
}

const COLS: &str = "id, conversation, sender, body, ts, outgoing, status";

fn read(row: &Row<'_>) -> rusqlite::Result<Raw> {
  Ok(Raw {
    id: row.get(0)?,
    conversation: row.get(1)?,
    sender: row.get(2)?,
    body: row.get(3)?,
    ts: row.get(4)?,
    outgoing: row.get::<_, i64>(5)? != 0,
    status: row.get(6)?,
  })
}

fn decode(cipher: &FieldCipher, raw: Raw) -> Message {
  let body = cipher
    .open(&raw.body, raw.id.as_bytes())
    .ok()
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .unwrap_or_else(|| "[unreadable message]".to_string());
  Message {
    id: raw.id,
    conversation: raw.conversation,
    sender: raw.sender,
    body,
    ts: raw.ts,
    outgoing: raw.outgoing,
    status: MessageStatus::parse(&raw.status),
  }
}

/// @brief Stores a message; a duplicate id is ignored.
/// @return true if the row was new (false = we already had this message).
pub fn insert(conn: &Connection, cipher: &FieldCipher, m: &Message) -> AppResult<bool> {
  let sealed = cipher.seal(m.body.as_bytes(), m.id.as_bytes())?;
  let changed = conn.execute(
    &format!("INSERT OR IGNORE INTO messages ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"),
    params![m.id, m.conversation, m.sender, sealed, m.ts, m.outgoing as i64, m.status.as_str()],
  )?;
  Ok(changed > 0)
}

pub fn get(conn: &Connection, cipher: &FieldCipher, id: &str) -> AppResult<Option<Message>> {
  let raw = conn
    .query_row(&format!("SELECT {COLS} FROM messages WHERE id = ?1"), [id], read)
    .optional()?;
  Ok(raw.map(|r| decode(cipher, r)))
}

/// @brief Latest `limit` messages of a conversation, oldest first.
/// @param before Optional cursor: only messages older than this timestamp.
pub fn list(
  conn: &Connection,
  cipher: &FieldCipher,
  conversation: &str,
  limit: i64,
  before: Option<i64>,
) -> AppResult<Vec<Message>> {
  let mut stmt = conn.prepare(&format!(
    "SELECT {COLS} FROM messages
      WHERE conversation = ?1 AND (?3 IS NULL OR ts < ?3)
      ORDER BY ts DESC, rowid DESC LIMIT ?2"
  ))?;
  let mut rows = stmt
    .query_map(params![conversation, limit, before], read)?
    .collect::<Result<Vec<_>, _>>()?
    .into_iter()
    .map(|r| decode(cipher, r))
    .collect::<Vec<_>>();
  rows.reverse();
  Ok(rows)
}

pub fn last(conn: &Connection, cipher: &FieldCipher, conversation: &str) -> AppResult<Option<Message>> {
  let raw = conn
    .query_row(
      &format!("SELECT {COLS} FROM messages WHERE conversation = ?1 ORDER BY ts DESC, rowid DESC LIMIT 1"),
      [conversation],
      read,
    )
    .optional()?;
  Ok(raw.map(|r| decode(cipher, r)))
}

pub fn unread_count(conn: &Connection, conversation: &str) -> AppResult<i64> {
  Ok(conn.query_row(
    "SELECT COUNT(*) FROM messages WHERE conversation = ?1 AND outgoing = 0 AND status = 'received'",
    [conversation],
    |r| r.get(0),
  )?)
}

/// @brief Moves a status forward only (e.g. `read` is never downgraded to `delivered`).
///        `Failed` is only applied to messages that are still `sending`.
/// @return true if the status changed.
pub fn advance_status(conn: &Connection, id: &str, next: MessageStatus) -> AppResult<bool> {
  let current: Option<String> = conn
    .query_row("SELECT status FROM messages WHERE id = ?1", [id], |r| r.get(0))
    .optional()?;
  let Some(current) = current else { return Ok(false) };
  let current = MessageStatus::parse(&current);

  let allowed = match next {
    MessageStatus::Failed => current == MessageStatus::Sending,
    _ => next.rank() > current.rank(),
  };
  if allowed {
    force_status(conn, id, next)?;
  }
  Ok(allowed)
}

/// @brief Sets a status unconditionally (used when the user resends a failed message).
pub fn force_status(conn: &Connection, id: &str, status: MessageStatus) -> AppResult<()> {
  conn.execute("UPDATE messages SET status = ?2 WHERE id = ?1", params![id, status.as_str()])?;
  Ok(())
}

/// @brief Marks incoming messages of a conversation as read.
/// @param queue_receipts true for 1-1 chats: remember that a read receipt must still be sent.
/// @return Ids of the messages that changed.
pub fn mark_read(conn: &Connection, conversation: &str, queue_receipts: bool) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT id FROM messages WHERE conversation = ?1 AND outgoing = 0 AND status = 'received'",
  )?;
  let ids = stmt.query_map([conversation], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  drop(stmt);
  if !ids.is_empty() {
    conn.execute(
      "UPDATE messages SET status = 'read', receipt_pending = ?2
        WHERE conversation = ?1 AND outgoing = 0 AND status = 'received'",
      params![conversation, queue_receipts as i64],
    )?;
  }
  Ok(ids)
}

/// @brief Ids of messages from `peer_id` that were read locally but whose receipt was not delivered.
pub fn pending_receipts(conn: &Connection, peer_id: &str) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT id FROM messages WHERE conversation = ?1 AND receipt_pending = 1 LIMIT 500",
  )?;
  let ids = stmt
    .query_map([format!("dm:{peer_id}")], |r| r.get(0))?
    .collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}

pub fn clear_receipts(conn: &Connection, ids: &[String]) -> AppResult<()> {
  for id in ids {
    conn.execute("UPDATE messages SET receipt_pending = 0 WHERE id = ?1", [id])?;
  }
  Ok(())
}

pub fn delete_conversation(conn: &Connection, conversation: &str) -> AppResult<()> {
  conn.execute("DELETE FROM messages WHERE conversation = ?1", [conversation])?;
  Ok(())
}
