//! @file messages.rs
//! @brief Message history. Bodies are encrypted with the password-derived key.

use rusqlite::{ params, Connection, OptionalExtension, Row };
use serde::Serialize;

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

/// @brief Ids of messages from `peer_id` (1-1 or in a group) that were read locally but whose
///        receipt was not delivered yet.
pub fn pending_receipts(conn: &Connection, peer_id: &str) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT id FROM messages WHERE sender = ?1 AND outgoing = 0 AND receipt_pending = 1 LIMIT 500",
  )?;
  let ids = stmt.query_map([peer_id], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}

/// @brief People who are owed a read receipt for messages in `conversation`.
pub fn receipt_senders(conn: &Connection, conversation: &str) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT DISTINCT sender FROM messages WHERE conversation = ?1 AND outgoing = 0 AND receipt_pending = 1",
  )?;
  let senders = stmt.query_map([conversation], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(senders)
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

// ------------------------------------------------------------ per-recipient delivery

/// @brief How far a group message got, over the members who are in the group right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DeliveryCounts {
  pub total: i64,
  /// Includes the ones that also read it.
  pub delivered: i64,
  pub read: i64,
}

/// @brief Records who a group message is addressed to. Existing rows keep their state.
pub fn init_delivery(conn: &Connection, message_id: &str, peers: &[String]) -> AppResult<()> {
  for peer in peers {
    conn.execute("INSERT OR IGNORE INTO message_delivery (message_id, peer_id) VALUES (?1, ?2)", params![message_id, peer])?;
  }
  Ok(())
}

/// @brief Recipients that have not acknowledged the message yet.
pub fn pending_peers(conn: &Connection, message_id: &str) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare("SELECT peer_id FROM message_delivery WHERE message_id = ?1 AND state = 'pending'")?;
  let peers = stmt.query_map([message_id], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(peers)
}

/// @brief Moves a recipient forward (`pending` -> `delivered` -> `read`), never backwards.
/// @param read false = the peer acknowledged receipt, true = the peer read it.
/// @return true if the recipient exists and the state changed.
pub fn set_delivery(conn: &Connection, message_id: &str, peer_id: &str, read: bool) -> AppResult<bool> {
  let sql = if read {
    "UPDATE message_delivery SET state = 'read' WHERE message_id = ?1 AND peer_id = ?2 AND state != 'read'"
  } else {
    "UPDATE message_delivery SET state = 'delivered' WHERE message_id = ?1 AND peer_id = ?2 AND state = 'pending'"
  };
  Ok(conn.execute(sql, params![message_id, peer_id])? > 0)
}

/// @brief Forgets a recipient (they left or were removed, so we stop trying).
pub fn drop_delivery(conn: &Connection, message_id: &str, peer_id: &str) -> AppResult<()> {
  conn.execute("DELETE FROM message_delivery WHERE message_id = ?1 AND peer_id = ?2", params![message_id, peer_id])?;
  Ok(())
}

/// @brief Counts for `message_id`, restricted to people who are members of `group_id` now.
/// @return None if the message was not addressed to anyone.
pub fn delivery_counts(conn: &Connection, message_id: &str, group_id: &str) -> AppResult<Option<DeliveryCounts>> {
  let (total, delivered, read): (i64, Option<i64>, Option<i64>) = conn.query_row(
    "SELECT COUNT(*), SUM(state IN ('delivered', 'read')), SUM(state = 'read')
       FROM message_delivery
      WHERE message_id = ?1 AND peer_id IN (SELECT peer_id FROM group_members WHERE group_id = ?2)",
    params![message_id, group_id],
    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
  )?;
  Ok((total > 0).then(|| DeliveryCounts { total, delivered: delivered.unwrap_or(0), read: read.unwrap_or(0) }))
}

/// @brief Outgoing group messages still waiting for `peer_id`, oldest first.
pub fn pending_delivery_ids(conn: &Connection, peer_id: &str, since_ts: i64) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT d.message_id FROM message_delivery d JOIN messages m ON m.id = d.message_id
      WHERE d.peer_id = ?1 AND d.state = 'pending' AND m.outgoing = 1 AND m.ts >= ?2
      ORDER BY m.ts LIMIT 200",
  )?;
  let ids = stmt.query_map(params![peer_id, since_ts], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}

/// @brief 1-1 messages to `peer_id` that never arrived: failed, or stuck in `sending` since
///        before `stuck_before` (e.g. the app was closed mid-delivery). Oldest first.
pub fn retryable_direct(conn: &Connection, peer_id: &str, since_ts: i64, stuck_before: i64) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT id FROM messages
      WHERE conversation = ?1 AND outgoing = 1 AND ts >= ?2
        AND (status = 'failed' OR (status = 'sending' AND ts < ?3))
      ORDER BY ts LIMIT 200",
  )?;
  let ids = stmt
    .query_map(params![format!("dm:{peer_id}"), since_ts, stuck_before], |r| r.get(0))?
    .collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}

/// @brief Current status of a message.
pub fn status(conn: &Connection, id: &str) -> AppResult<Option<MessageStatus>> {
  let s: Option<String> = conn.query_row("SELECT status FROM messages WHERE id = ?1", [id], |r| r.get(0)).optional()?;
  Ok(s.map(|s| MessageStatus::parse(&s)))
}
