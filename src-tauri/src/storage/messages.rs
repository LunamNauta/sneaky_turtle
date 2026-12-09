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

/// @brief 1-1 messages to `peer_id` that were left in a relay mailbox (`sent`, never acknowledged).
///        When the contact connects, sending them again turns them `delivered`.
pub fn left_with_relay(conn: &Connection, peer_id: &str, since_ts: i64) -> AppResult<Vec<String>> {
  let mut stmt = conn.prepare(
    "SELECT id FROM messages
      WHERE conversation = ?1 AND outgoing = 1 AND ts >= ?2 AND status = 'sent'
      ORDER BY ts LIMIT 200",
  )?;
  let ids = stmt.query_map(params![format!("dm:{peer_id}"), since_ts], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
  Ok(ids)
}

/// @brief Current status of a message.
pub fn status(conn: &Connection, id: &str) -> AppResult<Option<MessageStatus>> {
  let s: Option<String> = conn.query_row("SELECT status FROM messages WHERE id = ?1", [id], |r| r.get(0)).optional()?;
  Ok(s.map(|s| MessageStatus::parse(&s)))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::Db;

  fn setup() -> (Db, FieldCipher) {
    (Db::open_in_memory().unwrap(), FieldCipher::new(&[7u8; 32]))
  }

  fn msg(id: &str, conv: &str, ts: i64, outgoing: bool, status: MessageStatus) -> Message {
    Message {
      id: id.into(),
      conversation: conv.into(),
      sender: "peer-a".into(),
      body: format!("body of {id}"),
      ts,
      outgoing,
      status,
    }
  }

  fn put(db: &Db, cipher: &FieldCipher, m: &Message) {
    db.with(|c| insert(c, cipher, m)).unwrap();
  }

  #[test]
  fn message_round_trips_including_unicode() {
    let (db, cipher) = setup();
    let mut m = msg("m1", "dm:a", 10, true, MessageStatus::Sending);
    m.body = "héllo 🐢 مرحبا".into();
    put(&db, &cipher, &m);
    let back = db.with(|c| get(c, &cipher, "m1")).unwrap().unwrap();
    assert_eq!((back.body.as_str(), back.ts, back.outgoing, back.status), (m.body.as_str(), 10, true, MessageStatus::Sending));
    assert!(db.with(|c| get(c, &cipher, "missing")).unwrap().is_none());
  }

  #[test]
  fn duplicate_ids_are_ignored_and_keep_the_first_body() {
    let (db, cipher) = setup();
    assert!(db.with(|c| insert(c, &cipher, &msg("m1", "dm:a", 1, false, MessageStatus::Received))).unwrap());
    let mut again = msg("m1", "dm:a", 2, false, MessageStatus::Received);
    again.body = "different".into();
    assert!(!db.with(|c| insert(c, &cipher, &again)).unwrap(), "second insert reports 'not new'");
    assert_eq!(db.with(|c| get(c, &cipher, "m1")).unwrap().unwrap().body, "body of m1");
  }

  #[test]
  fn body_is_encrypted_at_rest() {
    let (db, cipher) = setup();
    let mut m = msg("m1", "dm:a", 1, true, MessageStatus::Sent);
    m.body = "top secret plan".into();
    put(&db, &cipher, &m);
    let raw: Vec<u8> = db.with(|c| Ok(c.query_row("SELECT body FROM messages WHERE id = 'm1'", [], |r| r.get(0))?)).unwrap();
    assert!(!raw.windows(15).any(|w| w == b"top secret plan"), "plaintext found in the database");
  }

  #[test]
  fn a_body_copied_into_another_row_is_not_readable() {
    // The message id is the AEAD "associated data", so blobs cannot be moved between rows.
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("m1", "dm:a", 1, true, MessageStatus::Sent));
    put(&db, &cipher, &msg("m2", "dm:a", 2, true, MessageStatus::Sent));
    db.with(|c| {
      c.execute("UPDATE messages SET body = (SELECT body FROM messages WHERE id = 'm1') WHERE id = 'm2'", [])?;
      Ok(())
    }).unwrap();
    assert_eq!(db.with(|c| get(c, &cipher, "m2")).unwrap().unwrap().body, "[unreadable message]");
  }

  #[test]
  fn wrong_key_yields_a_placeholder_not_a_crash() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("m1", "dm:a", 1, true, MessageStatus::Sent));
    let other = FieldCipher::new(&[8u8; 32]);
    assert_eq!(db.with(|c| get(c, &other, "m1")).unwrap().unwrap().body, "[unreadable message]");
  }

  #[test]
  fn list_is_oldest_first_paginated_and_per_conversation() {
    let (db, cipher) = setup();
    for ts in 1..=10 {
      put(&db, &cipher, &msg(&format!("a{ts}"), "dm:a", ts, false, MessageStatus::Read));
    }
    put(&db, &cipher, &msg("b1", "dm:b", 5, false, MessageStatus::Read));

    let page1 = db.with(|c| list(c, &cipher, "dm:a", 3, None)).unwrap();
    assert_eq!(page1.iter().map(|m| m.ts).collect::<Vec<_>>(), vec![8, 9, 10]);
    let page2 = db.with(|c| list(c, &cipher, "dm:a", 3, Some(8))).unwrap();
    assert_eq!(page2.iter().map(|m| m.ts).collect::<Vec<_>>(), vec![5, 6, 7]);
    assert_eq!(db.with(|c| list(c, &cipher, "dm:b", 50, None)).unwrap().len(), 1);
    assert!(db.with(|c| list(c, &cipher, "dm:none", 50, None)).unwrap().is_empty());
    assert_eq!(db.with(|c| last(c, &cipher, "dm:a")).unwrap().unwrap().id, "a10");
  }

  #[test]
  fn unread_count_and_mark_read() {
    let (db, cipher) = setup();
    for i in 0..3 {
      put(&db, &cipher, &msg(&format!("in{i}"), "dm:a", i, false, MessageStatus::Received));
    }
    put(&db, &cipher, &msg("out", "dm:a", 9, true, MessageStatus::Sent));
    assert_eq!(db.with(|c| unread_count(c, "dm:a")).unwrap(), 3, "own messages are never unread");

    let changed = db.with(|c| mark_read(c, "dm:a", true)).unwrap();
    assert_eq!(changed.len(), 3);
    assert_eq!(db.with(|c| unread_count(c, "dm:a")).unwrap(), 0);
    assert_eq!(db.with(|c| pending_receipts(c, "peer-a")).unwrap().len(), 3, "a receipt is owed for each");
    assert_eq!(db.with(|c| receipt_senders(c, "dm:a")).unwrap(), vec!["peer-a".to_string()]);

    db.with(|c| clear_receipts(c, &changed)).unwrap();
    assert!(db.with(|c| pending_receipts(c, "peer-a")).unwrap().is_empty());
    assert!(db.with(|c| mark_read(c, "dm:a", true)).unwrap().is_empty(), "nothing left to mark");
  }

  #[test]
  fn marking_read_without_receipts_queues_none() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("in", "grp:g", 1, false, MessageStatus::Received));
    db.with(|c| mark_read(c, "grp:g", false)).unwrap();
    assert!(db.with(|c| pending_receipts(c, "peer-a")).unwrap().is_empty());
  }

  #[test]
  fn status_only_moves_forward() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("m", "dm:a", 1, true, MessageStatus::Sending));
    let adv = |next| db.with(|c| advance_status(c, "m", next)).unwrap();
    let now = || db.with(|c| status(c, "m")).unwrap().unwrap();

    assert!(adv(MessageStatus::Sent));
    assert!(adv(MessageStatus::Delivered));
    assert!(adv(MessageStatus::Read));
    assert!(!adv(MessageStatus::Delivered), "read must not go back to delivered");
    assert!(!adv(MessageStatus::Sent));
    assert!(!adv(MessageStatus::Read), "same status is not a change");
    assert!(!adv(MessageStatus::Failed), "a read message cannot fail");
    assert_eq!(now(), MessageStatus::Read);
  }

  #[test]
  fn failed_applies_only_while_sending_and_can_be_forced_back() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("a", "dm:a", 1, true, MessageStatus::Sending));
    put(&db, &cipher, &msg("b", "dm:a", 2, true, MessageStatus::Sent));
    assert!(db.with(|c| advance_status(c, "a", MessageStatus::Failed)).unwrap());
    assert!(!db.with(|c| advance_status(c, "b", MessageStatus::Failed)).unwrap());

    // "Resend" by the user resets the status explicitly.
    db.with(|c| force_status(c, "a", MessageStatus::Sending)).unwrap();
    assert_eq!(db.with(|c| status(c, "a")).unwrap(), Some(MessageStatus::Sending));
    assert!(!db.with(|c| advance_status(c, "unknown", MessageStatus::Sent)).unwrap());
  }

  #[test]
  fn deleting_a_conversation_leaves_others_alone() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("a1", "dm:a", 1, false, MessageStatus::Read));
    put(&db, &cipher, &msg("b1", "dm:b", 1, false, MessageStatus::Read));
    db.with(|c| delete_conversation(c, "dm:a")).unwrap();
    assert!(db.with(|c| get(c, &cipher, "a1")).unwrap().is_none());
    assert!(db.with(|c| get(c, &cipher, "b1")).unwrap().is_some());
  }

  #[test]
  fn group_delivery_counts_track_each_member() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("gm", "grp:g", 1, true, MessageStatus::Sent));
    let members = vec!["p1".to_string(), "p2".to_string()];
    db.with(|c| init_delivery(c, "gm", &members)).unwrap();
    assert_eq!(db.with(|c| pending_peers(c, "gm")).unwrap().len(), 2);

    assert!(db.with(|c| set_delivery(c, "gm", "p1", false)).unwrap());
    assert!(!db.with(|c| set_delivery(c, "gm", "stranger", false)).unwrap(), "only addressed peers count");
    assert_eq!(db.with(|c| pending_peers(c, "gm")).unwrap(), vec!["p2".to_string()]);

    db.with(|c| drop_delivery(c, "gm", "p2")).unwrap();
    assert!(db.with(|c| pending_peers(c, "gm")).unwrap().is_empty());
  }

  #[test]
  fn deleting_a_message_removes_its_delivery_rows() {
    let (db, cipher) = setup();
    put(&db, &cipher, &msg("gm", "grp:g", 1, true, MessageStatus::Sent));
    db.with(|c| init_delivery(c, "gm", &["p1".to_string()])).unwrap();
    db.with(|c| delete_conversation(c, "grp:g")).unwrap();
    let left: i64 = db.with(|c| Ok(c.query_row("SELECT COUNT(*) FROM message_delivery", [], |r| r.get(0))?)).unwrap();
    assert_eq!(left, 0, "ON DELETE CASCADE must clean up");
  }
}
