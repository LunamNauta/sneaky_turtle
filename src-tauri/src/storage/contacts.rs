//! @file contacts.rs
//! @brief Contact records and their handshake state.

use rusqlite::{ params, Connection, OptionalExtension, Row };

use crate::error::AppResult;

/// Most addresses remembered per peer (newest first).
const MAX_ADDRS: usize = 8;

/// @brief Where a contact is in the add-contact handshake (Usecase-003).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactState {
  /// We scanned their code and sent a request; waiting for them to accept.
  PendingOut,
  /// They sent us a request; waiting for our decision.
  PendingIn,
  /// Mutually accepted. Only accepted contacts may exchange messages.
  Accepted,
}

impl ContactState {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::PendingOut => "pending_out",
      Self::PendingIn => "pending_in",
      Self::Accepted => "accepted",
    }
  }

  pub fn parse(s: &str) -> Self {
    match s {
      "pending_out" => Self::PendingOut,
      "pending_in" => Self::PendingIn,
      _ => Self::Accepted,
    }
  }
}

/// @brief A person we know (or are in the middle of getting to know).
#[derive(Clone, Debug)]
pub struct Contact {
  pub peer_id: String,
  pub display_name: String,
  /// libp2p public key, protobuf encoded. Used to verify their signatures.
  pub identity_public: Vec<u8>,
  /// X25519 public key. Used to encrypt messages for them.
  pub enc_public: Vec<u8>,
  /// Last known multiaddrs (strings so they can be stored as JSON).
  pub addrs: Vec<String>,
  pub state: ContactState,
  /// False while we owe the peer a "contact accepted" notification.
  pub accept_notified: bool,
  pub created_at: i64,
}

fn read(row: &Row<'_>) -> rusqlite::Result<Contact> {
  let addrs: String = row.get("addrs")?;
  let state: String = row.get("state")?;
  Ok(Contact {
    peer_id: row.get("peer_id")?,
    display_name: row.get("display_name")?,
    identity_public: row.get("identity_public")?,
    enc_public: row.get("enc_public")?,
    addrs: serde_json::from_str(&addrs).unwrap_or_default(),
    state: ContactState::parse(&state),
    accept_notified: row.get::<_, i64>("accept_notified")? != 0,
    created_at: row.get("created_at")?,
  })
}

const COLUMNS: &str =
  "peer_id, display_name, identity_public, enc_public, addrs, state, accept_notified, created_at";

/// @brief Inserts a contact. On conflict only the display name and addresses are refreshed;
///        keys and state are never overwritten by this call.
pub fn insert(conn: &Connection, c: &Contact) -> AppResult<()> {
  conn.execute(
    &format!(
      "INSERT INTO contacts ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
       ON CONFLICT(peer_id) DO UPDATE SET display_name = excluded.display_name, addrs = excluded.addrs"
    ),
    params![
      c.peer_id, c.display_name, c.identity_public, c.enc_public,
      serde_json::to_string(&c.addrs).unwrap_or_else(|_| "[]".into()),
      c.state.as_str(), c.accept_notified as i64, c.created_at
    ],
  )?;
  Ok(())
}

pub fn get(conn: &Connection, peer_id: &str) -> AppResult<Option<Contact>> {
  Ok(conn
    .query_row(&format!("SELECT {COLUMNS} FROM contacts WHERE peer_id = ?1"), [peer_id], read)
    .optional()?)
}

pub fn list(conn: &Connection) -> AppResult<Vec<Contact>> {
  let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM contacts ORDER BY display_name COLLATE NOCASE"))?;
  let rows = stmt.query_map([], read)?.collect::<Result<Vec<_>, _>>()?;
  Ok(rows)
}

/// @brief Changes the handshake state together with the `accept_notified` flag.
pub fn set_state(conn: &Connection, peer_id: &str, state: ContactState, accept_notified: bool) -> AppResult<()> {
  conn.execute(
    "UPDATE contacts SET state = ?2, accept_notified = ?3 WHERE peer_id = ?1",
    params![peer_id, state.as_str(), accept_notified as i64],
  )?;
  Ok(())
}

pub fn set_accept_notified(conn: &Connection, peer_id: &str, notified: bool) -> AppResult<()> {
  conn.execute(
    "UPDATE contacts SET accept_notified = ?2 WHERE peer_id = ?1",
    params![peer_id, notified as i64],
  )?;
  Ok(())
}

pub fn update_profile(conn: &Connection, peer_id: &str, name: &str, addrs: &[String]) -> AppResult<()> {
  conn.execute(
    "UPDATE contacts SET display_name = ?2, addrs = ?3 WHERE peer_id = ?1",
    params![peer_id, name, serde_json::to_string(addrs).unwrap_or_else(|_| "[]".into())],
  )?;
  Ok(())
}

/// @brief Adds newly learned addresses in front of the stored ones (de-duplicated, capped).
pub fn merge_addrs(conn: &Connection, peer_id: &str, fresh: &[String]) -> AppResult<()> {
  let Some(existing) = get(conn, peer_id)? else { return Ok(()) };
  let mut merged: Vec<String> = Vec::new();
  for a in fresh.iter().chain(existing.addrs.iter()) {
    if !merged.contains(a) {
      merged.push(a.clone());
    }
  }
  merged.truncate(MAX_ADDRS);
  conn.execute(
    "UPDATE contacts SET addrs = ?2 WHERE peer_id = ?1",
    params![peer_id, serde_json::to_string(&merged).unwrap_or_else(|_| "[]".into())],
  )?;
  Ok(())
}

/// @brief Replaces the stored addresses with the ones the contact announced themselves.
///
/// The contact's own, current list is authoritative; merging would keep dead addresses
/// (an old IP, an expired relay circuit) for ever and slow down every dial.
pub fn set_addrs(conn: &Connection, peer_id: &str, addrs: &[String]) -> AppResult<()> {
  let capped: Vec<&String> = addrs.iter().take(MAX_ADDRS).collect();
  conn.execute(
    "UPDATE contacts SET addrs = ?2 WHERE peer_id = ?1",
    params![peer_id, serde_json::to_string(&capped).unwrap_or_else(|_| "[]".into())],
  )?;
  Ok(())
}

/// @brief Number of contact requests waiting for the user's decision.
pub fn count_pending_in(conn: &Connection) -> AppResult<i64> {
  Ok(conn.query_row("SELECT COUNT(*) FROM contacts WHERE state = 'pending_in'", [], |r| r.get(0))?)
}

pub fn delete(conn: &Connection, peer_id: &str) -> AppResult<()> {
  conn.execute("DELETE FROM contacts WHERE peer_id = ?1", [peer_id])?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::Db;

  fn contact(id: &str, name: &str, state: ContactState) -> Contact {
    Contact {
      peer_id: id.into(),
      display_name: name.into(),
      identity_public: vec![1, 2, 3],
      enc_public: vec![4; 32],
      addrs: vec!["/ip4/10.0.0.1/tcp/1".into()],
      state,
      accept_notified: false,
      created_at: 5,
    }
  }

  #[test]
  fn insert_get_and_list_sorted_case_insensitively() {
    let db = Db::open_in_memory().unwrap();
    for (id, name) in [("p1", "charlie"), ("p2", "Alice"), ("p3", "bob")] {
      db.with(|c| insert(c, &contact(id, name, ContactState::Accepted))).unwrap();
    }
    let names: Vec<String> = db.with(|c| list(c)).unwrap().into_iter().map(|c| c.display_name).collect();
    assert_eq!(names, vec!["Alice", "bob", "charlie"]);
    assert_eq!(db.with(|c| get(c, "p1")).unwrap().unwrap().enc_public, vec![4; 32]);
    assert!(db.with(|c| get(c, "nobody")).unwrap().is_none());
  }

  #[test]
  fn re_inserting_never_overwrites_keys_or_state() {
    // Protects against a second contact code silently replacing a stored key.
    let db = Db::open_in_memory().unwrap();
    db.with(|c| insert(c, &contact("p1", "Alice", ContactState::Accepted))).unwrap();
    let mut evil = contact("p1", "Mallory", ContactState::PendingIn);
    evil.enc_public = vec![9; 32];
    db.with(|c| insert(c, &evil)).unwrap();

    let stored = db.with(|c| get(c, "p1")).unwrap().unwrap();
    assert_eq!(stored.enc_public, vec![4; 32], "key unchanged");
    assert_eq!(stored.state, ContactState::Accepted, "state unchanged");
    assert_eq!(stored.display_name, "Mallory", "profile fields do refresh");
  }

  #[test]
  fn handshake_state_transitions_and_pending_count() {
    let db = Db::open_in_memory().unwrap();
    db.with(|c| insert(c, &contact("p1", "A", ContactState::PendingIn))).unwrap();
    db.with(|c| insert(c, &contact("p2", "B", ContactState::PendingIn))).unwrap();
    db.with(|c| insert(c, &contact("p3", "C", ContactState::Accepted))).unwrap();
    assert_eq!(db.with(|c| count_pending_in(c)).unwrap(), 2);

    db.with(|c| set_state(c, "p1", ContactState::Accepted, false)).unwrap();
    assert_eq!(db.with(|c| count_pending_in(c)).unwrap(), 1);
    assert!(!db.with(|c| get(c, "p1")).unwrap().unwrap().accept_notified);
    db.with(|c| set_accept_notified(c, "p1", true)).unwrap();
    assert!(db.with(|c| get(c, "p1")).unwrap().unwrap().accept_notified);

    db.with(|c| delete(c, "p2")).unwrap();
    assert_eq!(db.with(|c| count_pending_in(c)).unwrap(), 0);
  }

  #[test]
  fn merged_addresses_go_first_without_duplicates_and_are_capped() {
    let db = Db::open_in_memory().unwrap();
    db.with(|c| insert(c, &contact("p1", "A", ContactState::Accepted))).unwrap();
    db.with(|c| merge_addrs(c, "p1", &["/ip4/9.9.9.9/tcp/9".to_string(), "/ip4/10.0.0.1/tcp/1".to_string()])).unwrap();
    assert_eq!(
      db.with(|c| get(c, "p1")).unwrap().unwrap().addrs,
      vec!["/ip4/9.9.9.9/tcp/9".to_string(), "/ip4/10.0.0.1/tcp/1".to_string()]
    );

    let many: Vec<String> = (0..100).map(|i| format!("/ip4/1.1.1.1/tcp/{i}")).collect();
    db.with(|c| merge_addrs(c, "p1", &many)).unwrap();
    assert_eq!(db.with(|c| get(c, "p1")).unwrap().unwrap().addrs.len(), MAX_ADDRS);
    // Unknown contacts are ignored rather than created.
    db.with(|c| merge_addrs(c, "ghost", &many)).unwrap();
    assert!(db.with(|c| get(c, "ghost")).unwrap().is_none());
  }
}
