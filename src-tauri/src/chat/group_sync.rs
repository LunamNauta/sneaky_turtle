//! @file group_sync.rs
//! @brief Applies group ops to the database: merging ops received from peers, committing our
//!        own, and re-deriving the stored group state from the log.
//!
//! All functions take a plain `&Connection`; callers run them inside `Db::with_tx` so a
//! failed merge leaves nothing behind.

use std::collections::HashSet;

use libp2p::identity::Keypair;
use rusqlite::Connection;

use super::{ group_log::{ self, MAX_OPS_PER_GROUP, MAX_OP_BODY_BYTES }, member_row, now_ms };
use crate::{
  error::{ AppError, AppResult },
  network::protocol::{ GroupOp, MemberInfo, OpKind },
  storage::{
    contacts::{ self, ContactState },
    groups::{ self, Group },
  },
};

/// Most ops accepted in one message; senders split larger logs into several.
pub const MAX_OPS_PER_PAYLOAD: usize = 500;
/// Approximate size of one outgoing message (the transport limit is 1 MiB).
pub const PAYLOAD_BUDGET_BYTES: usize = 300 * 1024;

fn invalid(text: &str) -> AppError {
  AppError::Invalid(text.to_string())
}

/// Rejects ops that are malformed before they can reach the database.
fn check_structure(group_id: &str, ops: &[GroupOp]) -> AppResult<()> {
  if ops.len() > MAX_OPS_PER_PAYLOAD {
    return Err(invalid("Too many group changes in one message"));
  }
  for op in ops {
    let sane = op.group_id == group_id
      && (1..=64).contains(&op.id.len())
      && (1..=64).contains(&op.actor.len())
      && (1..=(1i64 << 53)).contains(&op.lamport)
      && op.body.len() <= MAX_OP_BODY_BYTES
      && op.signature.len() <= 128;
    if !sane {
      return Err(invalid("Malformed group change"));
    }
  }
  Ok(())
}

/// @brief Splits a log into messages of bounded size.
pub fn chunk(ops: Vec<GroupOp>) -> Vec<Vec<GroupOp>> {
  let mut out: Vec<Vec<GroupOp>> = Vec::new();
  let mut size = 0usize;
  for op in ops {
    let cost = op.body.len() + op.signature.len() + 200;
    match out.last_mut() {
      Some(last) if size + cost <= PAYLOAD_BUDGET_BYTES && last.len() < MAX_OPS_PER_PAYLOAD => {
        last.push(op);
        size += cost;
      }
      _ => {
        size = cost;
        out.push(vec![op]);
      }
    }
  }
  out
}

/// @brief Rewrites name, members and audience from the log. Always bumps the revision, so
///        everybody in the audience counts as behind until they acknowledge.
fn materialize(conn: &Connection, me: &str, group_id: &str, folded: &group_log::Folded, all: &[GroupOp]) -> AppResult<()> {
  let newest = all.iter().map(|o| o.lamport).max().unwrap_or(0);
  let member = folded.members.contains_key(me);
  let left = all.iter().any(|o| o.actor == me && matches!(group_log::parse(o), Some(OpKind::Leave)));

  groups::set_state(conn, group_id, &folded.name, newest, member)?;
  let rows: Vec<_> = folded.members.values().map(member_row).collect();
  groups::replace_members(conn, group_id, &rows)?;
  for m in folded.members.values().filter(|m| m.peer_id != me) {
    groups::upsert_peer(conn, group_id, &m.peer_id, &m.enc_public, &m.addrs)?;
  }
  let rev = groups::bump_rev(conn, group_id)?;
  if !member && !left {
    // Removed: we have nothing to announce, so we owe nobody an update.
    groups::mark_all_synced(conn, group_id, rev)?;
  }
  Ok(())
}

/// @brief Merges ops received from `sender`.
/// @return whether anything changed (the caller then refreshes the UI and passes the news on).
pub fn merge_remote(conn: &Connection, me: &str, sender: &str, group_id: &str, incoming: &[GroupOp]) -> AppResult<bool> {
  check_structure(group_id, incoming)?;

  let group = groups::get(conn, group_id)?;
  let existing = groups::ops(conn, group_id)?;
  let known: HashSet<&str> = existing.iter().map(|o| o.id.as_str()).collect();
  let mut seen = HashSet::new();
  let fresh: Vec<GroupOp> = incoming
    .iter()
    .filter(|o| !known.contains(o.id.as_str()) && seen.insert(o.id.as_str()))
    .cloned()
    .collect();

  let mut all = existing.clone();
  all.extend(fresh.iter().cloned());
  if all.len() > MAX_OPS_PER_GROUP {
    return Err(invalid("This group's history is too long"));
  }
  let folded = group_log::fold(&all, group.as_ref().map(|g| g.created_by.as_str()))
    .ok_or_else(|| invalid("Invalid group data"))?;

  match &group {
    None => {
      // A group we have never heard of: only a contact we accepted may add us to one.
      let from_contact = contacts::get(conn, sender)?.map_or(false, |c| c.state == ContactState::Accepted);
      if !from_contact || !folded.members.contains_key(sender) || !folded.members.contains_key(me) {
        return Err(invalid("Group invitation rejected"));
      }
    }
    Some(_) => {
      let was_member = groups::is_member(conn, group_id, sender)?;
      let was_audience = groups::peers(conn, group_id)?.iter().any(|p| p.peer_id == sender);
      if !(was_member || was_audience || folded.members.contains_key(sender)) {
        return Err(invalid("You are not part of this group"));
      }
    }
  }

  let changed = group.is_none() || !fresh.is_empty();
  if group.is_none() {
    groups::insert(conn, &Group {
      id: group_id.to_string(),
      name: folded.name.clone(),
      created_by: folded.created_by.clone(),
      epoch: 0,
      active: true,
      created_at: now_ms(),
      rev: 0,
      hidden: false,
    })?;
  }
  for op in &fresh {
    groups::insert_op(conn, op)?;
  }
  if changed {
    materialize(conn, me, group_id, &folded, &all)?;
  }

  // If the sender sent everything we have, they are up to date - no need to answer with the log.
  let theirs: HashSet<&str> = incoming.iter().map(|o| o.id.as_str()).collect();
  if all.iter().all(|o| theirs.contains(o.id.as_str())) {
    let rev = groups::get(conn, group_id)?.map_or(0, |g| g.rev);
    groups::set_peer_synced(conn, group_id, sender, rev)?;
  }
  Ok(changed)
}

/// @brief Appends an op authored by us. Fails if the replay would not accept it.
pub fn commit_local(conn: &Connection, keypair: &Keypair, me: &str, group_id: &str, kind: OpKind) -> AppResult<()> {
  let group = groups::get(conn, group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
  if !group.active {
    return Err(invalid("You are no longer a member of this group"));
  }
  let existing = groups::ops(conn, group_id)?;
  if existing.len() >= MAX_OPS_PER_GROUP {
    return Err(invalid("This group has had too many changes to be edited further"));
  }
  let op = group_log::build_op(keypair, group_id, groups::max_lamport(conn, group_id)? + 1, &kind)?;
  let mut all = existing;
  all.push(op.clone());

  let folded = group_log::fold(&all, Some(&group.created_by)).ok_or_else(|| AppError::Internal("group log has no valid start".into()))?;
  if !folded.applied.contains(&op.id) {
    return Err(invalid("You are not allowed to make this change"));
  }
  groups::insert_op(conn, &op)?;
  materialize(conn, me, group_id, &folded, &all)
}

/// @brief Creates a group we author. `members` must contain our own record.
pub fn create_local(conn: &Connection, keypair: &Keypair, me: &str, group_id: &str, name: &str, members: Vec<MemberInfo>) -> AppResult<()> {
  let op = group_log::build_op(keypair, group_id, 1, &OpKind::Create { name: name.to_string(), members })?;
  let folded = group_log::fold(std::slice::from_ref(&op), Some(me)).ok_or_else(|| invalid("Invalid group name or members"))?;
  groups::insert(conn, &Group {
    id: group_id.to_string(),
    name: folded.name.clone(),
    created_by: me.to_string(),
    epoch: 1,
    active: true,
    created_at: now_ms(),
    rev: 0,
    hidden: false,
  })?;
  groups::insert_op(conn, &op)?;
  materialize(conn, me, group_id, &folded, std::slice::from_ref(&op))
}

/// @brief Whether we should still push this group's log to others: we are a member, or we left
///        and they have not all heard about it yet.
pub fn should_push(conn: &Connection, me: &str, group: &Group) -> AppResult<bool> {
  if group.active {
    return Ok(true);
  }
  Ok(groups::ops(conn, &group.id)?.iter().any(|o| o.actor == me && matches!(group_log::parse(o), Some(OpKind::Leave))))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    crypto::identity,
    state::Core,
    storage::contacts::{ Contact, ContactState },
    testutil::test_core,
  };
  use std::sync::Arc;

  fn info(core: &Core) -> MemberInfo {
    MemberInfo {
      peer_id: core.peer_id.to_string(),
      name: core.username.clone(),
      identity_public: identity::encode_public(&core.keypair.public()),
      enc_public: core.enc_public.as_bytes().to_vec(),
      addrs: vec![],
      is_admin: false,
    }
  }

  fn befriend(a: &Core, b: &Core) {
    for (me, other) in [(a, b), (b, a)] {
      let m = info(other);
      let contact = Contact {
        peer_id: m.peer_id,
        display_name: m.name,
        identity_public: m.identity_public,
        enc_public: m.enc_public,
        addrs: vec![],
        state: ContactState::Accepted,
        accept_notified: true,
        created_at: 0,
      };
      me.db.with(|c| contacts::insert(c, &contact)).unwrap();
    }
  }

  fn id(core: &Core) -> String {
    core.peer_id.to_string()
  }

  /// Delivers everything `from` knows about the group to `to`, like a push over the network.
  fn sync(from: &Core, to: &Core, gid: &str) -> AppResult<bool> {
    let ops = from.db.with(|c| groups::ops(c, gid))?;
    to.db.with_tx(|tx| merge_remote(tx, &id(to), &id(from), gid, &ops))
  }

  fn commit(core: &Core, gid: &str, kind: OpKind) -> AppResult<()> {
    core.db.with_tx(|tx| commit_local(tx, &core.keypair, &id(core), gid, kind))
  }

  fn member_ids(core: &Core, gid: &str) -> Vec<String> {
    let mut ids: Vec<String> = core.db.with(|c| groups::members(c, gid)).unwrap().into_iter().map(|m| m.peer_id).collect();
    ids.sort();
    ids
  }

  fn group_of(core: &Core, gid: &str) -> Group {
    core.db.with(|c| groups::get(c, gid)).unwrap().unwrap()
  }

  /// Alice (admin) creates a group with Bob and Carol, and both have received it.
  fn trio() -> (Arc<Core>, Arc<Core>, Arc<Core>, String) {
    let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
    befriend(&alice, &bob);
    befriend(&alice, &carol);
    let gid = "g-1".to_string();
    alice
      .db
      .with_tx(|tx| create_local(tx, &alice.keypair, &id(&alice), &gid, "Team", vec![info(&alice), info(&bob), info(&carol)]))
      .unwrap();
    assert!(sync(&alice, &bob, &gid).unwrap());
    assert!(sync(&alice, &carol, &gid).unwrap());
    (alice, bob, carol, gid)
  }

  #[test]
  fn invitation_creates_the_group_for_members() {
    let (_, bob, _, gid) = trio();
    let group = group_of(&bob, &gid);
    assert_eq!((group.name.as_str(), group.active), ("Team", true));
    assert_eq!(member_ids(&bob, &gid).len(), 3);
  }

  #[test]
  fn invitation_from_a_stranger_is_rejected() {
    let (alice, dave) = (test_core("alice"), test_core("dave"));
    let gid = "g-x";
    alice.db.with_tx(|tx| create_local(tx, &alice.keypair, &id(&alice), gid, "Spam", vec![info(&alice), info(&dave)])).unwrap();
    assert!(sync(&alice, &dave, gid).is_err(), "dave never accepted alice as a contact");
    assert!(dave.db.with(|c| groups::get(c, gid)).unwrap().is_none());
  }

  #[test]
  fn concurrent_edits_by_two_admins_converge_without_losing_either() {
    let (alice, bob, carol, gid) = trio();
    commit(&alice, &gid, OpKind::SetAdmin { peer_id: id(&bob), is_admin: true }).unwrap();
    sync(&alice, &bob, &gid).unwrap();

    // Both are offline from each other and edit at the same time.
    commit(&alice, &gid, OpKind::RemoveMember { peer_id: id(&carol) }).unwrap();
    commit(&bob, &gid, OpKind::Rename { name: "Renamed by Bob".into() }).unwrap();

    sync(&alice, &bob, &gid).unwrap();
    sync(&bob, &alice, &gid).unwrap();

    for core in [&alice, &bob] {
      assert_eq!(group_of(core, &gid).name, "Renamed by Bob");
      assert_eq!(member_ids(core, &gid).len(), 2, "Carol is gone on both devices");
    }
  }

  #[test]
  fn removed_offline_member_is_still_owed_the_news_until_acknowledged() {
    let (alice, _bob, carol, gid) = trio();
    commit(&alice, &gid, OpKind::RemoveMember { peer_id: id(&carol) }).unwrap();

    // Carol is not a member any more but Alice still owes her the update.
    let owed = alice.db.with(|c| groups::unsynced_for_peer(c, &id(&carol))).unwrap();
    assert_eq!(owed.len(), 1);
    assert!(group_sync_allowed(&alice, &gid));

    // She reconnects: the push removes her and she can no longer use the group.
    assert!(sync(&alice, &carol, &gid).unwrap());
    assert!(!group_of(&carol, &gid).active);
    assert!(commit(&carol, &gid, OpKind::Rename { name: "nope".into() }).is_err());

    // After her acknowledgement Alice forgets her.
    let rev = group_of(&alice, &gid).rev;
    alice
      .db
      .with(|c| {
        groups::set_peer_synced(c, &gid, &id(&carol), rev)?;
        groups::prune_acked(c, &gid)
      })
      .unwrap();
    assert!(alice.db.with(|c| groups::unsynced_for_peer(c, &id(&carol))).unwrap().is_empty());
    assert!(alice.db.with(|c| groups::peers(c, &gid)).unwrap().iter().all(|p| p.peer_id != id(&carol)));
  }

  fn group_sync_allowed(core: &Core, gid: &str) -> bool {
    let group = group_of(core, gid);
    core.db.with(|c| should_push(c, &id(core), &group)).unwrap()
  }

  #[test]
  fn leave_notice_survives_being_offline() {
    let (alice, bob, carol, gid) = trio();
    commit(&carol, &gid, OpKind::Leave).unwrap();
    assert!(!group_of(&carol, &gid).active);
    assert!(group_sync_allowed(&carol, &gid), "a leaver keeps pushing until everybody has heard");

    // Nobody was reachable at the time. Later Carol reaches Bob only; Bob passes it on to Alice.
    assert!(sync(&carol, &bob, &gid).unwrap());
    assert_eq!(member_ids(&bob, &gid).len(), 2);
    assert!(sync(&bob, &alice, &gid).unwrap());
    assert_eq!(member_ids(&alice, &gid).len(), 2);
  }

  #[test]
  fn replays_and_junk_are_harmless() {
    let (alice, bob, _, gid) = trio();
    let before = group_of(&bob, &gid).rev;
    assert!(!sync(&alice, &bob, &gid).unwrap(), "same ops again change nothing");
    assert_eq!(group_of(&bob, &gid).rev, before);

    let mut forged = alice.db.with(|c| groups::ops(c, &gid)).unwrap();
    forged.truncate(1);
    forged[0].group_id = "other".into();
    assert!(bob.db.with_tx(|tx| merge_remote(tx, &id(&bob), &id(&alice), &gid, &forged)).is_err());
  }

  #[test]
  fn non_admins_cannot_commit_changes() {
    let (_, bob, _, gid) = trio();
    assert!(commit(&bob, &gid, OpKind::Rename { name: "mine".into() }).is_err());
  }

  #[test]
  fn big_logs_are_split_into_bounded_messages() {
    let (alice, _, _, gid) = trio();
    for i in 0..1200 {
      let op = group_log::build_op(&alice.keypair, &gid, 100 + i, &OpKind::Rename { name: format!("n{i}") }).unwrap();
      alice.db.with(|c| groups::insert_op(c, &op)).unwrap();
    }
    let ops = alice.db.with(|c| groups::ops(c, &gid)).unwrap();
    let total = ops.len();
    let parts = chunk(ops);
    assert!(parts.len() >= 3);
    assert!(parts.iter().all(|p| p.len() <= MAX_OPS_PER_PAYLOAD));
    assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), total);
  }
}
