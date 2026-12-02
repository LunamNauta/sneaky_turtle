//! @file group_log.rs
//! @brief Group membership as a signed, replayable log of operations.
//!
//! Why a log and not "the latest full state": with a state plus an epoch counter, two admins
//! editing at the same time produce two different states with the same epoch, and every
//! receiver keeps whichever arrived first - the group splits and one change is lost. Here
//! every change is an op, ops are only ever added, and the group is `fold(all ops)`:
//!
//!  - ops are ordered by `(lamport, id)`, which every device computes identically,
//!  - an op counts only if its author was a member (and, for edits, an admin) at that
//!    point of the replay and the signature matches the key the group has for that member,
//!  - an op that does not count is skipped, the same way on every device.
//!
//! `fold` is pure (no database, no network), so it is fully unit tested below.

use std::collections::{ BTreeMap, HashSet };

use libp2p::identity::Keypair;
use uuid::Uuid;

use crate::{
  crypto::identity,
  error::{ AppError, AppResult },
  network::protocol::{ GroupOp, MemberInfo, OpKind },
};

pub const MAX_GROUP_NAME_CHARS: usize = 64;
pub const MAX_GROUP_MEMBERS: usize = 256;
/// Upper bound for the ops of one group. Beyond it new changes are refused; compacting the
/// log into a snapshot is a future extension.
pub const MAX_OPS_PER_GROUP: usize = 2000;
/// Largest op body accepted (a `Create` with 256 members is about 150 KB).
pub const MAX_OP_BODY_BYTES: usize = 256 * 1024;

/// @brief The group as it results from replaying a log.
#[derive(Clone, Debug)]
pub struct Folded {
  pub name: String,
  pub created_by: String,
  /// Present members by peer id.
  pub members: BTreeMap<String, MemberInfo>,
  /// Ids of the ops that took effect (the others were skipped).
  pub applied: HashSet<String>,
}

/// @brief Trims and validates a group name.
pub fn clean_name(name: &str) -> Option<String> {
  let cleaned: String = name.trim().chars().filter(|c| !c.is_control()).collect();
  let len = cleaned.chars().count();
  (1..=MAX_GROUP_NAME_CHARS).contains(&len).then_some(cleaned)
}

/// @brief Bytes covered by an op's signature.
pub fn signing_input(op: &GroupOp) -> Vec<u8> {
  let mut out = b"sneaky_turtle-groupop-v1\0".to_vec();
  for part in [op.id.as_bytes(), op.group_id.as_bytes(), op.actor.as_bytes()] {
    out.extend_from_slice(part);
    out.push(0);
  }
  out.extend_from_slice(&op.lamport.to_be_bytes());
  out.extend_from_slice(&op.body);
  out
}

/// @brief Creates and signs an op.
pub fn build_op(keypair: &Keypair, group_id: &str, lamport: i64, kind: &OpKind) -> AppResult<GroupOp> {
  let mut op = GroupOp {
    id: Uuid::new_v4().to_string(),
    group_id: group_id.to_string(),
    lamport,
    actor: keypair.public().to_peer_id().to_string(),
    body: serde_json::to_vec(kind).map_err(|e| AppError::Internal(e.to_string()))?,
    signature: Vec::new(),
  };
  op.signature = identity::sign(&signing_input(&op), keypair)?;
  Ok(op)
}

/// @brief Decodes an op body; `None` for anything we do not understand.
pub fn parse(op: &GroupOp) -> Option<OpKind> {
  serde_json::from_slice(&op.body).ok()
}

/// Checks and cleans a member record: the peer id must belong to the key it comes with.
fn sanitize_member(m: &MemberInfo) -> Option<MemberInfo> {
  let key = identity::decode_public(&m.identity_public).ok()?;
  if key.to_peer_id().to_string() != m.peer_id || m.enc_public.len() != 32 {
    return None;
  }
  let name: String = m.name.trim().chars().filter(|c| !c.is_control()).collect();
  if name.is_empty() || name.chars().count() > 64 || m.addrs.len() > 16 || m.addrs.iter().any(|a| a.len() > 200) {
    return None;
  }
  Some(MemberInfo { name, is_admin: false, ..m.clone() })
}

/// Makes sure a non-empty group always has an admin. The smallest peer id is promoted, a rule
/// every device can apply on its own.
fn ensure_admin(members: &mut BTreeMap<String, MemberInfo>) {
  if !members.is_empty() && !members.values().any(|m| m.is_admin) {
    if let Some(first) = members.values_mut().next() {
      first.is_admin = true;
    }
  }
}

fn actor_key(members: &BTreeMap<String, MemberInfo>, op: &GroupOp) -> Option<libp2p::identity::PublicKey> {
  let info = members.get(&op.actor)?;
  let key = identity::decode_public(&info.identity_public).ok()?;
  identity::verify(&signing_input(op), &op.signature, &key).then_some(key)
}

fn start(op: &GroupOp, name: String, members: Vec<MemberInfo>, pinned: Option<&str>) -> Option<Folded> {
  if pinned.map_or(false, |p| p != op.actor) {
    return None;
  }
  let name = clean_name(&name)?;
  if members.is_empty() || members.len() > MAX_GROUP_MEMBERS {
    return None;
  }
  let mut map = BTreeMap::new();
  for m in &members {
    let clean = sanitize_member(m)?;
    map.insert(clean.peer_id.clone(), clean);
  }
  actor_key(&map, op)?; // the creator must be listed and must have signed
  map.get_mut(&op.actor)?.is_admin = true;
  Some(Folded { name, created_by: op.actor.clone(), members: map, applied: HashSet::from([op.id.clone()]) })
}

fn apply(state: &mut Folded, op: &GroupOp, kind: OpKind) {
  if actor_key(&state.members, op).is_none() {
    return; // unknown author, removed member, or forged signature
  }
  let actor_is_admin = state.members.get(&op.actor).map_or(false, |m| m.is_admin);
  let admin_count = state.members.values().filter(|m| m.is_admin).count();

  let ok = match kind {
    OpKind::Create { .. } => false, // only the first Create counts
    OpKind::Leave => state.members.remove(&op.actor).is_some(),
    _ if !actor_is_admin => false,
    OpKind::Rename { name } => clean_name(&name).map(|n| state.name = n).is_some(),
    OpKind::AddMember { member } => match sanitize_member(&member) {
      Some(m) if !state.members.contains_key(&m.peer_id) && state.members.len() < MAX_GROUP_MEMBERS => {
        state.members.insert(m.peer_id.clone(), m);
        true
      }
      _ => false,
    },
    OpKind::RemoveMember { peer_id } => peer_id != op.actor && state.members.remove(&peer_id).is_some(),
    OpKind::SetAdmin { peer_id, is_admin } => match state.members.get_mut(&peer_id) {
      Some(target) if is_admin || !target.is_admin || admin_count > 1 => {
        target.is_admin = is_admin;
        true
      }
      _ => false,
    },
  };
  if ok {
    state.applied.insert(op.id.clone());
    ensure_admin(&mut state.members);
  }
}

/// @brief Replays `ops` and returns the resulting group, or `None` if there is no valid `Create`.
/// @param pinned_creator Creator recorded when we first saw the group. A `Create` by anybody
///        else is ignored, so a later forged "first op" cannot take a group over.
pub fn fold(ops: &[GroupOp], pinned_creator: Option<&str>) -> Option<Folded> {
  let mut sorted: Vec<&GroupOp> = ops.iter().collect();
  sorted.sort_by(|a, b| (a.lamport, &a.id).cmp(&(b.lamport, &b.id)));

  let mut seen = HashSet::new();
  let mut state: Option<Folded> = None;
  for op in sorted {
    if !seen.insert(op.id.as_str()) {
      continue;
    }
    let Some(kind) = parse(op) else { continue };
    match (&mut state, kind) {
      (None, OpKind::Create { name, members }) => state = start(op, name, members, pinned_creator),
      (None, _) => {}
      (Some(current), kind) => apply(current, op, kind),
    }
  }
  state
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Person {
    key: Keypair,
    info: MemberInfo,
  }

  fn person(name: &str) -> Person {
    let key = identity::generate();
    let info = MemberInfo {
      peer_id: key.public().to_peer_id().to_string(),
      name: name.into(),
      identity_public: identity::encode_public(&key.public()),
      enc_public: vec![7; 32],
      addrs: vec![],
      is_admin: false,
    };
    Person { key, info }
  }

  fn op(p: &Person, lamport: i64, kind: OpKind) -> GroupOp {
    build_op(&p.key, "g1", lamport, &kind).unwrap()
  }

  fn create(creator: &Person, others: &[&Person]) -> GroupOp {
    let mut members = vec![creator.info.clone()];
    members.extend(others.iter().map(|p| p.info.clone()));
    op(creator, 1, OpKind::Create { name: "Team".into(), members })
  }

  /// Member names, sorted (the map itself is ordered by peer id, which is random in tests).
  fn peers(f: &Folded) -> Vec<&str> {
    let mut names: Vec<&str> = f.members.values().map(|m| m.name.as_str()).collect();
    names.sort_unstable();
    names
  }

  #[test]
  fn create_add_rename() {
    let (a, b, c) = (person("a"), person("b"), person("c"));
    let ops = vec![
      create(&a, &[&b]),
      op(&a, 2, OpKind::AddMember { member: c.info.clone() }),
      op(&a, 3, OpKind::Rename { name: "Crew".into() }),
    ];
    let f = fold(&ops, None).unwrap();
    assert_eq!(f.name, "Crew");
    assert_eq!(f.members.len(), 3);
    assert!(f.members[&a.info.peer_id].is_admin && !f.members[&b.info.peer_id].is_admin);
  }

  #[test]
  fn non_admins_cannot_edit() {
    let (a, b, c) = (person("a"), person("b"), person("c"));
    let ops = vec![create(&a, &[&b]), op(&b, 2, OpKind::AddMember { member: c.info.clone() }), op(&b, 3, OpKind::Rename { name: "Mine".into() })];
    let f = fold(&ops, None).unwrap();
    assert_eq!(f.name, "Team");
    assert_eq!(f.members.len(), 2);
  }

  #[test]
  fn concurrent_edits_by_two_admins_both_survive_in_any_arrival_order() {
    let (a, b, x, y) = (person("a"), person("b"), person("x"), person("y"));
    let mut ops = vec![
      create(&a, &[&b, &y]),
      op(&a, 2, OpKind::SetAdmin { peer_id: b.info.peer_id.clone(), is_admin: true }),
      // From here on A and B both know lamport 2 and edit at the same time.
      op(&a, 3, OpKind::AddMember { member: x.info.clone() }),
      op(&b, 3, OpKind::RemoveMember { peer_id: y.info.peer_id.clone() }),
      op(&a, 4, OpKind::Rename { name: "From A".into() }),
      op(&b, 4, OpKind::Rename { name: "From B".into() }),
    ];
    let forward = fold(&ops, None).unwrap();
    ops.reverse();
    let backward = fold(&ops, None).unwrap();

    for f in [&forward, &backward] {
      assert_eq!(peers(f), vec!["a", "b", "x"], "the add and the remove both took effect");
    }
    assert_eq!(forward.name, backward.name, "every device picks the same winner");
  }

  #[test]
  fn forged_ops_are_ignored() {
    let (a, b, mallory) = (person("a"), person("b"), person("mallory"));
    let mut forged = op(&mallory, 2, OpKind::Rename { name: "Pwned".into() });
    forged.actor = a.info.peer_id.clone(); // claims to be the admin, signed by someone else
    let f = fold(&[create(&a, &[&b]), forged], None).unwrap();
    assert_eq!(f.name, "Team");
  }

  #[test]
  fn removed_members_ops_are_skipped() {
    let (a, b, c) = (person("a"), person("b"), person("c"));
    let ops = vec![
      create(&a, &[&b]),
      op(&a, 2, OpKind::SetAdmin { peer_id: b.info.peer_id.clone(), is_admin: true }),
      op(&a, 3, OpKind::RemoveMember { peer_id: b.info.peer_id.clone() }),
      op(&b, 4, OpKind::AddMember { member: c.info.clone() }),
    ];
    assert_eq!(peers(&fold(&ops, None).unwrap()), vec!["a"]);
  }

  #[test]
  fn last_admin_cannot_be_demoted_and_leaving_promotes_someone() {
    let (a, b) = (person("a"), person("b"));
    let demote = vec![create(&a, &[&b]), op(&a, 2, OpKind::SetAdmin { peer_id: a.info.peer_id.clone(), is_admin: false })];
    assert!(fold(&demote, None).unwrap().members[&a.info.peer_id].is_admin);

    let leave = vec![create(&a, &[&b]), op(&a, 2, OpKind::Leave)];
    let f = fold(&leave, None).unwrap();
    assert_eq!(peers(&f), vec!["b"]);
    assert!(f.members[&b.info.peer_id].is_admin);
  }

  #[test]
  fn a_second_create_and_a_foreign_creator_are_ignored() {
    let (a, b, mallory) = (person("a"), person("b"), person("mallory"));
    let hijack = op(&mallory, 1, OpKind::Create { name: "Hijacked".into(), members: vec![mallory.info.clone(), a.info.clone()] });
    let real = create(&a, &[&b]);

    // Without a pinned creator the earliest op wins, which may be the hijack...
    let ops = vec![real.clone(), hijack.clone()];
    // ...but once we pinned the real creator it cannot take over.
    let f = fold(&ops, Some(&a.info.peer_id)).unwrap();
    assert_eq!(f.name, "Team");
    assert_eq!(f.created_by, a.info.peer_id);
  }

  #[test]
  fn tampered_body_fails_the_signature() {
    let (a, b) = (person("a"), person("b"));
    let mut rename = op(&a, 2, OpKind::Rename { name: "Fine".into() });
    rename.body = serde_json::to_vec(&OpKind::Rename { name: "Evil".into() }).unwrap();
    assert_eq!(fold(&[create(&a, &[&b]), rename], None).unwrap().name, "Team");
  }
}
