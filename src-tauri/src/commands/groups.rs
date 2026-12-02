//! @file groups.rs
//! @brief Create and manage groups.
//!
//! A group is a signed log of changes (see `chat::group_log`). Every mutating command:
//!   1. checks, inside the DB transaction, that the change is allowed (clear error messages),
//!   2. appends one signed op via `group_sync::commit_local`, which replays the log and
//!      refuses anything the replay would not accept,
//!   3. pushes the log to everybody who is behind (`outbound::broadcast_group`). Peers that are
//!      offline - including removed members and people we left - get it when they reconnect.
//! Two admins editing at the same time no longer clash: both ops stay in the log and every
//! device replays them in the same order.

use rusqlite::Connection;
use tauri::State;
use uuid::Uuid;

use crate::{
  chat::{ group_log::{ clean_name, MAX_GROUP_MEMBERS, MAX_GROUP_NAME_CHARS }, group_sync, outbound },
  crypto::identity,
  dto::{ self, GroupDetailDto },
  error::{ AppError, AppResult },
  events,
  network::protocol::{ MemberInfo, OpKind },
  state::{ AppState, Core, Session },
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self, Group },
  },
};

fn valid_name(name: &str) -> AppResult<String> {
  clean_name(name).ok_or_else(|| AppError::Invalid(format!("Group name must be 1 to {MAX_GROUP_NAME_CHARS} characters")))
}

fn member_from_contact(c: &Contact) -> MemberInfo {
  MemberInfo {
    peer_id: c.peer_id.clone(),
    name: c.display_name.clone(),
    identity_public: c.identity_public.clone(),
    enc_public: c.enc_public.clone(),
    addrs: c.addrs.clone(),
    is_admin: false,
  }
}

/// Loads an accepted contact or fails: only people we trust may be added to groups.
fn accepted_contact(conn: &Connection, peer_id: &str) -> AppResult<Contact> {
  contacts::get(conn, peer_id)?
    .filter(|c| c.state == ContactState::Accepted)
    .ok_or_else(|| AppError::Invalid("Only accepted contacts can be added to a group".into()))
}

/// Ensures the group is active and we are an admin of it.
fn require_admin(conn: &Connection, me: &str, group_id: &str) -> AppResult<Group> {
  let group = groups::get(conn, group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
  if !group.active {
    return Err(AppError::Invalid("You are no longer a member of this group".into()));
  }
  if !groups::member(conn, group_id, me)?.map_or(false, |m| m.is_admin) {
    return Err(AppError::Invalid("Only group admins can do this".into()));
  }
  Ok(group)
}

/// Shared tail of every command: distribute the log and refresh the UI.
fn publish(core: &Core, session: &Session, group_id: &str) {
  outbound::broadcast_group(&session.core, &session.node(), group_id);
  core.events.signal(events::GROUPS_CHANGED);
}

#[tauri::command]
pub async fn create_group(state: State<'_, AppState>, name: String, members: Vec<String>) -> AppResult<GroupDetailDto> {
  let session = state.session().await?;
  let core = &session.core;
  let node = session.node();

  let name = valid_name(&name)?;
  let mut selected = members;
  selected.sort();
  selected.dedup();
  if selected.is_empty() {
    return Err(AppError::Invalid("Pick at least one contact".into()));
  }
  if selected.len() + 1 > MAX_GROUP_MEMBERS {
    return Err(AppError::Invalid(format!("A group can have at most {MAX_GROUP_MEMBERS} members")));
  }

  let me = core.peer_id.to_string();
  let group_id = Uuid::new_v4().to_string();
  let mine = MemberInfo {
    peer_id: me.clone(),
    name: core.username.clone(),
    identity_public: identity::encode_public(&core.keypair.public()),
    enc_public: core.enc_public.as_bytes().to_vec(),
    addrs: node.advertised_addrs(),
    is_admin: true,
  };

  core.db.with_tx(|tx| {
    let mut everyone = vec![mine.clone()];
    for peer in &selected {
      everyone.push(member_from_contact(&accepted_contact(tx, peer)?));
    }
    group_sync::create_local(tx, &core.keypair, &me, &group_id, &name, everyone)
  })?;

  publish(core, &session, &group_id);
  dto::group_detail(core, &node, &group_id)
}

#[tauri::command]
pub async fn get_group(state: State<'_, AppState>, group_id: String) -> AppResult<GroupDetailDto> {
  let session = state.session().await?;
  dto::group_detail(&session.core, &session.node(), &group_id)
}

#[tauri::command]
pub async fn rename_group(state: State<'_, AppState>, group_id: String, name: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let name = valid_name(&name)?;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    group_sync::commit_local(tx, &core.keypair, &me, &group_id, OpKind::Rename { name: name.clone() })
  })?;
  publish(core, &session, &group_id);
  Ok(())
}

#[tauri::command]
pub async fn add_group_members(state: State<'_, AppState>, group_id: String, members: Vec<String>) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    for peer in &members {
      if groups::is_member(tx, &group_id, peer)? {
        continue;
      }
      if groups::members(tx, &group_id)?.len() >= MAX_GROUP_MEMBERS {
        return Err(AppError::Invalid(format!("A group can have at most {MAX_GROUP_MEMBERS} members")));
      }
      let member = member_from_contact(&accepted_contact(tx, peer)?);
      group_sync::commit_local(tx, &core.keypair, &me, &group_id, OpKind::AddMember { member })?;
    }
    Ok(())
  })?;
  publish(core, &session, &group_id);
  Ok(())
}

#[tauri::command]
pub async fn remove_group_member(state: State<'_, AppState>, group_id: String, peer_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    if peer_id == me {
      return Err(AppError::Invalid("Use \"Leave group\" to remove yourself".into()));
    }
    if !groups::is_member(tx, &group_id, &peer_id)? {
      return Err(AppError::NotFound("Member".into()));
    }
    // The removed person stays in the group's audience until they acknowledge, even while offline.
    group_sync::commit_local(tx, &core.keypair, &me, &group_id, OpKind::RemoveMember { peer_id: peer_id.clone() })
  })?;
  publish(core, &session, &group_id);
  Ok(())
}

#[tauri::command]
pub async fn set_group_admin(state: State<'_, AppState>, group_id: String, peer_id: String, is_admin: bool) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    let target = groups::member(tx, &group_id, &peer_id)?.ok_or_else(|| AppError::NotFound("Member".into()))?;
    if !is_admin && target.is_admin {
      let admins = groups::members(tx, &group_id)?.iter().filter(|m| m.is_admin).count();
      if admins <= 1 {
        return Err(AppError::Invalid("A group needs at least one admin".into()));
      }
    }
    group_sync::commit_local(tx, &core.keypair, &me, &group_id, OpKind::SetAdmin { peer_id: peer_id.clone(), is_admin })
  })?;
  publish(core, &session, &group_id);
  Ok(())
}

/// @brief Leaves a group. History stays readable but nothing can be sent any more.
///
/// The leave is an op like any other. Members who are offline now hear about it when we next
/// connect to them (or via another member), so a missed notice is no longer lost.
#[tauri::command]
pub async fn leave_group(state: State<'_, AppState>, group_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    let group = groups::get(tx, &group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
    if !group.active {
      return Err(AppError::Invalid("You already left this group".into()));
    }
    group_sync::commit_local(tx, &core.keypair, &me, &group_id, OpKind::Leave)
  })?;
  publish(core, &session, &group_id);
  Ok(())
}

/// @brief Removes an inactive group and its history from this device. If some members have not
///        yet been told that we left, the group is only hidden until they have.
#[tauri::command]
pub async fn delete_group(state: State<'_, AppState>, group_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  core.db.with_tx(|tx| {
    let group = groups::get(tx, &group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
    if group.active {
      return Err(AppError::Invalid("Leave the group before deleting it".into()));
    }
    groups::discard(tx, &group_id)
  })?;
  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}
