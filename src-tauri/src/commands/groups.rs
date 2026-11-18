//! @file groups.rs
//! @brief Create and manage groups.
//!
//! Every mutating command follows the same shape:
//!   1. check that we are an admin (inside the DB transaction),
//!   2. change our local copy and bump the group `epoch`,
//!   3. push the new state to all members (`outbound::broadcast_group_state`).
//! Receivers apply it only if the epoch is newer and the sender is an admin
//! in their own copy (see `chat::inbound::on_group_sync`).

use rusqlite::Connection;
use tauri::State;
use uuid::Uuid;

use crate::{
  chat::{ self, now_ms, outbound },
  crypto::identity,
  dto::{ self, GroupDetailDto },
  error::{ AppError, AppResult },
  events,
  state::{ AppState, Core },
  storage::{
    contacts::{ self, Contact, ContactState },
    groups::{ self, Group, GroupMemberRow },
  },
};

const MAX_NAME_CHARS: usize = 64;
const MAX_MEMBERS: usize = 256;

fn clean_name(name: &str) -> AppResult<String> {
  let cleaned: String = name.trim().chars().filter(|c| !c.is_control()).collect();
  let len = cleaned.chars().count();
  if len == 0 || len > MAX_NAME_CHARS {
    return Err(AppError::Invalid(format!("Group name must be 1 to {MAX_NAME_CHARS} characters")));
  }
  Ok(cleaned)
}

fn member_from_contact(c: &Contact) -> GroupMemberRow {
  GroupMemberRow {
    peer_id: c.peer_id.clone(),
    display_name: c.display_name.clone(),
    identity_public: c.identity_public.clone(),
    enc_public: c.enc_public.clone(),
    addrs: c.addrs.clone(),
    is_admin: false,
    synced_epoch: 0,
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

/// Shared tail of every admin command: distribute the new state and refresh the UI.
fn publish(core: &Core, session: &crate::state::Session, group_id: &str, extra: &[crate::network::protocol::MemberInfo]) -> AppResult<()> {
  let state = core.db.with(|c| chat::load_group_state(c, group_id))?;
  outbound::broadcast_group_state(&session.core, &session.node(), &state, extra);
  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}

#[tauri::command]
pub async fn create_group(state: State<'_, AppState>, name: String, members: Vec<String>) -> AppResult<GroupDetailDto> {
  let session = state.session().await?;
  let core = &session.core;
  let node = session.node();

  let name = clean_name(&name)?;
  let mut selected = members;
  selected.sort();
  selected.dedup();
  if selected.is_empty() {
    return Err(AppError::Invalid("Pick at least one contact".into()));
  }
  if selected.len() + 1 > MAX_MEMBERS {
    return Err(AppError::Invalid(format!("A group can have at most {MAX_MEMBERS} members")));
  }

  let me = core.peer_id.to_string();
  let group_id = Uuid::new_v4().to_string();
  let my_row = GroupMemberRow {
    peer_id: me.clone(),
    display_name: core.username.clone(),
    identity_public: identity::encode_public(&core.keypair.public()),
    enc_public: core.enc_public.as_bytes().to_vec(),
    addrs: node.advertised_addrs(),
    is_admin: true,
    synced_epoch: 1,
  };

  core.db.with_tx(|tx| {
    groups::insert(tx, &Group {
      id: group_id.clone(),
      name: name.clone(),
      created_by: me.clone(),
      epoch: 1,
      active: true,
      created_at: now_ms(),
    })?;
    groups::add_member(tx, &group_id, &my_row)?;
    for peer in &selected {
      groups::add_member(tx, &group_id, &member_from_contact(&accepted_contact(tx, peer)?))?;
    }
    Ok(())
  })?;

  publish(core, &session, &group_id, &[])?;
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
  let name = clean_name(&name)?;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    groups::rename(tx, &group_id, &name)?;
    groups::bump_epoch(tx, &group_id)?;
    Ok(())
  })?;
  publish(core, &session, &group_id, &[])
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
      if groups::members(tx, &group_id)?.len() >= MAX_MEMBERS {
        return Err(AppError::Invalid(format!("A group can have at most {MAX_MEMBERS} members")));
      }
      groups::add_member(tx, &group_id, &member_from_contact(&accepted_contact(tx, peer)?))?;
    }
    groups::bump_epoch(tx, &group_id)?;
    Ok(())
  })?;
  publish(core, &session, &group_id, &[])
}

#[tauri::command]
pub async fn remove_group_member(state: State<'_, AppState>, group_id: String, peer_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  let removed = core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    if peer_id == me {
      return Err(AppError::Invalid("Use \"Leave group\" to remove yourself".into()));
    }
    let row = groups::member(tx, &group_id, &peer_id)?.ok_or_else(|| AppError::NotFound("Member".into()))?;
    groups::remove_member(tx, &group_id, &peer_id)?;
    groups::bump_epoch(tx, &group_id)?;
    Ok(chat::member_info(&row))
  })?;

  // The removed person is no longer in the member list, so address them explicitly.
  publish(core, &session, &group_id, &[removed])
}

#[tauri::command]
pub async fn set_group_admin(state: State<'_, AppState>, group_id: String, peer_id: String, is_admin: bool) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  let me = core.peer_id.to_string();

  core.db.with_tx(|tx| {
    require_admin(tx, &me, &group_id)?;
    if !groups::is_member(tx, &group_id, &peer_id)? {
      return Err(AppError::NotFound("Member".into()));
    }
    if !is_admin {
      let admins = groups::members(tx, &group_id)?.iter().filter(|m| m.is_admin).count();
      let target_is_admin = groups::member(tx, &group_id, &peer_id)?.map_or(false, |m| m.is_admin);
      if target_is_admin && admins <= 1 {
        return Err(AppError::Invalid("A group needs at least one admin".into()));
      }
    }
    groups::set_admin(tx, &group_id, &peer_id, is_admin)?;
    groups::bump_epoch(tx, &group_id)?;
    Ok(())
  })?;
  publish(core, &session, &group_id, &[])
}

/// @brief Leaves a group. History stays readable but nothing can be sent any more.
#[tauri::command]
pub async fn leave_group(state: State<'_, AppState>, group_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;

  let members = core.db.with(|c| {
    let group = groups::get(c, &group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
    if !group.active {
      return Err(AppError::Invalid("You already left this group".into()));
    }
    groups::members(c, &group_id)
  })?;

  outbound::broadcast_group_leave(core, &session.node(), &group_id, members);
  core.db.with(|c| groups::set_active(c, &group_id, false))?;
  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}

/// @brief Removes an inactive group and its history from this device.
#[tauri::command]
pub async fn delete_group(state: State<'_, AppState>, group_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;
  core.db.with_tx(|tx| {
    let group = groups::get(tx, &group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
    if group.active {
      return Err(AppError::Invalid("Leave the group before deleting it".into()));
    }
    groups::delete(tx, &group_id)
  })?;
  core.events.signal(events::GROUPS_CHANGED);
  Ok(())
}
