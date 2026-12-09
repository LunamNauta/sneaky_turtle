//! @file messages.rs
//! @brief Conversation list, history, sending and read state.

use tauri::State;
use uuid::Uuid;

use crate::{
  chat::{ self, dm_conv, now_ms, outbound },
  dto::{ self, ConversationDto, MessageDto },
  error::{ AppError, AppResult },
  events::{ self, StatusEvent },
  network::protocol::MAX_MESSAGE_CHARS,
  state::{ AppState, Core },
  storage::{
    contacts::{ self, ContactState },
    groups,
    messages::{ self, Message, MessageStatus },
  },
};

/// Refuses to send into conversations that cannot receive (pending contact, left group...).
fn ensure_can_send(core: &Core, conversation: &str) -> AppResult<()> {
  core.db.with(|c| {
    if let Some(peer) = conversation.strip_prefix("dm:") {
      match contacts::get(c, peer)? {
        Some(x) if x.state == ContactState::Accepted => Ok(()),
        Some(_) => Err(AppError::Invalid("This contact has not accepted your request yet".into())),
        None => Err(AppError::NotFound("Contact".into())),
      }
    } else if let Some(group_id) = conversation.strip_prefix("grp:") {
      match groups::get(c, group_id)? {
        Some(g) if g.active => Ok(()),
        Some(_) => Err(AppError::Invalid("You are no longer a member of this group".into())),
        None => Err(AppError::NotFound("Group".into())),
      }
    } else {
      Err(AppError::Invalid("Unknown conversation".into()))
    }
  })
}

/// @brief Chat list: every 1-1 chat that has messages plus every group, newest first.
#[tauri::command]
pub async fn list_conversations(state: State<'_, AppState>) -> AppResult<Vec<ConversationDto>> {
  let session = state.session().await?;
  let core = &session.core;
  let node = session.node();

  let mut items: Vec<(i64, ConversationDto)> = core.db.with(|c| {
    let mut out = Vec::new();

    for contact in contacts::list(c)?.into_iter().filter(|x| x.state == ContactState::Accepted) {
      let id = dm_conv(&contact.peer_id);
      let Some(last) = messages::last(c, &core.cipher, &id)? else { continue };
      out.push((last.ts, ConversationDto {
        unread: messages::unread_count(c, &id)?,
        last_message: dto::message_dtos(c, &core.username, std::slice::from_ref(&last)).pop(),
        id,
        kind: "dm".into(),
        title: contact.display_name.clone(),
        online: dto::is_online(&node, &contact.peer_id),
        path: dto::path_of(&node, &contact.peer_id),
        peer_id: Some(contact.peer_id),
        group_id: None,
        member_count: 0,
        active: true,
      }));
    }

    for group in groups::list(c)? {
      let id = chat::grp_conv(&group.id);
      let last = messages::last(c, &core.cipher, &id)?;
      let sort_ts = last.as_ref().map_or(group.created_at, |m| m.ts);
      out.push((sort_ts, ConversationDto {
        unread: messages::unread_count(c, &id)?,
        last_message: last.as_ref().and_then(|m| dto::message_dtos(c, &core.username, std::slice::from_ref(m)).pop()),
        id,
        kind: "group".into(),
        title: group.name.clone(),
        peer_id: None,
        member_count: groups::members(c, &group.id)?.len() as i64,
        group_id: Some(group.id),
        online: false,
        path: None,
        active: group.active,
      }));
    }
    Ok(out)
  })?;

  items.sort_by(|a, b| b.0.cmp(&a.0));
  Ok(items.into_iter().map(|(_, conv)| conv).collect())
}

/// @brief History of one conversation, oldest first.
/// @param before Optional timestamp cursor for loading older pages.
#[tauri::command]
pub async fn get_messages(
  state: State<'_, AppState>,
  conversation: String,
  limit: Option<i64>,
  before: Option<i64>,
) -> AppResult<Vec<MessageDto>> {
  let session = state.session().await?;
  let core = &session.core;
  let limit = limit.unwrap_or(300).clamp(1, 1000);
  core.db.with(|c| {
    let list = messages::list(c, &core.cipher, &conversation, limit, before)?;
    Ok(dto::message_dtos(c, &core.username, &list))
  })
}

/// @brief Usecase-001 steps 5-6: store the message as "sending" and deliver it in the background.
///
/// The returned DTO has status `sending`; later changes arrive as `message:status` events.
#[tauri::command]
pub async fn send_message(state: State<'_, AppState>, conversation: String, body: String) -> AppResult<MessageDto> {
  let session = state.session().await?;
  let core = &session.core;

  let body = body.trim_end().to_string();
  if body.trim().is_empty() {
    return Err(AppError::Invalid("Write a message first".into()));
  }
  if body.chars().count() > MAX_MESSAGE_CHARS {
    return Err(AppError::Invalid(format!("Messages can have at most {MAX_MESSAGE_CHARS} characters")));
  }
  ensure_can_send(core, &conversation)?;

  let message = Message {
    id: Uuid::new_v4().to_string(),
    conversation,
    sender: core.peer_id.to_string(),
    body,
    ts: now_ms(),
    outgoing: true,
    status: MessageStatus::Sending,
  };
  core.db.with(|c| messages::insert(c, &core.cipher, &message))?;

  outbound::spawn_delivery(core.clone(), session.node(), message.id.clone());
  Ok(dto::message_dto(core, &message))
}

/// @brief Usecase-001 extension 5A step 3: resend a message that failed.
#[tauri::command]
pub async fn resend_message(state: State<'_, AppState>, message_id: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;

  let message = core
    .db
    .with(|c| messages::get(c, &core.cipher, &message_id))?
    .ok_or_else(|| AppError::NotFound("Message".into()))?;
  if !message.outgoing || message.status != MessageStatus::Failed {
    return Err(AppError::Invalid("Only failed messages can be resent".into()));
  }
  ensure_can_send(core, &message.conversation)?;

  core.db.with(|c| messages::force_status(c, &message_id, MessageStatus::Sending))?;
  core.events.emit(events::MESSAGE_STATUS, StatusEvent {
    id: message_id.clone(),
    conversation: message.conversation.clone(),
    status: MessageStatus::Sending.as_str().to_string(),
    error: None,
    delivery: None,
  });
  outbound::spawn_delivery(core.clone(), session.node(), message_id);
  Ok(())
}

/// @brief The user opened the conversation: clear "unread" and send read receipts to whoever
///        wrote the messages (the peer in a 1-1 chat, each sender in a group).
#[tauri::command]
pub async fn mark_read(state: State<'_, AppState>, conversation: String) -> AppResult<()> {
  let session = state.session().await?;
  let core = &session.core;

  let (changed, senders) = core.db.with(|c| {
    let changed = messages::mark_read(c, &conversation, true)?;
    Ok((changed, messages::receipt_senders(c, &conversation)?))
  })?;
  if changed.is_empty() {
    return Ok(());
  }

  // Deliver now to everybody who is reachable; `sync_peer` delivers the rest on reconnect.
  let node = session.node();
  for peer_id in senders.into_iter().filter(|p| dto::is_online(&node, p)) {
    let target = core.db.with(|c| {
      if let Some(contact) = contacts::get(c, &peer_id)?.filter(|c| c.state == ContactState::Accepted) {
        return Ok(Some((contact.enc_public, contact.addrs)));
      }
      Ok(groups::find_member(c, &peer_id)?.map(|m| (m.enc_public, m.addrs)))
    })?;
    if let Some((enc_public, addrs)) = target {
      let (core, node) = (core.clone(), node.clone());
      tauri::async_runtime::spawn(async move {
        outbound::flush_receipts(&core, &node, &peer_id, &enc_public, &addrs).await;
      });
    }
  }
  Ok(())
}
