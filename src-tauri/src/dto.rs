//! @file dto.rs
//! @brief Data shapes sent to the frontend (JSON, camelCase).
//!
//! The TypeScript mirrors live in `src/api/types.ts` - keep both in sync.

use std::collections::HashMap;

use base64::{ engine::general_purpose::STANDARD as B64, Engine as _ };
use libp2p::PeerId;
use rusqlite::Connection;
use serde::Serialize;
use sha2::{ Digest, Sha256 };

use crate::{
  crypto::identity,
  error::{ AppError, AppResult },
  network::{ node::NodeHandle, relays::RelayInfo },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    groups,
    messages::{ self, DeliveryCounts, Message },
  },
};

/// @brief Shortened peer id for places where no name is known.
pub fn short_id(peer_id: &str) -> String {
  if peer_id.len() > 10 { format!("…{}", &peer_id[peer_id.len() - 8..]) } else { peer_id.to_string() }
}

/// @brief Short, human-comparable digest of a public key (e.g. "A1B2 C3D4 E5F6 0718 293A").
///
/// Two people can read it to each other to confirm nobody swapped the QR code.
pub fn fingerprint(identity_public: &[u8]) -> String {
  let digest = Sha256::digest(identity_public);
  digest[..10]
    .chunks(2)
    .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
    .collect::<Vec<_>>()
    .join(" ")
}

/// @brief Online = we currently have an open connection to the peer.
pub fn is_online(node: &NodeHandle, peer_id: &str) -> bool {
  peer_id.parse::<PeerId>().map(|p| node.is_online(&p)).unwrap_or(false)
}

/// @brief How we reach an online peer: `lan` | `direct` | `relay`. `None` when offline.
pub fn path_of(node: &NodeHandle, peer_id: &str) -> Option<String> {
  let peer = peer_id.parse::<PeerId>().ok()?;
  if !node.is_online(&peer) {
    return None;
  }
  node.path_of(&peer).map(|p| p.as_str().to_string())
}

// ---------------------------------------------------------------- account

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStatus {
  pub exists: bool,
  pub unlocked: bool,
  pub username: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
  pub username: String,
  pub peer_id: String,
  /// Base64 of the protobuf-encoded identity public key (shown after account creation).
  pub public_key: String,
  /// Base64 of the X25519 public key.
  pub enc_public_key: String,
  pub fingerprint: String,
  /// Set when the account unlocked but the network could not start (shown as a toast).
  pub network_error: Option<String>,
}

pub fn account_info(core: &Core) -> AccountInfo {
  let public = identity::encode_public(&core.keypair.public());
  AccountInfo {
    username: core.username.clone(),
    peer_id: core.peer_id.to_string(),
    public_key: B64.encode(&public),
    enc_public_key: B64.encode(core.enc_public.as_bytes()),
    fingerprint: fingerprint(&public),
    network_error: None,
  }
}

// ---------------------------------------------------------------- contacts

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactDto {
  pub peer_id: String,
  pub display_name: String,
  /// `pending_out` | `pending_in` | `accepted`
  pub state: String,
  pub online: bool,
  /// `lan` | `direct` | `relay` while online.
  pub path: Option<String>,
  pub addrs: Vec<String>,
  pub fingerprint: String,
}

pub fn contact_dto(c: &Contact, node: &NodeHandle) -> ContactDto {
  ContactDto {
    peer_id: c.peer_id.clone(),
    display_name: c.display_name.clone(),
    state: c.state.as_str().to_string(),
    online: is_online(node, &c.peer_id),
    path: path_of(node, &c.peer_id),
    addrs: c.addrs.clone(),
    fingerprint: fingerprint(&c.identity_public),
  }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactCodeDto {
  pub code: String,
  pub addrs: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactPreviewDto {
  pub display_name: String,
  pub peer_id: String,
  pub fingerprint: String,
  pub is_self: bool,
  pub already_contact: bool,
}

/// @brief Result of "add contact": the contact is saved even if the peer is currently unreachable.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddContactResult {
  pub contact: ContactDto,
  /// False if the request could not be delivered right now (it is retried automatically).
  pub reachable: bool,
  pub message: Option<String>,
}

// ---------------------------------------------------------------- messages

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct MessageDto {
  pub id: String,
  pub conversation: String,
  pub sender: String,
  pub sender_name: String,
  pub body: String,
  pub ts: i64,
  pub outgoing: bool,
  pub status: String,
  /// Per-member progress of our own group messages (None otherwise).
  pub delivery: Option<DeliveryCounts>,
}

/// @brief Display name for a peer: contact name, else group member name, else short id.
pub fn resolve_name(conn: &Connection, peer_id: &str) -> AppResult<String> {
  if let Some(c) = contacts::get(conn, peer_id)? {
    return Ok(c.display_name);
  }
  if let Some(name) = groups::find_member_name(conn, peer_id)? {
    return Ok(name);
  }
  Ok(short_id(peer_id))
}

fn build(m: &Message, sender_name: String, delivery: Option<DeliveryCounts>) -> MessageDto {
  MessageDto {
    id: m.id.clone(),
    conversation: m.conversation.clone(),
    sender: m.sender.clone(),
    sender_name,
    body: m.body.clone(),
    ts: m.ts,
    outgoing: m.outgoing,
    status: m.status.as_str().to_string(),
    delivery,
  }
}

/// @brief Converts a batch of messages, looking each sender name up only once.
/// @note  Takes a connection because it is used inside `Db::with` closures (no nested locking!).
pub fn message_dtos(conn: &Connection, my_name: &str, list: &[Message]) -> Vec<MessageDto> {
  let mut names: HashMap<String, String> = HashMap::new();
  list
    .iter()
    .map(|m| {
      let name = if m.outgoing {
        my_name.to_string()
      } else {
        names
          .entry(m.sender.clone())
          .or_insert_with(|| resolve_name(conn, &m.sender).unwrap_or_else(|_| short_id(&m.sender)))
          .clone()
      };
      let delivery = match (m.outgoing, m.conversation.strip_prefix("grp:")) {
        (true, Some(group_id)) => messages::delivery_counts(conn, &m.id, group_id).ok().flatten(),
        _ => None,
      };
      build(m, name, delivery)
    })
    .collect()
}

/// @brief Single-message variant that takes the lock itself. Do NOT call inside `Db::with`.
pub fn message_dto(core: &Core, m: &Message) -> MessageDto {
  core
    .db
    .with(|c| Ok(message_dtos(c, &core.username, std::slice::from_ref(m)).remove(0)))
    .unwrap_or_else(|_| build(m, short_id(&m.sender), None))
}

// ---------------------------------------------------------------- conversations & groups

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationDto {
  pub id: String,
  /// `dm` or `group`
  pub kind: String,
  pub title: String,
  pub peer_id: Option<String>,
  pub group_id: Option<String>,
  pub last_message: Option<MessageDto>,
  pub unread: i64,
  pub online: bool,
  /// `lan` | `direct` | `relay` while the contact is online (direct chats only).
  pub path: Option<String>,
  pub member_count: i64,
  /// False for groups we left or were removed from.
  pub active: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMemberDto {
  pub peer_id: String,
  pub display_name: String,
  pub is_admin: bool,
  pub is_me: bool,
  /// Whether we have this person as an accepted contact (needed to open a 1-1 chat).
  pub is_contact: bool,
  pub online: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupDetailDto {
  pub id: String,
  pub name: String,
  pub created_by: String,
  pub epoch: i64,
  pub active: bool,
  pub i_am_admin: bool,
  pub members: Vec<GroupMemberDto>,
}

pub fn group_detail(core: &Core, node: &NodeHandle, group_id: &str) -> AppResult<GroupDetailDto> {
  let me = core.peer_id.to_string();
  core.db.with(|c| {
    let group = groups::get(c, group_id)?.ok_or_else(|| AppError::NotFound("Group".into()))?;
    let rows = groups::members(c, group_id)?;
    let i_am_admin = rows.iter().any(|m| m.peer_id == me && m.is_admin);

    let mut members = Vec::with_capacity(rows.len());
    for m in &rows {
      let is_contact = contacts::get(c, &m.peer_id)?.map_or(false, |x| x.state == ContactState::Accepted);
      members.push(GroupMemberDto {
        peer_id: m.peer_id.clone(),
        display_name: m.display_name.clone(),
        is_admin: m.is_admin,
        is_me: m.peer_id == me,
        is_contact,
        online: is_online(node, &m.peer_id),
      });
    }
    Ok(GroupDetailDto {
      id: group.id,
      name: group.name,
      created_by: group.created_by,
      epoch: group.epoch,
      active: group.active,
      i_am_admin,
      members,
    })
  })
}

// ---------------------------------------------------------------- network

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatusDto {
  pub peer_id: String,
  pub listen_addrs: Vec<String>,
  pub external_addrs: Vec<String>,
  /// What goes into the contact code right now.
  pub advertised_addrs: Vec<String>,
  pub connected_peers: usize,
  /// `public` (no relay needed) | `private` (behind NAT) | `unknown` (not tested yet).
  pub reachability: String,
  /// State of every relay we use: `reserved` | `connecting` | `waiting` | `standby`.
  pub relays: Vec<RelayInfo>,
  /// Relays that contacts use and we do not: one tap to use them too.
  pub suggested_relays: Vec<SuggestedRelayDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedRelayDto {
  /// Name of the contact whose code contains this relay.
  pub from: String,
  /// A `STR1:` invite the UI can pass straight to `add_relay`.
  pub invite: String,
}

/// @brief Result of the "Test connection" button.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionTestDto {
  pub ok: bool,
  /// `lan` | `direct` | `relay` when ok.
  pub path: Option<String>,
  pub rtt_ms: Option<u64>,
  /// One sentence for the user: the reason when it failed, a hint when it worked.
  pub message: String,
}
