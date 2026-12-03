//! @file testutil.rs
//! @brief Helpers for unit tests: complete in-memory accounts that need no Tauri app or network.

use std::sync::Arc;

use crate::{
  chat::ratelimit::Limits,
  crypto::{ encryption, identity, vault::FieldCipher },
  events::Events,
  state::Core,
  storage::Db,
};

/// @brief A fresh account with its own keys and an in-memory database.
pub fn test_core(name: &str) -> Arc<Core> {
  let keypair = identity::generate();
  let (enc_secret, enc_public) = encryption::generate_encryption_keys();
  Arc::new(Core {
    db: Db::open_in_memory().expect("in-memory database"),
    cipher: FieldCipher::new(&[9u8; 32]),
    peer_id: keypair.public().to_peer_id(),
    keypair,
    enc_secret,
    enc_public,
    username: name.to_string(),
    events: Events::disabled(),
    limits: Limits::default(),
  })
}

use crate::{
  chat::group_sync,
  network::protocol::MemberInfo,
  storage::contacts::{ self, Contact, ContactState },
};

/// @brief How `core` appears in a group's member list.
pub fn member_info(core: &Core) -> MemberInfo {
  MemberInfo {
    peer_id: core.peer_id.to_string(),
    name: core.username.clone(),
    identity_public: identity::encode_public(&core.keypair.public()),
    enc_public: core.enc_public.as_bytes().to_vec(),
    addrs: vec![],
    is_admin: false,
  }
}

/// @brief Makes `a` and `b` accepted contacts of each other.
pub fn befriend(a: &Core, b: &Core) {
  for (me, other) in [(a, b), (b, a)] {
    let m = member_info(other);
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
    me.db.with(|c| contacts::insert(c, &contact)).expect("insert contact");
  }
}

/// @brief Delivers everything `from` knows about a group to `to`, like a push over the network.
pub fn sync_group(from: &Core, to: &Core, group_id: &str) -> crate::error::AppResult<bool> {
  let ops = from.db.with(|c| crate::storage::groups::ops(c, group_id))?;
  to.db.with_tx(|tx| group_sync::merge_remote(tx, &to.peer_id.to_string(), &from.peer_id.to_string(), group_id, &ops))
}

/// @brief Alice (admin) creates group "g-1" with Bob and Carol, and both have received it.
pub fn group_trio() -> (Arc<Core>, Arc<Core>, Arc<Core>, String) {
  let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
  befriend(&alice, &bob);
  befriend(&alice, &carol);
  let gid = "g-1".to_string();
  let me = alice.peer_id.to_string();
  alice
    .db
    .with_tx(|tx| group_sync::create_local(tx, &alice.keypair, &me, &gid, "Team", vec![member_info(&alice), member_info(&bob), member_info(&carol)]))
    .expect("create group");
  sync_group(&alice, &bob, &gid).expect("bob joins");
  sync_group(&alice, &carol, &gid).expect("carol joins");
  (alice, bob, carol, gid)
}
