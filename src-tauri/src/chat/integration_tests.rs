//! @file integration_tests.rs
//! @brief Cross-module tests: two or three complete in-memory accounts talk to each other
//!        through the REAL inbound handler, envelope signing, encryption and database.
//!
//! Only the network hop is replaced: `deliver` calls `inbound::handle` with the sender's
//! PeerId, exactly like the libp2p task does after the Noise handshake authenticated it.
//! Test names start with `it_` so the harness can run just these (`cargo test it_`).

use std::sync::Arc;

use crate::{
  chat::{ self, inbound },
  crypto::{ encryption, identity, vault },
  error::AppError,
  network::{
    contact_code,
    node::NodeHandle,
    protocol::{ Payload, SealedEnvelope, WireRequest, WireResponse, MAX_MESSAGE_CHARS },
  },
  state::Core,
  storage::{
    contacts::{ self, Contact, ContactState },
    messages::{ self, Message, MessageStatus },
    Db,
  },
  testutil::{ befriend, group_trio, test_core },
};

// ------------------------------------------------------------------------------- helpers

/// Hands `request` from `from` to `to` as the network layer would.
fn deliver(from: &Arc<Core>, to: &Arc<Core>, request: WireRequest) -> WireResponse {
  inbound::handle(to, &NodeHandle::offline(), from.peer_id, request)
}

fn seal_for(from: &Core, to: &Core, payload: &Payload) -> SealedEnvelope {
  chat::seal(from, &to.peer_id, to.enc_public.as_bytes(), payload).expect("seal")
}

fn send(from: &Arc<Core>, to: &Arc<Core>, payload: &Payload) -> WireResponse {
  deliver(from, to, WireRequest::Sealed(seal_for(from, to, payload)))
}

fn direct(id: &str, body: &str) -> Payload {
  Payload::Direct { id: id.into(), body: body.into() }
}

fn assert_ack(response: WireResponse) {
  match response {
    WireResponse::Ack => {}
    WireResponse::Rejected(reason) => panic!("expected Ack, got rejection: {reason}"),
  }
}

/// The rejection reason; panics if the request was accepted.
fn rejection(response: WireResponse) -> String {
  match response {
    WireResponse::Rejected(reason) => reason,
    WireResponse::Ack => panic!("expected a rejection, got Ack"),
  }
}

fn stored(core: &Core, id: &str) -> Option<Message> {
  core.db.with(|c| messages::get(c, &core.cipher, id)).unwrap()
}

fn history(core: &Core, conversation: &str) -> Vec<Message> {
  core.db.with(|c| messages::list(c, &core.cipher, conversation, 100, None)).unwrap()
}

fn contact_state(core: &Core, peer: &Core) -> Option<ContactState> {
  core.db.with(|c| contacts::get(c, &peer.peer_id.to_string())).unwrap().map(|c| c.state)
}

/// What the `add_contact` command stores after scanning `other`'s code.
fn add_as_pending_out(me: &Core, other: &Core) {
  let parsed = contact_code::decode(&chat::build_contact_code(other, &[]).unwrap()).unwrap();
  me.db
    .with(|c| {
      contacts::insert(c, &Contact {
        peer_id: parsed.peer_id.to_string(),
        display_name: parsed.display_name,
        identity_public: parsed.identity_public,
        enc_public: parsed.enc_public,
        addrs: parsed.addrs,
        state: ContactState::PendingOut,
        accept_notified: true,
        created_at: 0,
      })
    })
    .unwrap();
}

fn outgoing(id: &str, conversation: &str, status: MessageStatus) -> Message {
  Message {
    id: id.into(),
    conversation: conversation.into(),
    sender: "me".into(),
    body: format!("body {id}"),
    ts: chat::now_ms(),
    outgoing: true,
    status,
  }
}

// -------------------------------------------------------------- UC-003 / UC-004: contacts

#[test]
fn it_contact_handshake_from_request_to_first_message() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));

  // Alice scans Bob's code and sends her own code to him.
  add_as_pending_out(&alice, &bob);
  let alice_code = chat::build_contact_code(&alice, &[]).unwrap();
  assert_ack(deliver(&alice, &bob, WireRequest::ContactRequest { code: alice_code }));
  assert_eq!(contact_state(&bob, &alice), Some(ContactState::PendingIn));
  assert_eq!(bob.db.with(|c| contacts::count_pending_in(c)).unwrap(), 1);

  // Until Bob accepts, Alice's messages are refused and nothing is stored.
  let reason = rejection(send(&alice, &bob, &direct("early", "hi?")));
  assert!(reason.contains("not an accepted contact"), "{reason}");
  assert!(stored(&bob, "early").is_none());

  // Bob accepts; the confirmation reaches Alice.
  bob.db.with(|c| contacts::set_state(c, &alice.peer_id.to_string(), ContactState::Accepted, false)).unwrap();
  let bob_code = chat::build_contact_code(&bob, &[]).unwrap();
  assert_ack(deliver(&bob, &alice, WireRequest::ContactAccept { code: bob_code }));
  assert_eq!(contact_state(&alice, &bob), Some(ContactState::Accepted));

  // Messages now flow in both directions and are stored as unread incoming messages.
  assert_ack(send(&alice, &bob, &direct("m1", "hello bob")));
  assert_ack(send(&bob, &alice, &direct("m2", "hello alice")));
  let at_bob = stored(&bob, "m1").expect("bob has m1");
  assert_eq!((at_bob.body.as_str(), at_bob.outgoing, at_bob.status), ("hello bob", false, MessageStatus::Received));
  assert_eq!(stored(&alice, "m2").unwrap().body, "hello alice");
  assert_eq!(history(&bob, &chat::dm_conv(&alice.peer_id.to_string())).len(), 1);
}

#[test]
fn it_contact_code_must_belong_to_the_sender_and_not_to_ourselves() {
  let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
  let alice_code = chat::build_contact_code(&alice, &[]).unwrap();

  // Carol forwards Alice's (validly signed) code as if it were hers.
  let reason = rejection(deliver(&carol, &bob, WireRequest::ContactRequest { code: alice_code.clone() }));
  assert!(reason.contains("does not belong to the sender"), "{reason}");
  assert_eq!(bob.db.with(|c| contacts::count_pending_in(c)).unwrap(), 0);

  // Adding yourself.
  let reason = rejection(deliver(&alice, &alice, WireRequest::ContactRequest { code: alice_code }));
  assert!(reason.contains("yourself"), "{reason}");
}

#[test]
fn it_a_changed_encryption_key_is_refused_for_known_contacts() {
  // Key pinning (UC-004 alternative 4A): a later code with the same identity but a different
  // X25519 key must not replace the stored key.
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);

  let (_, attacker_key) = encryption::generate_encryption_keys();
  let forged = contact_code::encode("alice", &alice.keypair, &attacker_key, &[]).unwrap();
  let reason = rejection(deliver(&alice, &bob, WireRequest::ContactRequest { code: forged }));
  assert!(reason.contains("does not match"), "{reason}");

  let stored_key = bob.db.with(|c| contacts::get(c, &alice.peer_id.to_string())).unwrap().unwrap().enc_public;
  assert_eq!(stored_key, alice.enc_public.as_bytes().to_vec());
}

#[test]
fn it_accept_from_an_unknown_peer_is_refused() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  let code = chat::build_contact_code(&bob, &[]).unwrap();
  let reason = rejection(deliver(&bob, &alice, WireRequest::ContactAccept { code }));
  assert!(reason.contains("Unknown contact"), "{reason}");
  assert!(contact_state(&alice, &bob).is_none(), "an unsolicited accept must not create a contact");
}

#[test]
fn it_garbage_contact_codes_are_rejected_without_side_effects() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  for code in ["", "hello", "ST1:", "ST1:%%%", "ST1:e30"] {
    assert!(matches!(
      deliver(&alice, &bob, WireRequest::ContactRequest { code: code.into() }),
      WireResponse::Rejected(_)
    ), "code {code:?} should be rejected");
  }
  assert!(bob.db.with(|c| contacts::list(c)).unwrap().is_empty());
}

// ------------------------------------------------------------------- UC-001: messaging

#[test]
fn it_message_content_never_appears_on_the_wire_or_in_the_database() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);

  let secret = "the launch code is swordfish";
  let envelope = seal_for(&alice, &bob, &direct("m1", secret));
  let wire = serde_json::to_string(&WireRequest::Sealed(envelope.clone())).unwrap();
  assert!(!wire.contains("swordfish"), "plaintext visible in the serialised request");
  assert!(!envelope.encrypted.ciphertext.windows(9).any(|w| w == b"swordfish"));

  assert_ack(deliver(&alice, &bob, WireRequest::Sealed(envelope)));
  let raw: Vec<u8> = bob.db.with(|c| Ok(c.query_row("SELECT body FROM messages WHERE id = 'm1'", [], |r| r.get(0))?)).unwrap();
  assert!(!raw.windows(9).any(|w| w == b"swordfish"), "plaintext visible in the database file");
  assert_eq!(stored(&bob, "m1").unwrap().body, secret, "but it is readable through the app");
}

#[test]
fn it_duplicate_deliveries_are_acknowledged_but_stored_once() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  let envelope = seal_for(&alice, &bob, &direct("m1", "once"));

  // The sender retries after a lost acknowledgement.
  assert_ack(deliver(&alice, &bob, WireRequest::Sealed(envelope.clone())));
  assert_ack(deliver(&alice, &bob, WireRequest::Sealed(envelope)));
  assert_eq!(history(&bob, &chat::dm_conv(&alice.peer_id.to_string())).len(), 1);
}

#[test]
fn it_tampered_envelopes_are_refused() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);

  let mut envelope = seal_for(&alice, &bob, &direct("m1", "hello"));
  envelope.encrypted.ciphertext[0] ^= 1;
  let reason = rejection(deliver(&alice, &bob, WireRequest::Sealed(envelope)));
  assert!(reason.contains("decrypted"), "{reason}");

  // So are a damaged nonce or ephemeral key: the authenticated encryption covers everything.
  let mut envelope = seal_for(&alice, &bob, &direct("m2", "hello"));
  envelope.encrypted.nonce[0] ^= 1;
  assert!(matches!(deliver(&alice, &bob, WireRequest::Sealed(envelope)), WireResponse::Rejected(_)));
  let mut envelope = seal_for(&alice, &bob, &direct("m3", "hello"));
  envelope.encrypted.ephemeral_public_key[0] ^= 1;
  assert!(matches!(deliver(&alice, &bob, WireRequest::Sealed(envelope)), WireResponse::Rejected(_)));

  assert!(history(&bob, &chat::dm_conv(&alice.peer_id.to_string())).is_empty());
}

#[test]
fn it_an_envelope_cannot_be_replayed_to_someone_else() {
  let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
  befriend(&alice, &bob);
  befriend(&alice, &carol);

  let for_bob = seal_for(&alice, &bob, &direct("m1", "for bob only"));
  let reason = rejection(deliver(&alice, &carol, WireRequest::Sealed(for_bob)));
  assert!(reason.contains("decrypted"), "an envelope sealed for Bob is noise to Carol: {reason}");
  assert!(stored(&carol, "m1").is_none());
}

#[test]
fn it_the_signer_must_be_the_connected_peer() {
  let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
  befriend(&alice, &bob);
  befriend(&carol, &bob);

  // Carol relays an envelope that Alice signed. Forwarding is not supported in v1.
  let from_alice = seal_for(&alice, &bob, &direct("m1", "hi"));
  let reason = rejection(inbound::handle(&bob, &NodeHandle::offline(), carol.peer_id, WireRequest::Sealed(from_alice)));
  assert!(reason.contains("does not match the connection"), "{reason}");
}

#[test]
fn it_unknown_senders_are_refused() {
  let (stranger, bob) = (test_core("stranger"), test_core("bob"));
  // The stranger knows Bob's keys (public information) but Bob never heard of the stranger.
  let envelope = chat::seal(&stranger, &bob.peer_id, bob.enc_public.as_bytes(), &direct("m1", "spam")).unwrap();
  let reason = rejection(deliver(&stranger, &bob, WireRequest::Sealed(envelope)));
  assert!(reason.contains("Unknown sender"), "{reason}");
}

#[test]
fn it_message_size_and_id_rules() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);

  assert_ack(send(&alice, &bob, &direct("ok-max", &"x".repeat(MAX_MESSAGE_CHARS))));
  assert!(matches!(send(&alice, &bob, &direct("too-long", &"x".repeat(MAX_MESSAGE_CHARS + 1))), WireResponse::Rejected(_)));
  assert!(matches!(send(&alice, &bob, &direct("blank", "   \n ")), WireResponse::Rejected(_)));
  assert!(matches!(send(&alice, &bob, &direct("", "no id")), WireResponse::Rejected(_)));
  assert!(matches!(send(&alice, &bob, &direct(&"i".repeat(65), "long id")), WireResponse::Rejected(_)));
  // Characters are counted, not bytes: 4000 emoji are still fine.
  assert_ack(send(&alice, &bob, &direct("emoji", &"🐢".repeat(MAX_MESSAGE_CHARS))));

  let ids: Vec<String> = history(&bob, &chat::dm_conv(&alice.peer_id.to_string())).into_iter().map(|m| m.id).collect();
  assert_eq!(ids.len(), 2, "only the two valid messages are stored: {ids:?}");
}

#[test]
fn it_read_receipts_complete_the_delivery_cycle() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  let (a, b) = (alice.peer_id.to_string(), bob.peer_id.to_string());

  // Alice sent m1 earlier (it is in her history as "sent"); Bob receives it.
  alice.db.with(|c| messages::insert(c, &alice.cipher, &outgoing("m1", &chat::dm_conv(&b), MessageStatus::Sent))).unwrap();
  assert_ack(send(&alice, &bob, &direct("m1", "body m1")));
  assert_eq!(bob.db.with(|c| messages::unread_count(c, &chat::dm_conv(&a))).unwrap(), 1);

  // Bob opens the chat: the message becomes read and a receipt is queued for Alice.
  bob.db.with(|c| messages::mark_read(c, &chat::dm_conv(&a), true)).unwrap();
  let owed = bob.db.with(|c| messages::pending_receipts(c, &a)).unwrap();
  assert_eq!(owed, vec!["m1".to_string()]);

  // The receipt reaches Alice and her message turns "read".
  assert_ack(send(&bob, &alice, &Payload::ReadReceipt { ids: owed.clone() }));
  assert_eq!(stored(&alice, "m1").unwrap().status, MessageStatus::Read);
  bob.db.with(|c| messages::clear_receipts(c, &owed)).unwrap();
  assert!(bob.db.with(|c| messages::pending_receipts(c, &a)).unwrap().is_empty());
}

#[test]
fn it_receipts_for_other_peoples_or_incoming_messages_are_ignored() {
  let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
  befriend(&alice, &bob);
  befriend(&alice, &carol);
  let (b, c) = (bob.peer_id.to_string(), carol.peer_id.to_string());

  alice.db.with(|db| messages::insert(db, &alice.cipher, &outgoing("to-bob", &chat::dm_conv(&b), MessageStatus::Sent))).unwrap();
  let incoming = Message { outgoing: false, status: MessageStatus::Received, ..outgoing("from-carol", &chat::dm_conv(&c), MessageStatus::Received) };
  alice.db.with(|db| messages::insert(db, &alice.cipher, &incoming)).unwrap();

  // Carol claims to have read a message Alice sent to Bob, and "reads" one of Alice's inbox messages.
  assert_ack(send(&carol, &alice, &Payload::ReadReceipt { ids: vec!["to-bob".into(), "from-carol".into(), "nonexistent".into()] }));
  assert_eq!(stored(&alice, "to-bob").unwrap().status, MessageStatus::Sent, "wrong conversation");
  assert_eq!(stored(&alice, "from-carol").unwrap().status, MessageStatus::Received, "not our message");
}

// ---------------------------------------------------------------------- groups

#[test]
fn it_group_messages_reach_members_and_nobody_else() {
  let (alice, bob, _carol, gid) = group_trio();
  let dave = test_core("dave");
  befriend(&bob, &dave); // Dave is a known contact of Bob, but not in the group.

  let message = Payload::GroupMessage { id: "g1".into(), group_id: gid.clone(), body: "team update".into() };
  assert_ack(send(&alice, &bob, &message));
  let stored_msg = stored(&bob, "g1").expect("member receives it");
  assert_eq!(stored_msg.conversation, chat::grp_conv(&gid));
  assert_eq!(stored_msg.sender, alice.peer_id.to_string());

  let intruder = Payload::GroupMessage { id: "g2".into(), group_id: gid.clone(), body: "let me in".into() };
  let reason = rejection(send(&dave, &bob, &intruder));
  assert!(reason.contains("not a member"), "{reason}");
  assert!(stored(&bob, "g2").is_none());

  let unknown_group = Payload::GroupMessage { id: "g3".into(), group_id: "no-such-group".into(), body: "hello?".into() };
  assert!(matches!(send(&alice, &bob, &unknown_group), WireResponse::Rejected(_)));
}

// -------------------------------------------------------- UC-002: account and storage

#[test]
fn it_account_secrets_survive_a_restart_and_need_the_right_password() {
  // Creating the account: keys are generated and sealed under the password.
  let keypair = identity::generate();
  let (x_secret, x_public) = encryption::generate_encryption_keys();
  let salt = vault::random_salt();
  let keys = vault::derive_keys("correct horse battery", &salt).unwrap();
  let data_key = vault::random_data_key();
  let secrets = vault::Secrets::new(&identity::encode_keypair(&keypair).unwrap(), &x_secret.to_bytes()).with_data_key(&data_key);
  let blob = vault::seal_secrets(&keys.vault_key, &secrets).unwrap();

  // "Restart": only the salt and blob are known. A wrong password must not unlock anything.
  let wrong = vault::derive_keys("Correct horse battery", &salt).unwrap();
  assert!(matches!(vault::open_secrets(&wrong.vault_key, &blob), Err(AppError::WrongPassword)));

  // The right password restores the identical identity and keys.
  let again = vault::derive_keys("correct horse battery", &salt).unwrap();
  let opened = vault::open_secrets(&again.vault_key, &blob).unwrap();
  let (identity_bytes, x_bytes) = opened.decode().unwrap();
  let restored = identity::decode_keypair(&identity_bytes).unwrap();
  assert_eq!(restored.public().to_peer_id(), keypair.public().to_peer_id());
  assert_eq!(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x_bytes)).as_bytes(), x_public.as_bytes());
  assert_eq!(opened.data_key().unwrap(), Some(data_key));
}

#[test]
fn it_history_survives_closing_and_reopening_the_database_file() {
  let path = std::env::temp_dir().join(format!("sneakyturtle-it-{}.db", uuid::Uuid::new_v4()));
  let cipher = vault::FieldCipher::new(&[3u8; 32]);
  {
    let db = Db::open(&path).unwrap();
    let m = Message { body: "remember me 🐢".into(), ..outgoing("m1", "dm:x", MessageStatus::Delivered) };
    db.with(|c| messages::insert(c, &cipher, &m)).unwrap();
  } // connection dropped = app closed

  let db = Db::open(&path).unwrap();
  let back = db.with(|c| messages::get(c, &cipher, "m1")).unwrap().expect("message persisted");
  assert_eq!((back.body.as_str(), back.status), ("remember me 🐢", MessageStatus::Delivered));
  // A different key (wrong password) cannot read the stored text.
  let other = vault::FieldCipher::new(&[4u8; 32]);
  assert_eq!(db.with(|c| messages::get(c, &other, "m1")).unwrap().unwrap().body, "[unreadable message]");

  drop(db);
  for suffix in ["", "-wal", "-shm"] {
    let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
  }
}

// ------------------------------------------------------------------- address announcements

fn stored_addrs(core: &Core, peer: &Core) -> Vec<String> {
  core.db.with(|c| contacts::get(c, &peer.peer_id.to_string())).unwrap().unwrap().addrs
}

#[test]
fn it_a_contact_can_announce_new_addresses_and_they_replace_the_old_ones() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  alice.db.with(|c| contacts::set_addrs(c, &bob.peer_id.to_string(), &["/ip4/198.51.100.9/tcp/1".to_string()])).unwrap();

  let announcement = Payload::Addrs { addrs: vec!["/ip4/203.0.113.7/tcp/41337".into(), "/ip4/203.0.113.7/udp/41337/quic-v1".into()] };
  assert_ack(send(&bob, &alice, &announcement));

  assert_eq!(
    stored_addrs(&alice, &bob),
    vec!["/ip4/203.0.113.7/tcp/41337".to_string(), "/ip4/203.0.113.7/udp/41337/quic-v1".to_string()],
    "the contact's own list is authoritative: dead addresses must not linger"
  );
}

#[test]
fn it_announcements_are_cleaned_and_never_erase_what_we_know() {
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  let known = vec!["/ip4/203.0.113.7/tcp/41337".to_string()];
  alice.db.with(|c| contacts::set_addrs(c, &bob.peer_id.to_string(), &known)).unwrap();

  // Nothing usable in it: not an address, a loopback-free address list that is empty after
  // filtering, and an absurdly long text.
  let junk = Payload::Addrs { addrs: vec!["not an address".into(), "/ip4/0.0.0.0/tcp/1".into(), format!("/dns4/{}.example/tcp/1", "a".repeat(400))] };
  assert_ack(send(&bob, &alice, &junk));
  assert_eq!(stored_addrs(&alice, &bob), known, "an announcement without usable addresses changes nothing");

  // More than the cap: only the first eight survive.
  let many: Vec<String> = (1..=20).map(|i| format!("/ip4/203.0.113.{i}/tcp/1")).collect();
  assert_ack(send(&bob, &alice, &Payload::Addrs { addrs: many }));
  assert_eq!(stored_addrs(&alice, &bob).len(), 8);
}

#[test]
fn it_strangers_and_pending_contacts_cannot_change_our_address_book() {
  let (alice, bob, mallory) = (test_core("alice"), test_core("bob"), test_core("mallory"));
  befriend(&alice, &bob);
  let before = stored_addrs(&alice, &bob);
  let announce = Payload::Addrs { addrs: vec!["/ip4/203.0.113.66/tcp/1".into()] };

  // Mallory is nobody to Alice (and cannot even be decrypted-for-signature-checked: unknown sender).
  assert!(rejection(send(&mallory, &alice, &announce)).len() > 0);

  // Someone who only asked to be a contact has not been accepted yet.
  let (pending, _) = (test_core("pending"), 0);
  alice.db.with(|c| {
    contacts::insert(c, &Contact {
      peer_id: pending.peer_id.to_string(),
      display_name: "Pending".into(),
      identity_public: identity::encode_public(&pending.keypair.public()),
      enc_public: pending.enc_public.as_bytes().to_vec(),
      addrs: vec![],
      state: ContactState::PendingIn,
      accept_notified: true,
      created_at: 0,
    })
  })
  .unwrap();
  assert!(rejection(send(&pending, &alice, &announce)).contains("not an accepted contact"));
  assert_eq!(stored_addrs(&alice, &bob), before);
  assert!(stored_addrs(&alice, &pending).is_empty());
}
