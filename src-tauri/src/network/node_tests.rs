//! @file node_tests.rs
//! @brief Tests with real libp2p nodes talking over loopback.
//!
//! These start the actual `node::spawn` event loop (the same code the app runs), so they
//! cover what unit tests cannot: that relay reservations come up, that a relayed request
//! arrives, and that a reservation heals after the relay disappeared and came back.

use std::{ future::Future, net::TcpListener, sync::Arc, time::Duration };

use libp2p::{ Multiaddr, PeerId };

use super::{
  addr,
  node::{ self, NetError, NodeHandle },
  path::PathKind,
  protocol::{ WireRequest, WireResponse },
};
use crate::{ state::Core, storage::settings::AppSettings, testutil::test_core };

/// A port that was free a moment ago.
fn free_port() -> u16 {
  TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Polls `check` until it returns true or `limit` passes.
async fn eventually<F, Fut>(limit: Duration, mut check: F) -> bool
where
  F: FnMut() -> Fut,
  Fut: Future<Output = bool>,
{
  let deadline = tokio::time::Instant::now() + limit;
  while tokio::time::Instant::now() < deadline {
    if check().await {
      return true;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  false
}

fn settings() -> AppSettings {
  AppSettings { listen_port: 0, lan_discovery: false, ..AppSettings::default() }
}

/// First loopback TCP address a node listens on, e.g. `/ip4/127.0.0.1/tcp/4001`.
async fn loopback_addr(handle: &NodeHandle) -> Multiaddr {
  let mut found = None;
  eventually(Duration::from_secs(5), || {
    found = handle.listen_addrs().iter().find(|a| a.starts_with("/ip4/127.0.0.1/tcp/")).and_then(|a| a.parse().ok());
    let ready = found.is_some();
    async move { ready }
  })
  .await;
  found.expect("node never listened on loopback")
}

/// What a stranger's request gets back: the node answers, which is all these tests need.
fn probe_request() -> WireRequest {
  WireRequest::ContactRequest { code: "not a real code".into() }
}

fn answered(result: Result<WireResponse, NetError>) -> bool {
  match &result {
    Ok(WireResponse::Rejected(_)) | Ok(WireResponse::Ack) => true,
    other => {
      eprintln!("not answered: {other:?}");
      false
    }
  }
}

/// A relay on a fixed loopback port. Reuse `core` to restart the same relay (same peer id).
struct Relay {
  core: Arc<Core>,
  port: u16,
  handle: NodeHandle,
}

impl Relay {
  fn start(core: Arc<Core>, port: u16) -> Self {
    let settings = AppSettings {
      listen_port: port,
      act_as_relay: true,
      // A relay only accepts reservations once it knows an address it can hand to clients.
      external_addrs: vec![format!("/ip4/127.0.0.1/tcp/{port}")],
      ..settings()
    };
    let handle = node::spawn(core.clone(), &settings).expect("relay starts");
    Self { core, port, handle }
  }

  fn address(&self) -> String {
    format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", self.port, self.core.peer_id)
  }
}

fn client(relay: &Relay) -> (Arc<Core>, NodeHandle) {
  let core = test_core("client");
  let handle = node::spawn(core.clone(), &AppSettings { relay_nodes: vec![relay.address()], ..settings() }).expect("client starts");
  (core, handle)
}

async fn reserved(handle: &NodeHandle) -> bool {
  handle.relay_infos().first().map_or(false, |r| r.state == "reserved")
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_on_one_network_talk_directly_and_see_a_lan_path() {
  let (a_core, a) = (test_core("a"), None::<NodeHandle>);
  let _ = a;
  let a = node::spawn(a_core, &settings()).unwrap();
  let b_core = test_core("b");
  let b = node::spawn(b_core.clone(), &settings()).unwrap();
  let b_addr = loopback_addr(&b).await;

  let reply = a.send(b_core.peer_id, vec![b_addr], probe_request()).await;
  assert!(answered(reply), "B should have answered");
  assert!(a.is_online(&b_core.peer_id));
  assert_eq!(a.path_of(&b_core.peer_id), Some(PathKind::Lan), "loopback counts as the same network");

  a.shutdown_and_wait().await;
  b.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_reaches_a_client_behind_the_relay() {
  let relay = Relay::start(test_core("relay"), free_port());
  let (c1_core, c1) = client(&relay);
  let (_c2_core, c2) = client(&relay);

  assert!(eventually(Duration::from_secs(15), || reserved(&c1)).await, "client 1 never got a reservation: {:?}", c1.relay_infos());
  assert!(eventually(Duration::from_secs(15), || reserved(&c2)).await, "client 2 never got a reservation");

  // Client 1 now advertises a circuit address; that is all client 2 needs.
  let circuit = c1.advertised_addrs().into_iter().find(|a| a.contains("p2p-circuit")).expect("no circuit address advertised");
  let circuit: Multiaddr = circuit.parse().unwrap();
  assert!(addr::is_relayed(&circuit));

  let reply = c2.send(c1_core.peer_id, vec![circuit], probe_request()).await;
  assert!(answered(reply), "request through the relay was not answered");
  assert!(c2.is_online(&c1_core.peer_id));

  c1.shutdown_and_wait().await;
  c2.shutdown_and_wait().await;
  relay.handle.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_reservation_heals_when_the_relay_comes_back() {
  let relay = Relay::start(test_core("relay"), free_port());
  let (_core, c) = client(&relay);
  assert!(eventually(Duration::from_secs(15), || reserved(&c)).await, "no reservation at first");
  // Let the start-up burst of interface events settle first; otherwise the "network changed"
  // reaction would retry for us and hide whether the normal back-off works.
  tokio::time::sleep(Duration::from_millis(2500)).await;

  // The relay disappears (crash, restart, server reboot) ...
  relay.handle.shutdown_and_wait().await;
  assert!(
    eventually(Duration::from_secs(15), || async { !reserved(&c).await }).await,
    "the client did not notice the relay was gone: {:?}",
    c.relay_infos()
  );
  assert_ne!(c.relay_infos()[0].state, "reserved");

  // ... and comes back with the same identity. Nobody touches the client.
  let relay = Relay::start(relay.core.clone(), relay.port);
  assert!(
    eventually(Duration::from_secs(60), || reserved(&c)).await,
    "the client never re-reserved after the relay returned: {:?}",
    c.relay_infos()
  );

  c.shutdown_and_wait().await;
  relay.handle.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_is_down_at_start_is_retried() {
  let port = free_port();
  let relay_core = test_core("relay");
  let down = Relay { core: relay_core.clone(), port, handle: NodeHandle::offline() };
  let (_core, c) = client(&down);

  assert!(eventually(Duration::from_secs(10), || async { c.relay_infos().first().map_or(false, |r| r.state == "waiting") }).await,
    "expected 'waiting', got {:?}", c.relay_infos());
  assert!(!c.relay_infos()[0].detail.is_empty(), "the failure reason should be shown");

  let relay = Relay::start(relay_core, port);
  assert!(eventually(Duration::from_secs(60), || reserved(&c)).await, "never reserved once the relay was up: {:?}", c.relay_infos());

  c.shutdown_and_wait().await;
  relay.handle.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn test_connection_reports_a_route_or_a_plain_reason() {
  let (a_core, b_core) = (test_core("a"), test_core("b"));
  let a = node::spawn(a_core, &settings()).unwrap();
  let b = node::spawn(b_core.clone(), &settings()).unwrap();
  let b_addr = loopback_addr(&b).await;

  let report = a.probe(b_core.peer_id, vec![b_addr]).await.expect("should connect");
  assert_eq!(report.path, PathKind::Lan);

  // Nothing listens on port 1: the answer is a sentence, not a libp2p dump.
  let nobody: PeerId = test_core("nobody").peer_id;
  let reason = a.probe(nobody, vec!["/ip4/127.0.0.1/tcp/1".parse().unwrap()]).await.expect_err("nobody home");
  assert!(!reason.contains("127.0.0.1"), "no addresses in the message: {reason}");
  assert!(reason.contains("connection refused") || reason.starts_with("Could not connect"), "{reason}");

  let none = a.probe(test_core("unknown").peer_id, vec![]).await.expect_err("no route");
  assert!(none.contains("No address"), "{none}");

  a.shutdown_and_wait().await;
  b.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publicly_reachable_device_hands_its_reservation_back() {
  let relay = Relay::start(test_core("relay"), free_port());
  let (_core, c) = client(&relay);
  assert!(eventually(Duration::from_secs(15), || reserved(&c)).await, "no reservation at first");

  // AutoNAT says: the internet can reach us directly, so the relay is not needed.
  c.force_nat(node::NatState::Public);
  assert!(
    eventually(Duration::from_secs(5), || async { c.relay_infos().first().map_or(false, |r| r.state == "standby") }).await,
    "expected standby, got {:?}",
    c.relay_infos()
  );
  assert_eq!(c.nat_state(), node::NatState::Public);

  // ... and if that changes (new network, router rebooted) the reservation comes back.
  c.force_nat(node::NatState::Private);
  assert!(eventually(Duration::from_secs(20), || reserved(&c)).await, "no new reservation after becoming private: {:?}", c.relay_infos());

  c.shutdown_and_wait().await;
  relay.handle.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_can_be_added_and_removed_without_a_restart() {
  let relay = Relay::start(test_core("relay"), free_port());
  let core = test_core("client");
  let c = node::spawn(core, &settings()).unwrap();
  assert!(c.relay_infos().is_empty());

  c.set_relays(vec![relay.address().parse().unwrap()]);
  assert!(eventually(Duration::from_secs(15), || reserved(&c)).await, "{:?}", c.relay_infos());

  c.set_relays(vec![]);
  assert!(eventually(Duration::from_secs(5), || async { c.relay_infos().is_empty() }).await, "{:?}", c.relay_infos());

  c.shutdown_and_wait().await;
  relay.handle.shutdown_and_wait().await;
}

// ------------------------------------------------------------------------- relay mailbox

/// A stand-in for the relay server's mailbox (the real one lives in the separate `relay/` crate
/// and has its own tests): an in-memory store behind the same wire protocol, so these tests
/// cover the APP side - when it leaves messages, when it collects them, what it does with junk.
mod fake_mailbox {
  use std::{ collections::HashMap, sync::{ Arc, Mutex }, time::Duration };

  use futures::StreamExt;
  use libp2p::{
    identity::Keypair, noise, request_response, swarm::{ NetworkBehaviour, SwarmEvent }, tcp, yamux, PeerId, StreamProtocol, SwarmBuilder,
  };

  use crate::network::mailbox_proto::{ mailbox_tag, MailboxItem, MailboxRequest, MailboxResponse, MAILBOX_PROTOCOL };

  #[derive(NetworkBehaviour)]
  struct Server {
    mailbox: request_response::cbor::Behaviour<MailboxRequest, MailboxResponse>,
  }

  /// tag -> (id, blob)
  pub type Store = Arc<Mutex<HashMap<String, Vec<(String, Vec<u8>)>>>>;

  pub struct Fake {
    pub peer: PeerId,
    pub port: u16,
    pub store: Store,
  }

  impl Fake {
    pub fn address(&self) -> String {
      format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", self.port, self.peer)
    }

    pub fn waiting_for(&self, who: &PeerId) -> usize {
      self.store.lock().unwrap().get(&mailbox_tag(&who.to_string())).map_or(0, Vec::len)
    }

    pub fn put(&self, who: &PeerId, blob: Vec<u8>) {
      let mut store = self.store.lock().unwrap();
      let list = store.entry(mailbox_tag(&who.to_string())).or_default();
      let id = format!("{:013}-{:016x}", list.len(), list.len());
      list.push((id, blob));
    }
  }

  pub async fn start(port: u16) -> Fake {
    let keypair = Keypair::generate_ed25519();
    let peer = keypair.public().to_peer_id();
    let store: Store = Arc::default();
    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
      .with_tokio()
      .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)
      .unwrap()
      .with_behaviour(|_| Server {
        mailbox: request_response::cbor::Behaviour::new(
          [(StreamProtocol::new(MAILBOX_PROTOCOL), request_response::ProtocolSupport::Inbound)],
          request_response::Config::default(),
        ),
      })
      .unwrap()
      .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
      .build();
    swarm.listen_on(format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()).unwrap();

    let shared = store.clone();
    tokio::spawn(async move {
      loop {
        if let SwarmEvent::Behaviour(ServerEvent::Mailbox(request_response::Event::Message {
          peer: caller,
          message: request_response::Message::Request { request, channel, .. },
          ..
        })) = swarm.select_next_some().await
        {
          let mut store = shared.lock().unwrap();
          let mine = mailbox_tag(&caller.to_string());
          let response = match request {
            MailboxRequest::Deposit { to, blob } => {
              let list = store.entry(to).or_default();
              let id = format!("{:013}-{:016x}", list.len(), list.len() as u64 + 1);
              list.push((id, blob));
              MailboxResponse::Stored
            }
            MailboxRequest::Fetch => {
              let items = store.get(&mine).map(|l| l.iter().map(|(id, blob)| MailboxItem { id: id.clone(), blob: blob.clone() }).collect()).unwrap_or_default();
              MailboxResponse::Items { items, more: false }
            }
            MailboxRequest::Delete { ids } => {
              let list = store.entry(mine).or_default();
              let before = list.len();
              list.retain(|(id, _)| !ids.contains(id));
              MailboxResponse::Deleted { count: (before - list.len()) as u32 }
            }
          };
          drop(store);
          let _ = swarm.behaviour_mut().mailbox.send_response(channel, response);
        }
      }
    });
    Fake { peer, port, store }
  }
}

/// A 1-1 message that is waiting to be delivered.
fn queue_message(core: &Arc<Core>, to: &Core, id: &str, body: &str) {
  use crate::{ chat, storage::messages::{ self, Message, MessageStatus } };
  let msg = Message {
    id: id.into(),
    conversation: chat::dm_conv(&to.peer_id.to_string()),
    sender: core.peer_id.to_string(),
    body: body.into(),
    ts: chat::now_ms(),
    outgoing: true,
    status: MessageStatus::Sending,
  };
  core.db.with(|c| messages::insert(c, &core.cipher, &msg)).unwrap();
}

fn status_of(core: &Core, id: &str) -> Option<crate::storage::messages::MessageStatus> {
  core.db.with(|c| crate::storage::messages::status(c, id)).unwrap()
}

fn text_of(core: &Core, id: &str) -> Option<String> {
  core.db.with(|c| crate::storage::messages::get(c, &core.cipher, id)).unwrap().map(|m| m.body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_for_an_offline_contact_waits_in_the_mailbox_and_arrives_when_they_return() {
  use crate::{ chat::outbound, storage::messages::MessageStatus, testutil::befriend };

  let mailbox = fake_mailbox::start(free_port()).await;
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  let with_relay = AppSettings { relay_nodes: vec![mailbox.address()], ..settings() };

  // Alice is online, Bob is not. His address is unknown, so a direct send cannot even start.
  let alice_node = node::spawn(alice.clone(), &with_relay).unwrap();
  queue_message(&alice, &bob, "m1", "see you at noon");
  outbound::spawn_delivery(alice.clone(), alice_node.clone(), "m1".into());

  assert!(eventually(Duration::from_secs(15), || async { status_of(&alice, "m1") == Some(MessageStatus::Sent) }).await,
    "the message should be parked, status is {:?}", status_of(&alice, "m1"));
  assert_eq!(mailbox.waiting_for(&bob.peer_id), 1);
  assert!(text_of(&bob, "m1").is_none());
  // What sits at the relay is the opaque sealed blob, nothing readable.
  let blob = mailbox.store.lock().unwrap().values().next().unwrap()[0].1.clone();
  assert!(!blob.windows(4).any(|w| w == b"noon"));
  assert!(!blob.windows(alice.peer_id.to_string().len()).any(|w| w == alice.peer_id.to_string().as_bytes()), "the sender is not visible either");

  // Bob starts the app: connecting to his relay is the trigger to collect.
  let bob_node = node::spawn(bob.clone(), &with_relay).unwrap();
  assert!(eventually(Duration::from_secs(15), || async { text_of(&bob, "m1").is_some() }).await, "Bob never collected the message");
  assert_eq!(text_of(&bob, "m1").unwrap(), "see you at noon");
  assert!(eventually(Duration::from_secs(5), || async { mailbox.waiting_for(&bob.peer_id) == 0 }).await, "handled items must be deleted at the relay");

  alice_node.shutdown_and_wait().await;
  bob_node.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_left_at_a_relay_when_the_user_switched_the_mailbox_off() {
  use crate::{ chat::outbound, storage::{ messages::MessageStatus, settings as store }, testutil::befriend };

  let mailbox = fake_mailbox::start(free_port()).await;
  let (alice, bob) = (test_core("alice"), test_core("bob"));
  befriend(&alice, &bob);
  let off = AppSettings { relay_nodes: vec![mailbox.address()], use_mailbox: false, ..settings() };
  alice.db.with(|c| store::save(c, &off)).unwrap();

  let node = node::spawn(alice.clone(), &off).unwrap();
  queue_message(&alice, &bob, "m1", "private");
  outbound::spawn_delivery(alice.clone(), node.clone(), "m1".into());

  assert!(eventually(Duration::from_secs(10), || async { status_of(&alice, "m1") == Some(MessageStatus::Failed) }).await);
  assert_eq!(mailbox.waiting_for(&bob.peer_id), 0);
  node.shutdown_and_wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn junk_forged_and_unknown_items_are_cleared_without_harming_real_messages() {
  use crate::{ chat, network::protocol::Payload, testutil::befriend };

  let mailbox = fake_mailbox::start(free_port()).await;
  let (alice, bob, mallory) = (test_core("alice"), test_core("bob"), test_core("mallory"));
  befriend(&alice, &bob);

  // In Bob's mailbox: garbage, a message from somebody Bob does not know, and a real one.
  mailbox.put(&bob.peer_id, b"complete nonsense".to_vec());
  let from_stranger = chat::seal(&mallory, &bob.peer_id, bob.enc_public.as_bytes(), &Payload::Direct { id: "evil".into(), body: "hi".into() }).unwrap();
  mailbox.put(&bob.peer_id, from_stranger.to_bytes());
  let real = chat::seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &Payload::Direct { id: "real".into(), body: "hello".into() }).unwrap();
  mailbox.put(&bob.peer_id, real.to_bytes());

  let node = node::spawn(bob.clone(), &AppSettings { relay_nodes: vec![mailbox.address()], ..settings() }).unwrap();
  assert!(eventually(Duration::from_secs(15), || async { text_of(&bob, "real").is_some() }).await);
  assert!(text_of(&bob, "evil").is_none());
  assert!(eventually(Duration::from_secs(5), || async { mailbox.waiting_for(&bob.peer_id) == 0 }).await, "bad items must not come back every time");
  node.shutdown_and_wait().await;
}
