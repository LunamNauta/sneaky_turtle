//! @file behaviour.rs
//! @brief Composes the libp2p behaviours and builds the swarm.
//!
//! | behaviour        | purpose                                                       |
//! |------------------|---------------------------------------------------------------|
//! | identify         | learn peers' listen addresses and what they see of us          |
//! | ping             | detect dead connections quickly (drives online/offline status) |
//! | mdns             | find contacts on the same Wi-Fi/LAN without any server         |
//! | upnp             | ask the home router to open our port automatically             |
//! | autonat          | learn whether we are reachable directly (then no relay is needed) |
//! | relay client     | be reachable through a friend's relay when behind NAT          |
//! | dcutr            | upgrade relayed connections to direct ones (hole punching)     |
//! | relay server     | optional: let this device relay for others                     |
//! | messaging        | our request/response chat protocol                             |
//! | mailbox          | deposit/collect encrypted messages at a relay (offline contacts) |

use std::{ error::Error, time::Duration };

use libp2p::{
  autonat, dcutr, identify,
  identity::Keypair,
  mdns, noise, ping, relay, request_response,
  swarm::{ behaviour::toggle::Toggle, NetworkBehaviour },
  tcp, upnp, yamux, StreamProtocol, Swarm, SwarmBuilder,
};

use super::{
  mailbox_proto::{ MailboxRequest, MailboxResponse, MAILBOX_PROTOCOL },
  protocol::{ WireRequest, WireResponse, PROTOCOL_NAME },
};
use crate::storage::settings::AppSettings;

/// @brief The combined behaviour. The derive macro also generates `BehaviourEvent`
///        with one variant per field (`Identify`, `Mdns`, `Messaging`, ...).
#[derive(NetworkBehaviour)]
pub struct Behaviour {
  pub identify: identify::Behaviour,
  pub ping: ping::Behaviour,
  /// Optional: creating the multicast socket can fail (e.g. Android without a multicast lock).
  pub mdns: Toggle<mdns::tokio::Behaviour>,
  pub upnp: upnp::tokio::Behaviour,
  pub autonat: autonat::Behaviour,
  pub relay_client: relay::client::Behaviour,
  pub relay_server: Toggle<relay::Behaviour>,
  pub dcutr: dcutr::Behaviour,
  pub messaging: request_response::cbor::Behaviour<WireRequest, WireResponse>,
  /// Client side of a relay's mailbox (we only ask, never answer).
  pub mailbox: request_response::cbor::Behaviour<MailboxRequest, MailboxResponse>,
}

/// @brief Builds the swarm with TCP+QUIC transports, Noise encryption and Yamux multiplexing.
/// @param keypair  Our identity (determines our PeerId).
/// @param settings Network preferences (`act_as_relay` and `lan_discovery` are used here).
/// @return The swarm or a readable error string.
pub fn build_swarm(keypair: Keypair, settings: &AppSettings) -> Result<Swarm<Behaviour>, String> {
  build(keypair, settings.act_as_relay, settings.lan_discovery).map_err(|e| e.to_string())
}

fn build(keypair: Keypair, act_as_relay: bool, lan_discovery: bool) -> Result<Swarm<Behaviour>, Box<dyn Error>> {
  let builder = SwarmBuilder::with_existing_identity(keypair)
    .with_tokio()
    .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)?
    .with_quic();

  // DNS is only used for `/dns4/...` addresses (relays, public host names).
  //  - Desktop: `with_dns()` reads the system resolver configuration.
  //  - Android/iOS: there is no /etc/resolv.conf, so `with_dns()` fails with
  //    "proto error: io error: No such file or directory". Phones also change networks
  //    constantly, so libp2p's recommended approach is a fixed public resolver.
  //    Swap `cloudflare()` for `google()` / `quad9()` if you prefer another provider.
  #[cfg(any(target_os = "android", target_os = "ios"))]
  let builder = builder.with_dns_config(
    libp2p::dns::ResolverConfig::cloudflare(),
    libp2p::dns::ResolverOpts::default(),
  );
  #[cfg(not(any(target_os = "android", target_os = "ios")))]
  let builder = builder.with_dns()?;

  let swarm = builder
    .with_relay_client(noise::Config::new, yamux::Config::default)?
    .with_behaviour(|key, relay_client| {
      let local_peer_id = key.public().to_peer_id();

      // Identify runs with EVERY peer that connects, strangers and relays included, so it
      // only says what delivery needs: no app/build version (useful for targeted attacks) and
      // no listen addresses (they contain our private LAN addresses). Contacts get our
      // addresses over the encrypted chat channel instead (`Payload::Addrs`).
      let identify = identify::Behaviour::new(
        identify::Config::new(PROTOCOL_NAME.to_string(), key.public())
          .with_agent_version(String::new())
          .with_hide_listen_addrs(true),
      );

      let mdns = if lan_discovery {
        mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id).ok()
      } else {
        None
      };

      let relay_server = if act_as_relay {
        Some(relay::Behaviour::new(local_peer_id, relay_config()))
      } else {
        None
      };

      // Only the relays we chose are asked to probe us (`Behaviour::add_server`), never
      // arbitrary connected peers: a probe sends them our addresses.
      let autonat = autonat::Behaviour::new(
        local_peer_id,
        autonat::Config {
          use_connected: false,
          boot_delay: Duration::from_secs(5),
          retry_interval: Duration::from_secs(30),
          refresh_interval: Duration::from_secs(10 * 60),
          ..Default::default()
        },
      );

      let messaging = request_response::cbor::Behaviour::<WireRequest, WireResponse>::new(
        [(StreamProtocol::new(PROTOCOL_NAME), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(20)),
      );

      let mailbox = request_response::cbor::Behaviour::<MailboxRequest, MailboxResponse>::new(
        [(StreamProtocol::new(MAILBOX_PROTOCOL), request_response::ProtocolSupport::Outbound)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
      );

      Ok::<_, Box<dyn Error + Send + Sync>>(Behaviour {
        identify,
        ping: ping::Behaviour::new(ping::Config::new()),
        mdns: Toggle::from(mdns),
        upnp: upnp::tokio::Behaviour::default(),
        autonat,
        relay_client,
        relay_server: Toggle::from(relay_server),
        dcutr: dcutr::Behaviour::new(local_peer_id),
        messaging,
        mailbox,
      })
    })?
    // Connections stay open while idle so contacts keep showing as online.
    // If one is closed anyway, the presence loop in `node.rs` redials it.
    .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(24 * 60 * 60)))
    .build();
  Ok(swarm)
}

/// @brief Limits for a relay run inside the app.
///
/// libp2p's defaults cut a circuit after 2 minutes or 128 KiB, which is fine for a handshake
/// but not for a conversation: the chat dropped and reconnected every couple of minutes. These
/// match the standalone relay server's defaults.
pub fn relay_config() -> relay::Config {
  relay::Config {
    max_circuit_duration: Duration::from_secs(30 * 60),
    max_circuit_bytes: 8 * 1024 * 1024,
    ..Default::default()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use futures::StreamExt;
  use libp2p::swarm::SwarmEvent;

  /// What a peer that connects to us learns from the identify handshake. Identify runs with
  /// everyone (strangers and relays included), so it must not hand out the app version or the
  /// private LAN addresses we listen on.
  #[tokio::test]
  async fn identify_reveals_neither_version_nor_addresses() {
    let settings = AppSettings { lan_discovery: false, ..AppSettings::default() };
    let mut a = build_swarm(Keypair::generate_ed25519(), &settings).unwrap();
    let mut b = build_swarm(Keypair::generate_ed25519(), &settings).unwrap();
    a.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let a_peer = *a.local_peer_id();

    // Wait for A's address, then let B dial it.
    let a_addr = loop {
      if let SwarmEvent::NewListenAddr { address, .. } = a.select_next_some().await {
        break address;
      }
    };
    b.dial(a_addr).unwrap();

    let learned = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        tokio::select! {
          _ = a.select_next_some() => {}
          event = b.select_next_some() => {
            if let SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) = event {
              if peer_id == a_peer {
                break info;
              }
            }
          }
        }
      }
    })
    .await
    .expect("identify never completed");

    assert!(learned.agent_version.is_empty(), "agent version leaked: {:?}", learned.agent_version);
    assert!(learned.listen_addrs.is_empty(), "listen addresses leaked: {:?}", learned.listen_addrs);
    assert_eq!(learned.protocol_version, PROTOCOL_NAME, "version diagnostics still work");
  }

  #[test]
  fn an_in_app_relay_keeps_conversations_open_for_half_an_hour() {
    let cfg = relay_config();
    assert_eq!(cfg.max_circuit_duration, Duration::from_secs(30 * 60));
    assert_eq!(cfg.max_circuit_bytes, 8 * 1024 * 1024);
  }
}
