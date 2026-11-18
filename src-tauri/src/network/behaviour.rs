//! @file behaviour.rs
//! @brief Composes the libp2p behaviours and builds the swarm.
//!
//! | behaviour        | purpose                                                       |
//! |------------------|---------------------------------------------------------------|
//! | identify         | learn peers' listen addresses and what they see of us          |
//! | ping             | detect dead connections quickly (drives online/offline status) |
//! | mdns             | find contacts on the same Wi-Fi/LAN without any server         |
//! | upnp             | ask the home router to open our port automatically             |
//! | relay client     | be reachable through a friend's relay when behind NAT          |
//! | dcutr            | upgrade relayed connections to direct ones (hole punching)     |
//! | relay server     | optional: let this device relay for others                     |
//! | messaging        | our request/response chat protocol                             |

use std::{ error::Error, time::Duration };

use libp2p::{
  dcutr, identify,
  identity::Keypair,
  mdns, noise, ping, relay, request_response,
  swarm::{ behaviour::toggle::Toggle, NetworkBehaviour },
  tcp, upnp, yamux, StreamProtocol, Swarm, SwarmBuilder,
};

use super::protocol::{ WireRequest, WireResponse, PROTOCOL_NAME };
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
  pub relay_client: relay::client::Behaviour,
  pub relay_server: Toggle<relay::Behaviour>,
  pub dcutr: dcutr::Behaviour,
  pub messaging: request_response::cbor::Behaviour<WireRequest, WireResponse>,
}

/// @brief Builds the swarm with TCP+QUIC transports, Noise encryption and Yamux multiplexing.
/// @param keypair  Our identity (determines our PeerId).
/// @param settings Network preferences (only `act_as_relay` is used here).
/// @return The swarm or a readable error string.
pub fn build_swarm(keypair: Keypair, settings: &AppSettings) -> Result<Swarm<Behaviour>, String> {
  build(keypair, settings.act_as_relay).map_err(|e| e.to_string())
}

fn build(keypair: Keypair, act_as_relay: bool) -> Result<Swarm<Behaviour>, Box<dyn Error>> {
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

      let identify = identify::Behaviour::new(
        identify::Config::new(PROTOCOL_NAME.to_string(), key.public())
          .with_agent_version(format!("sneakyturtle/{}", env!("CARGO_PKG_VERSION"))),
      );

      let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id).ok();

      let relay_server = if act_as_relay {
        Some(relay::Behaviour::new(local_peer_id, relay::Config::default()))
      } else {
        None
      };

      let messaging = request_response::cbor::Behaviour::<WireRequest, WireResponse>::new(
        [(StreamProtocol::new(PROTOCOL_NAME), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(20)),
      );

      Ok::<_, Box<dyn Error + Send + Sync>>(Behaviour {
        identify,
        ping: ping::Behaviour::new(ping::Config::new()),
        mdns: Toggle::from(mdns),
        upnp: upnp::tokio::Behaviour::default(),
        relay_client,
        relay_server: Toggle::from(relay_server),
        dcutr: dcutr::Behaviour::new(local_peer_id),
        messaging,
      })
    })?
    // Connections stay open while idle so contacts keep showing as online.
    // If one is closed anyway, the presence loop in `node.rs` redials it.
    .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(24 * 60 * 60)))
    .build();
  Ok(swarm)
}
