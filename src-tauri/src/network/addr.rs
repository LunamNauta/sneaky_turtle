//! @file addr.rs
//! @brief Multiaddr helpers.

use std::str::FromStr;

use libp2p::{ multiaddr::Protocol, Multiaddr };

/// @brief Is this address worth sharing / dialing from another device?
///
/// Loopback, unspecified and link-local addresses only make sense on this machine,
/// so they are dropped. Private LAN addresses are kept: they are exactly what
/// two phones on the same Wi-Fi need.
///
/// In test builds loopback is kept, because the network tests run several nodes on one
/// machine and 127.0.0.1 is the only address they all share.
pub fn is_usable(addr: &Multiaddr) -> bool {
  match addr.iter().next() {
    Some(Protocol::Ip4(ip)) => !((ip.is_loopback() && !cfg!(test)) || ip.is_unspecified() || ip.is_link_local()),
    Some(Protocol::Ip6(ip)) => {
      // fe80::/10 is link-local; the std helper for it is still unstable.
      !((ip.is_loopback() && !cfg!(test)) || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80)
    }
    Some(Protocol::Dns(_)) | Some(Protocol::Dns4(_)) | Some(Protocol::Dns6(_)) | Some(Protocol::Dnsaddr(_)) => true,
    // Relay circuit addresses can start with /p2p/<relay>/p2p-circuit.
    Some(Protocol::P2p(_)) => is_relayed(addr),
    _ => false,
  }
}

/// @brief True if the address goes through a relay (`.../p2p-circuit/...`).
pub fn is_relayed(addr: &Multiaddr) -> bool {
  addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

/// @brief True for plain TCP addresses (as opposed to QUIC/UDP).
pub fn is_tcp(addr: &Multiaddr) -> bool {
  addr.iter().any(|p| matches!(p, Protocol::Tcp(_)))
}

/// @brief How useful an address is to OTHER devices; lower = advertise and try first.
///
/// A machine usually has many interfaces. Contact codes only fit a handful of addresses, so
/// we must pick the ones most likely to work from another network:
///   0 relayed | 1 Tailscale / explicit host names | 2 public | 3 home LAN (192.168/16, 10/8)
///   4 docker/libvirt-style bridges (172.16/12, 192.168.122.x) | 5 everything else
pub fn priority(addr: &Multiaddr) -> u8 {
  if is_relayed(addr) {
    return 0;
  }
  match addr.iter().next() {
    Some(Protocol::Ip4(ip)) => {
      let o = ip.octets();
      if o[0] == 100 && (o[1] & 0xc0) == 64 {
        1 // 100.64.0.0/10: Tailscale / carrier-grade NAT range
      } else if ip.is_private() {
        if o[0] == 172 || (o[0] == 192 && o[1] == 168 && o[2] == 122) { 4 } else { 3 }
      } else {
        2
      }
    }
    Some(Protocol::Ip6(ip)) => {
      let s = ip.segments();
      if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
        1 // Tailscale's IPv6 range
      } else if (s[0] & 0xe000) == 0x2000 {
        2 // global unicast
      } else {
        5
      }
    }
    Some(Protocol::Dns(_)) | Some(Protocol::Dns4(_)) | Some(Protocol::Dns6(_)) | Some(Protocol::Dnsaddr(_)) => 1,
    _ => 5,
  }
}

/// @brief Parses a list of strings, silently dropping the ones that are not valid multiaddrs.
pub fn parse_all(list: &[String]) -> Vec<Multiaddr> {
  list.iter().filter_map(|s| Multiaddr::from_str(s).ok()).collect()
}
