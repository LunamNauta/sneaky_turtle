//! @file network/mod.rs
//! @brief Everything that touches libp2p.
//!
//! - `protocol`     : wire message types shared by sender and receiver.
//! - `contact_code` : the signed string encoded in QR codes.
//! - `addr`         : multiaddr helpers.
//! - `backoff`      : exponential back-off helper.
//! - `path`         : route classification (LAN / direct / relay) and failure explanations.
//! - `relays`       : relay reservation state machine with retry.
//! - `relay_invite` : the `STR1:` text a relay operator shares.
//! - `behaviour`    : libp2p behaviour composition and swarm construction.
//! - `node`         : the event loop task plus the `NodeHandle` used by the rest of the app.

pub mod addr;
pub mod backoff;
pub mod behaviour;
pub mod contact_code;
pub mod node;
pub mod path;
pub mod mailbox_proto;
pub mod protocol;
pub mod relay_invite;
pub mod relays;

#[cfg(test)]
mod node_tests;
