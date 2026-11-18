//! @file network/mod.rs
//! @brief Everything that touches libp2p.
//!
//! - `protocol`     : wire message types shared by sender and receiver.
//! - `contact_code` : the signed string encoded in QR codes.
//! - `addr`         : multiaddr helpers.
//! - `behaviour`    : libp2p behaviour composition and swarm construction.
//! - `node`         : the event loop task plus the `NodeHandle` used by the rest of the app.

pub mod addr;
pub mod behaviour;
pub mod contact_code;
pub mod node;
pub mod protocol;
