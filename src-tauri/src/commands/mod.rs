//! @file commands/mod.rs
//! @brief Tauri commands - the only functions the frontend can call.
//!
//! Commands stay thin: validate input, call into `storage`, `chat` or `network`,
//! convert the result to a DTO. Business rules live in `chat`.

pub mod account;
pub mod contacts;
pub mod groups;
pub mod messages;
pub mod settings;
