//! @file storage/mod.rs
//! @brief SQLite persistence.
//!
//! One module per table family. Every function takes a `&Connection` so callers
//! decide the transaction boundary (`Db::with` for one statement, `Db::with_tx`
//! for several).
//!
//! @warning `Db::with` locks a std Mutex that is NOT re-entrant. Never call
//!          `db.with(..)` from inside another `db.with(..)` closure.

pub mod accounts;
pub mod contacts;
pub mod db;
pub mod groups;
pub mod messages;
pub mod schema;
pub mod settings;

pub use db::Db;
