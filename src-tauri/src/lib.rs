//! @file lib.rs
//! @brief SneakyTurtle backend entry point.
//!
//! Module map:
//!   commands : functions callable from the React UI (thin)
//!   chat     : messaging rules - what to accept, what to send
//!   network  : libp2p node, wire protocol, contact codes
//!   storage  : SQLite tables
//!   crypto   : identity keys, sealed boxes, password vault
//!   dto      : JSON shapes returned to the UI
//!   events   : backend -> UI notifications
//!   state    : shared application state

pub mod chat;
pub mod commands;
pub mod crypto;
pub mod dto;
pub mod error;
pub mod events;
pub mod network;
pub mod state;
pub mod storage;

#[cfg(test)]
mod testutil;

use tauri::Manager;

/// @brief Builds and runs the Tauri application (desktop and mobile).
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  tauri::Builder::default()
    .plugin(tauri_plugin_log::Builder::new().level(log::LevelFilter::Info).build())
    .plugin(tauri_plugin_notification::init())
    .setup(|app| {
      // Native QR scanner: only exists on Android/iOS.
      #[cfg(mobile)]
      app.handle().plugin(tauri_plugin_barcode_scanner::init())?;

      // SNEAKYTURTLE_DATA_DIR lets you run two independent instances on one machine for testing:
      //   SNEAKYTURTLE_DATA_DIR=/tmp/turtle-b npm run tauri dev
      // (the second instance automatically falls back to a random network port).
      let dir = match std::env::var_os("SNEAKYTURTLE_DATA_DIR") {
        Some(custom) => std::path::PathBuf::from(custom),
        None => app.path().app_data_dir()?,
      };
      std::fs::create_dir_all(&dir)?;
      let db = storage::Db::open(&dir.join("sneakyturtle.db"))?;
      app.manage(state::AppState::new(db, app.handle().clone()));
      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      commands::account::account_status,
      commands::account::account_info,
      commands::account::create_account,
      commands::account::login,
      commands::account::logout,
      commands::account::change_password,
      commands::contacts::get_my_contact_code,
      commands::contacts::preview_contact_code,
      commands::contacts::add_contact,
      commands::contacts::accept_contact,
      commands::contacts::remove_contact,
      commands::contacts::list_contacts,
      commands::messages::list_conversations,
      commands::messages::get_messages,
      commands::messages::send_message,
      commands::messages::resend_message,
      commands::messages::mark_read,
      commands::groups::create_group,
      commands::groups::get_group,
      commands::groups::rename_group,
      commands::groups::add_group_members,
      commands::groups::remove_group_member,
      commands::groups::set_group_admin,
      commands::groups::leave_group,
      commands::groups::delete_group,
      commands::settings::get_settings,
      commands::settings::update_settings,
      commands::settings::add_relay,
      commands::settings::remove_relay,
      commands::settings::test_connection,
      commands::settings::network_status,
    ])
    .run(tauri::generate_context!())
    .expect("error while running SneakyTurtle");
}
