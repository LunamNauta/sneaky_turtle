//! @file main.rs
//! @brief Desktop entry point. All logic lives in the library crate so the same
//!        code can also be launched by the Android/iOS shells.

// Hides the extra console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    sneakyturtle_lib::run()
}
