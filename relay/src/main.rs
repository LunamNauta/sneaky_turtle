//! @file main.rs
//! @brief SneakyTurtle relay: a headless libp2p circuit-relay server with a web dashboard.
//!
//! Run it on any server with a public IP. Clients that sit behind NAT reserve a slot on it and
//! can then be reached by their contacts through it (and upgrade to a direct connection via
//! hole punching whenever possible). The relay never sees message contents: the app encrypts
//! end to end on top of the relayed connection.
//!
//! ```text
//! sneakyturtle-relay [--data-dir DIR] [--dashboard ADDR:PORT] [--show-token]
//! ```
//!
//! | option / variable          | default                          | meaning                         |
//! |----------------------------|----------------------------------|---------------------------------|
//! | `--data-dir` / `RELAY_DATA_DIR`    | `./relay-data`           | identity key, config, token     |
//! | `--dashboard` / `RELAY_DASHBOARD`  | `127.0.0.1:9090`         | where the dashboard listens     |
//! | `RELAY_TOKEN`              | generated on first start         | dashboard password override     |
//! | `RUST_LOG`                 | `info`                           | log verbosity                   |

mod config;
mod dashboard;
mod invite;
mod mailbox;
mod mailbox_proto;
mod node;
mod state;

use std::{ fs, net::SocketAddr, path::PathBuf, sync::Arc };

use libp2p::identity::Keypair;
use rand::{ distributions::Alphanumeric, Rng };
use tokio::sync::watch;

use crate::{ config::{ write_private, ConfigStore }, dashboard::AppState, state::Shared };

/// Parsed command line.
struct Args {
  data_dir: PathBuf,
  dashboard: SocketAddr,
  show_token: bool,
}

const USAGE: &str =
  "Usage: sneakyturtle-relay [--data-dir DIR] [--dashboard ADDR:PORT] [--show-token]\n\
   \n\
   --data-dir DIR        where identity.key, config.json and dashboard_token live (default ./relay-data)\n\
   --dashboard ADDR:PORT dashboard bind address (default 127.0.0.1:9090)\n\
   --show-token          print the dashboard token and exit\n";

fn parse_args() -> Result<Args, String> {
  let mut data_dir = PathBuf::from(std::env::var("RELAY_DATA_DIR").unwrap_or_else(|_| "relay-data".into()));
  let mut dashboard = std::env::var("RELAY_DASHBOARD").unwrap_or_else(|_| "127.0.0.1:9090".into());
  let mut show_token = false;

  let mut it = std::env::args().skip(1);
  while let Some(arg) = it.next() {
    match arg.as_str() {
      "--data-dir" => data_dir = it.next().ok_or("--data-dir needs a value")?.into(),
      "--dashboard" => dashboard = it.next().ok_or("--dashboard needs a value")?,
      "--show-token" => show_token = true,
      "-h" | "--help" => {
        print!("{USAGE}");
        std::process::exit(0);
      }
      other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
    }
  }
  let dashboard = dashboard
    .parse::<SocketAddr>()
    .map_err(|_| format!("--dashboard \"{dashboard}\" must look like 127.0.0.1:9090"))?;
  Ok(Args { data_dir, dashboard, show_token })
}

/// Loads the relay's keypair, or creates it on first start. The peer ID derived from it is the
/// relay's permanent address, so losing this file means every client has to be reconfigured.
fn load_or_create_identity(dir: &std::path::Path) -> Result<Keypair, String> {
  let path = dir.join("identity.key");
  match fs::read(&path) {
    Ok(bytes) =>
      Keypair::from_protobuf_encoding(&bytes).map_err(|e| format!("{} is corrupt: {e}", path.display())),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      let key = Keypair::generate_ed25519();
      let bytes = key.to_protobuf_encoding().map_err(|e| e.to_string())?;
      write_private(&path, &bytes)?;
      log::info!("created a new identity at {}", path.display());
      Ok(key)
    }
    Err(e) => Err(format!("cannot read {}: {e}", path.display())),
  }
}

/// The dashboard password: `RELAY_TOKEN` if set, else the stored token, else a fresh random one.
fn load_or_create_token(dir: &std::path::Path) -> Result<(String, bool), String> {
  if let Ok(token) = std::env::var("RELAY_TOKEN") {
    if token.len() < 16 {
      return Err("RELAY_TOKEN must be at least 16 characters".into());
    }
    return Ok((token, false));
  }
  let path = dir.join("dashboard_token");
  match fs::read_to_string(&path) {
    Ok(text) if text.trim().len() >= 16 => Ok((text.trim().to_string(), false)),
    _ => {
      let token: String = rand::thread_rng().sample_iter(&Alphanumeric).take(32).map(char::from).collect();
      write_private(&path, token.as_bytes())?;
      Ok((token, true))
    }
  }
}

async fn real_main() -> Result<(), String> {
  let args = parse_args()?;
  fs::create_dir_all(&args.data_dir).map_err(|e| format!("cannot create {}: {e}", args.data_dir.display()))?;

  let (token, token_is_new) = load_or_create_token(&args.data_dir)?;
  if args.show_token {
    println!("{token}");
    return Ok(());
  }

  let keypair = load_or_create_identity(&args.data_dir)?;
  let peer_id = keypair.public().to_peer_id().to_string();
  let store = Arc::new(ConfigStore::new(&args.data_dir));
  let cfg = store.load_or_create()?;

  log::info!("relay peer id: {peer_id}");
  if token_is_new {
    // Printed once, on stdout/journal. Afterwards use `--show-token`.
    log::info!("dashboard token (also stored in {}/dashboard_token): {token}", args.data_dir.display());
  }

  let shared = Arc::new(Shared::new(peer_id));
  let (cfg_tx, cfg_rx) = watch::channel(cfg);
  let cfg_tx = Arc::new(cfg_tx);
  let (stop_tx, stop_rx) = watch::channel(false);

  let node_task = tokio::spawn(node::run(keypair, cfg_rx, stop_rx, shared.clone(), args.data_dir.join("mailbox")));

  let app = AppState { shared, store, cfg_tx, token: Arc::new(token) };
  let dashboard_task = tokio::spawn(dashboard::serve(args.dashboard, app));

  // Wait for Ctrl-C / SIGTERM (systemd stop) or for the dashboard to fail (e.g. port in use).
  tokio::select! {
    _ = shutdown_signal() => log::info!("shutting down"),
    result = dashboard_task => {
      return match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("dashboard failed: {e} (is {} already in use?)", args.dashboard)),
        Err(e) => Err(format!("dashboard task crashed: {e}")),
      };
    }
  }
  let _ = stop_tx.send(true);
  let _ = node_task.await;
  Ok(())
}

/// Completes on SIGINT, or SIGTERM on Unix.
async fn shutdown_signal() {
  #[cfg(unix)]
  {
    use tokio::signal::unix::{ signal, SignalKind };
    match signal(SignalKind::terminate()) {
      Ok(mut term) => {
        tokio::select! {
          _ = tokio::signal::ctrl_c() => {}
          _ = term.recv() => {}
        }
      }
      Err(_) => {
        let _ = tokio::signal::ctrl_c().await;
      }
    }
  }
  #[cfg(not(unix))]
  {
    let _ = tokio::signal::ctrl_c().await;
  }
}

#[tokio::main]
async fn main() {
  env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
  if let Err(message) = real_main().await {
    eprintln!("error: {message}");
    std::process::exit(1);
  }
}
