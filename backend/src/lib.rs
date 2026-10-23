use std::{
    sync::atomic::{AtomicBool, Ordering},
};

use futures::StreamExt;
use libp2p::{
    noise, ping, tcp, yamux,
    swarm::{NetworkBehaviour, SwarmEvent},
    Multiaddr, SwarmBuilder,
};
use tauri::{AppHandle, Emitter, Manager, State};

mod sneaky_turtle;

#[derive(Default)]
struct NodeState {
    running: AtomicBool,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    ping: ping::Behaviour,
}

#[tauri::command]
async fn start_p2p(
    app: AppHandle,
    state: State<'_, NodeState>,
) -> Result<String, String> {
    use tokio::sync::oneshot;

    if state.running.load(Ordering::SeqCst) {
        return Err("P2P node is already running".into());
    }

    // Load the persistent identity, creating it only on first launch.
    let identity_path = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Failed to locate app data directory: {e}"))?
        .join("identity.key");

    let keypair = sneaky_turtle::identity::load_or_create(&identity_path).expect("Failed to load/create keypair");
 
    let (tx, rx) = oneshot::channel::<Result<String, String>>();

    state.running.store(true, Ordering::SeqCst);

    tauri::async_runtime::spawn(async move {
        let result = async {
            let mut swarm = SwarmBuilder::with_existing_identity(keypair)
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    noise::Config::new,
                    yamux::Config::default,
                )
                .map_err(|e| format!("TCP setup failed: {e}"))?
                .with_behaviour(|_| Behaviour {
                    ping: ping::Behaviour::default(),
                })
                .map_err(|e| format!("Behaviour setup failed: {e}"))?
                .build();

            let address: Multiaddr = "/ip4/0.0.0.0/tcp/0"
                .parse()
                .map_err(|e| format!("Invalid listen address: {e}"))?;

            swarm
                .listen_on(address)
                .map_err(|e| format!("Listen failed: {e}"))?;

            let peer_id = swarm.local_peer_id().to_string();

            Ok::<_, String>((swarm, peer_id))
        }
        .await;

        match result {
            Ok((mut swarm, peer_id)) => {
                let _ = tx.send(Ok(peer_id));

                while let Some(event) = swarm.next().await {
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            let _ = app.emit(
                                "p2p-event",
                                format!("Listening on {address}"),
                            );
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                            let _ = app.emit(
                                "p2p-event",
                                format!("Connected to peer {peer_id}"),
                            );
                        }
                        SwarmEvent::ConnectionClosed { peer_id, .. } => {
                            let _ = app.emit(
                                "p2p-event",
                                format!("Disconnected from peer {peer_id}"),
                            );
                        }
                        other => {
                            let _ = app.emit(
                                "p2p-event",
                                format!("{other:?}"),
                            );
                        }
                    }
                }
            }
            Err(error) => {
                let _ = tx.send(Err(error.clone()));
                let _ = app.emit("p2p-event", format!("P2P error: {error}"));
            }
        }
    });

    match rx.await {
        Ok(Ok(peer_id)) => Ok(peer_id),
        Ok(Err(error)) => {
            state.running.store(false, Ordering::SeqCst);
            Err(error)
        }
        Err(error) => {
            state.running.store(false, Ordering::SeqCst);
            Err(format!("P2P initialization task failed: {error}"))
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(NodeState::default())
        .invoke_handler(tauri::generate_handler![start_p2p])
        .run(tauri::generate_context!())
        .expect("error while running Tauri");
}

