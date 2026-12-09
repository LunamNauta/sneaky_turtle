# SneakyTurtle relay

A headless server for the SneakyTurtle app. Phones and laptops behind a router (NAT) cannot be
dialled from the internet. They keep a connection open to this relay instead, and their contacts
reach them *through* it. Whenever both sides can manage it, the app then upgrades to a direct
connection (hole punching), so the relay mostly carries only the first seconds of a conversation.

* It can also keep **encrypted messages for contacts who are offline** (mailbox, below).
* The relay **cannot read messages** and, with the default settings, does not record who connects. The app encrypts end to end on top of the relayed link.
* It has **no GUI and no GTK/WebKit dependency**. It is a separate crate (own `Cargo.toml`,
  own `target/`), so building it never touches the Tauri/Android build.
* Settings are edited in a **web dashboard** and saved to `config.json`.

```
relay/
  src/main.rs        CLI, identity + token files, start-up and shutdown
  src/node.rs        libp2p swarm (relay v2 server), live status, e2e tests
  src/config.rs      settings model, validation, atomic save
  src/state.rs       status shared with the dashboard
  src/mailbox.rs     store-and-forward storage (files, TTL, quotas)
  src/mailbox_proto.rs  wire types shared with the app (a copy, with the same test vectors)
  src/dashboard.rs   HTTP API (axum) with token auth
  dashboard/index.html   the dashboard page (compiled into the binary)
  deploy/            systemd unit
```

## Build

On the server (or any Linux box with the same CPU architecture and glibc):

```bash
cd relay
cargo build --release          # binary: target/release/sneakyturtle-relay (~9 MB)
cargo test                     # includes real client-to-client traffic through the relay
```

Needs Rust 1.80+ and a C toolchain (`build-essential` / `gcc`). Nothing else.

## Run

```bash
./target/release/sneakyturtle-relay --data-dir ./relay-data
```

First start creates, in the data directory (all files readable by the owner only):

| file              | content                                                                   |
|-------------------|---------------------------------------------------------------------------|
| `identity.key`    | the relay's permanent key. Its peer ID is the relay's address. **Back it up**: if it is lost, every client has to add the new address. |
| `config.json`     | the settings from the dashboard                                           |
| `dashboard_token` | the dashboard password (also printed once in the log)                     |
| `mailbox/`        | waiting messages, one file each (only if the mailbox is on)               |

Show the password again with `sneakyturtle-relay --data-dir ./relay-data --show-token`.
`RELAY_TOKEN=<16+ characters>` overrides the stored token. Options: `--dashboard ADDR:PORT`
(default `127.0.0.1:9090`), `RELAY_DATA_DIR`, `RELAY_DASHBOARD`, `RUST_LOG`.

**Firewall:** open the relay port (default `41337`) for **TCP and UDP** (UDP is QUIC).
The dashboard port does *not* need to be public.

### As a service

See [`deploy/sneakyturtle-relay.service`](deploy/sneakyturtle-relay.service) for the commands
(dedicated user, hardening, restart on failure).

## Dashboard

The dashboard listens on **localhost** by default and speaks plain HTTP, so reach it through an
SSH tunnel:

```bash
ssh -L 9090:127.0.0.1:9090 you@your-server     # then open http://127.0.0.1:9090
```

To expose it directly, use `--dashboard 0.0.0.0:9090` **behind a TLS reverse proxy** (nginx,
Caddy). The token is sent in a header on every request, so without TLS it is readable on the wire.
Wrong tokens are delayed 0.5 s each.

1. Sign in with the token.
2. Under **Settings > Public hosts** enter the server's public IP or DNS name and save.
   **This step is required.** libp2p hands the relay's own addresses to every client that
   reserves a slot, and clients refuse an answer without any (`NoAddressesInReservation`).
   Until a public host is set, the dashboard shows a warning and nobody can use the relay.
   A DNS name is better than an IP because it survives a change of address.
3. Under **Invite** you get a text (`STR1:…`) and a QR code. Paste or scan it in the app under
   **Settings > Relay nodes**. Give the same invite to everyone who should use this relay. It
   contains only public addresses and the relay's peer ID, no secret. The QR is rendered by the
   server and only after you are signed in.

### Settings

| setting | meaning | default |
|---------|---------|---------|
| Port | TCP + UDP (QUIC) port | 41337 |
| Public hosts | IPs / DNS names shown to clients | none (required) |
| Max connections | all connections of any kind | 1024 |
| Max reservations (+ per peer) | how many clients can be reachable via this relay | 128 (4) |
| Reservation lifetime | clients renew automatically | 3600 s |
| Max relayed links (+ per peer) | simultaneous relayed conversations | 64 (8) |
| Relayed link duration / data limit | each link is closed after this long / this many bytes (0 = unlimited) | 30 min / 8 MiB |
| Private relay | only the listed peer IDs may connect at all | off |
| Log peers | write peer IDs to the activity log (privacy: leave off) | off |
| Mailbox | keep encrypted messages for offline contacts | on |
| Mailbox: keep for / per person / bytes per person / bytes in total | lifetime and quotas | 168 h / 500 / 16 MiB / 512 MiB |

The duration and data limits are higher than libp2p's defaults (2 min / 128 KiB), which only
suit hole-punch coordination. A chat that stays on the relay needs more room. Raise them, or set
the data limit to 0, if you trust your users.

**What happens when you save:** changes to the peer list and the public hosts apply instantly.
Everything else rebuilds the network layer (libp2p fixes limits at creation time). Clients are
disconnected for a few seconds and reconnect on their own; the dashboard tells you which case
happened. The relay's peer ID never changes.

**Private relay:** copy each person's peer ID from their app and paste it into the list.
Removing an ID disconnects that peer immediately.

## Mailbox (store-and-forward)

Contacts who are offline would otherwise have to wait until the sender is online again. With the
mailbox on, the app leaves the end-to-end encrypted message here and the recipient collects it
the next time it connects. Mailbox settings apply instantly, with no reconnect.

**What the relay can and cannot see.** Messages are sealed to the recipient before they reach
this server: the blob contains no sender, no recipient and no readable length (it is padded to
1 KiB, 2 KiB, 4 KiB, …). The relay stores `tag → blob`, where the tag is a hash of the recipient's
peer ID. It does learn that somebody left something for that peer, when, and the size bucket,
and it sees which peer IDs connect to deposit or collect. It stores no record of the depositor,
and with *Show who connects* off (the default) it writes nothing down about connections either.
Fetching and deleting only reach the mailbox of the peer that is connected, so nobody can read
or delete somebody else's messages.

**Limits and abuse.** Each blob is at most 64 KiB; one peer may deposit 60 times a minute;
quotas apply per person and in total (see Settings). Anyone who knows a peer ID can deposit for
it, so a stranger could fill that person's quota; if that matters, switch on *Only allow listed
peers*, then only your friends can reach the mailbox at all. Expired messages are deleted every
10 minutes. Back up nothing: messages are transient, and a lost `mailbox/` folder only means
those messages are gone (their senders still show them as sent, not delivered).

## Design notes

* `libp2p` 0.55 with the same transports and relay protocol as the app (`/libp2p/circuit/relay/0.2.0`).
* It also runs an AutoNAT server, so apps can learn whether they are publicly reachable and skip the relay when they are.
* Identify advertises no agent/version string.
* Identity is a libp2p Ed25519 key in protobuf encoding.
* The "detected hosts" suggestion comes from what clients report seeing the relay as. Any client
  can claim anything, so it is only offered as a one-click suggestion, never applied automatically.
* A reservation exists only while the client's connection to the relay is open, so connections are
  kept open when idle (24 h timeout). Dead clients are noticed by ping and freed.
* There is deliberately no database: apart from the identity, token and config files, the only
  state is the `mailbox/` folder (plain files), and the relay works without it.

## Troubleshooting

| symptom | cause |
|---------|-------|
| Dashboard says "No public host is set" | add one under Settings (see above) |
| Apps show the relay as unreachable | firewall: open the port for TCP **and** UDP; check the dashboard's "Connected peers" while the app starts |
| "cannot listen on ..." in Activity | port already in use: pick another one |
| IPv6 listener skipped | harmless on hosts without IPv6 |
| Reservations denied | a limit was reached, raise it or free slots |
