# SneakyTurtle

A private messenger with **no server**. Devices talk directly to each other over
[libp2p](https://libp2p.io); message contents are encrypted end-to-end on top of libp2p's
own encrypted transport. One codebase for desktop (Windows/macOS/Linux) and Android.

| Layer     | Tech |
|-----------|------|
| Shell     | Tauri 2 (desktop + Android) |
| Backend   | Rust: libp2p 0.55, rusqlite (SQLite, bundled), x25519 + XChaCha20-Poly1305, Argon2id |
| Frontend  | React 18 + TypeScript + Vite, zustand, qrcode.react, jsQR |

> **Why React and not React Native?** React Native renders native widgets through its own
> runtime and cannot be hosted inside Tauri's webview. Tauri apps use regular React (DOM),
> which gives the same component model and runs unchanged on desktop and Android.

## Features (and the use case they implement)

| Feature | Use case | Where |
|---------|----------|-------|
| Create account, keys generated and stored encrypted | UC-002 | `commands/account.rs`, `crypto/vault.rs` |
| Add contact by **QR scan** (default), pasted code, or picture of a QR | UC-003 | `AddContactModal.tsx`, `QrScanner.tsx`, `network/contact_code.rs` |
| Secure peer connection, 5 retries / 5 s, key-mismatch detection | UC-004 | `network/node.rs`, `chat/inbound.rs` |
| 1-1 messaging, ≤ 4000 chars, sending → delivered → read, retry | UC-001 | `chat/outbound.rs`, `chat/inbound.rs` |
| Groups: create, message, rename, add/remove members, admins, leave | extra | `commands/groups.rs`, `chat/inbound.rs::on_group_sync` |
| Reach people outside your local network | extra | see *Connectivity* below |
| SQLite storage, message bodies encrypted at rest | all | `storage/*` |
| Dark (default) / light theme, one-file colour palette | UI | `src/theme/palette.ts` |

## Getting started

Prerequisites: Node 20+, Rust (stable), and the
[Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```bash
npm install

# First time only - this code was written without access to a Rust toolchain, so run these
# and fix any API drift in the pinned crate versions (see "Status" below):
cd src-tauri && cargo check && cargo test && cd ..

npm run tauri dev            # desktop
```

**Android** (needs Android Studio, SDK + NDK, JDK 17, and `rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android`):

```bash
npm run tauri android init   # generates src-tauri/gen/android (once)
npm run tauri android dev    # run on a device/emulator
npm run tauri android build  # release APK/AAB
```
After `android init`, add to `src-tauri/gen/android/app/src/main/AndroidManifest.xml`
(needed for local-network discovery; the app works without them by using the addresses in contact codes):
```xml
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />
```
Icons are placeholders: `python3 scripts/make_placeholder_icons.py`, or
`npm run tauri icon your-logo.png` for the full set (including Android).

**Try it with two instances on one machine:**
```bash
SNEAKYTURTLE_DATA_DIR=/tmp/turtle-b npm run tauri dev   # second profile (random port fallback)
```
Open "My code" in one instance, paste it in "Add contact → Paste code" of the other.

## Project layout

```
src/                         React frontend
  theme/palette.ts           ← ALL colours (dark + light). Edit here to re-skin.
  api/                       typed invoke() wrappers, event subscriptions, DTO types
  store/useApp.ts            global state (zustand) + backend event handlers
  screens/, components/      UI;   styles/ → base.css, layout.css, components.css
src-tauri/src/
  lib.rs                     app setup + command registration
  commands/                  thin Tauri commands (account, contacts, messages, groups, settings)
  chat/                      messaging rules: inbound.rs (what we accept), outbound.rs (what we send)
  network/                   libp2p: behaviour.rs, node.rs (event loop), protocol.rs, contact_code.rs
  crypto/                    identity.rs (Ed25519), encryption.rs (sealed box), vault.rs (password keys)
  storage/                   schema.rs (migrations) + one module per table family
  dto.rs, events.rs, state.rs, error.rs
relay/                       separate crate: headless relay server + web dashboard (see relay/README.md)
```
Data flow: `React → api/commands.ts → Tauri command → chat/storage → network::NodeHandle`.
Incoming: `libp2p → network/node.rs → chat/inbound.rs → SQLite → events.rs → store/useApp.ts`.

## Running a relay on a server

The desktop binary needs a display (GTK), so it cannot run on a headless server. Use the
separate `relay/` crate instead: no UI, no GTK, one small binary, settings in a web dashboard.
See [relay/README.md](relay/README.md). The relay dashboard shows an **invite** (text + QR code,
`STR1:…`). Paste or scan it in the app under *Settings → Relay nodes*; one tap and the app keeps
the relay reserved (re-reserving with back-off if it drops). Relays that your contacts use are
offered as suggestions. Plain `/ip4/…/p2p/…` addresses still work.

## How it works

**Identity.** Each account has an Ed25519 key (libp2p PeerId) and an X25519 key (message
encryption). Both private keys live in the `account` table, sealed with a key derived from the
password (Argon2id → HKDF). There is no password hash: a wrong password simply fails to decrypt.

**Contact code** (`ST1:…`, the QR payload): name, public keys, current network addresses, all
signed with the identity key, so it cannot be tampered with in transit. A key fingerprint is shown
so two people can compare it verbally. Adding a contact is a handshake: *request → they accept →
both sides store each other*. Only accepted contacts can message you.

**Message protection** (three layers): libp2p Noise (transport) → a *sealed-sender* envelope →
the payload inside it. The envelope is one blob encrypted to the recipient's X25519 key (fresh
ephemeral key per message). Sender, time, payload and the sender's Ed25519 signature are all
*inside* it, and the signature also covers the recipient, so a blob cannot be passed on to
somebody else. The blob names nobody and is padded to a size bucket (1 KiB, 2 KiB, 4 KiB, …),
so a relay or an observer cannot tell who writes to whom or how long a message is. The
receiver decrypts first, then looks the claimed sender up in its own contact list and verifies
the signature with the stored key (`chat/sealed.rs`).

**Delivery.** One request/response per message; the reply is the delivery ack. Read receipts are
queued in SQLite and re-sent when the peer reconnects. If the contact cannot be reached, the
sealed envelope is left in a **relay mailbox** (see below) and the message shows one tick; with
the mailbox off, or no relay that has one, it is marked *failed* after 5 retries and can be
resent (UC-001 5A).

**Relay mailbox (store-and-forward).** A relay with its mailbox switched on (default, on the
standalone `relay/` server) keeps sealed envelopes for people who are offline. The sender leaves
the blob at a relay the contact is reachable through (known from their addresses), or at one of
its own; the recipient collects from its relays when one connects, when a reservation is granted
and every 3 minutes, then deletes what it handled. The relay stores `tag → blob` where the tag
is a hash of the recipient's PeerId; fetching and deleting only ever touch the connected peer's
own mailbox (libp2p has authenticated it). Limits: 7 days, 500 messages / 16 MiB per person,
512 MiB in total (dashboard). The relay learns that *something* was left for a PeerId, when,
and its size bucket; not the sender and not the content. Mailbox items can be replayed by a
malicious relay, which is why messages de-duplicate by id, old items (> 15 days) are refused and
address updates are never accepted from a mailbox. A person who knows your PeerId can fill your
mailbox up to its quota; use a private relay (peer allowlist) if that matters to you.

**Groups.** Fan-out: the sender encrypts one copy per member. Membership is replicated; admins
publish a new `epoch` and receivers only accept newer epochs from an admin in *their* copy.
Admins re-push state to members that were offline (`synced_epoch`).

**Connectivity ("outside the network").** With no server, reaching someone off your Wi-Fi needs
one of: a forwarded port / public IPv6 (list it under *Settings → Public addresses*; UPnP is
attempted automatically), or a **relay** run by any friend with a public address
(*Settings → Relay nodes* / *act as relay*; libp2p DCUtR then tries to hole-punch a direct link).
On the same LAN, mDNS finds contacts automatically (a checkbox in *Settings* switches it off on shared Wi-Fi).

*Self-healing.* The app watches relay reservations, network changes (Wi-Fi ↔ mobile), AutoNAT
and hole-punch results. A dropped relay is re-reserved with exponential back-off (5 s → 5 min,
QUIC before TCP); a publicly reachable device (AutoNAT) does not need a relay and stands it
down. Contacts are re-dialled with a per-contact back-off, presence does not flap for short
drops (4 s grace), and every contact shows how you are connected (*LAN / direct / relay*).
*Contact info → Test connection* reports the path, round-trip time and a plain-language reason
when it fails. Contacts learn your current addresses through an **encrypted** address update
(`Payload::Addrs`, accepted contacts only), not through libp2p identify.

**Metadata minimisation.** Identify advertises no listen addresses and no agent/version string,
so a relay or any stranger you connect to learns only your public key. Relays log nothing about
peers unless the operator enables `log_peers`.

## Theming

Edit `src/theme/palette.ts` (`dark`, `light`, `DEFAULT_THEME`, `avatarTones`). Tokens become CSS
variables `--st-*`; stylesheets never contain raw colours (the QR background is the one deliberate
exception). To add a token: add it to `Palette` and both palettes, then use `var(--st-your-token)`.

## Conventions

- Doxygen comments (`@brief`, `@param`, `@return`, `@file`) on every module and public item;
  `doxygen Doxyfile` builds the docs. Comment the *why* of anything non-obvious.
- Every UI-visible failure is an `AppError` (serialized as text → toast).
- **Never nest `db.with(..)`** and never `.await` inside it (non-re-entrant mutex).
- Wire/DTO changes: update Rust (`dto.rs`/`protocol.rs`), `src/api/types.ts`, and bump `PROTOCOL_NAME` if the wire format breaks.
- DB changes: add a migration in `storage/schema.rs`; never edit a released one.

## Status and known limitations (v1)

- **Verification.** `cargo check`, `cargo test` (42 tests) and `npm run build` pass with Rust 1.91 and
  the committed `Cargo.lock`. The two-node network path, the Tauri UI and Android have not been
  exercised on real devices from this repository's CI-less setup, so do a manual two-device pass.
- **Groups are a signed op log** (`chat/group_log.rs`, `chat/group_sync.rs`). Concurrent edits by
  several admins merge deterministically instead of overwriting each other, and removed or
  leaving members who are offline are still sent the log when they reconnect (their pending
  update lives in `group_peers`). Limits: a group accepts at most 2000 changes in its lifetime
  (no compaction yet); a person can only be invited by someone they already have as a contact;
  groups created before this change are frozen (readable, not synced) and can be deleted.
- **Password change** is implemented (Settings > Security). Message text is sealed with a random
  data key stored in the vault, so changing the password does not touch message rows. Accounts
  created earlier keep their password-derived key, which is copied into the vault on the first
  change. **Key rotation is not implemented.**
- **Contact requests from strangers are rate-limited** (`chat/ratelimit.rs`): 6 per 10 minutes per
  peer, 30 per hour overall, at most 100 unanswered requests stored. The counters are in memory.
- **Sender-side outbox.** Messages that could not be delivered stay in the database and are
  re-sent automatically whenever the recipient connects (`outbound::resend_for_peer`): failed
  or interrupted 1-1 messages and group messages for members who were offline, for up to 14
  days. Receivers de-duplicate by message id. There is still no server that stores messages
  for offline people, so BOTH sides must be online at some moment, and there is no push:
  Android only receives while the app is open (a foreground service is the next step).
- **Group delivery and read receipts are tracked per member** (`message_delivery`). A message
  is `delivered` once one member acknowledged and `read` once every current member read it;
  the UI shows "2/5" or "3/5 read". Members who left or were removed stop counting.
- **Metadata that remains.** Direct and relayed connections necessarily show the other side's
  PeerId and IP address to the network path; a relay sees which PeerIds connect, when, and the
  size bucket of mailbox traffic. Contact requests (name, keys, addresses) are not sealed because
  the receiver does not know the sender yet; they only travel over the encrypted connection to
  the person being added.
- Metadata in SQLite (contacts, timestamps, group names) is not encrypted, only keys and message
  bodies. SQLCipher would close that.
