# Testing SneakyTurtle

Run everything with one command from the repository root:

```bash
scripts/run-tests.sh            # all suites, summary table, exit code 1 on any failure
scripts/run-tests.sh unit integ # only some suites
scripts/run-tests.sh -v relay   # stream output
scripts/run-tests.sh -l         # list suites
```

| Suite      | What it runs                                    | Count | Needs                |
|------------|-------------------------------------------------|-------|----------------------|
| `unit`     | `cargo test --lib` in `src-tauri` (minus `it_`) | 144   | Rust, GTK/WebKit dev libs for Tauri |
| `integ`    | `chat::integration_tests` (`it_*`)              | 20    | same                 |
| `relay`    | `cargo test` in `relay/` (config, HTTP, libp2p) | 52    | Rust only            |
| `frontend` | `vitest run`                                    | 39    | `npm install`        |

Logs go to `target/test-logs/<suite>.log`. Set `TAURI_DIR` to run the Rust app suites in another
crate, and `CARGO_ARGS=--offline` when the registry is unreachable.

## Test levels

* **Unit**: one module, no I/O (in-memory SQLite, fixed keys). Lives next to the code in `#[cfg(test)] mod tests`.
* **Integration**: two or more complete accounts (`testutil::test_core`) exchange real wire requests through
  `chat::inbound::handle`, with real crypto and a real database, only the socket is replaced by a function call.
  The relay suite goes one step further and uses real libp2p swarms over loopback TCP.
* **Contract**: `src/contract.test.ts` checks that the React side and the Rust side agree on command and event
  names, which Tauri otherwise only reports at runtime.

## Critical features and where they are covered

| Feature | Key cases (all must hold) | Tests |
|---|---|---|
| Message encryption | round trip; fresh randomness per message; low-order key rejected; any changed field detected; empty, 1 MiB and unicode payloads | `crypto::encryption` (14) |
| Identity and signing | stable peer id; signature fails for other key or altered data; key files round trip | `crypto::identity` (7) |
| Vault / password | wrong password fails; secrets never stored in clear; tampered vault fails | `crypto::vault` (11) |
| Adding a contact | forged address, key or identity rejected; prefix/version; name rules; control characters; size caps | `network::contact_code` (14) |
| Contact handshake | request, accept, first message end to end; self-add refused; key pinning; unsolicited accept refused | `it_contact_*`, `it_a_changed_encryption_key_*`, `it_accept_*` |
| Message storage | encrypted at rest; AAD binds ciphertext to its message id; wrong key shows placeholder; pagination; dedupe | `storage::messages` (13) |
| Delivery states | status only moves forward; failed rules; read receipt cycle; bogus receipts ignored | `storage::messages`, `it_read_receipts_*`, `it_receipts_*` |
| Attack resistance | tampered envelope; replay to another recipient; signer must equal connected peer; unknown sender; oversized text | `it_tampered_*`, `it_an_envelope_cannot_*`, `it_the_signer_*`, `it_unknown_senders_*`, `it_message_size_*` |
| Duplicates | same message delivered twice is acked once and stored once | `it_duplicate_deliveries_*` |
| Privacy | plaintext never in wire payload or database file | `it_message_content_never_appears_*` |
| Groups | membership enforced; log ordering; sync | `it_group_messages_*`, `chat::group_log`, `chat::group_sync` |
| Connectivity | relay reservation, healing after relay restart, retry when relay is down at start, AutoNAT stand-down/resume, live add/remove of relays, LAN/direct/relay path, test-connection reasons | `network::node_tests` (7), `network::relays`, `network::backoff`, `network::path` |
| Address updates | accepted contact replaces addresses; junk and oversize filtered; empty keeps old; strangers/pending refused | `it_a_contact_can_announce_*`, `it_announcements_*`, `it_strangers_and_pending_*` |
| Metadata | identify reveals no version or addresses; relay invite round trip and size limits | `network::behaviour`, `network::relay_invite`, `relay::invite` |
| Sealed sender and padding | wire form names nobody; length hidden inside a bucket; only the recipient decrypts; cannot be re-sealed for someone else; forged inner sender refused | `chat::sealed` (6), `it_tampered_*`, `it_an_envelope_cannot_*` |
| Relay mailbox | order, delete, isolation between mailboxes, quotas, expiry, no path escape, restart, 0600 files; real clients deposit/collect through a real relay; settings apply live; flood refused | `relay`: `mailbox` (7), `node::tests::*mailbox*` |
| Mailbox in the app | parked while the contact is offline and delivered when they return; off switch honoured; junk, strangers and forged items cleared | `network::node_tests` (3), `chat::mailbox`, `network::mailbox_proto` |
| Persistence | history survives reopening the database file; account survives restart | `it_history_survives_*`, `it_account_secrets_*` |
| Relay server | config validation and 0600 file; token auth; unknown/malformed settings rejected; allowlist; reservations and circuits through a real relay | `relay` (52) |
| UI helpers | initials (incl. emoji), day labels, theme tokens, WCAG contrast | `frontend` (39) |

## Manual two-device checklist

Automation cannot cover real networks, so before a release run this on two devices (for example phone and laptop):

1. Fresh install on both; create accounts. Wrong password is refused, right one opens.
2. A shows its contact QR/code; B adds it. A gets a request and accepts; both see each other as connected.
3. Send a message each way; delivered then read ticks appear. Close B, send from A: it shows pending, then delivers when B returns.
4. Put the two devices on different networks (mobile data vs Wi-Fi) with a relay configured; messages still flow.
5. Stop the relay: the app reports the failure instead of hanging; restart it: it recovers by itself within a few minutes (no app restart). Switch Wi-Fi to mobile data: contacts reconnect.
5a. Offline delivery: switch B's app off, send a message from A (one tick), start B again: it arrives without A doing anything and the relay dashboard's *Messages waiting* returns to 0.
5b. Scan the relay dashboard's invite QR in *Settings → Relay nodes*; the relay shows *Reserved*. Open a contact: the path badge reads *relay*, later *direct* if hole punching worked. *Test connection* reports the path.
6. Create a group of three; messages reach everyone; remove a member and confirm they get nothing new.
7. Restart the app: history is intact and still unreadable without the password (inspect the `.db` file).
8. Both apps on different versions: the toast says "incompatible app version" rather than a generic network error.

## Adding a test

Put a unit test beside the code. For anything that crosses two accounts, add an `it_` test in
`src-tauri/src/chat/integration_tests.rs`, so the `integ` suite picks it up. Always check a new test can fail:
break the code it protects for a moment and confirm the test goes red.
