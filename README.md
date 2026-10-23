# SneakyTurtle

A decentralized, end-to-end encrypted desktop messaging app. SneakyTurtle lets people chat one-to-one and in small groups without routing messages through a central server.

Built by Team SneakyTurtle for SWENG 411.

> **Status:** semester-project prototype. It demonstrates the core ideas of private peer-to-peer messaging and is not production software. See [Security and privacy](#security-and-privacy) before relying on it for anything sensitive.

## Why

Centralized messaging services concentrate user data, create single points of failure, and make it easier for an operator (or an authority with influence over it) to monitor or block communication. SneakyTurtle explores a different tradeoff:

- **No central message server.** Peers connect directly to each other.
- **End-to-end encryption.** Only the sender and the intended recipients can read message contents.
- **No accounts.** Your identity is a cryptographic key pair created on your device. No email address or phone number is needed.
- **Local data only.** Contacts, keys, and chat history are stored on your machine.

## Features

- Identity key pair generated on first launch, with a display name you choose
- Add contacts by exchanging a shareable contact code
- Direct peer-to-peer connections with online/offline status for each contact
- One-to-one text messaging (up to 4000 characters) with delivery status (sending, delivered, failed to send)
- Unread counts and desktop notifications
- Group chats of up to 10 members, with owner-managed membership and group name
- Local storage of conversations, contacts, and groups, with options to delete a message, a conversation, or all local data
- Clear error messages for failed connections (invalid contact code, unreachable contact, timeout, failed peer authentication)

## Getting started

### Prerequisites

SneakyTurtle is a [Tauri](https://tauri.app/) app, so you need:

- [Node.js](https://nodejs.org/) and npm
- [Rust](https://www.rust-lang.org/tools/install) (installed with `rustup`)
- The Tauri system prerequisites for your platform. See the [Tauri prerequisites guide](https://tauri.app/start/prerequisites/) for details.

### Install

```bash
git clone https://github.com/LunamNauta/sneaky_turtle.git
cd sneaky_turtle
npm install
```

### Run in development

```bash
npm run tauri dev
```

The first run compiles the Rust backend and can take several minutes. Later runs are much faster.

### Build a release

```bash
npm run tauri build
```

## Using the app

1. **First launch:** SneakyTurtle creates your identity key pair automatically. Set a display name when prompted.
2. **Add a contact:** copy your contact code and send it to the other person through any channel you trust. Paste their code to add them. The other person must accept the request.
3. **Chat:** open a contact and send a message. Both people need to be online for a message to be delivered.
4. **Groups:** create a group from your contacts (a group needs at least 2 other contacts, up to 10 members total). The group owner can add or remove members and rename the group. Any member can leave.
5. **Delete data:** you can delete single messages, whole conversations, or all local data from the app.

To try it out you need two running instances, for example on two computers on the same network.

## Architecture

SneakyTurtle is organized into decoupled layers so that the interface, cryptography, and networking can be maintained and tested independently:

| Package | Responsibility |
|---|---|
| GUI | Windows, contact list, conversation view, group view, settings, notifications, error banners |
| Controllers | Handle user actions and coordinate the layers below (identity, contacts, messaging, groups, settings) |
| Services | Core entities: identity, contacts, messaging, groups |
| Storage | Local, encrypted persistence for contacts, keys, messages, groups, and app data |
| Cryptography | Key generation, message encryption, storage encryption, integrity checking |
| Networking | Peer discovery and management, reconnection, message enveloping, group delivery |

Peer-to-peer networking is built on [libp2p](https://libp2p.io/). Each peer runs the same software. There is no server component.

The full design documents (requirements specification, package, component, and deployment diagrams) are in `docs/` *(update this path to match the repo)*.

## Security and privacy

SneakyTurtle aims to protect message contents, but it does not claim to make you anonymous.

- Message contents are end-to-end encrypted, and peers are authenticated by their public keys.
- Your private key is stored only on your device and is encrypted at rest. Message history and credentials are stored encrypted.
- You are warned if a contact's public key changes.
- Message contents are never written to logs.
- **Metadata may be visible.** Because peers connect directly, other parties can see network metadata such as IP addresses.
- **Anonymity is not guaranteed.** Decentralization does not prevent internet providers or governments from monitoring or blocking network traffic.
- Keys are your responsibility. There is no account recovery: if you lose your key, you lose your identity.

This is a student prototype and has not been independently audited.

## Limitations

- Messages can only be delivered while the recipient is online; otherwise the message is marked as failed to send
- Prototype scale: up to 10 members per group, and no support for very large groups or high message volumes
- No mobile support, advanced anonymity features, or production-grade reliability
- Peers behind restrictive firewalls or NAT may not be able to connect directly

## Team

- Evan Bartley
- Ayden Kranz
- Caleb Clark
- Morgan Koch

## License

N/A
