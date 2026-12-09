/**
 * @file types.ts
 * @brief TypeScript mirrors of the Rust DTOs in `src-tauri/src/dto.rs`.
 *        Field names are camelCase because the backend serializes with serde `rename_all`.
 */

export type MessageStatus = 'sending' | 'sent' | 'delivered' | 'read' | 'failed' | 'received';
export type ContactState = 'pending_out' | 'pending_in' | 'accepted';

export interface AccountStatus {
  exists: boolean;
  unlocked: boolean;
  username: string | null;
}

export interface AccountInfo {
  username: string;
  peerId: string;
  publicKey: string;
  encPublicKey: string;
  fingerprint: string;
  /** Set when login worked but the network could not start. */
  networkError?: string | null;
}

/** How we reach an online contact: same network, directly over the internet, or via a relay. */
export type ConnectionPath = 'lan' | 'direct' | 'relay';

export interface Contact {
  peerId: string;
  displayName: string;
  state: ContactState;
  online: boolean;
  path?: ConnectionPath | null;
  addrs: string[];
  fingerprint: string;
}

export interface ContactCodeInfo {
  code: string;
  addrs: string[];
}

export interface ContactPreview {
  displayName: string;
  peerId: string;
  fingerprint: string;
  isSelf: boolean;
  alreadyContact: boolean;
}

export interface AddContactResult {
  contact: Contact;
  /** false = saved, but the request could not be delivered right now. */
  reachable: boolean;
  message: string | null;
}

/** How far a group message got, over the members who are in the group right now. */
export interface DeliveryInfo {
  total: number;
  /** Includes the members who also read it. */
  delivered: number;
  read: number;
}

export interface Message {
  id: string;
  /** `dm:<peerId>` or `grp:<groupId>` */
  conversation: string;
  sender: string;
  senderName: string;
  body: string;
  /** Milliseconds since epoch (local clock). */
  ts: number;
  outgoing: boolean;
  status: MessageStatus;
  /** Own group messages only. */
  delivery?: DeliveryInfo | null;
}

export interface Conversation {
  id: string;
  kind: 'dm' | 'group';
  title: string;
  peerId: string | null;
  groupId: string | null;
  lastMessage: Message | null;
  unread: number;
  online: boolean;
  path?: ConnectionPath | null;
  memberCount: number;
  /** false for groups we left or were removed from. */
  active: boolean;
}

export interface GroupMember {
  peerId: string;
  displayName: string;
  isAdmin: boolean;
  isMe: boolean;
  isContact: boolean;
  online: boolean;
}

export interface GroupDetail {
  id: string;
  name: string;
  createdBy: string;
  epoch: number;
  active: boolean;
  iAmAdmin: boolean;
  members: GroupMember[];
}

export interface AppSettings {
  listenPort: number;
  externalAddrs: string[];
  relayNodes: string[];
  actAsRelay: boolean;
  /** Announce ourselves on the local network so contacts on the same Wi-Fi are found. */
  lanDiscovery: boolean;
  /** Leave messages for offline contacts at a relay (end-to-end encrypted) and collect ours. */
  useMailbox: boolean;
}

export type RelayState = 'reserved' | 'connecting' | 'waiting' | 'standby';

export interface RelayInfo {
  peerId: string;
  addr: string;
  state: RelayState;
  /** Last error while waiting, or why the relay is on standby. */
  detail: string;
}

/** A relay a contact uses that we do not: `invite` goes straight to `addRelay`. */
export interface SuggestedRelay {
  from: string;
  invite: string;
}

export interface NetworkStatus {
  peerId: string;
  listenAddrs: string[];
  externalAddrs: string[];
  advertisedAddrs: string[];
  connectedPeers: number;
  reachability: 'public' | 'private' | 'unknown';
  relays: RelayInfo[];
  suggestedRelays: SuggestedRelay[];
}

/** Result of the "Test connection" button. */
export interface ConnectionTest {
  ok: boolean;
  path: ConnectionPath | null;
  rttMs: number | null;
  /** One sentence: why it failed, or how it is connected. */
  message: string;
}

/** Payload of the `message:status` event. */
export interface StatusEvent {
  id: string;
  conversation: string;
  status: MessageStatus;
  error: string | null;
  delivery?: DeliveryInfo | null;
}

/** Payload of the `presence` event. */
export interface PresenceEvent {
  peerId: string;
  online: boolean;
  path?: ConnectionPath | null;
}
