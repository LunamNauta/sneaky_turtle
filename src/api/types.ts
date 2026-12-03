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

export interface Contact {
  peerId: string;
  displayName: string;
  state: ContactState;
  online: boolean;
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
}

export interface NetworkStatus {
  peerId: string;
  listenAddrs: string[];
  externalAddrs: string[];
  advertisedAddrs: string[];
  connectedPeers: number;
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
}
