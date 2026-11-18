/**
 * @file events.ts
 * @brief Subscriptions to backend events (Rust: `src-tauri/src/events.rs`).
 */
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type { Message, PresenceEvent, StatusEvent } from './types';

/** Event names; must match the constants in events.rs. */
export const EVENTS = {
  messageNew: 'message:new',
  messageStatus: 'message:status',
  presence: 'presence',
  contactsChanged: 'contacts:changed',
  groupsChanged: 'groups:changed',
} as const;

export interface EventHandlers {
  onMessage: (message: Message) => void;
  onStatus: (event: StatusEvent) => void;
  onPresence: (event: PresenceEvent) => void;
  onContactsChanged: () => void;
  onGroupsChanged: () => void;
}

/** @brief Registers all handlers. @return a function that removes every listener. */
export async function subscribe(handlers: EventHandlers): Promise<() => void> {
  const offs: UnlistenFn[] = await Promise.all([
    listen<Message>(EVENTS.messageNew, (e) => handlers.onMessage(e.payload)),
    listen<StatusEvent>(EVENTS.messageStatus, (e) => handlers.onStatus(e.payload)),
    listen<PresenceEvent>(EVENTS.presence, (e) => handlers.onPresence(e.payload)),
    listen(EVENTS.contactsChanged, () => handlers.onContactsChanged()),
    listen(EVENTS.groupsChanged, () => handlers.onGroupsChanged()),
  ]);
  return () => offs.forEach((off) => off());
}
