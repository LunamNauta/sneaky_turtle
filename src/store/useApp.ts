/**
 * @file useApp.ts
 * @brief Global UI state (zustand). The backend is the source of truth; this store
 *        caches what the screens need and applies the events the backend pushes.
 */
import { create } from 'zustand';

import { api, errorText } from '../api/commands';
import type {
  AccountInfo, Contact, Conversation, Message, MessageStatus, PresenceEvent, StatusEvent,
} from '../api/types';
import { notify } from '../lib/notify';

export type Boot = 'loading' | 'needs-account' | 'locked' | 'ready';
export type Tab = 'chats' | 'contacts' | 'groups' | 'settings';
export type ScanTab = 'scan' | 'paste' | 'mine';

/** Which modal is open (only one at a time). */
export type ModalState =
  | null
  | { kind: 'add-contact'; tab: ScanTab }
  | { kind: 'create-group' }
  | { kind: 'group-info'; groupId: string }
  | { kind: 'contact-info'; peerId: string };

export interface Toast {
  id: number;
  text: string;
  tone: 'info' | 'error' | 'success';
}

/**
 * A delivery status can arrive (event) before `sendMessage` has returned and the
 * message is in the list. Remember it so we can apply it right after.
 */
const earlyStatus = new Map<string, MessageStatus>();
const STATUS_RANK: Record<MessageStatus, number> = {
  sending: 0, failed: 0, received: 0, sent: 1, delivered: 2, read: 3,
};

let toastSeq = 0;

interface AppStore {
  boot: Boot;
  username: string | null;
  me: AccountInfo | null;
  contacts: Contact[];
  conversations: Conversation[];
  /** Loaded message history per conversation id. */
  messages: Record<string, Message[]>;
  activeId: string | null;
  tab: Tab;
  modal: ModalState;
  toasts: Toast[];
  /** Incremented when group data changed on the backend; modals reload on it. */
  groupsVersion: number;

  init: () => Promise<void>;
  authenticated: (me: AccountInfo) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  refreshConversations: () => Promise<void>;
  openConversation: (id: string | null) => Promise<void>;
  sendMessage: (body: string) => Promise<boolean>;
  resend: (id: string) => Promise<void>;

  onMessage: (message: Message) => void;
  onStatus: (event: StatusEvent) => void;
  onPresence: (event: PresenceEvent) => void;
  onGroupsChanged: () => void;

  setTab: (tab: Tab) => void;
  openModal: (modal: ModalState) => void;
  closeModal: () => void;
  toast: (text: string, tone?: Toast['tone']) => void;
}

export const useApp = create<AppStore>()((set, get) => ({
  boot: 'loading',
  username: null,
  me: null,
  contacts: [],
  conversations: [],
  messages: {},
  activeId: null,
  tab: 'chats',
  modal: null,
  toasts: [],
  groupsVersion: 0,

  /** First thing the app does: decide between create-account, login and the main screen. */
  async init() {
    try {
      const status = await api.accountStatus();
      if (status.unlocked) {
        // Happens when only the webview reloaded (dev hot reload): the backend is still logged in.
        await get().authenticated(await api.accountInfo());
      } else {
        set({ boot: status.exists ? 'locked' : 'needs-account', username: status.username });
      }
    } catch (error) {
      get().toast(errorText(error), 'error');
      set({ boot: 'needs-account' });
    }
  },

  async authenticated(me) {
    set({ me, username: me.username, boot: 'ready', tab: 'chats', activeId: null });
    if (me.networkError) {
      get().toast(
        `The network could not start (${me.networkError}). You can read your chats, but nothing can be sent until it works - try Settings → Network → Save and restart.`,
        'error',
      );
    }
    await get().refresh();
  },

  async logout() {
    try {
      await api.logout();
    } finally {
      set({
        boot: 'locked', me: null, contacts: [], conversations: [], messages: {},
        activeId: null, modal: null, tab: 'chats',
      });
    }
  },

  async refresh() {
    try {
      const [contacts, conversations] = await Promise.all([api.listContacts(), api.listConversations()]);
      set({ contacts, conversations });
    } catch (error) {
      get().toast(errorText(error), 'error');
    }
  },

  async refreshConversations() {
    try {
      set({ conversations: await api.listConversations() });
    } catch {
      /* the next event or refresh will fix it */
    }
  },

  /** Opens a conversation (or closes the chat pane with `null`), loads history, marks it read. */
  async openConversation(id) {
    set({ activeId: id });
    if (!id) return;
    try {
      const history = await api.getMessages(id, 300);
      set((s) => ({ messages: { ...s.messages, [id]: history } }));
      await api.markRead(id);
      set((s) => ({
        conversations: s.conversations.map((c) => (c.id === id ? { ...c, unread: 0 } : c)),
      }));
    } catch (error) {
      get().toast(errorText(error), 'error');
    }
  },

  /** @return true if the message was accepted by the backend (delivery continues asynchronously). */
  async sendMessage(body) {
    const id = get().activeId;
    if (!id) return false;
    try {
      const sent = await api.sendMessage(id, body);
      const early = earlyStatus.get(sent.id);
      earlyStatus.delete(sent.id);
      const message = early ? { ...sent, status: early } : sent;
      set((s) => ({ messages: { ...s.messages, [id]: [...(s.messages[id] ?? []), message] } }));
      void get().refreshConversations();
      return true;
    } catch (error) {
      get().toast(errorText(error), 'error');
      return false;
    }
  },

  async resend(id) {
    try {
      await api.resendMessage(id);
    } catch (error) {
      get().toast(errorText(error), 'error');
    }
  },

  /** Event: a message arrived (Usecase-001 step 7). */
  onMessage(message) {
    set((s) => {
      const list = s.messages[message.conversation];
      if (!list || list.some((m) => m.id === message.id)) return {};
      return { messages: { ...s.messages, [message.conversation]: [...list, message] } };
    });

    const viewing =
      get().activeId === message.conversation && document.hasFocus() && document.visibilityState === 'visible';
    if (viewing) {
      api.markRead(message.conversation).catch(() => {}).finally(() => void get().refreshConversations());
    } else {
      void notify(message.senderName, message.body);
      void get().refreshConversations();
    }
  },

  /** Event: delivery status changed (sending -> delivered -> read, or failed). */
  onStatus(event) {
    if (event.status === 'failed' && event.error) {
      get().toast(`Message not sent: ${event.error}`, 'error');
    }
    let found = false;
    set((s) => {
      const list = s.messages[event.conversation];
      if (!list) return {};
      const next = list.map((m) => {
        if (m.id !== event.id) return m;
        found = true;
        // Never move backwards (e.g. read -> delivered) unless it is a retry (-> sending).
        const forward = STATUS_RANK[event.status] > STATUS_RANK[m.status] || event.status === 'sending';
        // The member counts can change while the overall status stays the same.
        const delivery = event.delivery ?? m.delivery;
        return forward || event.status === 'failed' ? { ...m, status: event.status, delivery } : { ...m, delivery };
      });
      return { messages: { ...s.messages, [event.conversation]: next } };
    });
    if (!found) earlyStatus.set(event.id, event.status);
    void get().refreshConversations();
  },

  onPresence(event) {
    set((s) => ({
      contacts: s.contacts.map((c) => (c.peerId === event.peerId ? { ...c, online: event.online, path: event.path ?? null } : c)),
      conversations: s.conversations.map((c) => (c.peerId === event.peerId ? { ...c, online: event.online, path: event.path ?? null } : c)),
    }));
  },

  onGroupsChanged() {
    set((s) => ({ groupsVersion: s.groupsVersion + 1 }));
    void get().refresh();
  },

  setTab: (tab) => set({ tab }),
  openModal: (modal) => set({ modal }),
  closeModal: () => set({ modal: null }),

  toast(text, tone = 'info') {
    const id = ++toastSeq;
    set((s) => ({ toasts: [...s.toasts, { id, text, tone }] }));
    setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), 5000);
  },
}));
