/**
 * @file commands.ts
 * @brief Typed wrappers around the Tauri commands (Rust: `src-tauri/src/commands/*`).
 *
 * This is the only file that calls `invoke`. Argument names are camelCase here and
 * snake_case in Rust; Tauri converts between them.
 */
import { invoke } from '@tauri-apps/api/core';
import type {
  AccountInfo, AccountStatus, AddContactResult, AppSettings, Contact, ContactCodeInfo,
  ConnectionTest, ContactPreview, Conversation, GroupDetail, Message, NetworkStatus,
} from './types';

/** @brief Turns whatever `invoke` rejected with into text for a toast. */
export function errorText(error: unknown): string {
  if (typeof error === 'string') return error;
  if (error instanceof Error) return error.message;
  return 'Something went wrong';
}

export const api = {
  // --- account
  accountStatus: () => invoke<AccountStatus>('account_status'),
  accountInfo: () => invoke<AccountInfo>('account_info'),
  createAccount: (username: string, password: string) =>
    invoke<AccountInfo>('create_account', { username, password }),
  login: (password: string) => invoke<AccountInfo>('login', { password }),
  logout: () => invoke<void>('logout'),
  changePassword: (oldPassword: string, newPassword: string) =>
    invoke<void>('change_password', { oldPassword, newPassword }),

  // --- contacts
  myContactCode: () => invoke<ContactCodeInfo>('get_my_contact_code'),
  previewContactCode: (code: string) => invoke<ContactPreview>('preview_contact_code', { code }),
  addContact: (code: string) => invoke<AddContactResult>('add_contact', { code }),
  acceptContact: (peerId: string) => invoke<void>('accept_contact', { peerId }),
  removeContact: (peerId: string) => invoke<void>('remove_contact', { peerId }),
  listContacts: () => invoke<Contact[]>('list_contacts'),

  // --- messages
  listConversations: () => invoke<Conversation[]>('list_conversations'),
  getMessages: (conversation: string, limit?: number, before?: number) =>
    invoke<Message[]>('get_messages', { conversation, limit, before }),
  sendMessage: (conversation: string, body: string) =>
    invoke<Message>('send_message', { conversation, body }),
  resendMessage: (messageId: string) => invoke<void>('resend_message', { messageId }),
  markRead: (conversation: string) => invoke<void>('mark_read', { conversation }),

  // --- groups
  createGroup: (name: string, members: string[]) => invoke<GroupDetail>('create_group', { name, members }),
  getGroup: (groupId: string) => invoke<GroupDetail>('get_group', { groupId }),
  renameGroup: (groupId: string, name: string) => invoke<void>('rename_group', { groupId, name }),
  addGroupMembers: (groupId: string, members: string[]) =>
    invoke<void>('add_group_members', { groupId, members }),
  removeGroupMember: (groupId: string, peerId: string) =>
    invoke<void>('remove_group_member', { groupId, peerId }),
  setGroupAdmin: (groupId: string, peerId: string, isAdmin: boolean) =>
    invoke<void>('set_group_admin', { groupId, peerId, isAdmin }),
  leaveGroup: (groupId: string) => invoke<void>('leave_group', { groupId }),
  deleteGroup: (groupId: string) => invoke<void>('delete_group', { groupId }),

  // --- settings & network
  getSettings: () => invoke<AppSettings>('get_settings'),
  updateSettings: (settings: AppSettings) => invoke<AppSettings>('update_settings', { settings }),
  networkStatus: () => invoke<NetworkStatus>('network_status'),
  /** Adds a relay from an invite (`STR1:...`) or a plain address; no restart needed. */
  addRelay: (invite: string) => invoke<AppSettings>('add_relay', { invite }),
  removeRelay: (peerId: string) => invoke<AppSettings>('remove_relay', { peerId }),
  /** Connects to a contact once and explains how, or why not. */
  testConnection: (peerId: string) => invoke<ConnectionTest>('test_connection', { peerId }),
};
