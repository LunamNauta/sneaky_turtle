/**
 * @file Shell.tsx
 * @brief Main layout.
 *
 *  Desktop : [ rail | list pane | chat pane ]
 *  Phone   : one pane at a time (list OR chat) with the rail turned into a bottom bar.
 *            `data-chat="open"` on the root tells the CSS which one to show.
 */
import { Icon, type IconName } from '../components/Icon';
import { Logo } from '../components/Logo';
import { useApp, type Tab } from '../store/useApp';
import { ChatView } from './ChatView';
import { ChatsList } from './ChatsList';
import { ContactsList } from './ContactsList';
import { GroupsList } from './GroupsList';
import { SettingsPanel } from './SettingsPanel';

const NAV: { tab: Tab; icon: IconName; label: string }[] = [
  { tab: 'chats', icon: 'chat', label: 'Chats' },
  { tab: 'contacts', icon: 'user', label: 'Contacts' },
  { tab: 'groups', icon: 'users', label: 'Groups' },
  { tab: 'settings', icon: 'settings', label: 'Settings' },
];

export function Shell() {
  const tab = useApp((s) => s.tab);
  const setTab = useApp((s) => s.setTab);
  const activeId = useApp((s) => s.activeId);
  const conversations = useApp((s) => s.conversations);
  const contacts = useApp((s) => s.contacts);

  const unread = conversations.reduce((sum, c) => sum + c.unread, 0);
  const requests = contacts.filter((c) => c.state === 'pending_in').length;
  const badge = (t: Tab): number => (t === 'chats' ? unread : t === 'contacts' ? requests : 0);

  return (
    <div className="app-shell" data-chat={activeId ? 'open' : 'closed'}>
      <nav className="rail">
        <div className="rail-logo">
          <Logo size={34} />
        </div>
        {NAV.map((item) => (
          <button
            key={item.tab}
            className={`rail-btn ${tab === item.tab ? 'active' : ''} ${item.tab === 'settings' ? 'push' : ''}`}
            onClick={() => setTab(item.tab)}
            aria-label={item.label}
          >
            <Icon name={item.icon} size={22} />
            <span>{item.label}</span>
            {badge(item.tab) > 0 && <i className="rail-badge">{badge(item.tab)}</i>}
          </button>
        ))}
      </nav>

      <section className="list-pane">
        {tab === 'chats' && <ChatsList />}
        {tab === 'contacts' && <ContactsList />}
        {tab === 'groups' && <GroupsList />}
        {tab === 'settings' && <SettingsPanel />}
      </section>

      <section className="main-pane">{activeId ? <ChatView /> : <Welcome />}</section>
    </div>
  );
}

/** Shown on desktop when no conversation is selected. */
function Welcome() {
  return (
    <div className="welcome">
      <Logo size={96} />
      <h2>SneakyTurtle</h2>
      <p>Pick a conversation, or add a contact by scanning their QR code.</p>
      <p className="hint">Messages go straight from device to device, end-to-end encrypted. Nothing is stored on a server.</p>
    </div>
  );
}
