/**
 * @file ChatsList.tsx
 * @brief Conversation list (1-1 chats with history and all groups), newest first.
 */
import { Avatar } from '../components/Avatar';
import { Icon } from '../components/Icon';
import { formatListTime } from '../lib/format';
import { useApp } from '../store/useApp';

export function ChatsList() {
  const conversations = useApp((s) => s.conversations);
  const activeId = useApp((s) => s.activeId);
  const openConversation = useApp((s) => s.openConversation);
  const openModal = useApp((s) => s.openModal);

  return (
    <>
      <header className="pane-head">
        <h1>Chats</h1>
        <button className="icon-btn" onClick={() => openModal({ kind: 'add-contact', tab: 'scan' })} aria-label="Add contact">
          <Icon name="plus" />
        </button>
      </header>

      <div className="pane-scroll">
        {conversations.length === 0 && (
          <div className="empty">
            <Icon name="chat" size={36} />
            <p>No conversations yet</p>
            <button className="btn btn-primary" onClick={() => openModal({ kind: 'add-contact', tab: 'scan' })}>
              <Icon name="qr" size={18} /> Add a contact
            </button>
          </div>
        )}

        {conversations.map((c) => {
          const last = c.lastMessage;
          const preview = last
            ? `${last.outgoing ? 'You: ' : c.kind === 'group' ? last.senderName + ': ' : ''}${last.body}`
            : c.kind === 'group' ? `${c.memberCount} members` : '';
          return (
            <button
              key={c.id}
              className={`row ${activeId === c.id ? 'selected' : ''}`}
              onClick={() => openConversation(c.id)}
            >
              <Avatar name={c.title} group={c.kind === 'group'} online={c.kind === 'dm' ? c.online : undefined} />
              <span className="row-main">
                <span className="row-top">
                  <strong>{c.title}</strong>
                  {last && <time>{formatListTime(last.ts)}</time>}
                </span>
                <span className="row-bottom">
                  <span className={`preview ${c.unread > 0 ? 'strong' : ''}`}>
                    {!c.active ? 'You left this group' : preview}
                  </span>
                  {c.unread > 0 && <i className="badge">{c.unread}</i>}
                </span>
              </span>
            </button>
          );
        })}
      </div>
    </>
  );
}
