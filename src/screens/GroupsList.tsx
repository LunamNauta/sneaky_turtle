/**
 * @file GroupsList.tsx
 * @brief All groups, with a button to create a new one.
 */
import { Avatar } from '../components/Avatar';
import { Icon } from '../components/Icon';
import { useApp } from '../store/useApp';

export function GroupsList() {
  const conversations = useApp((s) => s.conversations);
  const activeId = useApp((s) => s.activeId);
  const openConversation = useApp((s) => s.openConversation);
  const openModal = useApp((s) => s.openModal);

  const groups = conversations.filter((c) => c.kind === 'group');

  return (
    <>
      <header className="pane-head">
        <h1>Groups</h1>
        <button className="icon-btn" onClick={() => openModal({ kind: 'create-group' })} aria-label="New group">
          <Icon name="plus" />
        </button>
      </header>

      <div className="pane-scroll">
        {groups.length === 0 && (
          <div className="empty">
            <Icon name="users" size={36} />
            <p>Groups let you message several contacts at once.</p>
            <button className="btn btn-primary" onClick={() => openModal({ kind: 'create-group' })}>
              <Icon name="plus" size={18} /> New group
            </button>
          </div>
        )}

        {groups.map((g) => (
          <button
            key={g.id}
            className={`row ${activeId === g.id ? 'selected' : ''}`}
            onClick={() => openConversation(g.id)}
          >
            <Avatar name={g.title} group />
            <span className="row-main">
              <span className="row-top">
                <strong>{g.title}</strong>
              </span>
              <span className="row-bottom">
                <span className="preview">{g.active ? `${g.memberCount} members` : 'You left this group'}</span>
                {g.unread > 0 && <i className="badge">{g.unread}</i>}
              </span>
            </span>
          </button>
        ))}
      </div>
    </>
  );
}
