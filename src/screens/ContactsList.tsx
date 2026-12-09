/**
 * @file ContactsList.tsx
 * @brief Contacts, incoming requests and requests we are still waiting on.
 */
import { api, errorText } from '../api/commands';
import { Avatar } from '../components/Avatar';
import { Icon } from '../components/Icon';
import { describePresence } from '../lib/format';
import { useApp } from '../store/useApp';

export function ContactsList() {
  const contacts = useApp((s) => s.contacts);
  const openModal = useApp((s) => s.openModal);
  const openConversation = useApp((s) => s.openConversation);
  const refresh = useApp((s) => s.refresh);
  const toast = useApp((s) => s.toast);

  const incoming = contacts.filter((c) => c.state === 'pending_in');
  const outgoing = contacts.filter((c) => c.state === 'pending_out');
  const accepted = contacts.filter((c) => c.state === 'accepted');

  const run = async (action: () => Promise<unknown>, success?: string) => {
    try {
      await action();
      if (success) toast(success, 'success');
      await refresh();
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  return (
    <>
      <header className="pane-head">
        <h1>Contacts</h1>
        <button className="icon-btn" onClick={() => openModal({ kind: 'add-contact', tab: 'scan' })} aria-label="Add contact">
          <Icon name="plus" />
        </button>
      </header>

      <div className="pane-scroll">
        {contacts.length === 0 && (
          <div className="empty">
            <Icon name="user" size={36} />
            <p>Add someone by scanning their QR code or pasting their contact code.</p>
            <button className="btn btn-primary" onClick={() => openModal({ kind: 'add-contact', tab: 'scan' })}>
              <Icon name="qr" size={18} /> Add a contact
            </button>
          </div>
        )}

        {incoming.length > 0 && <h3 className="section-title">Requests</h3>}
        {incoming.map((c) => (
          <div key={c.peerId} className="row static">
            <Avatar name={c.displayName} />
            <span className="row-main">
              <strong>{c.displayName}</strong>
              <span className="preview">wants to connect · {c.fingerprint}</span>
            </span>
            <span className="row-actions">
              <button className="btn btn-primary btn-sm" onClick={() => run(() => api.acceptContact(c.peerId), `${c.displayName} added`)}>
                Accept
              </button>
              <button className="btn btn-ghost btn-sm" onClick={() => run(() => api.removeContact(c.peerId))}>
                Decline
              </button>
            </span>
          </div>
        ))}

        {outgoing.length > 0 && <h3 className="section-title">Waiting for approval</h3>}
        {outgoing.map((c) => (
          <div key={c.peerId} className="row static">
            <Avatar name={c.displayName} online={c.online} />
            <span className="row-main">
              <strong>{c.displayName}</strong>
              <span className="preview">{c.online ? 'Request delivered' : 'Will be sent when they are online'}</span>
            </span>
            <button className="btn btn-ghost btn-sm" onClick={() => run(() => api.removeContact(c.peerId))}>
              Cancel
            </button>
          </div>
        ))}

        {accepted.length > 0 && <h3 className="section-title">All contacts</h3>}
        {accepted.map((c) => (
          <div key={c.peerId} className="row">
            <button className="row-hit" onClick={() => openConversation(`dm:${c.peerId}`)}>
              <Avatar name={c.displayName} online={c.online} />
              <span className="row-main">
                <strong>{c.displayName}</strong>
                <span className="preview">{describePresence(c.online, c.path)}</span>
              </span>
            </button>
            <button
              className="icon-btn"
              onClick={() => openModal({ kind: 'contact-info', peerId: c.peerId })}
              aria-label={`Details of ${c.displayName}`}
            >
              <Icon name="info" size={18} />
            </button>
          </div>
        ))}
      </div>
    </>
  );
}
