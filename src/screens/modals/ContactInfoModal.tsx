/**
 * @file ContactInfoModal.tsx
 * @brief Details of one contact: verify the fingerprint, message or remove them.
 */
import { useState } from 'react';

import { api, errorText } from '../../api/commands';
import type { ConnectionTest } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { CopyField } from '../../components/CopyField';
import { Modal } from '../../components/Modal';
import { describePresence } from '../../lib/format';
import { useApp } from '../../store/useApp';

export function ContactInfoModal({ peerId }: { peerId: string }) {
  const closeModal = useApp((s) => s.closeModal);
  const contact = useApp((s) => s.contacts.find((c) => c.peerId === peerId));
  const refresh = useApp((s) => s.refresh);
  const openConversation = useApp((s) => s.openConversation);
  const setTab = useApp((s) => s.setTab);
  const toast = useApp((s) => s.toast);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<ConnectionTest | null>(null);

  if (!contact) {
    return (
      <Modal title="Contact" onClose={closeModal}>
        <p className="muted">This contact no longer exists.</p>
      </Modal>
    );
  }

  const testConnection = async () => {
    setTesting(true);
    setResult(null);
    try {
      setResult(await api.testConnection(peerId));
    } catch (error) {
      setResult({ ok: false, path: null, rttMs: null, message: errorText(error) });
    } finally {
      setTesting(false);
    }
  };

  const remove = async () => {
    try {
      await api.removeContact(peerId);
      await openConversation(null);
      await refresh();
      toast(`${contact.displayName} removed`, 'success');
      closeModal();
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  return (
    <Modal title="Contact" onClose={closeModal}>
      <div className="preview-card">
        <Avatar name={contact.displayName} size={72} online={contact.online} />
        <h3>{contact.displayName}</h3>
        <p className="muted">{describePresence(contact.online, contact.path)}</p>
        <CopyField label="Key fingerprint" value={contact.fingerprint} />
        <CopyField label="Peer ID" value={contact.peerId} />
        {contact.state === 'accepted' && (
          <button
            className="btn btn-primary btn-block"
            onClick={async () => {
              closeModal();
              setTab('chats');
              await openConversation(`dm:${contact.peerId}`);
            }}
          >
            Message
          </button>
        )}
        <button className="btn btn-block" onClick={testConnection} disabled={testing}>
          {testing ? 'Testing…' : 'Test connection'}
        </button>
        {result && (
          <p className={result.ok ? 'hint' : 'form-error'} role="status">
            {result.message}
            {result.ok && result.rttMs !== null ? ` (${result.rttMs} ms)` : ''}
          </p>
        )}
        <button className="btn btn-danger btn-block" onClick={remove}>Remove contact</button>
      </div>
    </Modal>
  );
}
