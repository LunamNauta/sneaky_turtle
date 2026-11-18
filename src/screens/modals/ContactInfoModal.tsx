/**
 * @file ContactInfoModal.tsx
 * @brief Details of one contact: verify the fingerprint, message or remove them.
 */
import { api, errorText } from '../../api/commands';
import { Avatar } from '../../components/Avatar';
import { CopyField } from '../../components/CopyField';
import { Modal } from '../../components/Modal';
import { useApp } from '../../store/useApp';

export function ContactInfoModal({ peerId }: { peerId: string }) {
  const closeModal = useApp((s) => s.closeModal);
  const contact = useApp((s) => s.contacts.find((c) => c.peerId === peerId));
  const refresh = useApp((s) => s.refresh);
  const openConversation = useApp((s) => s.openConversation);
  const setTab = useApp((s) => s.setTab);
  const toast = useApp((s) => s.toast);

  if (!contact) {
    return (
      <Modal title="Contact" onClose={closeModal}>
        <p className="muted">This contact no longer exists.</p>
      </Modal>
    );
  }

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
        <p className="muted">{contact.online ? 'Online' : 'Offline'}</p>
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
        <button className="btn btn-danger btn-block" onClick={remove}>Remove contact</button>
      </div>
    </Modal>
  );
}
