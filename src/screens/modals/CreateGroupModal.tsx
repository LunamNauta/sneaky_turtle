/**
 * @file CreateGroupModal.tsx
 * @brief Name a group and pick members from accepted contacts.
 */
import { useState } from 'react';

import { api, errorText } from '../../api/commands';
import { Avatar } from '../../components/Avatar';
import { Modal } from '../../components/Modal';
import { useApp } from '../../store/useApp';

export function CreateGroupModal() {
  const closeModal = useApp((s) => s.closeModal);
  const contacts = useApp((s) => s.contacts);
  const refresh = useApp((s) => s.refresh);
  const setTab = useApp((s) => s.setTab);
  const openConversation = useApp((s) => s.openConversation);
  const toast = useApp((s) => s.toast);

  const [name, setName] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);

  const candidates = contacts.filter((c) => c.state === 'accepted');

  const toggle = (peerId: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(peerId)) next.delete(peerId);
      else next.add(peerId);
      return next;
    });

  const create = async () => {
    setBusy(true);
    try {
      const group = await api.createGroup(name, Array.from(selected));
      await refresh();
      closeModal();
      setTab('groups');
      await openConversation(`grp:${group.id}`);
    } catch (error) {
      toast(errorText(error), 'error');
      setBusy(false);
    }
  };

  return (
    <Modal title="New group" onClose={closeModal}>
      <label className="field">
        <span className="label">Group name</span>
        <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoFocus />
      </label>

      <span className="label">Members ({selected.size} selected)</span>
      {candidates.length === 0 ? (
        <p className="muted">You need at least one accepted contact first.</p>
      ) : (
        <div className="pick-list">
          {candidates.map((c) => (
            <label key={c.peerId} className={`pick ${selected.has(c.peerId) ? 'on' : ''}`}>
              <input type="checkbox" checked={selected.has(c.peerId)} onChange={() => toggle(c.peerId)} />
              <Avatar name={c.displayName} size={36} />
              <span>{c.displayName}</span>
            </label>
          ))}
        </div>
      )}

      <button className="btn btn-primary btn-block" onClick={create} disabled={busy || !name.trim() || selected.size === 0}>
        {busy ? 'Creating…' : 'Create group'}
      </button>
    </Modal>
  );
}
