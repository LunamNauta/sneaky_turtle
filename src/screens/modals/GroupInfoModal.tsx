/**
 * @file GroupInfoModal.tsx
 * @brief Members and management (admins only): rename, add/remove members, promote/demote,
 *        plus leaving or deleting the group. Reloads whenever the backend reports a group change.
 */
import { useCallback, useEffect, useState } from 'react';

import { api, errorText } from '../../api/commands';
import type { GroupDetail } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { Modal } from '../../components/Modal';
import { useApp } from '../../store/useApp';

export function GroupInfoModal({ groupId }: { groupId: string }) {
  const closeModal = useApp((s) => s.closeModal);
  const contacts = useApp((s) => s.contacts);
  const refresh = useApp((s) => s.refresh);
  const openConversation = useApp((s) => s.openConversation);
  const groupsVersion = useApp((s) => s.groupsVersion);
  const toast = useApp((s) => s.toast);

  const [group, setGroup] = useState<GroupDetail | null>(null);
  const [name, setName] = useState('');
  const [toAdd, setToAdd] = useState<Set<string>>(new Set());

  const load = useCallback(async () => {
    try {
      const g = await api.getGroup(groupId);
      setGroup(g);
      setName(g.name);
    } catch (error) {
      toast(errorText(error), 'error');
      closeModal();
    }
  }, [groupId, toast, closeModal]);

  useEffect(() => {
    void load();
  }, [load, groupsVersion]);

  /** Runs a command, then reloads the group and the lists. */
  const act = async (action: () => Promise<unknown>, success?: string) => {
    try {
      await action();
      if (success) toast(success, 'success');
      await Promise.all([load(), refresh()]);
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  if (!group) {
    return (
      <Modal title="Group" onClose={closeModal}>
        <p className="muted">Loading…</p>
      </Modal>
    );
  }

  const memberIds = new Set(group.members.map((m) => m.peerId));
  const addable = contacts.filter((c) => c.state === 'accepted' && !memberIds.has(c.peerId));
  const canManage = group.iAmAdmin && group.active;

  const leave = async () => {
    await act(() => api.leaveGroup(group.id), 'You left the group');
  };
  const remove = async () => {
    try {
      await api.deleteGroup(group.id);
      await openConversation(null);
      await refresh();
      closeModal();
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  return (
    <Modal title={group.name} onClose={closeModal}>
      {canManage && (
        <div className="inline-form">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
          <button
            className="btn btn-primary"
            disabled={!name.trim() || name.trim() === group.name}
            onClick={() => act(() => api.renameGroup(group.id, name), 'Group renamed')}
          >
            Rename
          </button>
        </div>
      )}

      <h3 className="section-title flush">{group.members.length} members</h3>
      <div className="member-list">
        {group.members.map((m) => (
          <div key={m.peerId} className="member">
            <Avatar name={m.displayName} size={38} online={m.isMe ? undefined : m.online} />
            <span className="member-name">
              {m.displayName}
              {m.isMe && <em> (you)</em>}
              {!m.isContact && !m.isMe && <small> · not in your contacts</small>}
            </span>
            {m.isAdmin && <span className="chip">Admin</span>}
            {canManage && !m.isMe && (
              <span className="row-actions">
                <button
                  className="btn btn-ghost btn-sm"
                  onClick={() => act(() => api.setGroupAdmin(group.id, m.peerId, !m.isAdmin))}
                >
                  {m.isAdmin ? 'Remove admin' : 'Make admin'}
                </button>
                <button
                  className="btn btn-ghost btn-sm danger"
                  onClick={() => act(() => api.removeGroupMember(group.id, m.peerId), `${m.displayName} removed`)}
                >
                  Remove
                </button>
              </span>
            )}
          </div>
        ))}
      </div>

      {canManage && addable.length > 0 && (
        <>
          <h3 className="section-title flush">Add people</h3>
          <div className="pick-list">
            {addable.map((c) => (
              <label key={c.peerId} className={`pick ${toAdd.has(c.peerId) ? 'on' : ''}`}>
                <input
                  type="checkbox"
                  checked={toAdd.has(c.peerId)}
                  onChange={() =>
                    setToAdd((prev) => {
                      const next = new Set(prev);
                      if (next.has(c.peerId)) next.delete(c.peerId);
                      else next.add(c.peerId);
                      return next;
                    })
                  }
                />
                <Avatar name={c.displayName} size={32} />
                <span>{c.displayName}</span>
              </label>
            ))}
          </div>
          <button
            className="btn btn-primary btn-block"
            disabled={toAdd.size === 0}
            onClick={async () => {
              await act(() => api.addGroupMembers(group.id, Array.from(toAdd)), 'Members added');
              setToAdd(new Set());
            }}
          >
            Add {toAdd.size || ''} selected
          </button>
        </>
      )}

      {group.active ? (
        <button className="btn btn-danger btn-block" onClick={leave}>Leave group</button>
      ) : (
        <button className="btn btn-danger btn-block" onClick={remove}>Delete group from this device</button>
      )}
    </Modal>
  );
}
