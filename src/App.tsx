/**
 * @file App.tsx
 * @brief Root component: picks the screen from the boot state and wires backend events.
 */
import { useEffect } from 'react';

import { subscribe } from './api/events';
import { Logo } from './components/Logo';
import { Toasts } from './components/Toasts';
import { AuthScreen } from './screens/AuthScreen';
import { Shell } from './screens/Shell';
import { AddContactModal } from './screens/modals/AddContactModal';
import { ContactInfoModal } from './screens/modals/ContactInfoModal';
import { CreateGroupModal } from './screens/modals/CreateGroupModal';
import { GroupInfoModal } from './screens/modals/GroupInfoModal';
import { useApp } from './store/useApp';

/** Renders whichever modal the store asks for. */
function Modals() {
  const modal = useApp((s) => s.modal);
  if (!modal) return null;
  switch (modal.kind) {
    case 'add-contact':
      return <AddContactModal initialTab={modal.tab} />;
    case 'create-group':
      return <CreateGroupModal />;
    case 'group-info':
      return <GroupInfoModal groupId={modal.groupId} />;
    case 'contact-info':
      return <ContactInfoModal peerId={modal.peerId} />;
  }
}

export default function App() {
  const boot = useApp((s) => s.boot);

  // First launch / reload: find out which screen to show.
  useEffect(() => {
    void useApp.getState().init();
  }, []);

  // Backend events only matter once we are logged in.
  useEffect(() => {
    if (boot !== 'ready') return;
    const { onMessage, onStatus, onPresence, onGroupsChanged, refresh } = useApp.getState();
    const unsubscribe = subscribe({
      onMessage,
      onStatus,
      onPresence,
      onContactsChanged: () => void refresh(),
      onGroupsChanged,
    });
    return () => {
      void unsubscribe.then((off) => off());
    };
  }, [boot]);

  return (
    <>
      {boot === 'loading' && (
        <div className="splash">
          <Logo size={72} />
        </div>
      )}
      {(boot === 'needs-account' || boot === 'locked') && <AuthScreen />}
      {boot === 'ready' && (
        <>
          <Shell />
          <Modals />
        </>
      )}
      <Toasts />
    </>
  );
}
