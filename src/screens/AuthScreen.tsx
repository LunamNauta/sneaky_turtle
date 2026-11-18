/**
 * @file AuthScreen.tsx
 * @brief Account creation (Usecase-002) and login (Usecase-001, extension 1A).
 *
 * After creating an account the screen shows the new peer id and public key
 * (Usecase-002 step 7) before entering the app.
 */
import { useState, type FormEvent } from 'react';

import { api, errorText } from '../api/commands';
import type { AccountInfo } from '../api/types';
import { CopyField } from '../components/CopyField';
import { Logo } from '../components/Logo';
import { useApp } from '../store/useApp';

export function AuthScreen() {
  const boot = useApp((s) => s.boot);
  const username = useApp((s) => s.username);
  const authenticated = useApp((s) => s.authenticated);

  const creating = boot === 'needs-account';
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<AccountInfo | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (creating && password !== confirm) {
      setError('The passwords do not match');
      return;
    }
    setBusy(true);
    try {
      if (creating) {
        setCreated(await api.createAccount(name, password));
      } else {
        await authenticated(await api.login(password));
      }
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  // Step 7 of account creation: show identity, then continue.
  if (created) {
    return (
      <main className="auth">
        <div className="auth-card">
          <Logo size={56} />
          <h1>You're all set, {created.username}</h1>
          <p className="muted">
            This is your identity. Your contacts will see the fingerprint when they add you;
            compare it with them to be sure the code is genuine.
          </p>
          <CopyField label="Peer ID" value={created.peerId} />
          <CopyField label="Key fingerprint" value={created.fingerprint} />
          <CopyField label="Public key" value={created.publicKey} />
          <button className="btn btn-primary btn-block" onClick={() => authenticated(created)}>
            Start messaging
          </button>
        </div>
      </main>
    );
  }

  return (
    <main className="auth">
      <form className="auth-card" onSubmit={submit}>
        <Logo size={64} />
        <h1>SneakyTurtle</h1>
        <p className="muted">
          {creating
            ? 'Private messages that travel straight between devices. No server, no account in the cloud.'
            : `Welcome back${username ? ', ' + username : ''}. Enter your password to unlock your messages.`}
        </p>

        {creating && (
          <label className="field">
            <span className="label">Username</span>
            <input
              className="input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="How contacts will see you"
              autoComplete="username"
              maxLength={32}
              autoFocus
            />
          </label>
        )}

        <label className="field">
          <span className="label">Password</span>
          <input
            className="input"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={creating ? 'At least 8 characters' : 'Your password'}
            autoComplete={creating ? 'new-password' : 'current-password'}
            autoFocus={!creating}
          />
        </label>

        {creating && (
          <label className="field">
            <span className="label">Repeat password</span>
            <input
              className="input"
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
            />
          </label>
        )}

        {error && <p className="form-error">{error}</p>}

        <button className="btn btn-primary btn-block" disabled={busy || !password || (creating && !name)}>
          {busy ? 'Please wait…' : creating ? 'Create account' : 'Unlock'}
        </button>

        {creating && (
          <p className="hint">
            Your password encrypts your keys and messages on this device. It cannot be recovered
            if you forget it - there is no server that could reset it.
          </p>
        )}
      </form>
    </main>
  );
}
