/**
 * @file SettingsPanel.tsx
 * @brief Profile, appearance, network configuration and logout.
 *
 * Network fields exist because there is no central server: to be reachable from
 * outside your local network a device needs a stable port, optionally an address
 * others can reach (port forwarding / DNS name) or a relay run by a friend.
 */
import { useCallback, useEffect, useState } from 'react';

import { api, errorText } from '../api/commands';
import type { NetworkStatus, RelayInfo } from '../api/types';
import { Avatar } from '../components/Avatar';
import { CopyField } from '../components/CopyField';
import { Icon } from '../components/Icon';
import { QrScanner } from '../components/QrScanner';
import { describeRelay } from '../lib/format';
import { useApp } from '../store/useApp';
import { applyTheme, loadTheme } from '../theme/applyTheme';
import type { ThemeName } from '../theme/palette';

const lines = (text: string): string[] =>
  text.split('\n').map((l) => l.trim()).filter(Boolean);

/** One sentence about whether others can reach this device directly. */
function reachabilityText(status: NetworkStatus): string {
  if (status.advertisedAddrs.length === 0) return 'No address yet - starting up…';
  const addresses = `Your contact code lists ${status.advertisedAddrs.length} address(es).`;
  switch (status.reachability) {
    case 'public':
      return `Reachable directly from the internet, no relay needed. ${addresses}`;
    case 'private':
      return `Behind a router that blocks incoming connections: contacts reach you through a relay. ${addresses}`;
    default:
      return `Checking whether contacts can reach you directly… ${addresses}`;
  }
}

export function SettingsPanel() {
  const me = useApp((s) => s.me);
  const logout = useApp((s) => s.logout);
  const openModal = useApp((s) => s.openModal);
  const toast = useApp((s) => s.toast);

  const [theme, setTheme] = useState<ThemeName>(loadTheme());
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [newPw2, setNewPw2] = useState('');
  const [changingPw, setChangingPw] = useState(false);
  const [status, setStatus] = useState<NetworkStatus | null>(null);
  const [port, setPort] = useState('41337');
  const [external, setExternal] = useState('');
  const [relays, setRelays] = useState('');
  const [actAsRelay, setActAsRelay] = useState(false);
  const [lanDiscovery, setLanDiscovery] = useState(true);
  const [useMailbox, setUseMailbox] = useState(true);
  const [invite, setInvite] = useState('');
  const [scanning, setScanning] = useState(false);
  const [saving, setSaving] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await api.networkStatus());
    } catch (error) {
      toast(errorText(error), 'error');
    }
  }, [toast]);

  useEffect(() => {
    (async () => {
      try {
        const s = await api.getSettings();
        setPort(String(s.listenPort));
        setExternal(s.externalAddrs.join('\n'));
        setRelays(s.relayNodes.join('\n'));
        setActAsRelay(s.actAsRelay);
        setLanDiscovery(s.lanDiscovery);
        setUseMailbox(s.useMailbox);
      } catch (error) {
        toast(errorText(error), 'error');
      }
    })();
    void loadStatus();
  }, [loadStatus, toast]);

  const chooseTheme = (name: ThemeName) => {
    applyTheme(name);
    setTheme(name);
  };

  const saveNetwork = async () => {
    const parsedPort = Number(port);
    if (!Number.isInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
      toast('The port must be a number between 0 and 65535', 'error');
      return;
    }
    setSaving(true);
    try {
      await api.updateSettings({
        listenPort: parsedPort,
        externalAddrs: lines(external),
        relayNodes: lines(relays),
        actAsRelay,
        lanDiscovery,
        useMailbox,
      });
      toast('Network settings applied', 'success');
      setTimeout(loadStatus, 900); // listeners come up asynchronously
    } catch (error) {
      toast(errorText(error), 'error');
    } finally {
      setSaving(false);
    }
  };

  /** Adds a relay from a pasted or scanned invite; the node starts using it at once. */
  const addRelay = async (text: string) => {
    try {
      const settings = await api.addRelay(text);
      setRelays(settings.relayNodes.join('\n'));
      setInvite('');
      setScanning(false);
      toast('Relay added', 'success');
      setTimeout(loadStatus, 1500);
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  const removeRelay = async (relay: RelayInfo) => {
    try {
      const settings = await api.removeRelay(relay.peerId);
      setRelays(settings.relayNodes.join('\n'));
      setTimeout(loadStatus, 500);
    } catch (error) {
      toast(errorText(error), 'error');
    }
  };

  const changePassword = async () => {
    if (newPw !== newPw2) {
      toast('The new passwords do not match');
      return;
    }
    setChangingPw(true);
    try {
      await api.changePassword(oldPw, newPw);
      setOldPw('');
      setNewPw('');
      setNewPw2('');
      toast('Password changed');
    } catch (e) {
      toast(errorText(e));
    } finally {
      setChangingPw(false);
    }
  };

  return (
    <>
      <header className="pane-head">
        <h1>Settings</h1>
      </header>

      <div className="pane-scroll padded">
        {me && (
          <section className="card">
            <div className="profile">
              <Avatar name={me.username} size={56} />
              <div>
                <strong>{me.username}</strong>
                <span className="muted">Only you can see this device's keys</span>
              </div>
            </div>
            <CopyField label="Peer ID" value={me.peerId} />
            <CopyField label="Key fingerprint" value={me.fingerprint} />
            <button className="btn btn-primary" onClick={() => openModal({ kind: 'add-contact', tab: 'mine' })}>
              <Icon name="qr" size={18} /> Show my QR code
            </button>
          </section>
        )}

        <section className="card">
          <h3>Appearance</h3>
          <div className="segmented">
            {(['dark', 'light'] as ThemeName[]).map((name) => (
              <button key={name} className={theme === name ? 'active' : ''} onClick={() => chooseTheme(name)}>
                {name === 'dark' ? 'Dark' : 'Light'}
              </button>
            ))}
          </div>
        </section>

        <section className="card">
          <h3>Network</h3>
          <p className="hint">
            Connections are direct between devices. On the same Wi-Fi contacts are found automatically.
            To be reachable from other networks, forward the port on your router (or add a relay) and
            list your public address below.
          </p>

          {status && (
            <div className="status-box">
              <div>
                <strong>{status.connectedPeers}</strong> connected
              </div>
              <div className="muted small">{reachabilityText(status)}</div>
              <button className="btn btn-ghost btn-sm" onClick={loadStatus}>
                <Icon name="retry" size={14} /> Refresh
              </button>
              <details>
                <summary>Show addresses</summary>
                <p className="label">In your contact code</p>
                <ul className="addr-list">
                  {status.advertisedAddrs.map((a) => <li key={a}>{a}</li>)}
                </ul>
                <p className="label">Listening on</p>
                <ul className="addr-list">
                  {status.listenAddrs.length === 0 && <li>nothing - the network could not listen</li>}
                  {status.listenAddrs.map((a) => <li key={a}>{a}</li>)}
                </ul>
              </details>
            </div>
          )}

          <h4>Relays</h4>
          <p className="hint">
            A relay lets people reach you when your router blocks incoming connections. Ask whoever runs one
            for its invite, then paste or scan it. It is used straight away and re-connected automatically.
          </p>
          {status && status.relays.length === 0 && <p className="muted small">No relay yet.</p>}
          {status?.relays.map((r) => (
            <div className="relay-row" key={r.peerId}>
              <span className={`pill pill-${r.state}`}>{describeRelay(r.state)}</span>
              <span className="mono small relay-addr">{r.addr}</span>
              {r.detail && <span className="muted small">{r.detail}</span>}
              <button className="btn btn-ghost btn-sm" onClick={() => removeRelay(r)}>Remove</button>
            </div>
          ))}
          {status?.suggestedRelays.map((r) => (
            <div className="relay-row" key={r.invite}>
              <span className="muted small">{r.from} uses a relay</span>
              <button className="btn btn-sm" onClick={() => addRelay(r.invite)}>Use it too</button>
            </div>
          ))}
          {scanning ? (
            <QrScanner
              onResult={addRelay}
              onError={(message) => { toast(message, 'error'); setScanning(false); }}
              onCancel={() => setScanning(false)}
            />
          ) : (
            <div className="inline-form">
              <input
                className="input mono"
                placeholder="STR1:… or /ip4/…/p2p/…"
                value={invite}
                onChange={(e) => setInvite(e.target.value)}
              />
              <button className="btn btn-primary" disabled={!invite.trim()} onClick={() => addRelay(invite)}>Add relay</button>
              <button className="btn" onClick={() => setScanning(true)} aria-label="Scan a relay invite">
                <Icon name="qr" size={18} />
              </button>
            </div>
          )}

          <label className="field">
            <span className="label">Listen port (TCP + UDP, 0 = random)</span>
            <input className="input" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">Public addresses (one per line)</span>
            <textarea
              className="input mono"
              rows={3}
              value={external}
              onChange={(e) => setExternal(e.target.value)}
              placeholder="/ip4/203.0.113.7/tcp/41337"
            />
          </label>
          <label className="field">
            <span className="label">Relay nodes (one per line)</span>
            <textarea
              className="input mono"
              rows={3}
              value={relays}
              onChange={(e) => setRelays(e.target.value)}
              placeholder="/ip4/198.51.100.4/tcp/41337/p2p/12D3Koo…"
            />
          </label>
          <label className="check">
            <input type="checkbox" checked={lanDiscovery} onChange={(e) => setLanDiscovery(e.target.checked)} />
            <span>Find contacts on this Wi-Fi automatically. Everyone on the same network can see that a SneakyTurtle device is here, so switch it off on shared or public Wi-Fi.</span>
          </label>
          <label className="check">
            <input type="checkbox" checked={useMailbox} onChange={(e) => setUseMailbox(e.target.checked)} />
            <span>
              Leave messages at a relay when a contact is offline, and collect mine there. Messages stay end-to-end
              encrypted: the relay only learns that something was left for you, when, and roughly how big it is.
              Needs a relay that has its mailbox switched on.
            </span>
          </label>
          <label className="check">
            <input type="checkbox" checked={actAsRelay} onChange={(e) => setActAsRelay(e.target.checked)} />
            <span>Help friends connect: act as a relay (needs a public address)</span>
          </label>

          <button className="btn btn-primary" onClick={saveNetwork} disabled={saving}>
            {saving ? 'Applying…' : 'Save and restart network'}
          </button>
        </section>

        <section className="card">
          <h3>Security</h3>
          <p className="hint">
            Messages are encrypted for the recipient and signed by you before they leave this device,
            on top of libp2p's encrypted transport. Message text is stored encrypted with a key
            that is stored inside your encrypted account, so changing your password does not
            affect your history.
          </p>
          <label className="field">
            <span className="label">Current password</span>
            <input type="password" autoComplete="current-password" value={oldPw}
              onChange={(e) => setOldPw(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">New password (8-128 characters)</span>
            <input type="password" autoComplete="new-password" value={newPw}
              onChange={(e) => setNewPw(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">Repeat new password</span>
            <input type="password" autoComplete="new-password" value={newPw2}
              onChange={(e) => setNewPw2(e.target.value)} />
          </label>
          <button className="btn" disabled={changingPw || !oldPw || !newPw} onClick={changePassword}>
            {changingPw ? 'Changing…' : 'Change password'}
          </button>
          <button className="btn btn-danger" onClick={logout}>
            <Icon name="logout" size={18} /> Lock and log out
          </button>
        </section>
      </div>
    </>
  );
}
