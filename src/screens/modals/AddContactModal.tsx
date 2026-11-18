/**
 * @file AddContactModal.tsx
 * @brief Add a contact (Usecase-003) and show our own QR code.
 *
 * Tabs: Scan (default, QR first) | Paste code | My code.
 * A scanned or pasted code is validated by the backend and previewed before anything is saved.
 */
import { QRCodeSVG } from 'qrcode.react';
import { useEffect, useState } from 'react';

import { api, errorText } from '../../api/commands';
import type { ContactCodeInfo, ContactPreview } from '../../api/types';
import { Avatar } from '../../components/Avatar';
import { CopyField } from '../../components/CopyField';
import { Modal } from '../../components/Modal';
import { QrScanner } from '../../components/QrScanner';
import { useApp, type ScanTab } from '../../store/useApp';

export function AddContactModal({ initialTab }: { initialTab: ScanTab }) {
  const closeModal = useApp((s) => s.closeModal);
  const toast = useApp((s) => s.toast);
  const refresh = useApp((s) => s.refresh);
  const setTab = useApp((s) => s.setTab);
  const openConversation = useApp((s) => s.openConversation);

  const [view, setView] = useState<ScanTab>(initialTab);
  const [found, setFound] = useState<{ code: string; preview: ContactPreview } | null>(null);
  const [pasted, setPasted] = useState('');
  const [busy, setBusy] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanKey, setScanKey] = useState(0); // bump to restart the scanner
  const [mine, setMine] = useState<ContactCodeInfo | null>(null);

  // Our own code is generated on demand so it carries the current network addresses.
  useEffect(() => {
    if (view !== 'mine') return;
    api.myContactCode().then(setMine).catch((e) => toast(errorText(e), 'error'));
  }, [view, toast]);

  const restartScan = () => {
    setScanError(null);
    setScanKey((k) => k + 1);
  };

  /** Usecase-003 step 4: let the backend validate the code (signature, format, not self). */
  const inspect = async (code: string) => {
    setBusy(true);
    try {
      const preview = await api.previewContactCode(code);
      if (preview.isSelf) {
        toast('That is your own contact code', 'error');
        restartScan();
      } else {
        setFound({ code: code.trim(), preview });
      }
    } catch (error) {
      // Usecase-003 extension 3B: invalid code -> show the error and let the user retry.
      toast(errorText(error), 'error');
      restartScan();
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!found) return;
    setBusy(true);
    try {
      const result = await api.addContact(found.code);
      await refresh();
      const name = result.contact.displayName;
      closeModal();
      if (result.contact.state === 'accepted') {
        setTab('chats');
        await openConversation(`dm:${result.contact.peerId}`);
      } else {
        setTab('contacts');
        if (result.reachable) toast(`Request sent to ${name}`, 'success');
        else toast(`${result.message ?? 'Contact unreachable'}. ${name} will get your request as soon as they are online.`, 'info');
      }
    } catch (error) {
      toast(errorText(error), 'error');
      setBusy(false);
    }
  };

  const tabs: { id: ScanTab; label: string }[] = [
    { id: 'scan', label: 'Scan' },
    { id: 'paste', label: 'Paste code' },
    { id: 'mine', label: 'My code' },
  ];

  return (
    <Modal title={view === 'mine' ? 'My contact code' : 'Add contact'} onClose={closeModal}>
      <div className="segmented">
        {tabs.map((t) => (
          <button
            key={t.id}
            className={view === t.id ? 'active' : ''}
            onClick={() => {
              setView(t.id);
              setFound(null);
              setScanError(null);
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {found && view !== 'mine' ? (
        <div className="preview-card">
          <Avatar name={found.preview.displayName} size={72} />
          <h3>{found.preview.displayName}</h3>
          <CopyField label="Key fingerprint" value={found.preview.fingerprint} />
          <p className="hint">
            Ask {found.preview.displayName} to read out their fingerprint (Settings) to be sure this
            is really them.
          </p>
          <button className="btn btn-primary btn-block" onClick={confirm} disabled={busy}>
            {busy ? 'Connecting…' : found.preview.alreadyContact ? 'Open chat' : 'Add contact'}
          </button>
          <button className="btn btn-ghost btn-block" onClick={() => setFound(null)} disabled={busy}>
            Scan a different code
          </button>
        </div>
      ) : view === 'scan' ? (
        scanError ? (
          <div className="scan-error">
            <p className="form-error">{scanError}</p>
            <button className="btn btn-primary" onClick={restartScan}>Try again</button>
            <button className="btn btn-ghost" onClick={() => setView('paste')}>Paste the code instead</button>
          </div>
        ) : (
          <QrScanner
            key={scanKey}
            onResult={inspect}
            onError={setScanError}
            onCancel={() => setView('paste')}
          />
        )
      ) : view === 'paste' ? (
        <div className="paste">
          <label className="field">
            <span className="label">Contact code</span>
            <textarea
              className="input mono"
              rows={5}
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
              placeholder="ST1:…"
              autoFocus
            />
          </label>
          <button className="btn btn-primary btn-block" onClick={() => inspect(pasted)} disabled={busy || !pasted.trim()}>
            {busy ? 'Checking…' : 'Check code'}
          </button>
        </div>
      ) : (
        <div className="mine">
          {mine ? (
            <>
              <div className="qr-box">
                <QRCodeSVG value={mine.code} size={248} level="L" />
              </div>
              <p className="hint center">
                Let your contact scan this. It lists {mine.addrs.length} network address(es);
                {mine.addrs.length === 0 ? ' wait a moment and reopen if it is empty.' : ' contacts outside your Wi-Fi need a public address (Settings).'}
              </p>
              <CopyField label="Or share this code as text" value={mine.code} />
            </>
          ) : (
            <p className="muted center">Preparing your code…</p>
          )}
        </div>
      )}
    </Modal>
  );
}
