/**
 * @file CopyField.tsx
 * @brief Read-only monospace value with a copy button (peer ids, fingerprints, codes).
 */
import { useApp } from '../store/useApp';
import { Icon } from './Icon';

interface CopyFieldProps {
  label: string;
  value: string;
}

export function CopyField({ label, value }: CopyFieldProps) {
  const toast = useApp((s) => s.toast);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast('Copied', 'success');
    } catch {
      toast('Could not access the clipboard', 'error');
    }
  };

  return (
    <div className="copy-field">
      <span className="label">{label}</span>
      <div className="copy-row">
        <code>{value}</code>
        <button className="icon-btn" onClick={copy} aria-label={`Copy ${label}`}>
          <Icon name="copy" size={18} />
        </button>
      </div>
    </div>
  );
}
