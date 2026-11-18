/**
 * @file Toasts.tsx
 * @brief Transient messages. Create them with `useApp.getState().toast(text, tone)`.
 */
import { useApp } from '../store/useApp';

export function Toasts() {
  const toasts = useApp((s) => s.toasts);
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.tone}`}>
          {t.text}
        </div>
      ))}
    </div>
  );
}
