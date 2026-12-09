/**
 * @file format.ts
 * @brief Text formatting helpers for names, times and previews.
 */

/** @brief Up to two initials for an avatar. */
export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  // Array.from splits by code point, so an emoji is not cut into half a surrogate pair.
  const letter = (word: string) => Array.from(word)[0] ?? '';
  const first = letter(parts[0]) || '?';
  const second = parts.length > 1 ? letter(parts[parts.length - 1]) : '';
  return (first + second).toUpperCase();
}

/** @brief Stable number from a string (used to pick avatar colours). */
export function hash(text: string): number {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) | 0;
  return Math.abs(h);
}

export function formatTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function startOfDay(d: Date): number {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}

/** @brief "Today", "Yesterday" or a date - used for separators in the message list. */
export function formatDay(ts: number): string {
  const days = Math.round((startOfDay(new Date()) - startOfDay(new Date(ts))) / 86_400_000);
  if (days === 0) return 'Today';
  if (days === 1) return 'Yesterday';
  return new Date(ts).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
}

/** @brief Compact timestamp for the chat list: time today, otherwise a short date. */
export function formatListTime(ts: number): string {
  const days = Math.round((startOfDay(new Date()) - startOfDay(new Date(ts))) / 86_400_000);
  if (days === 0) return formatTime(ts);
  if (days === 1) return 'Yesterday';
  return new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
}

export function sameDay(a: number, b: number): boolean {
  return startOfDay(new Date(a)) === startOfDay(new Date(b));
}

/**
 * @brief The line under a contact's name: whether they are online and how we reach them.
 *
 * Showing the route answers "why is this slow": same network is instant, direct is fast, and a
 * relay is the slow fallback that works everywhere.
 */
export function describePresence(online: boolean, path?: string | null): string {
  if (!online) return 'Offline';
  switch (path) {
    case 'lan':
      return 'Online · same network';
    case 'direct':
      return 'Online · direct';
    case 'relay':
      return 'Online · via relay';
    default:
      return 'Online';
  }
}

/** @brief "Reservation lost", "Waiting" ... the short label for a relay's state. */
export function describeRelay(state: string): string {
  switch (state) {
    case 'reserved':
      return 'Connected';
    case 'connecting':
      return 'Connecting…';
    case 'waiting':
      return 'Retrying';
    case 'standby':
      return 'Not needed';
    default:
      return state;
  }
}
