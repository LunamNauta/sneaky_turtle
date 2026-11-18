/**
 * @file palette.ts
 * @brief THE place to change SneakyTurtle's colours.
 *
 * Every colour in the UI comes from a CSS variable named `--st-<token>` (camelCase
 * becomes kebab-case: `surfaceHover` -> `--st-surface-hover`). `applyTheme()` writes
 * the active palette onto <html>. To re-skin the app edit the values below; to add a
 * token add it to `Palette`, to both palettes, then use `var(--st-your-token)` in CSS.
 *
 * Dark is the default theme (see `DEFAULT_THEME`).
 */

/** @brief Semantic colour tokens. Components never use raw hex values. */
export interface Palette {
  /** App background behind everything. */
  bg: string;
  /** Sidebars and list panes. */
  panel: string;
  /** Cards, inputs, modal sheets. */
  surface: string;
  surfaceHover: string;
  border: string;

  text: string;
  textMuted: string;
  textFaint: string;

  /** Brand green: primary buttons, links, unread badges. */
  accent: string;
  /** Gradient end / pressed state. */
  accentStrong: string;
  /** Tinted background for selected rows and chips. */
  accentSoft: string;
  /** Text drawn on top of `accent`. */
  onAccent: string;

  bubbleOut: string;
  bubbleOutText: string;
  bubbleIn: string;
  bubbleInText: string;

  danger: string;
  dangerSoft: string;
  warning: string;
  /** Presence dot for online contacts. */
  online: string;

  /** Dimmed backdrop behind modals. */
  scrim: string;
  shadow: string;
  /** Opacity of the hexagon "shell" pattern in the chat background (0 disables it). */
  pattern: string;
}

export type ThemeName = 'dark' | 'light';

/** Theme used on first launch. */
export const DEFAULT_THEME: ThemeName = 'dark';

export const dark: Palette = {
  bg: '#0d100f',
  panel: '#131716',
  surface: '#1a1f1d',
  surfaceHover: '#232927',
  border: '#2a312e',

  text: '#e8efeb',
  textMuted: '#9aa8a1',
  textFaint: '#66726c',

  accent: '#5bd08c',
  accentStrong: '#2fa96a',
  accentSoft: 'rgba(91, 208, 140, 0.14)',
  onAccent: '#06160d',

  bubbleOut: '#1d4a36',
  bubbleOutText: '#e7f8ee',
  bubbleIn: '#1f2523',
  bubbleInText: '#e8efeb',

  danger: '#ff6b6b',
  dangerSoft: 'rgba(255, 107, 107, 0.14)',
  warning: '#f2b84b',
  online: '#5bd08c',

  scrim: 'rgba(3, 6, 5, 0.66)',
  shadow: '0 18px 48px rgba(0, 0, 0, 0.5)',
  pattern: '0.05',
};

export const light: Palette = {
  bg: '#eef2f0',
  panel: '#ffffff',
  surface: '#f4f7f5',
  surfaceHover: '#e8eeea',
  border: '#d8e1dc',

  text: '#14201a',
  textMuted: '#55655d',
  textFaint: '#8a9891',

  accent: '#1f9d5f',
  accentStrong: '#157a49',
  accentSoft: 'rgba(31, 157, 95, 0.12)',
  onAccent: '#ffffff',

  bubbleOut: '#d2f1e0',
  bubbleOutText: '#0d2a1b',
  bubbleIn: '#ffffff',
  bubbleInText: '#14201a',

  danger: '#d64545',
  dangerSoft: 'rgba(214, 69, 69, 0.1)',
  warning: '#b7791f',
  online: '#1f9d5f',

  scrim: 'rgba(20, 32, 26, 0.45)',
  shadow: '0 18px 48px rgba(20, 32, 26, 0.18)',
  pattern: '0.06',
};

export const themes: Record<ThemeName, Palette> = { dark, light };

/** Background colours for avatars (picked by hashing the name). Greens and greys on purpose. */
export const avatarTones: string[] = [
  '#2f7d57', '#3a6f8a', '#5a6b63', '#4a8f6a', '#6b7a52', '#46675a', '#3d7f78', '#65706b',
];
