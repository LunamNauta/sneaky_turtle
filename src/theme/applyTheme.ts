/**
 * @file applyTheme.ts
 * @brief Writes a palette onto <html> as CSS variables and remembers the choice.
 */
import { DEFAULT_THEME, themes, type ThemeName } from './palette';

const STORAGE_KEY = 'st.theme';

/** `surfaceHover` -> `surface-hover` */
function kebab(token: string): string {
  return token.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
}

/** @brief Reads the saved theme, falling back to `DEFAULT_THEME`. */
export function loadTheme(): ThemeName {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'dark' || saved === 'light') return saved;
  } catch {
    /* storage can be unavailable; use the default */
  }
  return DEFAULT_THEME;
}

/** @brief Activates `name` and stores it. */
export function applyTheme(name: ThemeName): void {
  const root = document.documentElement;
  for (const [token, value] of Object.entries(themes[name])) {
    root.style.setProperty(`--st-${kebab(token)}`, value);
  }
  root.dataset.theme = name;
  root.style.colorScheme = name; // native scrollbars and form controls follow the theme
  try {
    localStorage.setItem(STORAGE_KEY, name);
  } catch {
    /* ignore */
  }
}
