import { readFileSync, readdirSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { applyTheme, loadTheme } from './applyTheme';
import { DEFAULT_THEME, dark, light, themes } from './palette';

/** Relative luminance of "#rrggbb" per WCAG 2.x. */
function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe('palette', () => {
  it('dark is the default theme', () => {
    expect(DEFAULT_THEME).toBe('dark');
  });

  it('dark and light define exactly the same tokens, all non-empty', () => {
    expect(Object.keys(light).sort()).toEqual(Object.keys(dark).sort());
    for (const theme of [dark, light]) {
      for (const [token, value] of Object.entries(theme)) {
        expect(value, token).toMatch(/\S/);
      }
    }
  });

  // These guard against a palette edit that makes text unreadable. 4.5 is WCAG AA for body text.
  const pairs: [string, string, number][] = [
    ['text', 'bg', 4.5],
    ['text', 'panel', 4.5],
    ['text', 'surface', 4.5],
    ['textMuted', 'bg', 4.5],
    ['textMuted', 'surface', 4.5],
    ['bubbleOutText', 'bubbleOut', 4.5],
    ['bubbleInText', 'bubbleIn', 4.5],
    ['accent', 'bg', 3], // icons and links on the background
    ['onAccent', 'accent', 3], // bold button labels (WCAG "large text" threshold)
  ];
  for (const [name, theme] of [['dark', dark], ['light', light]] as const) {
    for (const [fg, bg, min] of pairs) {
      it(`${name}: ${fg} on ${bg} has contrast >= ${min}`, () => {
        const palette = theme as unknown as Record<string, string>;
        expect(contrast(palette[fg], palette[bg])).toBeGreaterThanOrEqual(min);
      });
    }
  }
});

describe('applyTheme / loadTheme', () => {
  let styles: Record<string, string>;
  let storage: Record<string, string>;
  let root: { style: { setProperty: (k: string, v: string) => void; colorScheme: string }; dataset: Record<string, string> };

  beforeEach(() => {
    styles = {};
    storage = {};
    root = { style: { setProperty: (k, v) => void (styles[k] = v), colorScheme: '' }, dataset: {} };
    vi.stubGlobal('document', { documentElement: root });
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => storage[k] ?? null,
      setItem: (k: string, v: string) => void (storage[k] = v),
    });
  });

  it('writes every token as a kebab-case CSS variable and remembers the choice', () => {
    applyTheme('light');
    expect(styles['--st-surface-hover']).toBe(light.surfaceHover);
    expect(styles['--st-bubble-out-text']).toBe(light.bubbleOutText);
    expect(Object.keys(styles)).toHaveLength(Object.keys(light).length);
    expect(root.dataset.theme).toBe('light');
    expect(root.style.colorScheme).toBe('light');
    expect(loadTheme()).toBe('light');
  });

  it('falls back to the default for missing, invalid or unreadable storage', () => {
    expect(loadTheme()).toBe(DEFAULT_THEME);
    storage['st.theme'] = 'neon';
    expect(loadTheme()).toBe(DEFAULT_THEME);
    vi.stubGlobal('localStorage', { getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('denied'); } });
    expect(loadTheme()).toBe(DEFAULT_THEME);
    expect(() => applyTheme('dark')).not.toThrow();
  });
});

describe('stylesheets only use defined variables', () => {
  const dir = new URL('../styles/', import.meta.url);
  const css = readdirSync(dir).filter((f) => f.endsWith('.css')).map((f) => readFileSync(new URL(f, dir), 'utf8')).join('\n');
  const kebab = (t: string) => t.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());

  it('every var(--st-*) is a palette token or declared in a stylesheet', () => {
    const defined = new Set<string>([...Object.keys(dark).map((t) => `--st-${kebab(t)}`), ...[...css.matchAll(/(--st-[a-z0-9-]+)\s*:/g)].map((m) => m[1])]);
    const used = [...css.matchAll(/var\((--st-[a-z0-9-]+)/g)].map((m) => m[1]);
    expect(used.length).toBeGreaterThan(0);
    const missing = [...new Set(used)].filter((name) => !defined.has(name));
    expect(missing).toEqual([]);
  });
});
