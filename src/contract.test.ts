/**
 * Contract tests: the React side and the Rust side must agree on names, because Tauri only finds
 * a mismatch at runtime (a button that silently does nothing). These read the Rust sources.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EVENTS } from './api/events';

const read = (relative: string) => readFileSync(new URL(relative, import.meta.url), 'utf8');

describe('Tauri commands', () => {
  const rust = read('../src-tauri/src/lib.rs');
  const registered = [...rust.matchAll(/commands::\w+::(\w+),/g)].map((m) => m[1]);
  const called = [...read('./api/commands.ts').matchAll(/invoke(?:<[^>]*>)?\(\s*'(\w+)'/g)].map((m) => m[1]);

  it('finds both lists', () => {
    expect(registered.length).toBeGreaterThan(20);
    expect(called.length).toBeGreaterThan(20);
  });

  it('every command the UI calls is registered in Rust', () => {
    expect(called.filter((name) => !registered.includes(name))).toEqual([]);
  });

  it('every registered command is used by the UI (dead commands are a smell)', () => {
    expect(registered.filter((name) => !called.includes(name))).toEqual([]);
  });

  it('registered commands are unique', () => {
    expect(new Set(registered).size).toBe(registered.length);
  });
});

describe('backend events', () => {
  it('event names in events.ts equal the constants in events.rs', () => {
    const rust = read('../src-tauri/src/events.rs');
    const names = [...rust.matchAll(/pub const [A-Z_]+: &str = "([^"]+)";/g)].map((m) => m[1]).sort();
    expect(Object.values(EVENTS).sort()).toEqual(names);
  });
});
