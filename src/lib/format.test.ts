import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { describePresence, describeRelay, formatDay, formatListTime, hash, initials, sameDay } from './format';

describe('initials', () => {
  it('uses the first letters of the first and last word', () => {
    expect(initials('Alice Bob')).toBe('AB');
    expect(initials('ayden kranz van der berg')).toBe('AB');
  });

  it('handles single names, extra spaces and empty input', () => {
    expect(initials('alice')).toBe('A');
    expect(initials('  alice   bob  ')).toBe('AB');
    expect(initials('')).toBe('?');
    expect(initials('   ')).toBe('?');
  });

  it('keeps emoji whole instead of splitting them into half a character', () => {
    expect(initials('🐢 Turtle')).toBe('🐢T');
    expect(initials('🐢')).toBe('🐢');
  });
});

describe('hash', () => {
  it('is stable, non-negative and spreads different names', () => {
    expect(hash('alice')).toBe(hash('alice'));
    expect(hash('alice')).not.toBe(hash('bob'));
    for (const text of ['', 'a', 'a very long name '.repeat(100), '🐢']) {
      expect(hash(text)).toBeGreaterThanOrEqual(0);
      expect(Number.isInteger(hash(text))).toBe(true);
    }
  });
});

describe('day formatting', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 11, 9, 12, 0, 0)); // Wed 9 Dec 2026, local noon
  });
  afterEach(() => vi.useRealTimers());

  const at = (day: number, hour = 12) => new Date(2026, 11, day, hour).getTime();

  it('labels today and yesterday and uses a date otherwise', () => {
    expect(formatDay(at(9, 0))).toBe('Today');
    expect(formatDay(at(9, 23))).toBe('Today');
    expect(formatDay(at(8, 23))).toBe('Yesterday');
    expect(formatDay(at(7))).not.toMatch(/Today|Yesterday/);
    expect(formatDay(at(7))).toMatch(/\d/);
  });

  it('shows a time for today and a short date for older messages in the chat list', () => {
    expect(formatListTime(at(9, 8))).toMatch(/\d/);
    expect(formatListTime(at(9, 8))).not.toBe('Yesterday');
    expect(formatListTime(at(8))).toBe('Yesterday');
    expect(formatListTime(at(1))).not.toBe('Yesterday');
  });

  it('compares days by calendar date, not by 24-hour distance', () => {
    expect(sameDay(at(9, 0), at(9, 23))).toBe(true);
    expect(sameDay(at(9, 23), at(10, 0))).toBe(false);
  });
});

describe('describePresence', () => {
  it('says offline without a route, whatever the stale path was', () => {
    expect(describePresence(false)).toBe('Offline');
    expect(describePresence(false, 'relay')).toBe('Offline');
  });

  it('names the route of an online contact', () => {
    expect(describePresence(true, 'lan')).toBe('Online · same network');
    expect(describePresence(true, 'direct')).toBe('Online · direct');
    expect(describePresence(true, 'relay')).toBe('Online · via relay');
  });

  it('copes with an unknown or missing route', () => {
    expect(describePresence(true)).toBe('Online');
    expect(describePresence(true, null)).toBe('Online');
    expect(describePresence(true, 'carrier-pigeon')).toBe('Online');
  });
});

describe('describeRelay', () => {
  it('uses plain words for every relay state', () => {
    expect(describeRelay('reserved')).toBe('Connected');
    expect(describeRelay('connecting')).toBe('Connecting…');
    expect(describeRelay('waiting')).toBe('Retrying');
    expect(describeRelay('standby')).toBe('Not needed');
    expect(describeRelay('whatever')).toBe('whatever');
  });
});
