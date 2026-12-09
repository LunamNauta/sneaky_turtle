import { defineConfig } from 'vitest/config';

// Frontend unit tests: pure TypeScript logic and "contract" checks against the Rust sources.
// No browser is needed, so the default Node environment is enough (DOM globals are stubbed per test).
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
});
