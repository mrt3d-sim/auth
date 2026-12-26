import { defineConfig } from '@playwright/test';

const viewports = { laptop: [1280, 800], desktop: [1440, 900], phone: [390, 844] } as const;

export default defineConfig({
  testDir: 'tests',
  reporter: 'list',
  fullyParallel: true,
  forbidOnly: Boolean(process.env['CI']),
  globalSetup: './setup.ts',
  timeout: 30_000,
  // To sign in takes one hash of 64 MiB: a moment, but seconds on a busy machine.
  expect: { timeout: 15_000 },
  use: { actionTimeout: 10_000, locale: 'id-ID', timezoneId: 'Asia/Jakarta', trace: 'retain-on-failure' },
  projects: [
    ...Object.entries(viewports).map(([name, [width, height]]) => ({
      name,
      // Once is enough for what needs no browser, and for what sets its own widths.
      ...(name === 'laptop' ? {} : { testIgnore: ['image.spec.ts', 'a11y.spec.ts'] }),
      use: { browserName: 'chromium' as const, viewport: { width, height } },
    })),
    // Another engine has other rules for cookies and redirects.
    { name: 'webkit', testMatch: ['flow.spec.ts', 'google.spec.ts'], use: { browserName: 'webkit' as const } },
  ],
});
