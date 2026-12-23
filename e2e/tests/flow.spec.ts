import type { Page } from '@playwright/test';
import { type Stack, expect, fillSignIn, test } from '../auth.ts';

const call = (page: Page, url: string, method: string): Promise<{ status: number; state: string | null }> =>
  page.evaluate(
    async ([address, verb]) => {
      const response = await fetch(address ?? '', { method: verb, credentials: 'include' });
      const text = await response.text();
      return { status: response.status, state: text ? (JSON.parse(text) as { state?: string }).state ?? null : null };
    },
    [url, method],
  );

/**
 * From the app to the sign-in page and back, then out. Also what a person does without JavaScript. `chosen`: what somebody
 * chose before, which goes back to the app too.
 */
async function roundTrip(page: Page, stack: Stack, chosen = ''): Promise<void> {
  const back = `${stack.app}/view?a=1&b=2${chosen}#part`;
  await page.goto(`${stack.app}/view`);
  expect(stack.seen.at(-1)).not.toContain('mrt3d_access');
  await page.getByRole('link', { name: 'Sign in' }).click();
  await page.locator('#password').waitFor();

  // A mistake on the way does not lose the way back.
  await fillSignIn(page, 'operator', 'not the right one');
  await expect(page.getByRole('alert')).toBeVisible();
  await expect(page.locator('#login')).toHaveValue('operator');
  await expect(page.locator('#password')).toHaveValue('');
  await fillSignIn(page, 'operator');
  await page.waitForURL(back);
  // The app gets the access token and never the refresh token.
  expect(stack.seen.at(-1)).toContain('mrt3d_access');
  expect(stack.seen.at(-1)).not.toContain('mrt3d_refresh');

  // Signed in already: straight back.
  await page.getByRole('link', { name: 'Sign in' }).click();
  await page.waitForURL(back);
}

async function signOut(page: Page, stack: Stack): Promise<void> {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(`${stack.auth}/signed-out?*`);
  const cookies = await page.context().cookies();
  expect(cookies.map((cookie) => cookie.name)).not.toContain('mrt3d_access');
  await page.locator('.actions a').first().click();
  await page.waitForURL(`${stack.app}/view*`);
  expect(stack.seen.at(-1)).not.toContain('mrt3d_access');
}

test('from an app to the sign-in page, back signed in, and out', async ({ page, stack }) => {
  await roundTrip(page, stack);

  const session = `${stack.auth}/v1/session`;
  expect(await call(page, session, 'GET')).toEqual({ status: 200, state: 'signed_in' });
  const before = await page.context().cookies();
  expect(await call(page, `${session}/refresh`, 'POST')).toEqual({ status: 204, state: null });
  const after = await page.context().cookies();
  const refresh = (all: typeof after): string | undefined => all.find((c) => c.name === 'mrt3d_refresh')?.value;
  expect(refresh(after)).not.toBe(refresh(before));
  // A script cannot read either of them.
  expect(await page.evaluate(() => document.cookie)).not.toMatch(/mrt3d_(access|refresh|device|google)/);

  // The admin sends a browser whose access token has run out through `resume`.
  await page.context().clearCookies({ name: 'mrt3d_access' });
  expect(await call(page, session, 'GET')).toEqual({ status: 200, state: 'expired' });
  await page.goto(`${session}/resume?return_to=${encodeURIComponent(`${stack.app}/view?resumed`)}`);
  expect(page.url()).toBe(`${stack.app}/view?resumed`);
  expect(stack.seen.at(-1)).toContain('mrt3d_access');

  await signOut(page, stack);
  expect(await call(page, session, 'GET')).toEqual({ status: 200, state: 'signed_out' });
  // The app gets the theme and the language with the link back (decision 144).
  expect(page.url()).toContain('theme=system&lang=id');
});

test('an ended session says so, and a foreign address is never a destination', async ({ page, stack }) => {
  const foreign = encodeURIComponent('http://localhost:4499/');
  await page.goto(`/sign-in?return_to=${foreign}`);
  await fillSignIn(page, 'operator');
  await page.waitForURL(`${stack.app}/`);

  stack.sql("UPDATE auth.sessions SET last_used_at = now() - interval '13 hours'");
  await page.goto('/v1/session/resume');
  await expect(page).toHaveURL(`${stack.auth}/sign-in?problem=ended`);
  await expect(page.getByRole('alert')).toHaveText('Sesi Anda sudah berakhir. Masuk lagi untuk melanjutkan.', {
    useInnerText: true,
  });
  await fillSignIn(page, 'owner');
  await page.waitForURL(`${stack.app}/admin`);
});

test('theme and language come along with an ended session, and go back with the person', async ({ page, stack }) => {
  const html = page.locator('html');
  await page.goto('/sign-in');
  await fillSignIn(page, 'operator');
  await page.waitForURL(`${stack.app}/`);
  stack.sql("UPDATE auth.sessions SET last_used_at = now() - interval '13 hours'");
  // WebKit does not put another value into a cookie that the service set with `HttpOnly`.
  await page.context().clearCookies({ name: 'mrt3d_access' });
  await page.context().addCookies([{ name: 'mrt3d_access', value: 'old', url: stack.auth }]);
  await page.goto(`${stack.app}/view`);
  // An app names its own theme and language in the link, and below in the form.
  await page.locator('a').evaluate((link: HTMLAnchorElement) => void (link.href += '&theme=dark&lang=en'));
  await page.getByRole('link', { name: 'Sign in' }).click();
  // By way of two redirects (decision 582).
  await expect(page).toHaveURL(/\/sign-in\?problem=ended/);
  await expect(page.getByRole('alert')).toHaveText('Your session has ended. Sign in again to continue.', { useInnerText: true });
  await expect(html).toHaveAttribute('lang', 'en');
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await fillSignIn(page, 'operator');
  await page.waitForURL(`${stack.app}/view?a=1&b=2&theme=dark&lang=en#part`);
  // The only cookie that a script of an app can read.
  expect(await page.evaluate(() => document.cookie)).toBe('mrt3d_prefs=theme=dark&lang=en');

  await page.locator('form').evaluate((form: HTMLFormElement) => void (form.action += '?theme=light&lang=id'));
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.locator('h1')).toHaveText('Anda sudah keluar', { useInnerText: true });
  await expect(html).toHaveAttribute('data-theme', 'light');
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('the whole way, in the other language', async ({ page, stack }) => {
    await page.goto(`${stack.app}/view`);
    await page.getByRole('link', { name: 'Sign in' }).click();
    await expect(page.locator('h1')).toHaveText('Masuk', { useInnerText: true });
    await expect(page.locator('.menu-root').first()).toBeHidden();
    await page.locator('.lang-link').click();
    await expect(page.locator('h1')).toHaveText('Sign in', { useInnerText: true });
    await expect(page).toHaveTitle('Sign in · MRT3D Sim');
    await fillSignIn(page, 'operator');
    // The language that the link chose goes back with the person (decision 144).
    await page.waitForURL(`${stack.app}/view?a=1&b=2&lang=en#part`);
    await signOut(page, stack);

    await roundTrip(page, stack, '&lang=en');
  });
});
