import type { Page } from '@playwright/test';
import { type Stack, expect, fillSignIn, noSeriousProblem, test } from '../auth.ts';

async function signInAs(page: Page, stack: Stack, login: string): Promise<void> {
  await page.goto('/sign-in');
  await fillSignIn(page, login);
  await page.waitForURL(`${stack.app}/${login === 'owner' ? 'admin' : ''}`);
}

test('the mark leads to the landing page with the theme and the language', async ({ page, stack }) => {
  await page.goto('/nope?theme=dark&lang=en');
  await page.getByRole('link', { name: 'MRT3D Sim' }).click();
  await page.waitForURL(`${stack.app}/landing?theme=dark&lang=en`);
  expect(page.context().pages()).toHaveLength(1);
});

test('signed out, the header has a button to sign in, but not where somebody signs in', async ({ page, stack }) => {
  const back = `${stack.app}/view`;
  await page.goto(`/nope?return_to=${encodeURIComponent(back)}`);
  await expect(page.locator('.account-button').first()).toBeHidden();
  await page.locator('header').getByRole('link', { name: 'Masuk' }).click();
  await expect(page).toHaveURL(`${stack.auth}/sign-in?return_to=${encodeURIComponent(back)}`);
  await expect(page.locator('header .sign-in')).toHaveCount(0);
});

test('the account menu with the keyboard, and out', async ({ page, stack }) => {
  await signInAs(page, stack, 'owner');
  await page.goto(`/account?return_to=${encodeURIComponent(`${stack.app}/view`)}`);
  const button = page.locator('button.account-button');
  const item = (name: string) => page.getByRole('menuitem', { name, exact: true });
  await expect(button).toHaveAccessibleName(/^Akun: \S/);
  await expect(page.locator('details.account-plain')).toBeHidden();

  for (const key of ['Enter', ' ', 'ArrowDown']) {
    await button.focus();
    await page.keyboard.press(key);
    await expect(button).toHaveAttribute('aria-expanded', 'true');
    await expect(item('Akun saya')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    await expect(button).toBeFocused();
  }
  await page.keyboard.press('Enter');
  for (const [key, name] of [
    ['ArrowDown', 'Admin'],
    ['End', 'Keluar'],
    ['ArrowDown', 'Akun saya'],
    ['ArrowUp', 'Keluar'],
    ['Home', 'Akun saya'],
  ] as const) {
    await page.keyboard.press(key);
    await expect(item(name)).toBeFocused();
  }
  await expect(page.getByRole('menu')).toHaveAccessibleDescription(/Pemilik$/);
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    await noSeriousProblem(page, `account menu ${colorScheme}`);
  }
  await page.keyboard.press('Tab');
  await expect(button).toHaveAttribute('aria-expanded', 'false');

  await button.click();
  await item('Admin').click();
  await page.waitForURL(`${stack.app}/admin?theme=system&lang=id`);

  await page.goto(`/account?return_to=${encodeURIComponent(`${stack.app}/view`)}`);
  await button.focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await page.waitForURL(`${stack.auth}/signed-out?*`);
  await expect(page.locator('.account-button')).toHaveCount(0);
  await page.locator('.actions a').first().click();
  await page.waitForURL(`${stack.app}/view?*`);
  expect(stack.seen.at(-1)).not.toContain('mrt3d_access');
});

test('no way to the admin for somebody who may only control the simulation', async ({ page, stack }) => {
  await signInAs(page, stack, 'operator');
  await page.goto('/account');
  await page.locator('button.account-button').click();
  await expect(page.getByRole('menuitem')).toHaveCount(2);
  await expect(page.getByRole('menuitem', { name: 'Admin' })).toHaveCount(0);
});

test('a field for credentials shows what is typed, and hides it before it is sent', async ({ page, stack }) => {
  await page.goto('/sign-in');
  const field = page.locator('#password');
  const look = (name: string) => page.getByRole('button', { name, exact: true });
  const typed = process.env['AUTH_E2E_INPUT'] ?? '';
  await page.locator('#login').fill('operator');
  await field.fill(typed);
  await expect(look('Tampilkan kata sandi')).toHaveAttribute('aria-pressed', 'false');
  await look('Tampilkan kata sandi').click();
  await expect(look('Sembunyikan kata sandi')).toHaveAttribute('aria-pressed', 'true');
  await expect(field).toHaveAttribute('type', 'text');
  await expect(field).toHaveAttribute('autocomplete', 'current-password');
  await expect(field).toHaveValue(typed);
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    await noSeriousProblem(page, `shown ${colorScheme}`);
  }

  // Two presses, seen after the scripts of the page and kept from leaving it.
  const presses = await page.evaluate(() => {
    const seen: unknown[] = [];
    addEventListener('submit', (event) => {
      const [input, button] = [document.querySelector('#password'), document.querySelector('form .btn-primary')];
      seen.push([event.defaultPrevented, input?.getAttribute('type'), button?.getAttribute('aria-busy')]);
      event.preventDefault();
    });
    for (let press = 0; press < 2; press++) document.querySelector<HTMLElement>('form .btn-primary')?.click();
    return seen;
  });
  expect(presses).toEqual([
    [false, 'password', 'true'],
    [true, 'password', 'true'],
  ]);

  await page.reload();
  await page.locator('#login').fill('operator');
  await field.fill(typed);
  await look('Tampilkan kata sandi').click();
  await page.locator('form .btn-primary').click();
  await page.waitForURL(`${stack.app}/`);
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('the account menu is a list that opens, and nothing offers what needs a script', async ({ page, stack }) => {
    await page.goto('/sign-in');
    await expect(page.locator('.reveal')).toBeHidden();
    await expect(page.locator('.a11y-button')).toBeHidden();
    await signInAs(page, stack, 'owner');
    await page.goto('/account');
    await expect(page.locator('button.account-button')).toBeHidden();
    const list = page.locator('details.account-plain');
    await expect(list.getByRole('link', { name: 'Akun saya' })).toBeHidden();
    await list.locator('summary').click();
    await expect(list.getByRole('link', { name: 'Akun saya' })).toBeVisible();
    await expect(list.getByRole('link', { name: 'Admin' })).toHaveAttribute('href', `${stack.app}/admin`);
    await list.getByRole('button', { name: 'Keluar' }).click();
    await page.waitForURL(`${stack.auth}/signed-out*`);
  });
});
