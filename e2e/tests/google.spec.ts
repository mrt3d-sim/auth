import type { Page } from '@playwright/test';
import { type Stack, expect, fillNew, fillSignIn, newLink, test } from '../auth.ts';

const through = async (page: Page, button: string, answer: 'Continue' | 'Cancel' = 'Continue'): Promise<void> => {
  await page.getByRole('button', { name: button, exact: true }).click();
  await page.getByRole('link', { name: answer }).click();
};

async function signOut(page: Page, stack: Stack): Promise<void> {
  await page.goto(`${stack.app}/view`);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(`${stack.auth}/signed-out?*`);
}

for (const javaScriptEnabled of [true, false]) {
  test.describe(javaScriptEnabled ? 'with scripts' : 'without JavaScript', () => {
    test.use({ javaScriptEnabled });

    test('unknown, then linked on the account page, signed in from an app, and unlinked', async ({ page, stack }) => {
      const from = `${stack.app}/view?a=1&b=2#part`;
      stack.google.person = { sub: '1234567890', email: 'operator@example.org' };
      await page.goto(`/sign-in?return_to=${encodeURIComponent(from)}`);
      await through(page, 'Masuk dengan Google', 'Cancel');
      await expect(page.getByRole('alert')).toContainText('membatalkan');
      await through(page, 'Masuk dengan Google');
      await expect(page.getByRole('alert')).toContainText('belum terhubung');
      // The way back to the app is not lost.
      await fillSignIn(page, 'operator');
      await page.waitForURL(from);

      await page.goto(`/account?return_to=${encodeURIComponent(from)}`);
      await page.locator('#current_to_link').fill('not the right one');
      await page.getByRole('button', { name: 'Hubungkan akun Google' }).click();
      await expect(page.getByRole('alert')).toContainText('salah atau belum diisi');
      await expect(page.locator('#current_to_link')).toHaveValue('');
      await page.locator('#current_to_link').fill(process.env['AUTH_E2E_INPUT'] ?? '');
      await through(page, 'Hubungkan akun Google');
      await expect(page.getByRole('status')).toContainText('Akun Google terhubung.');
      await signOut(page, stack);

      await page.goto(`/sign-in?return_to=${encodeURIComponent(from)}`);
      await through(page, 'Masuk dengan Google');
      await page.waitForURL(from);
      expect(stack.seen.at(-1)).toContain('mrt3d_access');
      expect(stack.seen.at(-1)).not.toContain('mrt3d_google');
      const cookies = await page.context().cookies();
      expect(cookies.map((cookie) => cookie.name)).not.toContain('mrt3d_google');
      expect(stack.sql("SELECT method FROM auth.sessions WHERE revoked_at IS NULL")).toBe('google');

      await page.goto('/account');
      await page.locator('#current_to_unlink').fill('not the right one');
      await page.getByRole('button', { name: 'Putuskan akun Google' }).click();
      await expect(page.getByRole('alert')).toContainText('salah atau belum diisi');
      await page.locator('#current_to_unlink').fill(process.env['AUTH_E2E_INPUT'] ?? '');
      await page.getByRole('button', { name: 'Putuskan akun Google' }).click();
      await expect(page.getByRole('status')).toContainText('Akun Google diputuskan.');
    });

    test('an invitation with Google, and then credentials of their own', async ({ page, stack }) => {
      await page.goto(newLink(stack, 'invitations', 'nia'));
      await page.locator('#display_name').fill('Nia N.');
      await through(page, 'Masuk dengan Google');
      await expect(page.getByRole('alert')).toContainText('bukan alamat yang diundang');
      await expect(page.locator('#display_name')).toHaveValue('Nia N.');
      stack.google.person = { sub: '42', email: 'Nia@example.org' };
      await through(page, 'Masuk dengan Google');
      await page.waitForURL(`${stack.app}/`);

      await page.goto('/account');
      await expect(page.getByText('satu-satunya cara masuk').filter({ visible: true })).toBeVisible();
      stack.sql("UPDATE auth.sessions SET created_at = now() - interval '1 hour'");
      await page.reload();
      await expect(page.locator('#password')).toHaveCount(0);
      await through(page, 'Masuk lagi dengan Google');
      await page.waitForURL(`${stack.auth}/account`);
      await fillNew(page, 'long enough for the rule');
      await expect(page.getByRole('status')).toContainText('Kata sandi baru disimpan');
      await expect(page.getByRole('button', { name: 'Putuskan akun Google' })).toBeVisible();
    });
  });
}

test('the provider is down', async ({ page, stack }) => {
  stack.google.server.close();
  stack.google.server.closeAllConnections();
  await page.goto('/sign-in');
  await page.getByRole('button', { name: 'Masuk dengan Google' }).click();
  await expect(page.getByRole('alert')).toContainText('Google tidak memberi jawaban');
  await fillSignIn(page, 'operator');
  await page.waitForURL(`${stack.app}/`);
});
