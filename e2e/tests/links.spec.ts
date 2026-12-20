import { randomBytes } from 'node:crypto';
import { type APIRequestContext, type Page } from '@playwright/test';
import { expect, fillNew, fillSignIn, newLink, test } from '../auth.ts';
import { MAILPIT } from '../docker.ts';

/** Made up for one run, like every other. */
const fresh = (): string => randomBytes(24).toString('base64url');

/** The link in the newest message to this address. `start`: of its path. */
async function mailedLink(request: APIRequestContext, email: string, start: string): Promise<string> {
  const search = `${MAILPIT}/view/latest.txt?query=${encodeURIComponent(`to:${email}`)}`;
  const read = async (): Promise<string> => {
    const response = await request.get(search);
    return response.ok() ? await response.text() : '';
  };
  await expect.poll(read).toContain(start);
  return new RegExp(`http\\S+${start}\\w+`).exec(await read())?.[0] ?? '';
}

const title = (page: Page, text: string): Promise<void> =>
  expect(page.locator('h1')).toHaveText(text, { useInnerText: true });

for (const javaScriptEnabled of [true, false]) {
  test.describe(javaScriptEnabled ? 'with scripts' : 'without JavaScript', () => {
    test.use({ javaScriptEnabled });

    test('an invitation, then the account page', async ({ page, stack, browser, request }) => {
      const link = newLink(stack, 'invitations', 'nia');
      await page.goto(link);
      await title(page, 'Terima undangan');
      await expect(page.getByText('nia@example.org')).toBeVisible();
      await expect(page.locator('#login')).toHaveValue('nia');
      await page.locator('#display_name').fill('Nia N.');
      await page.locator('#password').fill(fresh());
      await page.locator('#again').fill(fresh());
      await page.keyboard.press('Enter');
      await expect(page.getByRole('alert')).toContainText('tidak sama');
      await expect(page.locator('#display_name')).toHaveValue('Nia N.');
      const first = fresh();
      await fillNew(page, first);
      await page.waitForURL(`${stack.app}/`);
      expect(stack.seen.length).toBe(0);
      await page.goto(link);
      await title(page, 'Tautan sudah dipakai');

      // A second browser of the same person.
      const other = await browser.newContext({ baseURL: stack.auth });
      const phone = await other.newPage();
      await phone.goto('/sign-in');
      await fillSignIn(phone, 'nia', first);
      await phone.waitForURL(`${stack.app}/`);

      const from = `${stack.app}/view?a=1#part`;
      await page.goto(`/account?return_to=${encodeURIComponent(from)}`);
      await expect(page.locator('.sessions li')).toHaveCount(2);
      await page.locator('#display_name').fill('Nia Baru');
      await page.keyboard.press('Enter');
      await expect(page.getByRole('status')).toContainText('disimpan');
      await expect(page.locator('#display_name')).toHaveValue('Nia Baru');
      // Another address, with the credentials in the same form.
      await expect(page.locator('#email')).toHaveValue('nia@example.org');
      const email = `nia-${fresh().toLowerCase()}@example.org`;
      await page.locator('#email').fill(email);
      await page.locator('#current_for_email').fill(fresh());
      await page.keyboard.press('Enter');
      await expect(page.getByRole('alert')).toContainText('salah');
      await expect(page.locator('#email')).toHaveValue(email);
      await expect(page.locator('#current_for_email')).toHaveValue('');
      await page.locator('#current_for_email').fill(first);
      await page.keyboard.press('Enter');
      await expect(page.getByRole('status')).toContainText('sudah dikirim ke alamat baru');
      await expect(page.getByText('nia@example.org', { exact: true })).toBeVisible();
      await page.getByRole('button', { name: 'Batalkan alamat baru' }).click();
      await expect(page.getByRole('status')).toContainText('dibatalkan');
      await expect(page.locator('#email')).toHaveValue('nia@example.org');
      await page.locator('#email').fill(email);
      await page.locator('#current_for_email').fill(first);
      await page.keyboard.press('Enter');
      await expect(page.getByRole('status')).toContainText('sudah dikirim ke alamat baru');

      // Opened where nobody is signed in: there by way of the sign-in page, and only the button confirms.
      await phone.context().clearCookies();
      const confirm = await mailedLink(request, email, '/account/confirm/');
      await phone.goto(confirm);
      await title(phone, 'Masuk');
      await fillSignIn(phone, 'nia', first);
      await title(phone, 'Konfirmasi alamat e-mail');
      await expect(phone.getByText(email, { exact: true })).toBeVisible();
      await page.goto(`/account?return_to=${encodeURIComponent(from)}`);
      await expect(page.getByText('Menunggu konfirmasi')).toBeVisible();
      await phone.getByRole('button', { name: 'Konfirmasi alamat ini' }).click();
      await expect(phone.getByRole('status')).toContainText('Alamat e-mail disimpan');
      await expect(phone.locator('#email')).toHaveValue(email);
      await phone.goto(confirm);
      await title(phone, 'Tautan tidak berlaku lagi');
      await page.reload();
      await expect(page.locator('#email')).toHaveValue(email);
      await expect(page.getByText('Menunggu konfirmasi')).toHaveCount(0);
      await page.getByRole('button', { name: 'Akhiri sesi lain' }).click();
      await expect(page.locator('.sessions li')).toHaveCount(1);
      await phone.goto('/account');
      await title(phone, 'Masuk');
      await other.close();

      const second = fresh();
      await page.locator('#current').fill(second);
      await fillNew(page, second);
      await expect(page.getByRole('alert')).toContainText('salah');
      await page.locator('#current').fill(first);
      await fillNew(page, second);
      await expect(page.getByRole('status')).toContainText('Kata sandi baru disimpan');
      await page.getByRole('link', { name: 'Kembali ke aplikasi' }).click();
      await expect(page).toHaveURL(/\/view\?a=1.*#part$/);
      expect(stack.seen.at(-1)).toContain('mrt3d_access');
    });

    test('forgotten, by mail, and back to the app', async ({ page, stack, request }) => {
      const email = `operator-${fresh().toLowerCase()}@example.org`;
      stack.sql(`UPDATE auth.users SET email = '${email}' WHERE login = 'operator'`);
      await page.goto(`/sign-in?return_to=${encodeURIComponent(`${stack.app}/view`)}`);
      await page.getByRole('link', { name: 'Lupa kata sandi?' }).click();
      await title(page, 'Lupa kata sandi');
      await page.locator('#login').fill('operator');
      await page.keyboard.press('Enter');
      await page.waitForURL(/done=sent/);
      await expect(page.locator('form')).toHaveCount(0);

      await page.goto(await mailedLink(request, email, '/setup/'));
      await title(page, 'Pilih kata sandi');
      await expect(page.locator('#login')).toHaveValue('operator');
      await fillNew(page, fresh());
      await page.waitForURL(`${stack.app}/`);
      expect(await page.context().cookies().then((all) => all.map((c) => c.name))).toContain('mrt3d_access');
    });
  });
}

test('a menu changes what goes back to the app, also by way of the next page', async ({ page, stack }) => {
  const from = `${stack.app}/view?a=1&b=2#part`;
  await page.goto(`/sign-in?lang=id&return_to=${encodeURIComponent(from)}`);
  await page.locator('.theme-button').click();
  await page.getByRole('menuitemradio', { name: 'Gelap' }).click();
  await page.locator('.lang-button').click();
  await page.getByRole('menuitemradio', { name: 'English' }).click();
  await page.getByRole('link', { name: 'Forgot password?' }).click();
  await title(page, 'Forgot password');
  await page.getByRole('link', { name: 'Go to sign-in' }).click();
  await fillSignIn(page, 'operator');
  await page.waitForURL(`${stack.app}/view?*`);
  const url = new URL(page.url());
  expect([Object.fromEntries(url.searchParams), url.hash]).toEqual([{ a: '1', b: '2', theme: 'dark', lang: 'en' }, '#part']);
});
