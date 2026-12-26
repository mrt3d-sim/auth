import type { Page } from '@playwright/test';
import { DISCLAIMER_EN, DISCLAIMER_ID, type Stack, expect, fillNew, fillSignIn, newLink, noSeriousProblem, share, shared, test } from '../auth.ts';

/** Every page, and every state that only a problem shows. */
async function everyPage(page: Page, stack: Stack, look: (name: string) => Promise<void>): Promise<void> {
  const paths = ['/sign-in', '/sign-in?problem=google_unknown', '/signed-out', '/nope', '/forgot', '/forgot?done=sent'];
  paths.push('/google/callback');
  for (const path of paths) {
    await page.goto(path);
    await look(path);
  }
  for (const kind of ['invitations', 'setup'] as const) {
    const link = newLink(stack, kind, kind === 'setup' ? 'owner' : 'nia');
    await page.goto(link);
    await look(kind);
    await page.locator('#again').evaluate((field) => field.removeAttribute('required'));
    if (kind === 'invitations') await page.locator('#display_name').fill('Nia');
    await page.locator('#password').fill('long enough for the rule');
    await page.locator('form .btn-primary').click();
    await expect(page.getByRole('alert')).toBeVisible();
    await look(`${kind} refused`);
    stack.sql(`UPDATE auth.${kind === 'setup' ? 'setup_links' : kind} SET revoked_at = now()`);
    await page.goto(link);
    await look(`${kind} revoked`);
  }
  await page.goto(newLink(stack, 'setup', 'operator'));
  await fillNew(page, 'long enough for the rule');
  await page.waitForURL(`${stack.app}/`);
  for (const path of ['/account', '/account?done=name', '/account?problem=renewed']) {
    await page.goto(path);
    await look('account');
  }
  stack.sql(`INSERT INTO auth.pending_emails (user_id, email, code_hash, expires_at)
    SELECT id, '${'long'.repeat(12)}@example.org', sha256('a'), now() + interval '1 hour' FROM auth.users WHERE login = 'operator'`);
  for (const path of ['/account', '/account?problem=email_not_sent', '/account/confirm/a', '/account/confirm/b']) {
    await page.goto(path);
    await look(`${path} waiting`);
  }
  // Linked, then with Google alone: first credentials, and later the way to them.
  for (const change of ["google_sub = 'a'", 'credential_hash = NULL']) {
    stack.sql(`UPDATE auth.users SET ${change} WHERE login = 'operator'`);
    await page.goto('/account?problem=google_last');
    await look(`account ${change}`);
  }
  stack.sql("UPDATE auth.sessions SET method = 'google'");
  await page.goto('/account');
  await look('account without credentials');
  await page.context().clearCookies({ name: 'mrt3d_access' });
  await page.goto('/sign-in');
  for (let tries = 0; tries < 6; tries++) {
    await fillSignIn(page, 'owner', 'not the right one');
    await expect(page.getByRole('alert')).toBeVisible();
    if (tries === 0) await look('wrong');
  }
  await look('limit');
  await page.locator('#login').evaluate((field) => field.remove());
  await page.locator('form .btn-primary').click();
  await look('bad form');
  stack.sql('ALTER TABLE auth.users RENAME TO away');
  await page.goto('/sign-in');
  await fillSignIn(page, 'owner');
  await expect(page.locator('.status')).toHaveText('503');
  await look('no database');
  stack.sql('ALTER TABLE auth.away RENAME TO users');
}

/** Accessibility choices for the open page, as if made in another tab. */
async function choose(page: Page, stack: Stack, value: string): Promise<void> {
  await share(page, stack, value);
  await page.evaluate(() => dispatchEvent(new Event('focus')));
}

/** What somebody cannot read: text outside of the window or of the control that it stands in. Runs in the page. */
const lost = (): string[] => {
  const found = document.documentElement.scrollWidth > innerWidth ? ['the page is too wide'] : [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const [text, parent] = [walk.currentNode, walk.currentNode.parentElement!];
    if (!text.nodeValue!.trim() || !parent.checkVisibility() || parent.closest('svg, .tip, .sr-only, .skip-link')) continue;
    const range = document.createRange();
    range.selectNodeContents(text);
    const box = (parent.closest('.btn, .chip, .disclaimer') ?? document.body).getBoundingClientRect();
    for (const { left, right, top, bottom } of range.getClientRects()) {
      if (left < box.left || right > box.right + 1 || top < box.top - 1 || bottom > box.bottom + 1) found.push(text.nodeValue!.trim());
    }
  }
  return found;
};

for (const lang of ['id', 'en'] as const) {
  test(`the disclaimer is one line in sight on every page, and nothing is too wide, or lost with the largest text (${lang})`, async ({ page, stack }) => {
    test.slow();
    const own = page.viewportSize()!;
    await page.addInitScript((l) => localStorage.setItem('lang', l), lang);
    await everyPage(page, stack, async (name) => {
      const bar = page.getByTestId('disclaimer');
      await expect(bar, name).toHaveText(lang === 'id' ? DISCLAIMER_ID : DISCLAIMER_EN, { useInnerText: true });
      const found = await bar.evaluate(async (element) => {
        // Until then the text is in another font, which is wider.
        await document.fonts.ready;
        const box = element.getBoundingClientRect();
        const text = element.querySelector('p')?.getBoundingClientRect();
        const top = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        return {
          bottom: Math.round(innerHeight - box.bottom),
          height: Math.round(box.height),
          onTop: element.contains(top),
          fits: text !== undefined && text.height < 32 && text.right <= innerWidth,
          tooWide: document.documentElement.scrollWidth - innerWidth,
          // The account page may scroll. Everywhere else the form has to fit, below the picture on a phone too.
          tooHigh: location.pathname === '/account'
            ? 0
            : Math.max((document.querySelector('.column')?.getBoundingClientRect().bottom ?? Infinity) - box.top, 0),
        };
      });
      expect(found, name).toEqual({ bottom: 0, height: 32, onTop: true, fits: true, tooWide: 0, tooHigh: 0 });

      await choose(page, stack, 'text=larger&read=easy');
      for (const size of [own, { width: 640, height: 400 }, { width: 320, height: 640 }]) {
        await page.setViewportSize(size);
        expect(await page.evaluate(lost), `${name} with the largest text, ${size.width} px`).toEqual([]);
        await expect(bar).toBeInViewport({ ratio: 1 });
      }
      await page.setViewportSize(own);
      await choose(page, stack, '');
    });
  });
}

for (const [theme, picture, time] of [
  ['light', 'street-evening.webp', '18.02'],
  ['dark', 'street-night.webp', '19.30'],
] as const) {
  test(`the street stands beside the form, above it on a phone, and only its ${theme} picture is loaded`, async ({ page, stack }) => {
    const loaded: string[] = [];
    page.on('response', (response) => {
      if (response.url().endsWith('.webp')) loaded.push(response.url());
    });
    // With the theme of the device, then with a chosen one against it.
    for (const [device, path] of [[theme, '/sign-in'], [theme === 'dark' ? 'light' : 'dark', `/sign-in?theme=${theme}`]] as const) {
      await page.goto('about:blank');
      await page.emulateMedia({ colorScheme: device });
      loaded.length = 0;
      await page.goto(path);
      await page.waitForLoadState('networkidle');
      expect(loaded, path).toEqual([`${stack.auth}/assets/${picture}`]);
      await expect(page.locator('figcaption')).toHaveText(`Pintu Masuk A, ${time} WIB © OpenStreetMap contributors`, { useInnerText: true });
    }
    const file = await page.request.get(`/assets/${picture}`);
    expect(file.ok()).toBe(true);
    expect((await file.body()).length).toBeLessThanOrEqual(120_000);

    const box = (selector: string) => page.locator(selector).evaluate((element) => element.getBoundingClientRect().toJSON() as DOMRect);
    const [header, form, street, disclaimer] = [await box('.header'), await box('.column'), await box('.street'), await box('.disclaimer')];
    expect(form.width).toBeLessThanOrEqual(360);
    expect(street.top).toBe(header.bottom);
    if ((page.viewportSize()?.width ?? 0) >= 900) {
      expect(street.left).toBe(disclaimer.width / 2);
      expect(street.right).toBe(disclaimer.right);
      expect(street.bottom).toBe(disclaimer.top);
      expect(form.right).toBeLessThan(street.left);
    } else {
      expect(street.width).toBe(disclaimer.width);
      expect(Math.round(street.height)).toBe(169);
      expect(form.top).toBeGreaterThan(street.bottom);
    }
  });
}

for (const theme of ['light', 'dark'] as const) {
  test(`axe finds nothing serious on any page (${theme})`, async ({ page, stack }) => {
    // Each page twice: on a busy machine more than `slow` allows.
    test.setTimeout(240_000);
    await page.addInitScript((t) => localStorage.setItem('theme', t), theme);
    const both = async (name: string): Promise<void> => {
      await noSeriousProblem(page, name);
      await choose(page, stack, 'contrast=more');
      await noSeriousProblem(page, `${name}, high contrast`);
      await choose(page, stack, '');
    };
    await everyPage(page, stack, both);
    for (const menu of ['lang', 'theme', 'a11y']) {
      await page.goto('/sign-in');
      await page.locator(`.${menu}-button`).click();
      await both(`${menu} menu`);
    }
  });
}

test('language and theme: menus, addresses from the other apps, and no flash', async ({ page, stack }) => {
  const back = encodeURIComponent(`${stack.app}/view`);
  // Decision 580: a page that is only shown writes nothing.
  await page.goto('/sign-in');
  expect(await shared(page)).toBeUndefined();
  await page.goto(`/sign-in?theme=dark&lang=en&return_to=${back}`);
  await expect(page).toHaveURL(`${stack.auth}/sign-in?return_to=${back}`);
  await expect(page).toHaveTitle('Sign in · MRT3D Sim');
  expect(await shared(page)).toBe('theme=dark&lang=en');
  const html = page.locator('html');
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await expect(html).toHaveAttribute('lang', 'en');

  // What somebody has typed stays.
  await page.getByLabel('Username').fill('typed');
  const pick = async (menu: 'lang' | 'theme', item: string): Promise<void> => {
    await page.locator(`.${menu}-button`).click();
    await page.getByRole('menuitemradio', { name: item, exact: true }).click();
    await expect(page.locator(`.${menu}-button`)).toHaveAttribute('aria-expanded', 'false');
    await expect(page.locator(`.${menu}-button`)).toBeFocused();
  };
  await pick('lang', 'Bahasa Indonesia');
  await expect(html).toHaveAttribute('lang', 'id');
  await expect(page).toHaveTitle('Masuk · MRT3D Sim');
  await expect(page.getByLabel('Nama pengguna')).toHaveValue('typed');
  // The server knows it as well, so the next page is right from its first byte.
  const source = await page.request.get('/sign-in').then((response) => response.text());
  expect(source).toContain('<html lang="id"');
  await pick('theme', 'Terang');
  await expect(html).toHaveAttribute('data-theme', 'light');
  await pick('theme', 'Ikuti sistem');
  await expect(html).not.toHaveAttribute('data-theme');
  expect(await shared(page)).toBe('theme=system&lang=id');

  // Back from another app, where somebody chose something else, a browser can show this page as it was left.
  await share(page, stack, 'theme=dark&lang=en&text=large');
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await expect(page).toHaveTitle('Sign in · MRT3D Sim');
  await expect(page.getByLabel('Username')).toHaveValue('typed');
  await expect(page.locator('[name=return_to]').first()).toHaveValue(`${stack.app}/view?theme=dark&lang=en`);
  await page.locator('.theme-button').click();
  await expect(page.getByRole('menuitemradio', { checked: true })).toHaveText('Dark', { useInnerText: true });

  // An address from the history may name an older choice: the cookie counts. The link follows the menu, for a new tab.
  await page.goto(`/signed-out?return_to=${encodeURIComponent(`${stack.app}/view?theme=light&lang=id`)}`);
  const link = page.locator('a.btn[data-app]');
  await expect(link).toHaveAttribute('href', `${stack.app}/view?theme=dark&lang=en`);
  await pick('theme', 'Light');
  await expect(link).toHaveAttribute('href', `${stack.app}/view?theme=light&lang=en`);
  // Decision 636: what only other apps know stays in the cookie.
  expect(await shared(page)).toBe('theme=light&lang=en&text=large');

  // Before the first paint: the head script has run when the body starts.
  await page.addInitScript(() => {
    new MutationObserver((_, observer) => {
      if (!document.body) return;
      const { dataset, lang } = document.documentElement;
      dataset['seen'] = `${dataset['theme'] ?? 'none'} ${lang}`;
      observer.disconnect();
    }).observe(document, { childList: true, subtree: true });
  });
  for (const [cookie, own, seen] of [
    ['theme=dark&lang=en', { theme: 'light', lang: 'id' }, 'dark en'],
    // Each of the two on its own, and nonsense counts as nothing.
    ['theme=system&lang=fr', { theme: 'light', lang: 'id' }, 'none id'],
    ['theme=neon&lang=en', { theme: 'light', lang: 'id' }, 'light en'],
  ] as const) {
    await share(page, stack, cookie);
    await page.evaluate((copy) => Object.assign(localStorage, copy), own);
    await page.reload();
    await expect(html).toHaveAttribute('data-seen', seen);
    expect(await shared(page)).toBe(cookie);
  }
});

test('on a sub-domain a menu writes the cookie for every app of the domain', async ({ page, stack }) => {
  // Without a name server and a certificate: the browser asks a hosted address and gets the pages of this service.
  const hosted = 'https://auth.sim.example.org';
  await page.route(`${hosted}/**`, async (route) => {
    const response = await route.fetch({ url: route.request().url().replace(hosted, stack.auth) });
    await route.fulfill({ response });
  });
  await page.goto(`${hosted}/sign-in`);
  await page.locator('.theme-button').click();
  await page.getByRole('menuitemradio', { name: 'Gelap' }).click();
  const cookies = await page.context().cookies();
  expect(cookies).toEqual([
    expect.objectContaining({ name: 'mrt3d_prefs', value: 'theme=dark', domain: '.sim.example.org', path: '/', secure: true, sameSite: 'Lax' }),
  ]);
  expect((cookies[0]?.expires ?? 0) - Date.now() / 1000).toBeCloseTo(31_536_000, -2);
});

test('keyboard only: change the theme, then sign in', async ({ page, stack }) => {
  const press = async (...keys: string[]): Promise<void> => {
    for (const key of keys) await page.keyboard.press(key);
  };
  await page.goto('/sign-in');
  await expect(page.locator('#login')).toBeFocused();
  await page.locator('.skip-link').focus();
  await press('Tab');
  await expect(page.locator('.brand')).toBeFocused();
  await press('Tab');
  await expect(page.locator('.lang-button')).toBeFocused();
  await press('Tab');
  await expect(page.locator('.theme-button')).toBeFocused();
  await press('Enter');
  await expect(page.locator('[data-menu=theme] [aria-checked=true]')).toBeFocused();
  await press('ArrowUp', 'Enter');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await press('ArrowDown', 'Escape');
  await expect(page.locator('.theme-button')).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('.theme-button')).toBeFocused();
  await press('Tab', 'Tab');
  await expect(page.locator('#login')).toBeFocused();
  await page.keyboard.type('owner');
  await press('Tab');
  await page.keyboard.type(process.env['AUTH_E2E_INPUT'] ?? '');
  await press('Tab');
  await expect(page.locator('.reveal')).toBeFocused();
  await press('Tab');
  await expect(page.locator('form .btn-primary')).toBeFocused();
  await press('Enter');
  await page.waitForURL(`${stack.app}/admin?theme=dark`);
});
