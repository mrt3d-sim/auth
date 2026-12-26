import type { Page } from '@playwright/test';
import { type Stack, expect, fillSignIn, share, shared, test } from '../auth.ts';

/** Every choice of the panel, as in public/a11y.js. */
const ALL = { text: 'larger', read: 'easy', contrast: 'more', motion: 'less', links: 'underline', focus: 'strong', view: 'text', announce: 'off' };
/** What counts on the page: the attributes that the styles read. */
const shown = (page: Page) =>
  page.evaluate(
    (names) => Object.fromEntries(Object.entries(document.documentElement.dataset).filter(([name]) => names.includes(name))),
    Object.keys(ALL),
  );
const button = (page: Page) => page.getByRole('button', { name: 'Aksesibilitas' });
const panel = (page: Page) => page.getByRole('dialog', { name: /^(Aksesibilitas|Accessibility)$/ });

async function account(page: Page, stack: Stack): Promise<void> {
  await page.goto('/sign-in');
  await fillSignIn(page, 'owner');
  await page.waitForURL(`${stack.app}/**`);
  await page.goto('/account');
}

/** A voice that writes down what it says; each piece takes `ms`. */
const voice = (ms: number): void => {
  const said: string[] = [];
  let timer = 0;
  const speechSynthesis = {
    getVoices: () => [{ lang: 'id-ID', name: 'Voice', localService: true, default: true }],
    speak(piece: { text: string; onstart(): void; onend(): void }) {
      said.push(piece.text);
      timer = window.setTimeout(() => {
        piece.onstart();
        timer = window.setTimeout(() => piece.onend(), ms);
      }, 1);
    },
    cancel: () => clearTimeout(timer),
  };
  Object.defineProperty(window, 'speechSynthesis', { value: speechSynthesis });
  class SpeechSynthesisUtterance {
    text: string;
    constructor(text: string) {
      this.text = text;
    }
  }
  Object.assign(window, { said, SpeechSynthesisUtterance });
};

test('every choice counts at once and before the first paint of the next page, and one press takes all of them back', async ({ page, stack }) => {
  await share(page, stack, 'theme=dark&lang=en&rate=125');
  await page.goto('/sign-in');
  await page.locator('#login').fill('typed');
  await page.locator('.a11y-button').click();
  await panel(page).getByRole('radio', { name: 'Very large' }).check();
  for (const one of await panel(page).getByRole('switch').all()) await one.click();
  expect(await shown(page)).toEqual(ALL);
  expect(await shared(page)).toBe(`theme=dark&lang=en&rate=125&${new URLSearchParams(ALL)}`);
  await expect(page.locator('#login')).toHaveValue('typed');

  // Without the files only the script in the head can have set them.
  await page.route('**/*.js', (route) => route.abort());
  await page.goto('/nope');
  expect(await shown(page)).toEqual(ALL);
  await page.unroute('**/*.js');

  await page.goto('/sign-in');
  await page.locator('.a11y-button').click();
  await expect(panel(page).getByRole('radio', { name: 'Very large' })).toBeChecked();
  await panel(page).getByRole('button', { name: 'Reset all' }).click();
  await expect(panel(page).getByRole('status').last()).toHaveText('All choices are back to how they were.');
  expect(await shown(page)).toEqual({});
  expect(await shared(page)).toBe('theme=dark&lang=en');
});

test('what the device asks for is on and is not kept, and an open page follows a choice made elsewhere', async ({ page, stack }) => {
  await page.emulateMedia({ reducedMotion: 'reduce', contrast: 'more' });
  await page.goto('/sign-in');
  expect(await shown(page)).toEqual({ contrast: 'more', motion: 'less' });
  await page.emulateMedia({ reducedMotion: 'no-preference', contrast: 'no-preference' });
  await expect.poll(() => shown(page)).toEqual({});
  expect(await shared(page)).toBeUndefined();
  // Nonsense counts as nothing.
  await share(page, stack, 'text=large&read=hard&links=underline');
  await page.evaluate(() => dispatchEvent(new Event('focus')));
  expect(await shown(page)).toEqual({ text: 'large', links: 'underline' });
});

test('a new theme fades, and does not with less motion from the panel', async ({ page, stack }) => {
  await page.addInitScript(() => {
    const counted = Object.assign(window, { fades: 0 });
    const start = document.startViewTransition.bind(document);
    document.startViewTransition = (change) => {
      counted.fades += 1;
      return start(change);
    };
  });
  const fadesFor = async (theme: string): Promise<number> => {
    await page.goto('/sign-in');
    await page.locator('.theme-button').click();
    await page.getByRole('menuitemradio', { name: theme }).click();
    return page.evaluate(() => (window as unknown as { fades: number }).fades);
  };
  expect(await fadesFor('Gelap')).toBe(1);
  await share(page, stack, 'motion=less');
  expect(await fadesFor('Terang')).toBe(0);
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
});

test('the panel with the keyboard alone; Esc stops the voice first, then closes', async ({ page }) => {
  await page.addInitScript(voice, 60_000);
  await page.goto('/sign-in');
  await page.locator('.theme-button').focus();
  await page.keyboard.press('Tab');
  await expect(button(page)).toBeFocused();
  await expect(button(page)).toHaveAttribute('aria-expanded', 'false');
  await page.keyboard.press('Enter');
  await expect(button(page)).toHaveAttribute('aria-expanded', 'true');
  await expect(panel(page)).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(panel(page).getByRole('button', { name: 'Tutup' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(panel(page).getByRole('button', { name: 'Bacakan halaman ini' })).toBeFocused();
  for (const [key, name, value] of [['ArrowRight', 'Kecepatan', '1,25×'], ['ArrowRight', 'Ukuran teks', 'Besar']] as const) {
    await page.keyboard.press('Tab');
    await page.keyboard.press(key);
    await expect(panel(page).getByRole('group', { name }).getByRole('radio', { name: value, exact: true })).toBeChecked();
  }
  await page.keyboard.press('Tab');
  await page.keyboard.press('Space');
  await expect(panel(page).getByRole('switch', { name: 'Mudah dibaca' })).toBeChecked();
  expect(await shared(page)).toBe('rate=125&text=large&read=easy');

  // The panel makes way for what is read, and opens over it.
  const html = page.locator('html');
  await panel(page).getByRole('button', { name: 'Bacakan halaman ini' }).press('Enter');
  await expect(html).toHaveAttribute('data-speech', 'on');
  await expect(button(page)).toBeFocused();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Escape');
  await expect(html).not.toHaveAttribute('data-speech');
  await expect(panel(page)).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(panel(page)).toBeHidden();
  await expect(button(page)).toBeFocused();

  for (const leave of [() => page.locator('h1').click(), () => page.locator('#login').focus()]) {
    await button(page).click();
    await expect(panel(page)).toBeVisible();
    await leave();
    await expect(panel(page)).toBeHidden();
  }
});

test('"Bacakan" reads the page and never what somebody typed', async ({ page }) => {
  await page.addInitScript(voice, 5);
  await page.goto('/sign-in');
  await page.locator('#login').fill('typed');
  await page.locator('#password').fill('typed');
  await page.locator('.reveal').click();
  await button(page).click();
  await panel(page).getByRole('button', { name: 'Bacakan halaman ini' }).click();
  await expect(page.locator('html')).not.toHaveAttribute('data-speech');
  const said = await page.evaluate(() => (window as unknown as { said: string[] }).said);
  expect(said.slice(0, 4)).toEqual(['Masuk', 'Satu akun untuk semua aplikasi MRT3D Sim.', 'Nama pengguna', 'Kata sandi']);
  expect(said).toContain('Lupa kata sandi?');
  expect(said.join(' ')).not.toContain('typed');
});

for (const lang of ['id', 'en'] as const) {
  test(`320 px and the largest text: the header keeps every control and its 44 px, in the order of all apps (${lang})`, async ({ page, stack }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    await share(page, stack, `lang=${lang}&text=larger&read=easy`);
    const row = () =>
      page.locator('.header').evaluate((header) => {
        let before = 0;
        return [...header.querySelectorAll(':scope > a, :scope > * > button')].filter((control) => control.checkVisibility()).map((control) => {
          const { left, right, width, height } = control.getBoundingClientRect();
          const fits = left >= before && right <= innerWidth && width >= 44 && height >= 44;
          before = right;
          return `${control.classList[control.classList.length - 1]} ${fits}`;
        });
      });
    const start = ['brand true', 'lang-button true', 'theme-button true', 'a11y-button true'];
    await page.goto('/nope');
    expect(await row()).toEqual([...start, 'sign-in true']);
    await account(page, stack);
    expect(await row()).toEqual([...start, 'account-button true']);
  });
}

// 640 × 400 is a window of 1280 × 800 at 200 %.
for (const [width, height] of [[320, 640], [390, 844], [640, 400], [1280, 800]] as const) {
  test(`with the largest text every control is in reach and its strong focus ring is whole, ${width}x${height}`, async ({ page, stack }) => {
    await page.setViewportSize({ width, height });
    await share(page, stack, 'text=larger&read=easy&focus=strong');
    await account(page, stack);
    /** What the header, the disclaimer or an edge cuts off. */
    const cut = (within: string) =>
      page.evaluate((selector) => {
        const [header, bar] = ['.header', '.disclaimer'].map((name) => document.querySelector(name)!.getBoundingClientRect());
        const found: string[] = [];
        for (const control of document.querySelectorAll<HTMLElement>(`${selector} :is(a, button, input:not([type=hidden]))`)) {
          if (!control.checkVisibility()) continue;
          control.focus();
          const { outlineWidth, outlineOffset } = getComputedStyle(control);
          const reach = parseFloat(outlineWidth) + parseFloat(outlineOffset);
          const { left, right, top, bottom } = control.getBoundingClientRect();
          const box = selector === '.header' ? { top: 0, bottom: header!.bottom } : { top: header!.bottom, bottom: bar!.top };
          const whole = outlineWidth === '4px' && left >= reach && right + reach <= innerWidth && top - reach >= box.top && bottom + reach <= box.bottom;
          if (!whole) found.push(`${control.className} ${control.id} ${control.textContent!.trim()}`);
        }
        return found;
      }, within);
    // A key was the last thing used, so the focus shows.
    await page.keyboard.press('Tab');
    expect(await cut('.header')).toEqual([]);
    expect(await cut('main')).toEqual([]);
    await button(page).press('Enter');
    expect(await cut('#menu-a11y')).toEqual([]);
    await page.keyboard.press('Escape');
    for (const menu of ['lang', 'theme', 'account']) {
      await page.locator(`button.${menu}-button`).click();
      await expect(page.getByRole('menu')).toBeInViewport({ ratio: 1 });
      await page.keyboard.press('Escape');
    }
  });
}
