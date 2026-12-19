// The language and theme menus (decisions 143 and 156): WAI-ARIA menu button with `menuitemradio` items. Enter, Space
// and ↓ open, arrows move, Enter selects, Esc closes. Everything else on the pages works without this file.
const html = document.documentElement;
const current = {
  lang: () => html.lang,
  theme: () => html.dataset.theme ?? 'system',
};

function store(name, value) {
  try {
    localStorage.setItem(name, value);
  } catch {
    // A browser that keeps nothing still switches this page.
  }
}

const apply = {
  lang(value) {
    html.lang = value;
    document.title = value === 'id' ? html.dataset.titleId : html.dataset.titleEn;
    document.cookie = `lang=${value}; path=/; max-age=31536000; samesite=lax`;
  },
  theme(value) {
    const change = () => {
      if (value === 'system') delete html.dataset.theme;
      else html.dataset.theme = value;
    };
    // Decision 144: a fade of 200 ms (app.css), and none with reduced motion.
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (document.startViewTransition && !still) document.startViewTransition(change);
    else change();
  },
};

// Decision 144: what somebody changes here goes back to the app with them, also by way of another page of this service.
function handOver(name, value) {
  const changed = (address) => {
    const url = new URL(address);
    if (url.origin !== location.origin) url.searchParams.set(name, value);
    return url.href;
  };
  for (const field of document.querySelectorAll('input[name=return_to]')) field.value = changed(field.value);
  for (const link of document.querySelectorAll('a[href*="return_to="]')) {
    const url = new URL(link.href);
    const to = url.searchParams.get('return_to');
    if (url.origin !== location.origin || !to) continue;
    url.searchParams.set('return_to', changed(to));
    link.href = url.href;
  }
}

for (const root of document.querySelectorAll('.menu-root')) {
  const name = root.dataset.menu;
  const button = root.querySelector('button');
  const menu = root.querySelector('.menu');
  const items = [...root.querySelectorAll('[role=menuitemradio]')];
  const isOpen = () => !menu.hidden;

  const mark = () => {
    for (const item of items) item.setAttribute('aria-checked', String(item.dataset.value === current[name]()));
  };
  const setOpen = (open) => {
    menu.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
  };
  const show = () => {
    setOpen(true);
    items.find((item) => item.ariaChecked === 'true')?.focus();
  };
  const close = () => {
    setOpen(false);
    button.focus();
  };
  const choose = (item) => {
    store(name, item.dataset.value);
    apply[name](item.dataset.value);
    handOver(name, item.dataset.value);
    for (const other of items) other.setAttribute('aria-checked', String(other === item));
    close();
  };

  mark();
  button.addEventListener('click', () => (isOpen() ? setOpen(false) : show()));
  for (const item of items) item.addEventListener('click', () => choose(item));
  for (const type of ['pointerdown', 'focusin']) {
    addEventListener(type, (event) => {
      if (isOpen() && !root.contains(event.target)) setOpen(false);
    });
  }
  root.addEventListener('keydown', (event) => {
    const at = items.indexOf(event.target);
    const last = items.length - 1;
    if (event.key === 'Tab') return setOpen(false);
    if (event.key === 'Escape' && isOpen()) close();
    else if (event.key === 'ArrowDown' && at < 0) show();
    else if (at < 0) return;
    else if (event.key === 'Enter' || event.key === ' ') choose(items[at]);
    else if (event.key === 'ArrowDown') items[at === last ? 0 : at + 1].focus();
    else if (event.key === 'ArrowUp') items[at === 0 ? last : at - 1].focus();
    else if (event.key === 'Home') items[0].focus();
    else if (event.key === 'End') items[last].focus();
    else return;
    event.preventDefault();
  });
}

// Decision 144: a link to another app carries the theme and the language.
for (const link of document.querySelectorAll('a[data-app]')) {
  link.addEventListener('click', () => {
    const url = new URL(link.href);
    for (const name of ['theme', 'lang']) url.searchParams.set(name, current[name]());
    link.href = url.href;
  });
}
