// The language, theme and account menus (decisions 143, 156 and 252): WAI-ARIA menu button, with `menuitemradio` items in
// the first two. Enter, Space and ↓ open, arrows move, Enter and Space choose, Esc closes. Every page works without this
// file.
const html = document.documentElement;
const current = {
  lang: () => html.lang,
  theme: () => html.dataset.theme ?? 'system',
};

function store(name, value) {
  sharePref(name, value);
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
  // A new tab opens without the click below.
  for (const link of document.querySelectorAll('a[data-app]')) link.href = changed(link.href);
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
  const items = [...root.querySelectorAll('[role^=menuitem]')];
  const isOpen = () => !menu.hidden;

  const choices = items.filter((item) => item.dataset.value);
  const setOpen = (open) => {
    menu.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
  };
  const show = () => {
    setOpen(true);
    for (const item of choices) item.setAttribute('aria-checked', String(item.dataset.value === current[name]()));
    (choices.find((item) => item.getAttribute('aria-checked') === 'true') ?? items[0]).focus();
  };
  const close = () => {
    setOpen(false);
    button.focus();
  };
  const choose = (item) => {
    store(name, item.dataset.value);
    apply[name](item.dataset.value);
    handOver(name, item.dataset.value);
    close();
  };

  for (const item of choices) item.addEventListener('click', () => choose(item));
  button.addEventListener('click', () => (isOpen() ? setOpen(false) : show()));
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
    else if (event.key === 'Enter' || event.key === ' ') items[at].click();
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

// Decision 255: what is typed into a field for credentials can be looked at, and is hidden again before it is sent.
for (const button of document.querySelectorAll('.reveal')) {
  const field = document.getElementById(button.getAttribute('aria-controls'));
  const hidden = field.type;
  const show = (on) => {
    field.type = on ? 'text' : hidden;
    button.setAttribute('aria-pressed', String(on));
  };
  button.addEventListener('click', () => show(button.getAttribute('aria-pressed') === 'false'));
  field.form.addEventListener('submit', () => show(false));
}

// A form goes once, and its button says that it is on its way.
for (const form of document.querySelectorAll('form')) {
  form.addEventListener('submit', (event) => {
    if (form.querySelector('[aria-busy]')) event.preventDefault();
    else event.submitter?.setAttribute('aria-busy', 'true');
  });
}
// A browser that comes back may show the page as it was left; the head script has just set what was chosen elsewhere.
addEventListener('pageshow', (event) => {
  for (const button of document.querySelectorAll('[aria-busy]')) button.removeAttribute('aria-busy');
  if (!event.persisted) return;
  for (const name of ['theme', 'lang']) handOver(name, current[name]());
});
