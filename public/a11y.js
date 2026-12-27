/*
 * MRT3D Sim: the accessibility panel of all five apps (web, viewer, dashboard, cms, auth): its choices, their order, their words, and
 * "Bacakan" / "Read aloud" (docs/DESIGN.md, "Accessibility choices"). Copied verbatim beside a11y.css, which has its look.
 * The app has the button in its header, opens and closes the panel, and brings `sharePref(name, value)` in its head script: that keeps a
 * choice in the cookie mrt3d_prefs and marks it on <html> as `data-<name>`; an empty value takes it back.
 */

/**
 * Names and values in the cookie, in the order of the panel. The head script of each app knows the same ones.
 * @type {Record<string, string[]>}
 */
export const CHOICES = {
  text: ['large', 'larger'],
  read: ['easy'],
  contrast: ['more'],
  motion: ['less'],
  links: ['underline'],
  focus: ['strong'],
  view: ['text'],
  announce: ['off'],
};

/** What a device asks for by itself: then it is on, and cannot be switched off here. */
const DEVICE = { contrast: '(prefers-contrast: more)', motion: '(prefers-reduced-motion: reduce)' };

/** Values of `rate` in the cookie; none is 1x. */
const RATES = ['75', '', '125', '150'];

/** @type {Record<'id' | 'en', Record<string, string>>} */
export const WORDS = {
  id: {
    title: 'Aksesibilitas',
    close: 'Tutup',
    speech: 'Bacakan',
    start: 'Bacakan halaman ini',
    pause: 'Jeda',
    resume: 'Lanjutkan',
    stop: 'Berhenti',
    rate: 'Kecepatan',
    rate_75: '0,75×',
    rate_: '1×',
    rate_125: '1,25×',
    rate_150: '1,5×',
    speech_note: 'Dengan suara dari perangkat ini. Tombol Esc menghentikannya.',
    speech_online: 'Browser ini hanya punya suara daring: teks halaman dikirim ke penyedia suaranya. Tombol Esc menghentikannya.',
    speech_own: 'Browser ini hanya punya suara daring. Halaman di sini bisa memuat data pribadi, jadi tidak dikirim ke penyedia suaranya. Suara bisa ditambahkan di pengaturan perangkat.',
    speech_none: 'Browser ini tidak punya suara berbahasa Indonesia, jadi halaman tidak bisa dibacakan. Suara bisa ditambahkan di pengaturan perangkat.',
    speech_failed: 'Suara tidak berjalan. Coba lagi, atau pakai browser lain.',
    text: 'Ukuran teks',
    text_: 'Normal',
    text_large: 'Besar',
    text_larger: 'Sangat besar',
    read: 'Mudah dibaca',
    read_note: 'Jarak huruf, kata, dan baris lebih lebar. Untuk disleksia dan siapa pun yang terbantu.',
    contrast: 'Kontras tinggi',
    motion: 'Kurangi gerakan',
    links: 'Garis bawahi tautan',
    focus: 'Penanda fokus tebal',
    view: 'Tampilan 3D sebagai teks',
    view_note: 'Berlaku di tampilan 3D.',
    announce: 'Umumkan kereta dan gangguan',
    announce_note: 'Di tampilan 3D, untuk pembaca layar dan saat dibacakan.',
    device: 'Mengikuti pengaturan perangkat',
    reset: 'Kembalikan semua',
    reset_done: 'Semua pilihan kembali seperti semula.',
    more: 'Tentang aksesibilitas',
    saved: 'Pilihan disimpan di perangkat ini dan berlaku di semua bagian MRT3D Sim, kecuali dokumentasi API.',
  },
  en: {
    title: 'Accessibility',
    close: 'Close',
    speech: 'Read aloud',
    start: 'Read this page aloud',
    pause: 'Pause',
    resume: 'Resume',
    stop: 'Stop',
    rate: 'Speed',
    rate_75: '0.75×',
    rate_: '1×',
    rate_125: '1.25×',
    rate_150: '1.5×',
    speech_note: 'With a voice of this device. The Esc key stops it.',
    speech_online: 'This browser only has an online voice: the text of the page is sent to its provider. The Esc key stops it.',
    speech_own: 'This browser only has an online voice. Pages here can hold personal data, so they are not sent to its provider. A voice can be added in the settings of the device.',
    speech_none: 'This browser has no English voice, so it cannot read the page aloud. A voice can be added in the settings of the device.',
    speech_failed: 'The voice does not work. Try again, or use another browser.',
    text: 'Text size',
    text_: 'Normal',
    text_large: 'Large',
    text_larger: 'Very large',
    read: 'Easier to read',
    read_note: 'Wider spacing between letters, words and lines. For dyslexia, and for anyone it helps.',
    contrast: 'High contrast',
    motion: 'Reduce motion',
    links: 'Underline links',
    focus: 'Strong focus ring',
    view: '3D view as text only',
    view_note: 'Takes effect in the 3D view.',
    announce: 'Announce trains and alerts',
    announce_note: 'In the 3D view, for screen readers and while it is read aloud.',
    device: 'Set by your device',
    reset: 'Reset all',
    reset_done: 'All choices are back to how they were.',
    more: 'About accessibility',
    saved: 'Saved on this device, for every part of MRT3D Sim but the API documentation.',
  },
};

// Lucide (ISC): play, pause, square, x.
const ICONS = {
  play: '<path d="M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z"/>',
  pause: '<rect x="14" y="3" width="5" height="18" rx="1"/><rect x="5" y="3" width="5" height="18" rx="1"/>',
  stop: '<rect width="18" height="18" x="3" y="3" rx="2"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
};
const icon = (name) =>
  `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;

/**
 * The panel as HTML, of our own words only. `id` tells two of them on one page apart; `menu`: under the button of the header, with a title,
 * a button to close it and the way to the accessibility page.
 * @param {'id' | 'en'} lang
 * @param {{ id: string, menu: boolean }} of
 */
export function panelHtml(lang, { id, menu }) {
  const w = WORDS[lang];
  const radios = (name, values) =>
    `<fieldset><legend>${w[name]}</legend>${values
      .map((value) => `<label><input type="radio" name="${id}-${name}" data-name="${name}" value="${value}"><span>${w[`${name}_${value}`]}</span></label>`)
      .join('')}</fieldset>`;
  const toggle = (name) => {
    const note = w[`${name}_note`];
    return `<label class="a11y-switch"><span>${w[name]}</span><input type="checkbox" role="switch" data-name="${name}"${note ? ` aria-describedby="${id}-${name}"` : ''}></label>
<p class="a11y-note" id="${id}-${name}"${note ? '' : ' hidden'}>${note ?? w.device}</p>`;
  };
  const [size, ...toggles] = Object.keys(CHOICES);
  return `${menu ? `<div class="a11y-head"><h2 id="${id}-title">${w.title}</h2><button type="button" data-do="close" aria-label="${w.close}">${icon('close')}</button></div>` : ''}
<section aria-labelledby="${id}-speech"><h3 id="${id}-speech">${w.speech}</h3>
<div class="a11y-voice"><div class="a11y-row"><button type="button" data-do="speak"></button><button type="button" data-do="stop" hidden>${icon('stop')}${w.stop}</button></div>
${radios('rate', RATES)}</div>
<p class="a11y-note" role="status"></p></section>
${radios(size, ['', ...CHOICES[size]])}
${toggles.map(toggle).join('')}
<div class="a11y-row"><button type="button" data-do="reset">${w.reset}</button>${menu ? `<a>${w.more}</a>` : ''}</div>
<p class="a11y-note">${w.saved}</p>
<p class="a11y-note" role="status"></p>`;
}

let panels = 0;

/**
 * Fills `panel` and keeps it right: in the language of <html>, with what counts there. Gives back what lets go of it.
 * @param {HTMLElement} panel
 * @param {{ more?: (lang: 'id' | 'en') => string, close?: () => void, root?: () => Element | null, stays?: () => boolean, own?: boolean }} [app]
 * `more`: the address of the accessibility page. `close`: closes the menu that the panel is in and gives the focus back to its button;
 * without both the panel stands in that page. `root`: what is read aloud, else <main>. `stays`: after the last word it goes on listening to `say`.
 * `own`: only a voice on the device, because the page shows what is not for a provider of voices.
 * @returns {() => void}
 */
export function a11yPanel(panel, { more, close, root = () => document.querySelector('main'), stays = () => false, own = false } = {}) {
  const html = document.documentElement;
  ownOnly ||= own;
  const id = `a11y-${(panels += 1)}`;
  const part = (what) => panel.querySelector(what);
  let lang;
  let late = false;

  const show = () => {
    const w = WORDS[lang];
    // The speed has no mark on <html>. In a browser that keeps no cookies the one chosen here holds.
    if (document.cookie.includes('mrt3d_prefs=')) rate = /[ ;&=]rate=(75|125|150)\b/.exec(document.cookie)?.[1] ?? '';
    for (const input of panel.querySelectorAll('input')) {
      const { name } = input.dataset;
      const now = name === 'rate' ? rate : (html.dataset[name] ?? '');
      input.checked = input.type === 'radio' ? input.value === now : (now === CHOICES[name][0]) !== (name === 'announce');
      if (!DEVICE[name]) continue;
      const byDevice = matchMedia(DEVICE[name]).matches;
      part(`#${id}-${name}`).hidden = !byDevice;
      if (byDevice) {
        input.checked = true;
        input.setAttribute('aria-disabled', 'true');
        input.setAttribute('aria-describedby', `${id}-${name}`);
      } else for (const attribute of ['aria-disabled', 'aria-describedby']) input.removeAttribute(attribute);
    }
    const voices = window.speechSynthesis?.getVoices() ?? [];
    const voice = voiceFor(lang, usable(voices));
    // The list comes a moment after the page: until then nothing says that there is none.
    const none = !voice && (late || ownOnly || voices.length > 0 || !window.speechSynthesis);
    const { speech } = html.dataset;
    // While it speaks there is a way to stop it, whatever the list says.
    part('.a11y-voice').hidden = none && !speech;
    const note = part('.a11y-voice + p');
    const words = w[none ? (voiceFor(lang, voices) ? 'speech_own' : 'speech_none') : failed ? 'speech_failed' : voice && !voice.localService ? 'speech_online' : 'speech_note'];
    if (note.textContent !== words) note.textContent = words;
    const [speak, end] = [part('[data-do="speak"]'), part('[data-do="stop"]')];
    const does = !speech ? 'start' : speech === 'paused' ? 'resume' : 'pause';
    // Only when it changes: a press is lost when what was pressed is gone before the finger is up.
    if (speak.dataset.does !== does) {
      speak.dataset.does = does;
      speak.innerHTML = icon(does === 'pause' ? 'pause' : 'play') + w[does];
    }
    if (!speech && document.activeElement === end) speak.focus();
    end.hidden = !speech;
  };
  const draw = () => {
    lang = langOf();
    panel.innerHTML = panelHtml(lang, { id, menu: !!close });
    if (close) {
      part('a').href = more(lang);
      panel.setAttribute('aria-labelledby', `${id}-title`);
    }
    show();
  };

  const onChange = ({ target: input }) => {
    const { name } = input.dataset;
    if (!name) return;
    if (name === 'rate') setRate(input.value);
    else keep(name, input.type === 'radio' ? input.value : input.checked === (name === 'announce') ? '' : CHOICES[name][0]);
    if (html.dataset.speech === 'waiting') go();
    show();
    // Larger text may have moved it out of sight.
    input.scrollIntoView({ block: 'nearest' });
  };
  const onClick = (e) => {
    if (e.target.matches('[aria-disabled]')) e.preventDefault();
    const what = e.target.closest('[data-do]')?.dataset.do;
    const { speech } = html.dataset;
    part(':scope > [role="status"]').textContent = '';
    if (what === 'close') close();
    if (what === 'stop') stop();
    if (what === 'speak' && speech && speech !== 'paused') pause();
    else if (what === 'speak') {
      // Out of the way at the first sound: what is read is under the menu. A voice that fails says so in the open menu.
      begun = () => panel.checkVisibility?.() !== false && close?.();
      if (speech) go();
      else start(root, stays);
    }
    if (what === 'reset') {
      for (const name of Object.keys(CHOICES)) keep(name, '');
      setRate('');
      show();
      part(':scope > [role="status"]').textContent = WORDS[lang].reset_done;
    }
  };

  // The language, a choice made elsewhere and the voice all show on <html>.
  const seen = new MutationObserver(() => (langOf() === lang ? show() : draw()));
  const media = Object.values(DEVICE).map((asks) => matchMedia(asks));
  const wait = setTimeout(() => {
    late = true;
    show();
  }, 2000);
  draw();
  seen.observe(html, { attributes: true });
  for (const m of media) m.addEventListener('change', show);
  // Another tab may have chosen another speed, or the other panel of this page, and Back may show the page as it was left.
  for (const back of ['focus', 'pageshow', 'a11y-rate']) addEventListener(back, show);
  window.speechSynthesis?.addEventListener?.('voiceschanged', show);
  panel.addEventListener('change', onChange);
  panel.addEventListener('click', onClick);
  // Once, however often it is added. Before any menu hears it: Esc stops the voice first. Chrome would go on speaking on the next page.
  addEventListener('keydown', onEsc, true);
  addEventListener('pagehide', stop);
  return () => {
    clearTimeout(wait);
    seen.disconnect();
    for (const m of media) m.removeEventListener('change', show);
    for (const back of ['focus', 'pageshow', 'a11y-rate']) removeEventListener(back, show);
    window.speechSynthesis?.removeEventListener?.('voiceschanged', show);
    panel.removeEventListener('change', onChange);
    panel.removeEventListener('click', onClick);
  };
}

const keep = (name, value) => window.sharePref(name, value);
const langOf = (el = document.documentElement) => (el.closest('[lang]')?.lang === 'en' ? 'en' : 'id');

/* ---------- "Bacakan": the main text of the page in a voice of the browser. No server, no key. ---------- */

/**
 * Never what somebody types, a control (but the name of a column that sorts), a menu, a picture, this panel, what is hidden, or what an app
 * marks with `data-silent`. Nor a table that only a screen reader shows: that is there to look things up in, cell by cell.
 */
const SILENT = '.a11y-panel, [data-silent], .sr-only table, table.sr-only, input, textarea, select, button:not(th button), nav, svg, canvas, video, script, style, noscript, [contenteditable]:not([contenteditable="false"]), [aria-hidden="true"]';

// One voice for the page, whatever panel started it. Its state stands on <html> as data-speech: "on", "paused", or "waiting" for `say`.
/** What is still to be read, as `reading` brings it: a block and its text nodes, each with the part of the row it stands in. */
let blocks = [].values();
/** What is still to be said of the block that is marked, and its language: a page may have a part in the other one. */
let lines = [];
let tongue = 'id';
/** What `say` brought; it goes first. */
let news = [];
/** What sounds now: kept here, or Chrome forgets it before its end. */
let sound = null;
/** Says a piece again that a browser has dropped without `end` or `error`; the second time it has failed. */
let guard = 0;
let dropped = false;
/** What the first sound brings: the menu out of the way. */
let begun = null;
let waits = () => false;
let ownOnly = false;
let failed = false;
let rate = '';

/** Android names Indonesian "in" or "ind". */
const language = (tag) => tag.toLowerCase().replace(/^in/, 'id').slice(0, 2);

/**
 * A voice on the device comes first, because an online one gets the text of the page. macOS lists joke voices before the plain ones.
 * @template {{ lang: string, name: string, localService: boolean, default: boolean }} V
 * @param {string} lang
 * @param {readonly V[]} voices
 * @returns {V | undefined}
 */
export function voiceFor(lang, voices) {
  const rank = (v) => Number(v.localService) * 4 + Number(v.default) * 2 + Number(/Samantha|Daniel/.test(v.name));
  return voices.filter((v) => language(v.lang) === lang).sort((a, b) => rank(b) - rank(a))[0];
}

const usable = (voices) => (ownOnly ? voices.filter((v) => v.localService) : voices);

/**
 * Sentence by sentence, long ones in parts, at a comma where there is one: Chrome breaks off an online voice after 14 seconds, without an event.
 * @param {string} text
 * @returns {string[]}
 */
export function pieces(text) {
  return text
    .replace(/\s+/g, ' ')
    .replace(/ (?=[.,;:!?)])/g, '')
    .replace(/\( /g, '(')
    .replace(/([.!?…]) /g, '$1\n')
    .split('\n')
    .flatMap((sentence) => sentence.match(/(?=.{121}).{40,119}[,;:](?= )|.{1,120}(?= |$)|\S+/g) ?? [])
    .map((piece) => piece.trim())
    .filter((piece) => /[\p{L}\p{N}]/u.test(piece));
}

const shown = (el) => (el.checkVisibility ? el.checkVisibility({ visibilityProperty: true }) : getComputedStyle(el).display !== 'none');

/** What stands in a row of a table, words side by side, and words for screen readers inside a sentence are said in one go. */
function inRow(el) {
  if (el.parentElement.closest('tr')) return true;
  if (!el.matches('span, b, strong, small, time')) return false;
  const { display, flexDirection } = getComputedStyle(el.parentElement);
  return /grid/.test(display) || (/flex/.test(display) && !/^column/.test(flexDirection)) || getComputedStyle(el).position === 'absolute';
}

/** The words of a block: a comma between the parts of a row, but none before a sign like "%" or after a colon. */
const words = (texts) =>
  texts.reduce((said, [text, part], i) => {
    const next = text.data.trim();
    const comma = i > 0 && part !== texts[i - 1][1] && /[^.,:;!?…]$/.test(said) && /^[\p{L}\p{N}(“±+−]/u.test(next);
    return `${said}${comma ? ',' : ''} ${next}`;
  }, '');

/**
 * The text under `root` by the block it stands in, in reading order. A block with others inside comes in parts: the first goes by the block,
 * the rest by their text. Where an inner block comes or goes, such a rest may be left out or said twice: an app gives it an element of its own.
 */
function blocksOf(root) {
  const found = new Map();
  if (!root) return found;
  let last = [];
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, (node) => {
    if (node instanceof Element) return node.matches(SILENT) || !shown(node) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
    return node.data.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
  });
  while (walk.nextNode()) {
    let block = walk.currentNode.parentElement;
    let part = null;
    for (; block !== root; block = block.parentElement) {
      if (/^(inline|contents)/.test(getComputedStyle(block).display)) continue;
      part ??= block;
      if (!inRow(block)) break;
    }
    if (last[0] !== block) found.set(found.has(block) ? walk.currentNode : block, (last = [block, []]));
    last[1].push([walk.currentNode, part]);
  }
  return found;
}

/**
 * The parts of a page that lives, from top to bottom, each as it is when the voice gets there. What has come in since goes before the next
 * one that is still there: three times in one place at most, and once less before what came in itself, so it ends however fast rows change.
 * @template K, V
 * @param {() => Map<K, V>} look what stands in the page now, in order
 * @returns {Generator<V, void>}
 */
export function* reading(look) {
  // null: the end of the page.
  const plan = [null];
  const read = new Set();
  // How often something may still come in before a block; the first look fills the page.
  const room = new Map([[null, 4]]);
  for (;;) {
    const now = look();
    const keys = [...now.keys(), null];
    while (!keys.includes(plan[0])) plan.shift();
    const next = plan[0];
    const came = keys.slice(keys.findLastIndex((key) => read.has(key)) + 1, keys.indexOf(next)).filter((key) => !plan.includes(key));
    const left = room.get(next) - 1;
    if (came.length && left >= 0) {
      for (const key of [next, ...came]) room.set(key, left);
      plan.unshift(...came);
    }
    const key = plan.shift();
    if (key === null) return;
    read.add(key);
    yield now.get(key);
  }
}

function mark(el) {
  for (const old of document.querySelectorAll('[data-spoken]')) old.removeAttribute('data-spoken');
  if (!el) return;
  el.setAttribute('data-spoken', '');
  // Beside the 3D view the text is there for the ear alone.
  if (el.closest('.sr-only')) return;
  const tall = el.getBoundingClientRect().height > innerHeight / 2;
  el.scrollIntoView({ block: tall ? 'start' : 'center', behavior: document.documentElement.dataset.motion ? 'instant' : 'smooth' });
}

function state(now) {
  if (now) document.documentElement.dataset.speech = now;
  else delete document.documentElement.dataset.speech;
}

function silence() {
  clearTimeout(guard);
  sound = null;
  speechSynthesis.cancel();
}

/** The same piece from its start. Not at once: a browser may swallow what comes right after `cancel`. */
function again() {
  silence();
  setTimeout(() => !sound && document.documentElement.dataset.speech === 'on' && go(), 60);
}

/** Says the next piece: news first, else what is left of the block, else the next block. */
function go() {
  clearTimeout(guard);
  for (let block; !news.length && !lines.length && (block = blocks.next().value); ) {
    const [el, texts] = block;
    lines = pieces(words(texts));
    if (!lines.length) continue;
    tongue = langOf(el);
    mark(el);
  }
  const from = news.length ? news : lines;
  if (!from.length) {
    if (!waits()) return stop();
    mark(null);
    return state('waiting');
  }
  const next = (sound = new SpeechSynthesisUtterance(from[0]));
  const lang = news.length ? langOf() : tongue;
  const voices = usable(speechSynthesis.getVoices());
  next.voice = voiceFor(lang, voices) ?? (ownOnly ? voiceFor(langOf(), voices) : null) ?? null;
  next.lang = next.voice?.lang ?? lang;
  next.rate = Number(rate || 100) / 100;
  next.onstart = () => {
    begun?.();
    begun = null;
  };
  next.onend = () => {
    if (sound !== next) return;
    dropped = false;
    from.shift();
    go();
  };
  next.onerror = () => {
    if (sound !== next) return;
    failed = true;
    stop();
  };
  state('on');
  // The browser would choose for itself, an online voice too.
  if (ownOnly && !next.voice) return next.onerror();
  guard = setTimeout(() => {
    if (dropped) return next.onerror();
    dropped = true;
    again();
  }, 5000 + (200 * from[0].length) / next.rate);
  speechSynthesis.speak(next);
}

function start(root, stays) {
  failed = false;
  dropped = false;
  waits = stays;
  blocks = reading(() => blocksOf(root()));
  go();
}

/** Not speechSynthesis.pause(): Android takes that for the end. The sentence begins again. */
function pause() {
  silence();
  state('paused');
}

function stop() {
  if (!document.documentElement.dataset.speech) return;
  silence();
  blocks = [].values();
  lines = [];
  news = [];
  mark(null);
  state('');
}

function setRate(value) {
  rate = value;
  keep('rate', value);
  // It leaves no mark on <html>, where every panel looks.
  dispatchEvent(new Event('a11y-rate'));
  if (document.documentElement.dataset.speech === 'on') again();
}

/**
 * News of the page, like a train that comes in: said after the sentence that sounds, and only while "Bacakan" is on.
 * @param {string} text
 * @returns {void}
 */
export function say(text) {
  const { speech } = document.documentElement.dataset;
  if (speech !== 'on' && speech !== 'waiting') return;
  news.push(...pieces(text));
  if (speech === 'waiting') go();
}

function onEsc(e) {
  if (e.key !== 'Escape' || !document.documentElement.dataset.speech) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  stop();
}
