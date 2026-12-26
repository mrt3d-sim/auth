// Before any style: language, theme and accessibility choices on <html>, so the first paint is already right (NFR-09, decision 103).
// Decision 580: what the address names counts once and leaves the address bar; then the cookie that all apps share, which
// tells the server the language, too; then the copy of this service. Other parameters stay.
(function () {
  const d = document.documentElement;
  const q = new URLSearchParams(location.search);
  const known = { theme: ['light', 'dark', 'system'], lang: ['id', 'en'] };
  // What was chosen on this page, for a browser that keeps no cookie: there it holds until the page is loaded again.
  let kept = '';
  const shared = () => new URLSearchParams(/(?:^|; )mrt3d_prefs=([^;]*)/.exec(document.cookie)?.[1] ?? kept);
  // The accessibility choices (decision 635), as in a11y.js: a test compares them. They are in the cookie only.
  const choices = {
    text: ['large', 'larger'],
    read: ['easy'],
    contrast: ['more'],
    motion: ['less'],
    links: ['underline'],
    focus: ['strong'],
    view: ['text'],
    announce: ['off'],
  };
  // What the system asks for is on, whatever the cookie says.
  const system = { contrast: matchMedia('(prefers-contrast: more)'), motion: matchMedia('(prefers-reduced-motion: reduce)') };
  const mark = () => {
    const prefs = shared();
    for (const [name, values] of Object.entries(choices)) {
      const value = values.includes(prefs.get(name)) ? prefs.get(name) : system[name]?.matches && values[0];
      if (value) d.dataset[name] = value;
      else delete d.dataset[name];
    }
  };
  // An empty value takes a choice back.
  window.sharePref = (name, value) => {
    const prefs = shared();
    if (value) prefs.set(name, value);
    else prefs.delete(name);
    kept = String(prefs);
    // Every app has a sub-domain of one domain. On localhost there is none, and ports make no difference.
    const domain = location.hostname.split('.').slice(1).join('.');
    document.cookie =
      `mrt3d_prefs=${prefs}; path=/; max-age=31536000; samesite=lax` +
      (domain && `; domain=${domain}`) +
      (location.protocol === 'https:' ? '; secure' : '');
    mark();
  };
  const choice = (name) => {
    const is = (value) => known[name].includes(value);
    const asked = q.get(name);
    if (is(asked)) sharePref(name, asked);
    const value = is(asked) ? asked : shared().get(name);
    try {
      if (!is(value)) return localStorage.getItem(name);
      localStorage.setItem(name, value);
    } catch {
      // A browser that keeps nothing.
    }
    return value;
  };
  const show = () => {
    const theme = choice('theme');
    const lang = choice('lang');
    if (theme === 'light' || theme === 'dark') d.dataset.theme = theme;
    else delete d.dataset.theme;
    if (lang === 'id' || lang === 'en') {
      d.lang = lang;
      document.title = lang === 'id' ? d.dataset.titleId : d.dataset.titleEn;
    }
    mark();
  };
  show();
  d.classList.add('js');
  if (q.has('theme') || q.has('lang')) {
    q.delete('theme');
    q.delete('lang');
    const rest = q.toString();
    history.replaceState(history.state, '', location.pathname + (rest ? '?' + rest : '') + location.hash);
  }
  // Back from another app may show this page as it was left. Not loaded again: that could send a form a second time.
  addEventListener('pageshow', (event) => {
    if (event.persisted) show();
  });
  // Another tab or the system may have changed a choice since.
  addEventListener('focus', mark);
  for (const asks of Object.values(system)) asks.addEventListener('change', mark);
})();
