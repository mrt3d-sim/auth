// Before any style: language and theme on <html>, so the first paint is already right (NFR-09, decision 103).
// Decision 144: `?theme=&lang=` from another app win, are stored and leave the address bar; other parameters stay.
// The cookie tells the server the language, for a browser in which scripts are switched off later.
(function () {
  var d = document.documentElement;
  var q = new URLSearchParams(location.search);
  var t = q.get('theme');
  var l = q.get('lang');
  try {
    if (t === 'light' || t === 'dark' || t === 'system') localStorage.setItem('theme', t);
    else t = localStorage.getItem('theme');
    if (l === 'id' || l === 'en') localStorage.setItem('lang', l);
    else l = localStorage.getItem('lang');
  } catch (e) {}
  d.classList.add('js');
  if (t === 'light' || t === 'dark') d.dataset.theme = t;
  if (l === 'id' || l === 'en') {
    d.lang = l;
    document.title = l === 'id' ? d.dataset.titleId : d.dataset.titleEn;
    document.cookie = 'lang=' + l + '; path=/; max-age=31536000; samesite=lax';
  }
  if (q.has('theme') || q.has('lang')) {
    q.delete('theme');
    q.delete('lang');
    var rest = q.toString();
    history.replaceState(history.state, '', location.pathname + (rest ? '?' + rest : '') + location.hash);
  }
})();
