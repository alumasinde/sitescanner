/*
 * AlbaTech SiteScanner — single-page front end.
 * No framework and no build step: a tiny h() DOM helper, a History API router,
 * and views that own their own state. Scanned content is ALWAYS inserted as text
 * (never innerHTML), because scanned sites are hostile input.
 */

const boot = JSON.parse(document.getElementById('boot')?.textContent || '{}');
const $app = document.getElementById('app');
const cache = new Map(); // scan id -> latest scan view

/* ------------------------------------------------------------------ DOM helper */

const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_TAGS = new Set(['svg', 'path', 'circle', 'polyline', 'line', 'rect', 'g', 'polygon']);

function h(tag, props, ...children) {
  const el = SVG_TAGS.has(tag) ? document.createElementNS(SVG_NS, tag) : document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'ref' && typeof v === 'function') v(el);
      else if (k in el && !SVG_TAGS.has(tag) && typeof v !== 'string') el[k] = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false || c === true) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const ICONS = {
  search: ['M21 21l-4.3-4.3', 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z'],
  check: ['M20 6 9 17l-5-5'],
  x: ['M18 6 6 18', 'M6 6l12 12'],
  alert: ['M12 9v4', 'M12 17h.01', 'M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z'],
  loader: ['M21 12a9 9 0 1 1-6.2-8.6'],
  chevron: ['m6 9 6 6 6-6'],
  shield: ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'],
  lock: ['M5 11h14v10H5z', 'M8 11V7a4 4 0 0 1 8 0v4'],
  mail: ['M4 4h16v16H4z', 'm22 6-10 7L2 6'],
  gauge: ['M12 14l4-4', 'M3.3 19a10 10 0 1 1 17.4 0'],
  globe: ['M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z', 'M2 12h20', 'M12 2a15 15 0 0 1 0 20 15 15 0 0 1 0-20'],
  link: ['M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7', 'M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7'],
  printer: ['M6 9V2h12v7', 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2', 'M6 14h12v8H6z'],
  refresh: ['M21 12a9 9 0 0 1-15 6.7L3 16', 'M3 12a9 9 0 0 1 15-6.7L21 8', 'M21 3v5h-5', 'M3 21v-5h5'],
  copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
  wrench: ['M14.7 6.3a4 4 0 0 0 5 5L22 14l-8 8-2.3-2.3a4 4 0 0 0-5-5L4 12l8-8z'],
  zap: ['M13 2 3 14h9l-1 8 10-12h-9z'],
  message: ['M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'],
};

function icon(name, cls) {
  return h('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: cls || null },
    (ICONS[name] || []).map((d) => h('path', { d })));
}

/* ------------------------------------------------------------------ utilities */

class ApiError extends Error {
  constructor(message, status, info) { super(message); this.status = status; this.info = info || {}; }
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': boot.csrf || '' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError('Network error. Check your connection and try again.', 0);
  }
  let data = null;
  try { data = await res.json(); } catch { /* not JSON */ }
  if (!data) throw new ApiError(res.status >= 500 ? 'The server had a problem. Please try again.' : 'Unexpected response from the server.', res.status);
  if (!data.ok) throw new ApiError(data.error?.message || 'Request failed.', res.status, data.error);
  return data.data;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function toast(msg) {
  const t = document.getElementById('toast');
  if (!t) return;
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove('show'), 2400);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = h('textarea', { style: { position: 'fixed', opacity: '0' } }, text);
    document.body.append(ta);
    ta.select();
    try { document.execCommand('copy'); } catch { /* ignore */ }
    ta.remove();
  }
}

function timeAgo(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}

const fmtDate = (ts) => (ts ? new Date(ts * 1000).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '–');
const fmtMs = (ms) => (ms == null ? '' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const fmtBytes = (b) => (b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.round(b / 1000)} KB`);
const gradeClass = (g) => 'g-' + String(g || '').toLowerCase().replace('+', 'plus');
const scoreGrade = (s) => (s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 50 ? 'D' : 'F');
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const store = {
  get(key, fallback) { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private mode */ } },
};

function rememberScan(scan) {
  if (!scan?.report) return;
  const list = store.get('ss_recent', []).filter((x) => x.host !== scan.host);
  list.unshift({ id: scan.id, host: scan.host, grade: scan.report.grade, score: scan.report.score, at: scan.created_at });
  store.set('ss_recent', list.slice(0, 6));
}

/* ------------------------------------------------------------------ router */

const routes = [
  [/^\/$/, () => HomeView()],
  [/^\/about\/?$/, () => AboutView()],
  [/^\/keywords\/?$/, () => KeywordsView()],
  [/^\/r\/([0-9A-HJKMNP-TV-Z]{26})\/?$/i, (m) => ReportView(m[1].toUpperCase())],
];

let currentView = null;

function navigate(path, { replace = false } = {}) {
  if (path === location.pathname && !replace) return;
  history[replace ? 'replaceState' : 'pushState']({}, '', path);
  render();
}

function render() {
  currentView?.destroy?.();
  const path = location.pathname;
  let view = null;
  for (const [re, make] of routes) {
    const m = path.match(re);
    if (m) { view = make(m); break; }
  }
  if (!view) view = NotFoundView();
  currentView = view;
  $app.replaceChildren(view.el);
  document.querySelectorAll('.topbar__nav a[data-link]').forEach((a) => {
    const active = a.getAttribute('href') === path || (a.getAttribute('href') === '/' && path.startsWith('/r/'));
    if (active) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  // GA4 (when configured): this is a SPA, so count every view, not just page loads.
  if (typeof window.gtag === 'function') {
    window.gtag('event', 'page_view', { page_path: path, page_title: document.title });
  }
  window.scrollTo({ top: 0 });
}

document.addEventListener('click', (e) => {
  const a = e.target.closest('a[data-link]');
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin) return;
  e.preventDefault();
  navigate(url.pathname);
});
window.addEventListener('popstate', render);
window.addEventListener('beforeprint', () => document.querySelectorAll('details.finding').forEach((d) => { d.open = true; }));

/* ------------------------------------------------------------------ Turnstile (optional) */

let turnstileReady = null;
function loadTurnstile() {
  if (!boot.turnstileSiteKey) return Promise.resolve(null);
  if (!turnstileReady) {
    turnstileReady = new Promise((resolve) => {
      window.__ssTurnstile = () => resolve(window.turnstile);
      const s = document.createElement('script');
      s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=__ssTurnstile';
      s.async = true;
      s.onerror = () => resolve(null);
      setTimeout(() => resolve(null), 12000); // blocked by ad blocker etc.
      document.head.append(s);
    });
  }
  return turnstileReady;
}

/* ------------------------------------------------------------------ Home */

function HomeView() {
  document.title = `Free Website Security & SEO Checker — ${boot.appName}`;
  let token = '';
  let widgetId = null;
  const params = new URLSearchParams(location.search);
  const prefill = params.get('url') || '';
  const autorun = params.get('run') === '1';

  const input = h('input', {
    type: 'text', name: 'url', inputmode: 'url', autocomplete: 'url', spellcheck: 'false', autocapitalize: 'off',
    placeholder: 'yourbusiness.co.ke', 'aria-label': 'Website address', required: true, value: prefill,
  });
  const button = h('button', { class: 'btn btn--primary', type: 'submit' }, icon('shield'), 'Scan website');
  const error = h('p', { class: 'form-error', role: 'alert' });
  const turnstileBox = h('div', { class: 'turnstile' });

  async function submit(e) {
    e.preventDefault();
    error.textContent = '';
    const url = input.value.trim();
    if (!url) { error.textContent = 'Enter a website address, for example yourbusiness.co.ke'; input.focus(); return; }
    if (boot.turnstileSiteKey && !token) { error.textContent = 'Please complete the "I am human" check below.'; return; }
    button.disabled = true;
    button.replaceChildren(icon('loader', 'spin'), 'Starting…');
    try {
      const res = await api('POST', '/api/scans', { url, turnstile: token });
      cache.set(res.scan.id, res.scan);
      if (res.cached && res.scan.status === 'done') toast(`Showing the scan from ${timeAgo(res.scan.created_at)}`);
      navigate(`/r/${res.scan.id}`);
    } catch (err) {
      error.textContent = err.message;
      button.disabled = false;
      button.replaceChildren(icon('shield'), 'Scan website');
      if (window.turnstile && widgetId !== null) { window.turnstile.reset(widgetId); token = ''; }
    }
  }

  const recent = store.get('ss_recent', []);
  const landing = boot.landing || {};
  const features = landing.features || [];
  const form = h('form', { class: 'scanbox', onsubmit: submit, novalidate: true }, icon('search', 'scanbox__icon'), input, button);

  const el = h('div', { class: 'view' },
    h('section', { class: 'hero' },
      h('p', { class: 'eyebrow' }, 'Free · No sign-up · ~15 seconds'),
      h('h1', null, 'Is your website ', h('span', null, 'secure, fast and easy to find'), '?'),
      h('p', { class: 'hero__lead' }, 'Run a free website security check and SEO scan of your SSL certificate, security headers, email protection and speed. You get a clear grade and step-by-step fixes.'),
      form,
      error,
      turnstileBox,
      recent.length ? h('div', { class: 'recent' },
        h('h2', null, 'Your recent scans'),
        h('ul', null, recent.map((r) => h('li', null,
          h('a', { href: `/r/${r.id}`, 'data-link': true },
            h('span', { class: ['grade-chip', 'grade-' + String(r.grade).toLowerCase().replace('+', 'plus')] }, r.grade),
            r.host))))) : null),
    h('section', { class: 'features', 'aria-label': 'What the free website checker tests' }, features.map(([ic, title, text]) => h('div', { class: 'card feature' },
      h('div', { class: 'feature__icon' }, icon(ic)), h('h3', null, title), h('p', null, text)))),
    h('section', { class: 'tools', 'aria-label': 'More free tools' },
      h('a', { class: 'card tool', href: '/keywords', 'data-link': true },
        h('span', { class: 'tool__icon' }, icon('search')),
        h('span', { class: 'tool__body' },
          h('strong', null, 'Free keyword rank checker'),
          h('span', null, 'Find the keywords your page targets, where it ranks, the topics competitors cover that you do not, and whether search engines can index it.')),
        h('span', { class: 'tool__go' }, 'Try it →'))),
    (landing.checks || []).length ? h('section', { class: 'checks' },
      h('h2', null, 'Everything the free website check covers'),
      h('p', { class: 'muted checks__lead' }, 'One address in, 60+ tests run. Here is what gets examined on every scan:'),
      h('ul', { class: 'checks__grid' }, landing.checks.map(([title, text, link]) => h('li', null,
        h('span', { class: 'checks__icon' }, icon('check')),
        h('div', null,
          h('strong', null, link ? h('a', { href: link }, title) : title),
          h('p', null, text)))))) : null,
    (landing.faq || []).length ? h('section', { class: 'faq' },
      h('h2', null, 'Frequently asked questions'),
      landing.faq.map(([q, a]) => h('details', { class: 'faq__item' },
        h('summary', null, q, h('span', { class: 'faq__chev' }, icon('chevron'))),
        h('p', null, a)))) : null);

  if (boot.turnstileSiteKey) {
    loadTurnstile().then((ts) => {
      if (!ts || !turnstileBox.isConnected) return;
      widgetId = ts.render(turnstileBox, {
        sitekey: boot.turnstileSiteKey,
        callback: (t) => { token = t; },
        'expired-callback': () => { token = ''; },
      });
    });
  }
  requestAnimationFrame(() => {
    // /?url=x&run=1 comes from the /check/* landing pages: start immediately.
    if (autorun && prefill && !boot.turnstileSiteKey) { form.requestSubmit(); return; }
    if (!prefill) input.focus({ preventScroll: true });
  });
  return { el, destroy() { if (window.turnstile && widgetId !== null) window.turnstile.remove(widgetId); } };
}

/* ------------------------------------------------------------------ Report (progress + results) */

const STEP_META = {
  dns: ['DNS & email security', 'SPF, DMARC, DKIM, DNSSEC, CAA'],
  tls: ['Certificate & encryption', 'Validity, chain, key strength, TLS versions'],
  http: ['Homepage, headers & redirects', 'Security headers, cookies, content, SEO and speed'],
  extras: ['robots.txt, sitemap & CORS', 'Crawlability, 404 handling, cross-origin policy'],
};

function ReportView(id) {
  let alive = true;
  let reportDestroy = null;
  const el = h('div', { class: 'view' });
  let scan = cache.get(id) || (boot.scan && boot.scan.id === id ? boot.scan : null);
  if (boot.scan && boot.scan.id === id) boot.scan = null;

  (async () => {
    try {
      if (!scan) {
        el.replaceChildren(h('div', { class: 'progress card' }, h('p', { class: 'muted' }, 'Loading report…')));
        scan = await api('GET', `/api/scans/${id}`);
      }
      if (!alive) return;
      if (scan.status === 'done' && scan.report) {
        showReport(scan);
      } else {
        await runScan(scan);
      }
    } catch (err) {
      if (!alive) return;
      el.replaceChildren(h('div', { class: 'progress card stack' },
        h('h2', null, err.status === 404 ? 'Report not found' : 'Something went wrong'),
        h('p', { class: 'muted' }, err.status === 404 ? 'This report does not exist or has expired.' : err.message),
        h('a', { class: 'btn btn--primary', href: '/', 'data-link': true }, 'Run a new scan')));
    }
  })();

  function showReport(s) {
    cache.set(s.id, s);
    rememberScan(s);
    document.title = `${s.host} scored ${s.report.grade} (${s.report.score}/100) — ${boot.appName}`;
    const rep = Report(s);
    reportDestroy = rep.destroy || null;
    el.replaceChildren(rep.el);
  }

  async function runScan(initial) {
    document.title = `Scanning ${initial.host}… — ${boot.appName}`;
    const started = Date.now() - (initial.age_seconds || 0) * 1000;
    const rows = {};
    const statuses = {};
    const total = Object.keys(STEP_META).length;
    const bar = h('span', { style: { width: '4%' } });
    const meta = h('p', { class: 'progress__meta' }, 'Starting…');

    const list = h('ul', { class: 'steps' }, Object.entries(STEP_META).map(([key, [title, desc]]) => {
      const time = h('span', { class: 'step__time' });
      const iconBox = h('span', { class: 'step__icon' }, icon('loader'));
      const li = h('li', { class: 'step', dataset: { status: 'pending' } }, iconBox, h('div', { class: 'step__body' }, h('p', { class: 'step__title' }, title), h('p', { class: 'step__desc' }, desc)), time);
      rows[key] = { li, time, iconBox };
      return li;
    }));

    el.replaceChildren(h('section', { class: 'progress card' },
      h('div', { class: 'progress__head' }, h('div', { class: 'radar' }, icon('shield')),
        h('div', null, h('p', { class: 'progress__host' }, initial.host), meta)),
      list, h('div', { class: 'bar' }, bar)));

    const setStep = (key, status, ms) => {
      const r = rows[key];
      if (!r) return;
      statuses[key] = status;
      r.li.dataset.status = status;
      r.iconBox.replaceChildren(icon(status === 'done' ? 'check' : status === 'failed' ? 'alert' : 'loader'));
      r.time.textContent = status === 'done' || status === 'failed' ? (status === 'failed' ? 'skipped' : fmtMs(ms)) : '';
      const finished = Object.values(statuses).filter((st) => st === 'done' || st === 'failed').length;
      bar.style.width = `${Math.max(4, Math.round((finished / total) * 88))}%`;
    };

    const tick = setInterval(() => {
      const secs = Math.round((Date.now() - started) / 1000);
      meta.textContent = `Checking… ${secs}s`;
    }, 500);

    try {
      const pending = [];
      for (const st of initial.steps || []) {
        setStep(st.collector, st.status === 'pending' ? 'running' : st.status, st.ms);
        if (st.status === 'pending') {
          pending.push(api('POST', `/api/scans/${initial.id}/collect/${st.collector}`)
            .then((r) => alive && setStep(st.collector, r.status === 'running' ? 'running' : r.status, r.ms))
            .catch(() => alive && setStep(st.collector, 'failed')));
        }
      }
      await Promise.all(pending);
      if (!alive) return;

      meta.textContent = 'Scoring results…';
      bar.style.width = '94%';
      let view = await api('POST', `/api/scans/${initial.id}/finalize`);
      // Another tab may still be running a step: poll until the server finalises.
      while (alive && view.status !== 'done') {
        for (const st of view.steps || []) setStep(st.collector, st.status === 'pending' ? 'running' : st.status, st.ms);
        await sleep(1500);
        view = await api('GET', `/api/scans/${initial.id}`);
        if (view.status !== 'done' && (view.steps || []).every((st) => st.status === 'done' || st.status === 'failed')) {
          view = await api('POST', `/api/scans/${initial.id}/finalize`);
        }
      }
      if (!alive) return;
      bar.style.width = '100%';
      await sleep(250);
      if (alive) showReport(view);
    } finally {
      clearInterval(tick);
    }
  }

  return { el, destroy() { alive = false; reportDestroy?.(); } };
}

/* ------------------------------------------------------------------ Report rendering */

function Report(scan) {
  const r = scan.report;
  const issues = r.findings.filter((f) => f.status === 'fail');
  const passed = r.findings.filter((f) => f.status === 'pass');
  const catLabels = Object.fromEntries(r.categories.map((c) => [c.key, c.label]));
  const filter = { severity: 'all', category: null };

  /* --- score card */
  const C = 2 * Math.PI * 78;
  const val = h('circle', { class: 'val', cx: '90', cy: '90', r: '78', 'stroke-dasharray': C.toFixed(1), 'stroke-dashoffset': C.toFixed(1) });
  const scoreText = h('span', { class: 'ring__score' }, '0 / 100');
  const ring = h('div', { class: 'ring' },
    h('svg', { viewBox: '0 0 180 180' }, h('circle', { class: 'track', cx: '90', cy: '90', r: '78' }), val),
    h('div', { class: 'ring__label' }, h('span', { class: 'ring__grade' }, r.grade), scoreText));
  requestAnimationFrame(() => requestAnimationFrame(() => {
    val.setAttribute('stroke-dashoffset', (C * (1 - r.score / 100)).toFixed(1));
    const t0 = performance.now();
    const step = (t) => {
      const p = Math.min(1, (t - t0) / 1000);
      scoreText.textContent = `${Math.round(r.score * (1 - Math.pow(1 - p, 3)))} / 100`;
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }));

  const sevOrder = ['critical', 'high', 'medium', 'low'];
  const badges = h('div', { class: 'badges' },
    sevOrder.filter((s) => r.counts[s] > 0).map((s) => h('span', { class: `pill pill--${s}` }, `${r.counts[s]} ${s}`)),
    issues.length === 0 ? h('span', { class: 'pill pill--pass' }, icon('check'), 'No issues') : null,
    h('span', { class: 'pill pill--pass' }, `${r.counts.pass} passed`));

  const scorecard = h('div', { class: ['card scorecard', gradeClass(r.grade)] },
    ring, h('p', { class: 'summary' }, r.summary), badges, r.cap ? h('p', { class: 'cap' }, r.cap) : null);

  /* --- categories */
  const catButtons = [];
  const cats = h('div', { class: 'cats' }, r.categories.map((c) => {
    if (c.score === null) {
      return h('div', { class: 'cat cat--na' }, h('div', { class: 'cat__row' }, h('span', { class: 'cat__label' }, c.label), h('span', { class: 'cat__score' }, '–')),
        h('div', { class: 'cat__bar' }), h('div', { class: 'cat__sub' }, 'Not checked'));
    }
    const fill = h('span', { style: { width: '0%' } });
    requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = `${c.score}%`; }));
    const btn = h('button', {
      class: ['cat', gradeClass(scoreGrade(c.score))], type: 'button', 'aria-pressed': 'false',
      onclick: () => {
        filter.category = filter.category === c.key ? null : c.key;
        catButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.key === filter.category)));
        drawIssues();
        issuesHead.scrollIntoView({ behavior: 'smooth', block: 'start' });
      },
      dataset: { key: c.key },
    },
    h('div', { class: 'cat__row' }, h('span', { class: 'cat__label' }, c.label), h('span', { class: 'cat__score' }, c.score)),
    h('div', { class: 'cat__bar' }, fill),
    h('div', { class: 'cat__sub' }, c.failed ? plural(c.failed, 'issue') : 'All good', ' · ', `${c.passed} passed`));
    catButtons.push(btn);
    return btn;
  }));

  /* --- issues list */
  const listEl = h('div', { class: 'findings' });
  const chips = [];
  const filters = h('div', { class: 'filters', role: 'group', 'aria-label': 'Filter by severity' },
    ['all', ...sevOrder, 'info'].map((s) => {
      const n = s === 'all' ? issues.length : r.counts[s];
      if (s !== 'all' && !n) return null;
      const chip = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(s === 'all'), dataset: { sev: s },
        onclick: () => { filter.severity = s; chips.forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.sev === s))); drawIssues(); } },
      s === 'all' ? 'All' : s[0].toUpperCase() + s.slice(1), h('span', { class: 'count' }, n));
      chips.push(chip);
      return chip;
    }));
  const issuesHead = h('div', { class: 'section-head' }, h('h2', null, issues.length ? `Issues to fix (${issues.length})` : 'Issues'), filters);

  function drawIssues() {
    const shown = issues.filter((f) => (filter.severity === 'all' || f.severity === filter.severity) && (!filter.category || f.category === filter.category));
    if (!shown.length) {
      listEl.replaceChildren(h('div', { class: 'card empty' }, issues.length ? 'No issues match this filter.' : 'No issues found. Nice work!'));
      return;
    }
    listEl.replaceChildren(...shown.map((f, i) => FindingItem(f, catLabels, i === 0 && ['critical', 'high'].includes(f.severity))));
  }
  drawIssues();

  /* --- passed */
  const passedList = h('details', { class: 'card passed' },
    h('summary', { class: 'section-head', style: { margin: 0, cursor: 'pointer' } }, h('h2', null, `Passed checks (${passed.length})`), h('span', { class: 'muted' }, 'Show')),
    h('div', { class: 'findings passed-list', style: { marginTop: '14px' } }, passed.map((f) => h('div', { class: 'finding' },
      h('div', { class: 'finding__row' }, h('span', { class: 'pill pill--pass' }, icon('check'), 'Pass'),
        h('div', null, h('div', { class: 'finding__title' }, f.title), h('div', { class: 'finding__cat' }, catLabels[f.category], f.evidence?.length ? ` · ${f.evidence[0]}` : '')), '')))));

  /* --- partial notice */
  const errors = Object.entries(r.errors || {});
  const partial = errors.length ? h('div', { class: 'card', style: { marginTop: '20px' } },
    h('strong', null, 'Some checks could not finish. '),
    h('span', { class: 'muted' }, errors.map(([k, v]) => `${STEP_META[k]?.[0] || k}: ${v}`).join(' · '), '. Those categories are left out of the score.')) : null;

  /* --- actions */
  const shareUrl = `${location.origin}/r/${scan.id}`;
  const actions = h('div', { class: 'report__actions' },
    h('button', { class: 'btn btn--sm', type: 'button', onclick: async () => { await copyText(shareUrl); toast('Report link copied'); } }, icon('link'), 'Copy link'),
    h('button', { class: 'btn btn--sm', type: 'button', onclick: () => downloadJson(scan) }, icon('copy'), 'Download JSON'),
    h('button', { class: 'btn btn--sm', type: 'button', onclick: () => window.print() }, icon('printer'), 'Save PDF'),
    h('button', { class: 'btn btn--sm btn--primary', type: 'button', onclick: (e) => rescan(e.currentTarget) }, icon('refresh'), 'Scan again'));

  /* --- rescan needs a Turnstile token when the check is enabled, but the report
     page has no form. Render the widget ahead of time in a card that stays
     hidden unless the visitor has to interact with it. */
  let tsWidget = null;
  let tsToken = '';
  let tsWaiter = null;
  const tsBox = h('div', { class: 'turnstile' });
  const verifyCard = h('div', { class: 'card rescan-verify', hidden: true },
    h('p', null, 'One quick check that you are human, then the rescan starts.'),
    tsBox);

  if (boot.turnstileSiteKey) {
    loadTurnstile().then((ts) => {
      if (!ts || !tsBox.isConnected) return;
      tsWidget = ts.render(tsBox, {
        sitekey: boot.turnstileSiteKey,
        appearance: 'interaction-only',
        callback: (t) => {
          if (tsWaiter) { const w = tsWaiter; tsWaiter = null; w(t); }
          else tsToken = t;
        },
        'expired-callback': () => { tsToken = ''; },
        'error-callback': () => { tsToken = ''; tsWaiter?.(''); },
      });
    });
  }

  function waitForToken() {
    return new Promise((resolve) => {
      const done = (tok) => { clearTimeout(timer); tsWaiter = null; resolve(tok); };
      const timer = setTimeout(() => done(''), 60000);
      tsWaiter = done;
      loadTurnstile().then((ts) => {
        if (!ts) { done(''); return; }
        if (tsWidget !== null) ts.reset(tsWidget);
      });
    });
  }

  async function rescan(btn) {
    btn.disabled = true;
    const restore = () => { btn.disabled = false; btn.replaceChildren(icon('refresh'), 'Scan again'); };
    try {
      let token = '';
      if (boot.turnstileSiteKey) {
        token = tsToken;
        tsToken = '';
        if (token === '') {
          verifyCard.hidden = false;
          btn.replaceChildren(icon('loader', 'spin'), 'Verifying…');
          token = await waitForToken();
        }
        if (token === '') {
          restore();
          toast('Complete the human check, then click "Scan again"');
          return;
        }
      }
      const res = await api('POST', '/api/scans', { url: scan.host, turnstile: token });
      cache.set(res.scan.id, res.scan);
      if (res.scan.id === scan.id) {
        toast('Fresh results are available 10 minutes after each scan');
        restore();
        return;
      }
      navigate(`/r/${res.scan.id}`);
    } catch (err) {
      restore();
      toast(err.message);
      if (err.info?.code === 'captcha') verifyCard.hidden = false;
    }
  }

  /* --- at a glance: the key facts competitors put behind a paywall */
  const glance = [];
  const tf = r.facts || {};
  if (tf.tls?.protocol) glance.push(tf.tls.protocol);
  if (tf.tls?.issuer) glance.push('Cert: ' + tf.tls.issuer);
  if (tf.tls?.days_left != null) glance.push(`${tf.tls.days_left}d left on cert`);
  if (tf.response?.http_version) glance.push('HTTP/' + tf.response.http_version);
  if (tf.response?.time?.ttfb != null) glance.push('TTFB ' + fmtMs(tf.response.time.ttfb));
  if (tf.response?.ip) glance.push(tf.response.ip);
  const glanceEl = glance.length ? h('p', { class: 'report__glance' }, glance.map((g, i) => [g, i < glance.length - 1 ? h('span', { class: 'sep' }, '·') : null])) : null;

  const el = h('div', { class: 'report' },
    h('div', { class: 'report__top' },
      h('div', null, h('p', { class: 'eyebrow' }, 'Website report'), h('h1', { class: 'report__host' }, scan.host),
        h('p', { class: 'report__meta' }, `Scanned ${timeAgo(scan.created_at)}`, scan.duration_ms ? ` · took ${fmtMs(scan.duration_ms)}` : '', ` · scoring v${r.scoring_version}`),
        glanceEl),
      actions),
    verifyCard,
    h('div', { class: 'overview' }, scorecard, cats),
    partial,
    issuesHead, listEl,
    h('div', { style: { marginTop: '16px' } }, passedList),
    h('div', { class: 'section-head' }, h('h2', null, 'Technical details')),
    h('div', { class: 'card' }, Details(r.facts)),
    issues.length ? h('div', { class: 'card cta' },
      h('div', null, h('h2', null, 'Want this fixed for you?'), h('p', null, `${boot.company?.name || 'Our team'} can fix these ${plural(issues.length, 'issue')} on cPanel, VPS or Cloudflare. Usually the same week.`)),
      h('button', { class: 'btn', type: 'button', onclick: () => LeadModal(scan, issues.length) }, icon('message'), 'Get a free quote')) : null,
    h('p', { class: 'disclaimer' }, 'This is a passive, external check of what any visitor can see. It does not log in, attack or test hidden pages, so a high score does not guarantee the site is secure. Results are a snapshot at the time of the scan.'));
  return { el, destroy() { if (window.turnstile && tsWidget !== null) window.turnstile.remove(tsWidget); } };
}

async function downloadJson(scan) {
  try {
    const data = await api('GET', `/api/scans/${scan.id}`);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `sitescanner-${scan.host}-${scan.id}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch (err) {
    toast(err.message);
  }
}

function FindingItem(f, catLabels, open) {
  const body = h('div', { class: 'finding__body' },
    f.evidence?.length ? h('div', null, h('h4', null, 'What we found'), h('ul', { class: 'evidence' }, f.evidence.map((e) => h('li', null, e)))) : null,
    f.why ? h('div', null, h('h4', null, 'Why it matters'), h('p', null, f.why)) : null,
    f.fix ? h('div', null, h('h4', null, 'How to fix'), RichText(f.fix)) : null,
    h('p', { class: 'muted', style: { fontSize: '.8rem', margin: 0 } }, `Check ${f.id}`, f.confidence !== 'confirmed' ? ` · confidence: ${f.confidence}` : ''));
  return h('details', { class: 'finding', open },
    h('summary', null,
      h('span', { class: `pill pill--${f.severity}` }, f.severity),
      h('div', null, h('div', { class: 'finding__title' }, f.title),
        h('div', { class: 'finding__cat' }, catLabels[f.category] || f.category, f.confidence !== 'confirmed' ? h('span', { class: 'pill pill--outline', style: { marginLeft: '8px' } }, f.confidence) : null)),
      icon('chevron', 'finding__chev')),
    body);
}

/** Minimal formatter for our own catalog text: ``` code blocks, `inline code`, **bold**, paragraphs. */
function RichText(text) {
  const wrap = h('div');
  const parts = String(text).split(/```(?:[a-z]*)\n?([\s\S]*?)```/g);
  parts.forEach((part, i) => {
    if (i % 2 === 1) {
      const code = part.replace(/\n$/, '');
      wrap.append(h('div', { class: 'code' }, h('pre', null, h('code', null, code)),
        h('button', { type: 'button', class: 'btn btn--sm copy', onclick: async () => { await copyText(code); toast('Copied'); } }, icon('copy'), 'Copy')));
      return;
    }
    part.split(/\n{2,}/).map((p) => p.trim()).filter(Boolean).forEach((p) => {
      const para = h('p');
      p.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).forEach((tok) => {
        if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) para.append(h('code', null, tok.slice(1, -1)));
        else if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) para.append(h('strong', null, tok.slice(2, -2)));
        else if (tok) para.append(document.createTextNode(tok));
      });
      wrap.append(para);
    });
  });
  return wrap;
}

/* ------------------------------------------------------------------ Technical details tabs */

function kv(rows) {
  return h('dl', { class: 'kv' }, rows.filter(Boolean).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v === null || v === undefined || v === '' ? '–' : v)]));
}
const yesNo = (b, yes = 'Yes', no = 'No') => (b === null || b === undefined ? '–' : h('span', { class: b ? 'yes' : 'no' }, b ? yes : no));
const lines = (arr) => (arr && arr.length ? h('div', { class: 'mono' }, arr.map((x) => h('div', null, x))) : '–');

/* The headers visitors (and securityheaders.com) care about, for the summary table. */
const SEC_HEADERS = [
  ['strict-transport-security', 'Strict-Transport-Security'],
  ['content-security-policy', 'Content-Security-Policy'],
  ['content-security-policy-report-only', 'CSP (report only)'],
  ['x-frame-options', 'X-Frame-Options'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['referrer-policy', 'Referrer-Policy'],
  ['permissions-policy', 'Permissions-Policy'],
  ['cross-origin-opener-policy', 'Cross-Origin-Opener-Policy'],
  ['cross-origin-embedder-policy', 'Cross-Origin-Embedder-Policy'],
  ['cross-origin-resource-policy', 'Cross-Origin-Resource-Policy'],
  ['x-robots-tag', 'X-Robots-Tag'],
];

/* Friendly labels for the DMARC tag fields shown in the DNS tab. */
const DMARC_KEYS = {
  v: 'Version', p: 'Policy', sp: 'Subdomain policy', pct: 'Coverage %',
  rua: 'Aggregate reports to', ruf: 'Failure reports to', fo: 'Report on',
  adkim: 'DKIM alignment', aspf: 'SPF alignment', ri: 'Report interval (s)', rf: 'Report format',
};

function Hops(hops, error) {
  if (!hops?.length) return h('p', { class: 'muted' }, error || 'No response');
  return h('ul', { class: 'hops' },
    hops.map((x) => h('li', null,
      h('span', { class: ['st', x.error ? 'st--err' : x.status >= 300 && x.status < 400 ? 'st--redir' : x.status < 300 ? 'st--ok' : 'st--err'] }, x.error ? 'ERR' : x.status),
      h('span', null, x.url, x.error ? ` — ${x.error}` : '', x.ms != null ? h('span', { class: 'muted' }, ` · ${fmtMs(x.ms)}`) : null))),
    error && hops.every((x) => !x.error) ? h('li', null, h('span', { class: 'st st--err' }, 'ERR'), h('span', null, error)) : null);
}

function Details(facts) {
  const tabs = [];
  const t = facts.tls;
  if (t) {
    tabs.push(['Certificate', () => (!t.reachable ? h('p', { class: 'muted' }, t.error || 'HTTPS not reachable') : h('div', null,
      kv([
        ['Trusted by browsers', yesNo(t.trusted)],
        ['Issued to', t.subject],
        ['Valid for', t.sans?.length ? lines(t.sans.slice(0, 20)) : '–'],
        ['Issuer', t.issuer],
        ['Valid from', fmtDate(t.valid_from)],
        ['Expires', `${fmtDate(t.valid_to)}${t.days_left != null ? ` (${t.days_left} days)` : ''}`],
        ['Key', t.key],
        ['Signature', t.sig_alg],
        ['Negotiated', [t.protocol, t.cipher].filter(Boolean).join(' · ')],
        ['Server IP', t.ip],
        ...Object.entries(t.protocols || {}).map(([p, ok]) => [p, ok === null ? 'unknown' : yesNo(ok, 'Accepted', 'Not accepted')]),
        ['Chain', t.chain?.length ? lines(t.chain.map((c, i) => `${i}: ${c.cn || '?'} ← ${c.issuer_cn || '?'}`)) : '–'],
      ])))]);
  }
  const rd = facts.redirects;
  if (rd) {
    tabs.push(['Redirects', () => h('div', null,
      h('h4', null, 'http://'), Hops(rd.http, rd.http_error),
      h('h4', null, 'https://'), Hops(rd.https, rd.https_error),
      rd.variant ? [h('h4', null, `https://${rd.variant.host}`), Hops(rd.variant.hops, rd.variant.error)] : null)]);
  }
  const res = facts.response;
  if (res) {
    const secRows = SEC_HEADERS.map(([key, label]) => {
      const v = res.headers?.[key];
      return [label, v ? [h('span', { class: 'yes' }, 'Set'), ' ', h('span', { class: 'muted mono', style: { fontSize: '.8rem' } }, String(v[0]).slice(0, 90))] : h('span', { class: 'no' }, 'Missing')];
    });
    tabs.push(['Headers', () => h('div', null,
      kv([
        ['Final URL', res.url], ['Status', res.status], ['Protocol', `HTTP/${res.http_version}`], ['Server IP', res.ip],
        ['HTML size', fmtBytes(res.bytes)],
        ['Timing', `connect ${fmtMs(res.time?.connect)} · TLS ${fmtMs(res.time?.tls)} · first byte ${fmtMs(res.time?.ttfb)} · total ${fmtMs(res.time?.total)}`],
      ]),
      h('h4', { style: { marginTop: '18px' } }, 'Security headers'),
      h('dl', { class: 'kv kv--sec' }, secRows.flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
      h('h4', { style: { marginTop: '18px' } }, 'All response headers'),
      kv(Object.entries(res.headers || {}).map(([k, v]) => [k, lines(v)])))]);
  }
  const d = facts.dns;
  if (d) {
    const nsList = (d.ns || []).map((n) => (d.ns_ips?.[n]?.length ? `${n} (${d.ns_ips[n].join(', ')})` : n));
    const dmarcRec = (d.dmarc || [])[0];
    const dmarcPairs = dmarcRec ? dmarcRec.split(';')
      .map((p) => { const i = p.indexOf('='); return i > 0 ? [p.slice(0, i).trim(), p.slice(i + 1).trim()] : null; })
      .filter(Boolean) : [];
    const spfCount = (d.spf || []).length;
    const otherTxt = (d.txt || []).filter((t) => !/^v=spf1/i.test(String(t).trim())).slice(0, 10);
    tabs.push(['DNS & email', () => h('div', null,
      kv([
        ['A (IPv4)', lines(d.a)], ['AAAA (IPv6)', lines(d.aaaa)], d.cname?.length ? ['CNAME', lines(d.cname)] : null,
        ['Name servers', lines(nsList)], ['Zone authority (SOA)', d.soa || '–'], ['Mail servers (MX)', lines(d.mx)],
        [`SPF record${spfCount > 1 ? 's' : ''}`, lines(d.spf)],
        ['DMARC', lines(d.dmarc)], ['DKIM selectors found', d.dkim?.length ? d.dkim.join(', ') : 'None on common selectors'],
        ['CAA (who may issue certs)', lines(d.caa)],
        ['DNSSEC', d.dnssec?.ad ? h('span', { class: 'yes' }, 'Signed & validated') : d.dnssec?.ds ? 'DS published' : h('span', { class: 'no' }, 'Not enabled')],
        ['MTA-STS', yesNo(d.mta_sts)], ['TLS-RPT', yesNo(d.tls_rpt)], ['BIMI', yesNo(d.bimi)],
      ]),
      dmarcPairs.length ? [h('h4', { style: { marginTop: '18px' } }, 'DMARC record, decoded'),
        kv(dmarcPairs.map(([k, v]) => [DMARC_KEYS[k] || k, v]))] : null,
      otherTxt.length ? [h('h4', { style: { marginTop: '18px' } }, 'Other TXT records'), lines(otherTxt)] : null)]);
  }
  const p = facts.page;
  if (p) {
    tabs.push(['Page', () => kv([
      ['Title', p.title], ['Meta description', p.meta_description], ['Main heading (H1)', p.h1], ['Language', p.lang],
      ['Canonical', p.canonical], ['Viewport', p.viewport],
      ['Robots meta', p.robots_meta || '–'], ['Charset', p.charset || '–'], ['Generator (CMS)', p.generator || '–'],
      ['Link preview (Open Graph)', Object.keys(p.og || {}).length ? lines(Object.entries(p.og).map(([k, v]) => `og:${k} = ${v}`)) : 'None'],
      ['Twitter/X card', p.twitter_card || '–'],
      ['Words', `~${p.word_count}`], ['Images', `${p.images} (${p.images_missing_alt} without alt)`],
      ['Scripts', `${p.scripts} external, ${p.inline_scripts} inline`], ['Stylesheets', p.stylesheets], ['Forms', p.forms],
      ['Structured data', p.json_ld ? `${p.json_ld} JSON-LD block(s)` : 'None'],
      ['Contact links', `${p.links?.tel || 0} call · ${p.links?.whatsapp || 0} WhatsApp · ${p.links?.mailto || 0} email`],
      ['Social profiles', p.links?.social?.length ? p.links.social.join(', ') : 'None linked'],
      ['Script hosts', lines(p.third_party_hosts)],
      facts.extras ? ['robots.txt', facts.extras.robots?.found ? (facts.extras.robots.blocks_all ? h('span', { class: 'no' }, 'Blocks all crawlers') : 'Found') : 'Not found'] : null,
      facts.extras?.robots?.blocked_bots?.length ? ['Bots blocked by robots.txt', lines(facts.extras.robots.blocked_bots.slice(0, 15))] : null,
      facts.extras ? ['Sitemap', facts.extras.sitemap?.url || facts.extras.sitemap?.from_robots?.[0] || 'Not found'] : null,
      facts.extras ? ['404 handling', facts.extras.status_404 != null ? `Missing pages return ${facts.extras.status_404}` : '–'] : null,
      facts.extras ? ['security.txt', facts.extras.security_txt ? h('span', { class: 'yes' }, 'Published') : 'Not found'] : null,
      facts.extras && 'llms_txt' in facts.extras ? ['llms.txt (AI assistants)', facts.extras.llms_txt ? h('span', { class: 'yes' }, 'Published') : 'Not found'] : null,
    ])]);
  }
  if (facts.tech?.length) {
    tabs.push(['Technology', () => h('div', { class: 'tech' }, facts.tech.map((x) => h('div', { class: 'tech__item' },
      h('div', { class: 'tech__name' }, x.name, x.version ? ` ${x.version}` : ''),
      h('div', { class: 'tech__cat' }, x.category, x.confidence !== 'confirmed' ? ` · ${x.confidence}` : ''),
      h('div', { class: 'muted mono', style: { fontSize: '.75rem', marginTop: '4px' } }, x.evidence))))]);
  }
  if (facts.cookies) {
    tabs.push(['Cookies', () => (facts.cookies.length === 0
      ? h('p', { class: 'muted' }, 'The homepage did not set any cookies during the scan. Cookies added by scripts, other pages or after login are outside this passive check.')
      : h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
      h('thead', null, h('tr', null, ['Name', 'Secure', 'HttpOnly', 'SameSite', 'Lifetime'].map((x) => h('th', null, x)))),
      h('tbody', null, facts.cookies.map((c) => h('tr', null,
        h('td', { class: 'mono' }, c.name), h('td', null, yesNo(c.secure)), h('td', null, yesNo(c.httponly)),
        h('td', null, c.samesite || '–'), h('td', null, c.persistent ? 'Persistent' : 'Session')))))))]);
  }
  if (!tabs.length) return h('p', { class: 'muted' }, 'No technical details available.');

  const panel = h('div', { class: 'tabpanel', role: 'tabpanel' });
  const buttons = tabs.map(([label, make], i) => h('button', {
    type: 'button', role: 'tab', 'aria-selected': String(i === 0),
    onclick: (e) => {
      buttons.forEach((b) => b.setAttribute('aria-selected', 'false'));
      e.currentTarget.setAttribute('aria-selected', 'true');
      panel.replaceChildren(make());
    },
  }, label));
  panel.replaceChildren(tabs[0][1]());
  return h('div', null, h('div', { class: 'tabs', role: 'tablist' }, buttons), panel);
}

/* ------------------------------------------------------------------ Lead modal */

function LeadModal(scan, issueCount) {
  const prev = document.activeElement;
  const fields = {};
  const field = (name, label, attrs = {}, tag = 'input') => {
    const input = h(tag, { name, id: `lead-${name}`, ...attrs });
    const err = h('span', { class: 'err' });
    fields[name] = { input, err };
    return h('label', { class: 'field', for: `lead-${name}` }, h('span', null, label), input, err);
  };
  const submitBtn = h('button', { class: 'btn btn--primary', type: 'submit' }, 'Send request');
  const formError = h('p', { class: 'form-error', role: 'alert', style: { margin: 0 } });
  const message = `Hi, please help me fix the ${plural(issueCount, 'issue')} found on ${scan.host} (score ${scan.report.score}/100, grade ${scan.report.grade}).`;

  const form = h('form', { class: 'stack', novalidate: true, onsubmit: send },
    h('div', { class: 'field-grid' },
      field('name', 'Your name', { required: true, autocomplete: 'name', maxlength: 120 }),
      field('phone', 'Phone / WhatsApp', { type: 'tel', autocomplete: 'tel', placeholder: '+254…', maxlength: 40 })),
    field('email', 'Email', { type: 'email', required: true, autocomplete: 'email', maxlength: 190 }),
    field('message', 'Message', { maxlength: 3000 }, 'textarea'),
    h('div', { class: 'hp', 'aria-hidden': 'true' }, h('label', null, 'Website', h('input', { name: 'website', tabindex: '-1', autocomplete: 'off' }))),
    formError, submitBtn);
  fields.message.input.value = message;

  const card = h('div', { class: 'card modal__card stack', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'lead-title' },
    h('div', { class: 'modal__head' },
      h('div', null, h('h2', { id: 'lead-title' }, 'Get a free fix quote'), h('p', { class: 'muted', style: { margin: 0 } }, `We'll review the ${scan.host} report and get back to you, usually within one working day.`)),
      h('button', { class: 'modal__close', type: 'button', 'aria-label': 'Close', onclick: close }, icon('x'))),
    form);
  const overlay = h('div', { class: 'modal', onclick: (e) => { if (e.target === overlay) close(); } }, card);

  function onKey(e) { if (e.key === 'Escape') close(); }
  function close() {
    overlay.remove();
    document.removeEventListener('keydown', onKey);
    prev?.focus?.();
  }

  async function send(e) {
    e.preventDefault();
    Object.values(fields).forEach((f) => { f.err.textContent = ''; });
    formError.textContent = '';
    const data = Object.fromEntries(new FormData(form).entries());
    data.scan_id = scan.id;
    submitBtn.disabled = true;
    submitBtn.textContent = 'Sending…';
    try {
      await api('POST', '/api/leads', data);
      const wa = (boot.company?.whatsapp || '').replace(/[^\d]/g, '');
      card.replaceChildren(h('div', { class: 'success stack' }, icon('check'),
        h('h2', null, 'Request sent'),
        h('p', { class: 'muted' }, 'Thanks! We have your report and will contact you shortly.'),
        wa ? h('a', { class: 'btn btn--primary', href: `https://wa.me/${wa}?text=${encodeURIComponent(message)}`, target: '_blank', rel: 'noopener' }, 'Chat on WhatsApp now') : null,
        h('button', { class: 'btn', type: 'button', onclick: close }, 'Close')));
    } catch (err) {
      const fe = err.info?.fields || {};
      Object.entries(fe).forEach(([k, v]) => { if (fields[k]) fields[k].err.textContent = v; });
      formError.textContent = Object.keys(fe).length ? '' : err.message;
      submitBtn.disabled = false;
      submitBtn.textContent = 'Send request';
    }
  }

  document.addEventListener('keydown', onKey);
  document.body.append(overlay);
  fields.name.input.focus();
}

/* ------------------------------------------------------------------ About & 404 */

function AboutView() {
  document.title = `How it works — ${boot.appName}`;
  const contact = boot.company?.email;
  return {
    el: h('article', { class: 'view prose' },
      h('p', { class: 'eyebrow' }, 'Scanner info'),
      h('h1', null, 'How the scanner works'),
      h('p', null, `${boot.appName} looks at your website from the outside, the same way any visitor or search engine does, and turns what it sees into a grade with plain-language fixes.`),
      h('h2', null, 'What we check'),
      h('ul', null,
        h('li', null, 'HTTPS and the SSL certificate: validity, expiry, chain, key strength, TLS versions'),
        h('li', null, 'Security headers: HSTS, Content-Security-Policy, clickjacking, referrer and permissions policies, CORS'),
        h('li', null, 'Cookies set by the homepage: Secure, HttpOnly, SameSite'),
        h('li', null, 'Redirects: HTTP → HTTPS, www / non-www consistency, downgrades'),
        h('li', null, 'Page content: mixed content, insecure forms, third-party scripts, error messages, outdated jQuery'),
        h('li', null, 'DNS & email: SPF, DMARC, DKIM, DNSSEC, CAA, MTA-STS'),
        h('li', null, 'SEO & sharing: title, description, mobile viewport, noindex, robots.txt, sitemap, link previews'),
        h('li', null, 'Accessibility basics: pinch zoom, form labels, link text and a main landmark for screen readers'),
        h('li', null, 'AI assistants: whether robots.txt blocks AI crawlers (ChatGPT, Claude, Perplexity) and whether llms.txt is published'),
        h('li', null, 'Speed basics: server response time, compression, HTTP/2, page weight')),
      h('h2', null, 'What we never do'),
      h('p', null, 'The scanner is passive. It loads the homepage and a few public, well-known files (robots.txt, sitemap.xml, security.txt). It does not log in, submit forms, guess passwords, probe for hidden files or run attacks. A scan sends roughly 15 requests.'),
      h('h2', null, 'Scoring'),
      h('p', null, 'Each category starts at 100 and loses points per issue: critical 60, high 30, medium 15, low 5, info 0. Uncertain findings count for less. The overall score is a weighted average. Serious security problems cap the score (a confirmed critical issue caps it at 40, any high issue at 69) so they cannot be averaged away.'),
      h('table', null, h('tbody', null, [['A+', '95+ and no medium or worse issues'], ['A', '90–100'], ['B', '80–89'], ['C', '70–79'], ['D', '50–69'], ['F', 'below 50']]
        .map(([g, d]) => h('tr', null, h('td', null, h('span', { class: ['grade-chip', 'grade-' + g.toLowerCase().replace('+', 'plus')] }, g)), h('td', null, d))))),
      h('h2', null, 'Fair use'),
      h('p', null, 'Results for the same domain are reused for 10 minutes and each visitor can run a limited number of scans per hour. That keeps the tool fast and stops it being used to hammer other people\'s websites.'),
      h('h2', null, 'Site owners: opting out'),
      h('p', null, 'Our requests identify themselves with the user agent "AlbaTechSiteScanner". If you own a domain and do not want it scanned, ',
        contact ? [h('a', { href: `mailto:${contact}?subject=SiteScanner%20opt-out` }, 'email us'), ' from an address at that domain and we will block it.'] : 'contact us and we will block it.'),
      h('p', null, h('a', { class: 'btn btn--primary', href: '/', 'data-link': true }, 'Scan a website'))),
  };
}

/* ------------------------------------------------------------------ Keywords */

function KeywordsView() {
  document.title = `Free Keyword Rank Checker — ${boot.appName}`;
  let token = '';
  let widgetId = null;
  const params = new URLSearchParams(location.search);
  const prefill = params.get('url') || '';
  const autorun = params.get('run') === '1';
  const input = h('input', {
    type: 'text', name: 'url', inputmode: 'url', autocomplete: 'url', spellcheck: 'false', autocapitalize: 'off',
    placeholder: 'yourbusiness.co.ke', 'aria-label': 'Website address', required: true, value: prefill,
  });
  const button = h('button', { class: 'btn btn--primary', type: 'submit' }, icon('search'), 'Find keywords');
  const error = h('p', { class: 'form-error', role: 'alert' });
  const turnstileBox = h('div', { class: 'turnstile' });
  const out = h('div', { class: 'stack-lg', style: 'margin-top:34px' });

  async function submit(e) {
    e.preventDefault();
    error.textContent = '';
    const url = input.value.trim();
    if (!url) { error.textContent = 'Enter a website address, for example yourbusiness.co.ke'; input.focus(); return; }
    if (boot.turnstileSiteKey && !token) { error.textContent = 'Please complete the "I am human" check below.'; return; }
    button.disabled = true;
    button.replaceChildren(icon('loader', 'spin'), 'Analyzing…');
    out.replaceChildren(h('p', { class: 'muted', style: 'text-align:center' },
      'Reading the page, checking search results and comparing competitors. This takes up to 30 seconds.'));
    try {
      const data = await api('POST', '/api/keywords', { url, turnstile: token });
      out.replaceChildren(kwResults(data));
    } catch (err) {
      error.textContent = err.message;
      out.replaceChildren();
    }
    // Turnstile tokens are single-use: get a fresh one for the next check.
    if (window.turnstile && widgetId !== null) { window.turnstile.reset(widgetId); token = ''; }
    button.disabled = false;
    button.replaceChildren(icon('search'), 'Find keywords');
  }

  const form = h('form', { class: 'scanbox', onsubmit: submit },
    h('span', { class: 'scanbox__icon' }, icon('search')), input, button);

  const el = h('div', { class: 'view stack' },
    h('section', { class: 'hero' },
      h('h1', null, 'Keyword ', h('span', null, 'rank checker')),
      h('p', { class: 'hero__lead' }, 'Find the keywords your page targets, where it ranks for them, which keywords your competitors use, and whether search engines can crawl and index it.'),
      form, error, turnstileBox),
    out);

  if (boot.turnstileSiteKey) {
    loadTurnstile().then((ts) => {
      if (!ts || !turnstileBox.isConnected) return;
      widgetId = ts.render(turnstileBox, {
        sitekey: boot.turnstileSiteKey,
        callback: (t) => { token = t; },
        'expired-callback': () => { token = ''; },
      });
    });
  }
  // /keywords?url=x&run=1 comes from the /check/* landing pages: start it.
  if (autorun && prefill && !boot.turnstileSiteKey) {
    requestAnimationFrame(() => form.requestSubmit());
  }
  return { el, destroy() { if (window.turnstile && widgetId !== null) window.turnstile.remove(widgetId); } };
}

function kwPos(k) {
  if (k.noData) return h('span', { class: 'kw-pos kw-pos--na' }, 'no data');
  const n = k.checked || (k.results || []).length || 10;
  return k.position ? h('span', { class: 'kw-pos' }, '#' + k.position) : h('span', { class: 'kw-pos kw-pos--none' }, `not in top ${n}`);
}

function kwResults(d) {
  const ix = d.indexing || {};
  const engine = { brave: 'Brave Search', duckduckgo: 'DuckDuckGo' }[d.engine] || 'Bing';
  const serpDown = (d.serp?.total ?? 0) > 0 && (d.serp?.ok ?? 0) === 0;

  const stats = h('div', { class: 'kw-stats' },
    h('div', { class: 'card kw-stat' }, h('span', { class: 'muted' }, 'Indexable'),
      h('b', { style: 'color:' + (ix.indexable ? 'var(--pass)' : 'var(--critical)') }, ix.indexable ? 'Yes' : 'No'),
      ix.blockers?.length ? h('small', { class: 'muted' }, ix.blockers.join('; ')) : null),
    h('div', { class: 'card kw-stat' }, h('span', { class: 'muted' }, 'Page status'), h('b', null, ix.status || '?'), h('small', { class: 'muted' }, d.ms ? d.ms + ' ms' : '')),
    h('div', { class: 'card kw-stat' }, h('span', { class: 'muted' }, 'Pages in sitemap'), h('b', null, ix.sitemap?.urlCount ?? (ix.sitemap?.found ? '?' : '0')), h('small', { class: 'muted' }, ix.sitemap?.found ? 'sitemap.xml found' : 'no sitemap')),
    h('div', { class: 'card kw-stat' }, h('span', { class: 'muted' }, 'Pages in search'), h('b', null, ix.siteResults ? ix.siteResults.count : '?'), h('small', { class: 'muted' }, ix.siteResults ? `site:${d.host} results` : 'engine returned nothing')),
    h('div', { class: 'card kw-stat' }, h('span', { class: 'muted' }, 'Content length'), h('b', null, d.wordCount ?? 0), h('small', { class: 'muted' }, 'words')));

  const banner = serpDown ? h('div', { class: 'card kw-note' },
    h('strong', null, 'Live ranking data unavailable'),
    h('p', { class: 'muted' }, `${engine} and the fallback engine returned no results this time (usually a temporary limit). Try again in a few minutes. Your keyword targeting and indexing data below is still accurate.`)) : null;

  const recs = d.recommendations || [];
  const recCard = recs.length ? h('div', { class: 'card' },
    h('h2', null, 'What to do next'),
    h('p', { class: 'muted' }, 'Most important first.'),
    h('ol', { class: 'kw-recs' }, recs.map((r) => h('li', null,
      h('span', { class: `pill pill--${r.priority === 'high' ? 'high' : r.priority === 'medium' ? 'medium' : 'low'}` }, r.priority),
      ' ', h('strong', null, r.title),
      h('p', { class: 'muted' }, r.detail))))) : null;

  const rows = (d.yourKeywords || []).map((k) => h('tr', null,
    h('td', null, h('strong', null, k.keyword),
      k.query && k.query !== k.keyword ? h('small', { class: 'muted', style: 'display:block' }, `searched as "${k.query}"`) : null),
    h('td', null, (k.in || []).map((s) => h('span', { class: 'kw-src' }, s))),
    h('td', null, kwPos(k)),
    h('td', { class: 'muted' }, k.page ? k.page.replace(/^https?:\/\//, '').slice(0, 60) : '')));

  const yours = h('div', { class: 'card' },
    h('h2', null, serpDown ? 'Your top keywords' : `Your top keywords vs ${engine} results`),
    h('p', { class: 'muted' }, serpDown
      ? 'What your page targets (title, meta, headings, content), scored by prominence.'
      : 'What your page targets (title, meta, headings, content) and where it appears in the results.'),
    h('table', { class: 'kwt' },
      h('thead', null, h('tr', null, h('th', null, 'Keyword'), h('th', null, 'Found in'), h('th', null, 'Your position'), h('th', null, 'Ranking page'))),
      h('tbody', null, rows)));

  const rivals = (d.competitors || []).slice(0, 8);
  const rivalCard = !serpDown && rivals.length ? h('div', { class: 'card' },
    h('h2', null, 'Who ranks for your phrases'),
    h('p', { class: 'muted' }, 'Businesses that appear for the phrases you target (search engines, social networks, big platforms and government sites are left out).'),
    h('table', { class: 'kwt' },
      h('thead', null, h('tr', null, h('th', null, 'Website'), h('th', null, 'Ranks for'), h('th', null, 'Best position'))),
      h('tbody', null, rivals.map((c) => h('tr', null,
        h('td', null, h('strong', null, c.host)),
        h('td', null, (c.keywords || []).map((kw) => h('span', { class: 'kw-src' }, kw))),
        h('td', null, c.best ? h('span', { class: 'kw-pos' }, '#' + c.best) : '—')))))) : null;

  const compRows = (d.competitorKeywords || []).map((k) => h('tr', null,
    h('td', null, h('strong', null, k.keyword)),
    h('td', null, (k.usedBy || []).map((u) => h('span', { class: 'kw-src' }, u))),
    h('td', null, k.best ? h('span', { class: 'kw-pos' }, '#' + k.best) : h('span', { class: 'muted' }, '—'))));
  const comp = compRows.length ? h('div', { class: 'card' },
    h('h2', null, 'Topics your competitors cover — and you don\'t'),
    h('p', { class: 'muted' }, 'Phrases from the titles and headings of pages that rank for your keywords, which your page never mentions. Add the ones that match what you offer.'),
    h('table', { class: 'kwt' },
      h('thead', null, h('tr', null, h('th', null, 'Keyword'), h('th', null, 'Used by'), h('th', null, 'Their best position'))),
      h('tbody', null, compRows))) : null;

  const serps = serpDown ? [] : (d.yourKeywords || []).map((k) => h('details', { class: 'finding' },
    h('summary', null,
      h('span', { class: 'finding__title' }, k.query || k.keyword),
      h('span', { class: 'finding__cat' }, (k.results || []).length + ' results'),
      kwPos(k),
      h('span', { class: 'finding__chev' }, icon('chevron'))),
    h('ol', { class: 'serp' }, (k.results || []).slice(0, 10).map((r) => h('li', { class: Domain_sameSite(r.host, d.host) ? 'yours' : '' },
      h('span', { class: 'pos' }, r.position), ' ', r.title, h('span', { class: 'host' }, r.url))))));

  const serpCard = serps.length ? h('div', { class: 'card' },
    h('h2', null, `What ${engine} shows for each keyword`),
    h('p', { class: 'muted' }, 'Top results per keyword. Your page is highlighted when it appears.'),
    h('div', { class: 'findings' }, serps)) : null;

  const note = ['bing', 'duckduckgo'].includes(d.engine) ? h('p', { class: 'muted', style: 'text-align:center' },
    'Live positions come from ' + engine + ' result pages and can occasionally miss a result.') : null;

  const checkedAt = d.generatedAt ? new Date(d.generatedAt) : new Date();
  const actions = h('div', { class: 'report__actions' },
    h('button', { class: 'btn btn--sm', type: 'button', onclick: () => downloadKeywordJson(d) }, icon('copy'), 'Download JSON'),
    h('button', { class: 'btn btn--sm', type: 'button', onclick: () => printKeywordReport(d) }, icon('printer'), 'Save PDF'));

  return h('div', { class: 'stack-lg kw-report' },
    h('div', { style: 'text-align:center' },
      h('h2', null, d.host),
      h('p', { class: 'muted' }, `Keyword report · checked ${checkedAt.toLocaleString()}${d.cached ? ' (cached)' : ''} · results from ${engine}`),
      actions),
    stats, banner, recCard, yours, rivalCard, comp, serpCard, note);
}

function kwFileName(d, ext) {
  const day = (d.generatedAt ? new Date(d.generatedAt) : new Date()).toISOString().slice(0, 10);
  return `keywords-${d.host}-${day}.${ext}`;
}

function downloadKeywordJson(d) {
  const blob = new Blob([JSON.stringify(d, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: kwFileName(d, 'json') });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function printKeywordReport(d) {
  // Browsers use the page title as the suggested PDF file name.
  const title = document.title;
  document.title = kwFileName(d, 'pdf').replace(/\.pdf$/, '');
  document.body.classList.add('printing-keywords');
  const restore = () => {
    document.title = title;
    document.body.classList.remove('printing-keywords');
    window.removeEventListener('afterprint', restore);
  };
  window.addEventListener('afterprint', restore);
  window.print();
  setTimeout(restore, 1000);
}

function Domain_sameSite(a, b) {
  return a === b || a.endsWith('.' + b) || b.endsWith('.' + a);
}

function NotFoundView() {
  document.title = `Not found — ${boot.appName}`;
  return { el: h('div', { class: 'view progress card stack' }, h('h2', null, 'Page not found'), h('a', { class: 'btn btn--primary', href: '/', 'data-link': true }, 'Back to the scanner')) };
}

render();
