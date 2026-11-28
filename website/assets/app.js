/* MailSonar website: language switch, sonar pings, cited-answer typing, product panels,
   depth sounder, marquee and scroll-spy. No dependencies; all inserted markup is static. */
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage blocked */ } }
  };
  const timers = new Set();
  const wait = (ms) => new Promise((r) => { const t = setTimeout(() => { timers.delete(t); r(); }, ms); timers.add(t); });

  /* ---------- language ---------- */
  const EN = {};
  $$('[data-i18n]').forEach((el) => { EN[el.dataset.i18n] = el.innerHTML; });
  let lang = store.get('ms-lang') === 'tr' ? 'tr' : 'en';
  const T = () => window.I18N.js[lang];
  const listeners = [];
  function applyLang(next) {
    lang = next;
    document.documentElement.lang = lang;
    const dict = lang === 'tr' ? window.I18N.tr : EN;
    $$('[data-i18n]').forEach((el) => {
      const v = dict[el.dataset.i18n] ?? EN[el.dataset.i18n];
      if (v !== undefined) el.innerHTML = v;
    });
    $$('.lang button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    store.set('ms-lang', lang);
    listeners.forEach((fn) => fn());
  }
  $$('.lang button').forEach((b) => b.addEventListener('click', () => applyLang(b.dataset.lang)));

  /* ---------- bar + menu ---------- */
  const bar = $('#bar');
  const onScroll = () => bar.classList.toggle('scrolled', scrollY > 8);
  addEventListener('scroll', onScroll, { passive: true }); onScroll();
  const menuBtn = $('#menuBtn'), nav = $('#nav');
  menuBtn.addEventListener('click', () => {
    const open = menuBtn.getAttribute('aria-expanded') !== 'true';
    menuBtn.setAttribute('aria-expanded', String(open));
    nav.classList.toggle('open', open);
  });
  nav.addEventListener('click', (e) => {
    if (e.target.closest('a')) { menuBtn.setAttribute('aria-expanded', 'false'); nav.classList.remove('open'); }
  });

  /* ---------- sound (off by default; browsers need a click first) ---------- */
  const sound = window.Sonar;
  const soundBtn = $('#soundBtn');
  const panOf = (x) => (x / innerWidth) * 2 - 1;
  function setSound(on) {
    sound.set(on);
    soundBtn.setAttribute('aria-pressed', String(on));
    soundBtn.setAttribute('aria-label', on ? T().soundOn : T().soundOff);
    soundBtn.title = soundBtn.getAttribute('aria-label');
    store.set('ms-sound', on ? '1' : '0');
  }
  soundBtn.addEventListener('click', () => {
    const on = soundBtn.getAttribute('aria-pressed') !== 'true';
    setSound(on);
    if (on) { sound.ping(); soundBtn.classList.remove('ping'); void soundBtn.offsetWidth; soundBtn.classList.add('ping'); }
  });
  /* a stored "on" is restored on the visitor's first click anywhere (autoplay policy) */
  if (store.get('ms-sound') === '1') {
    addEventListener('pointerdown', function first(e) {
      removeEventListener('pointerdown', first);
      if (!e.target.closest('#soundBtn')) setSound(true);
    });
  }

  /* ---------- reveal ---------- */
  const io = new IntersectionObserver((es) => es.forEach((e) => {
    if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
  }), { threshold: .12 });
  $$('.rv, .echo-line').forEach((el, i) => { el.style.transitionDelay = `${(i % 3) * 80}ms`; io.observe(el); });

  /* when an element is on screen, run `fn` in a loop; stop when it leaves */
  function whileVisible(el, fn, { once = false } = {}) {
    let on = false, running = false;
    new IntersectionObserver(([e]) => {
      on = e.isIntersecting;
      if (on && !running) { running = true; (async () => { do { await fn(); } while (on && !once && !reduce); running = false; })(); }
    }, { threshold: .35 }).observe(el);
  }

  /* ---------- request panel (tabs + typed code) ---------- */
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const SRC = {
    skill: [
      '<span class="c">---</span>',
      '<span class="k">name:</span> bec-fraud',
      '<span class="k">description:</span> Investigate business email compromise …',
      '<span class="k">triggers:</span> bec, invoice, fatura, payment, ödeme, iban',
      '<span class="k">preload:</span>',
      '  - findings <span class="s">{"limit": 25}</span>',
      '  - search_events <span class="s">{"query": "payment", "limit": 30}</span>',
      '<span class="c">---</span>',
      '<span class="w"># BEC fraud playbook</span>'
    ],
    eml: [
      `<span class="k">Received:</span> from mx1.northwind.test (192.0.2.5) by inbox.northwind.test`,
      `<span class="k">Received:</span> from unknown (<span class="w">198.51.100.20</span>) by mx1.northwind.test`,
      `<span class="k">Authentication-Results:</span> <span class="w">spf=fail</span>; dkim=none; <span class="w">dmarc=fail</span>`,
      `<span class="k">From:</span> ${esc('"Microsoft 365 Güvenlik" <no-reply@')}<span class="w">micr0soft-365</span>.example.net&gt;`,
      `<span class="k">Return-Path:</span> ${esc('<bounce@mailer-0.example.org>')}`,
      `<span class="k">To:</span> elif.kaya@northwind.test`,
      `<span class="k">Subject:</span> Microsoft 365: Parolanızın süresi doluyor`,
      `<span class="k">X-Mailer:</span> PHPMailer 6.1`
    ],
    cli: [
      '<span class="c"># build from source (Rust, Node.js 22+, Tauri 2)</span>',
      'npm install',
      'npm test',
      'cargo test <span class="s">--manifest-path</span> src-tauri/Cargo.toml',
      'npm run tauri dev',
      'npm run tauri build',
      '<span class="c"># installers → src-tauri/target/release/bundle</span>'
    ]
  };
  const code = $('#reqCode');
  const tabs = $$('#reqTabs .tab');
  let cur = 'skill', typeRun = 0;
  async function showSrc(key) {
    cur = key;
    const run = ++typeRun;
    tabs.forEach((t) => {
      const sel = t.dataset.src === key;
      t.setAttribute('aria-selected', String(sel)); t.tabIndex = sel ? 0 : -1;
      if (sel) code.setAttribute('aria-labelledby', t.id);
    });
    code.innerHTML = '';
    for (const line of SRC[key]) {
      if (run !== typeRun) return;
      const span = document.createElement('span');
      span.className = 'ln'; span.innerHTML = line || ' ';
      code.appendChild(span);
      if (!reduce) await wait(110);
    }
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => showSrc(t.dataset.src));
    t.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (!d) return;
      const n = tabs[(i + d + tabs.length) % tabs.length]; n.focus(); n.click();
    });
  });
  const copyBtn = $('#copyBtn');
  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.innerText);
      copyBtn.setAttribute('aria-label', T().copied);
      setTimeout(() => copyBtn.setAttribute('aria-label', T().copy), 1500);
    } catch { /* clipboard blocked */ }
  });

  /* ---------- cited answer ---------- */
  const CITES = {
    1: '04-phishing.eml · From no-reply@micr0soft-365.example.net · spf=fail dmarc=fail',
    2: '02-entra-signins.jsonl · elif.kaya · 203.0.113.66 · success · first sign-in from this IP',
    3: '03-mailbox-audit.json · New-InboxRule · Set-Mailbox ForwardingSmtpAddress',
    4: '01-email-gateway.csv · <bec-1@northwind.test> · reply-to mismatch, bank details change'
  };
  const answer = $('#answerText');
  let ansRun = 0;
  function cite(n) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'cite'; b.textContent = String(n);
    const tip = document.createElement('span'); tip.className = 'tip'; tip.textContent = CITES[n];
    b.appendChild(tip);
    b.setAttribute('aria-label', `Evidence ${n}: ${CITES[n]}`);
    return b;
  }
  async function typeAnswer() {
    const run = ++ansRun;
    answer.textContent = '';
    answer.classList.add('caret');
    for (const part of T().answer) {
      if (run !== ansRun) return;
      if (typeof part === 'number') { answer.appendChild(cite(part)); continue; }
      if (reduce) { answer.appendChild(document.createTextNode(part)); continue; }
      const node = document.createTextNode('');
      answer.appendChild(node);
      for (let i = 0; i < part.length; i += 2) {
        if (run !== ansRun) return;
        node.textContent = part.slice(0, i + 2);
        await wait(16);
      }
    }
    answer.classList.remove('caret');
  }

  /* ---------- hero sonar pings ---------- */
  const hero = $('.hero'), pings = $('#pings'), sonar = $('.sonar');
  const BLIPS = [
    { x: .6, y: .13, t: 'micr0soft-365.example.net' },
    { x: .93, y: .2, t: '203.0.113.66', left: true },
    { x: .9, y: .92, t: 'Odeme_Dekontu.pdf.exe', left: true },
    { x: .46, y: .94, t: 'Return-Path ≠ From' }
  ].map((b) => {
    const el = document.createElement('div');
    el.className = 'blip';
    if (b.left) el.style.flexDirection = 'row-reverse';
    const s = document.createElement('span'); s.textContent = b.t; el.appendChild(s);
    pings.appendChild(el);
    return { ...b, el };
  });
  function center() {
    const h = hero.getBoundingClientRect(), s = sonar.getBoundingClientRect();
    return { x: s.left - h.left + s.width / 2, y: s.top - h.top + s.height / 2, w: h.width, h: h.height };
  }
  function placeBlips() {
    const c = center();
    BLIPS.forEach((b) => {
      b.px = b.x * c.w; b.py = b.y * c.h;
      b.el.style.left = `${b.px}px`; b.el.style.top = `${b.py}px`;
      if (b.left) b.el.style.transform = 'translate(calc(-100% + 6px), -6px)';
      b.dist = Math.hypot(b.px - c.x, b.py - c.y);
    });
  }
  function ring(x, y, cls = '', maxR = 900, dur = 4200) {
    const r = document.createElement('i');
    r.className = `ring ${cls}`;
    r.style.left = `${x}px`; r.style.top = `${y}px`;
    r.style.setProperty('--d', `${maxR * 2}px`);
    pings.appendChild(r);
    setTimeout(() => r.remove(), dur + 100);
    return { maxR, dur };
  }
  function ping() {
    const c = center();
    const { maxR, dur } = ring(c.x, c.y, '', Math.hypot(c.w, c.h), 4200);
    sound.ping({ pan: panOf(c.x) * .6, gain: .22 });
    BLIPS.forEach((b) => {
      /* ring easing is front-loaded; ~0.55 of the time covers the distance */
      const at = Math.min(1, b.dist / maxR) * dur * .55;
      setTimeout(() => {
        b.el.classList.remove('fade'); b.el.classList.add('on');
        sound.echo({ pan: panOf(b.px), freq: 1180 - b.dist * .25 });
        setTimeout(() => { b.el.classList.add('fade'); b.el.classList.remove('on'); }, 1800);
      }, at);
    });
  }
  placeBlips();
  addEventListener('resize', placeBlips);
  if (reduce) BLIPS.forEach((b) => b.el.classList.add('on'));
  else {
    whileVisible(hero, async () => { ping(); await wait(4800); });
    hero.addEventListener('click', (e) => {
      if (e.target.closest('a, button, .stage, pre')) return;
      const h = hero.getBoundingClientRect();
      ring(e.clientX - h.left, e.clientY - h.top, 'click', 420, 2400);
      sound.click(panOf(e.clientX));
    });
  }

  /* ---------- HELM flow ---------- */
  const flow = $('#flow'), traceLines = $$('#trace text');
  whileVisible(flow, async () => {
    flow.classList.remove('run'); traceLines.forEach((t) => t.classList.remove('on'));
    void flow.getBoundingClientRect();
    flow.classList.add('run');
    if (reduce) { traceLines.forEach((t) => t.classList.add('on')); return; }
    await wait(900);
    for (const t of traceLines) { t.classList.add('on'); await wait(420); }
    await wait(3600);
  });

  /* ---------- e-mail hops ---------- */
  const hops = $$('#hops li').reverse(), badges = $$('#auth .badge');
  whileVisible($('#hopPanel'), async () => {
    hops.forEach((h) => h.classList.remove('on')); badges.forEach((b) => b.className = 'badge');
    if (reduce) { hops.forEach((h) => h.classList.add('on')); badges.forEach((b) => b.classList.add(b.dataset.r === 'pass' ? 'pass' : 'fail')); return; }
    for (const h of hops) { await wait(450); h.classList.add('on'); }
    for (const b of badges) { await wait(300); b.classList.add(b.dataset.r === 'pass' ? 'pass' : 'fail'); }
    await wait(3500);
  });

  /* ---------- kill chain ---------- */
  const steps = $$('#chain .step'), fill = $('#chainFill'), verdict = $('#verdict');
  whileVisible($('#chainPanel'), async () => {
    steps.forEach((s) => s.classList.remove('on')); verdict.classList.remove('on'); fill.style.width = '0';
    if (reduce) { steps.forEach((s) => s.classList.add('on')); verdict.classList.add('on'); fill.style.width = '88%'; return; }
    for (let i = 0; i < steps.length; i++) {
      await wait(650);
      steps[i].classList.add('on');
      fill.style.width = `${(i / (steps.length - 1)) * 88}%`;
    }
    await wait(500); verdict.classList.add('on');
    await wait(3200);
  });

  /* ---------- batches ---------- */
  const dotsBox = $('#dots'), batchNo = $('#batchNo');
  const dots = Array.from({ length: 96 }, () => { const i = document.createElement('i'); dotsBox.appendChild(i); return i; });
  let batch = 0;
  const showBatch = () => { batchNo.textContent = `${T().batch} ${batch}`; };
  whileVisible(dotsBox, async () => {
    dots.forEach((d) => d.className = ''); batch = 0; showBatch();
    if (reduce) { dots.forEach((d, i) => d.className = i % 16 === 15 ? 'ck' : 'on'); batch = 6; showBatch(); return; }
    for (let b = 0; b < 6; b++) {
      for (let i = 0; i < 16; i++) { dots[b * 16 + i].className = 'on'; await wait(28); }
      dots[b * 16 + 15].className = 'ck'; batch = b + 1; showBatch();
      await wait(260);
    }
    await wait(2600);
  });

  /* ---------- provider roller ---------- */
  const PROVIDERS = ['Ollama', 'LM Studio', 'llama.cpp', 'vLLM', 'KoboldCpp', 'text-generation-webui', 'Jan', 'GPT4All', 'LocalAI', 'GGUF · ~/models', 'Hugging Face · Q4_K_M'];
  const roll = $('#roll');
  PROVIDERS.forEach((p) => { const li = document.createElement('li'); li.textContent = `"${p}",`; roll.appendChild(li); });
  const rollItems = $$('li', roll);
  let ri = 0;
  const setRoll = () => {
    rollItems.forEach((li, i) => li.classList.toggle('on', i === ri));
    roll.style.transform = `translateY(${91 - ri * 26}px)`;
  };
  setRoll();
  whileVisible(roll, async () => { if (reduce) return; await wait(1300); ri = (ri + 1) % rollItems.length; setRoll(); });

  /* ---------- screens marquee ---------- */
  const marquee = $('#marquee');
  function buildMarquee() {
    marquee.innerHTML = '';
    const make = (list) => {
      const track = document.createElement('div'); track.className = 'track';
      [...list, ...list].forEach(([img, title, text], i) => {
        const a = document.createElement('a');
        a.className = 'shot'; a.href = `images/${img}`;
        if (i >= list.length) { a.setAttribute('aria-hidden', 'true'); a.tabIndex = -1; }
        const im = document.createElement('img');
        im.src = `images/${img}`; im.alt = i < list.length ? `${title}: ${text}` : ''; im.loading = 'lazy'; im.width = 800; im.height = 506;
        const chip = document.createElement('span'); chip.className = 'chip'; chip.textContent = T().screenChip;
        const d = document.createElement('div'); const b = document.createElement('b'); b.textContent = title;
        d.append(b, document.createTextNode(`${text} →`));
        a.append(im, chip, d); track.appendChild(a);
      });
      return track;
    };
    const list = T().screens;
    const t2 = make([...list.slice(3), ...list.slice(0, 3)]); t2.classList.add('rev');
    marquee.append(make(list), t2);
  }

  /* ---------- depth sounder ---------- */
  const layersBox = $('#layers'), beam = $('#beam'), echoes = $('#echoes'), pingBtn = $('#pingBtn');
  let depthRun = 0;
  function buildLayers() {
    layersBox.innerHTML = '';
    T().layers.forEach(([lbl, d, hit], i) => {
      const L = document.createElement('div'); L.className = 'layer';
      const a = document.createElement('span'); a.className = 'lbl'; a.textContent = lbl;
      const b = document.createElement('span'); b.className = 'd'; b.textContent = `${String(i * 20).padStart(3, '0')} m · ${d}`;
      const h = document.createElement('span'); h.className = `hit ${i % 2 ? 'l' : 'r'}${i === 2 ? ' ok' : ''}`;
      const ht = document.createElement('span'); ht.textContent = hit; h.appendChild(ht);
      L.append(a, b, h); layersBox.appendChild(L);
    });
  }
  async function sounding() {
    const run = ++depthRun;
    echoes.innerHTML = '';
    const hits = $$('.hit', layersBox);
    hits.forEach((h) => h.classList.remove('on'));
    beam.classList.remove('go'); void beam.offsetWidth;
    const layers = T().layers;
    const addEcho = (i) => {
      const li = document.createElement('li'); if (i === 2) li.className = 'ok';
      const t = document.createElement('span'); t.textContent = `${String(i * 20).padStart(3, '0')} m`;
      const b = document.createElement('b'); b.textContent = layers[i][0];
      const s = document.createElement('span'); s.append(b, document.createTextNode(` · ${layers[i][3]}`));
      li.append(t, s); echoes.appendChild(li);
    };
    if (reduce) { hits.forEach((h, i) => { h.classList.add('on'); addEcho(i); }); return; }
    beam.classList.add('go');
    sound.ping({ freq: 980, decay: 2.2, gain: .3 });
    for (let i = 0; i < hits.length; i++) {
      await wait(i === 0 ? 420 : 720);
      if (run !== depthRun) return;
      hits[i].classList.add('on'); addEcho(i);
      sound.echo({ freq: 1100 - i * 90, gain: .14 - i * .012, cutoff: 2200 - i * 260, pan: i % 2 ? -.35 : .35 });
    }
  }
  pingBtn.addEventListener("click", () => sounding());
  whileVisible($("#sounder"), sounding, { once: true });

  /* ---------- scroll-spy ---------- */
  const subLinks = $$('#subnav a');
  const spy = new IntersectionObserver((es) => es.forEach((e) => {
    if (!e.isIntersecting) return;
    subLinks.forEach((a) => a.setAttribute('aria-current', String(a.getAttribute('href') === `#${e.target.id}`)));
  }), { rootMargin: '-35% 0px -55% 0px' });
  $$('.spy').forEach((s) => spy.observe(s));

  /* ---------- language-dependent renders ---------- */
  listeners.push(() => {
    tabs.forEach((t) => { t.textContent = T().tabs[t.dataset.src]; });
    copyBtn.setAttribute('aria-label', T().copy);
    soundBtn.setAttribute('aria-label', sound.enabled ? T().soundOn : T().soundOff); soundBtn.title = soundBtn.getAttribute('aria-label');
    typeAnswer(); showBatch(); buildMarquee(); buildLayers();
    if (echoes.childElementCount) sounding();
  });
  applyLang(lang);
  showSrc(cur);
})();
