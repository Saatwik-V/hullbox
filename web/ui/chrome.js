// chrome.js - the frame every section of the page lives in: tabs, Back/Next, arrow keys, and the guided tour.
// No knowledge of any project in here; main.js tells it what the sections are.

const $ = (sel, root = document) => root.querySelector(sel);

/**
 * @param {{stages:{id:string,label:string}[], onShow?:(id:string, from:string|null)=>void}} opts
 * Sections are <section class="stage" id="st-<id>">. Only the current one is visible.
 */
export function createChrome({ stages, onShow = () => {} }) {
  const tabs = $('#tabs');
  const pager = { back: $('#pg-back'), next: $('#pg-next'), count: $('#pg-count'), dots: $('#pg-dots') };
  let index = -1;
  let busy = false;
  const trail = []; // the sections in history order, so Back and swipe-right can really go back instead of piling up entries

  tabs.innerHTML = stages.map((s) => `<a class="tab" href="#${s.id}" data-id="${s.id}">${s.label}</a>`).join('');
  pager.dots.innerHTML = stages.map(() => '<i></i>').join('');

  function show(id, { focus = true, push = true } = {}) {
    const to = stages.findIndex((s) => s.id === id);
    if (to === -1 || to === index) return;
    const from = index >= 0 ? stages[index].id : null;
    const first = index < 0;
    index = to;
    for (const s of stages) {
      const el = document.getElementById('st-' + s.id);
      const on = s.id === id;
      el.hidden = !on;
      el.classList.toggle('on', on);
    }
    for (const t of tabs.children) {
      const on = t.dataset.id === id;
      t.classList.toggle('active', on);
      if (on) { t.setAttribute('aria-current', 'page'); t.scrollIntoView?.({ inline: 'center', block: 'nearest' }); } else t.removeAttribute('aria-current');
    }
    [...pager.dots.children].forEach((d, i) => d.classList.toggle('on', i === to));
    pager.count.textContent = `${to + 1} of ${stages.length}`;
    const prev = stages[to - 1];
    const next = stages[to + 1];
    pager.back.disabled = !prev;
    pager.back.querySelector('span').textContent = prev ? prev.label : 'Back';
    pager.next.disabled = !next;
    pager.next.querySelector('span').textContent = next ? `Next: ${next.label}` : 'The end';
    // One history entry per section: the browser's Back button, a two-finger swipe back on a touchpad and the phone's back gesture
    // step to the previous section, and from the first one they go to the page before this one.
    if (location.hash !== '#' + id) {
      const replace = first || !push;
      history[replace ? 'replaceState' : 'pushState'](null, '', '#' + id);
      if (replace && trail.length) trail[trail.length - 1] = id; else trail.push(id);
    } else if (!trail.length) trail.push(id);
    document.title = `${stages[to].label} · ${document.body.dataset.title || ''}`.replace(/ · $/, '');
    window.scrollTo(0, 0);
    if (focus) { const h = $('h1, h2', document.getElementById('st-' + id)); if (h) { h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true }); } }
    onShow(id, from);
  }

  const go = (d) => {
    const s = stages[index + d];
    if (!s) return;
    if (d < 0 && trail[trail.length - 2] === s.id) history.back(); else show(s.id);
  };
  const onNav = () => {
    const id = location.hash.slice(1);
    if (trail[trail.length - 2] === id) trail.pop(); else if (trail[trail.length - 1] !== id) trail.push(id);
    show(id, { focus: false });
  };
  pager.back.addEventListener('click', () => go(-1));
  pager.next.addEventListener('click', () => go(1));
  tabs.addEventListener('click', (e) => { const a = e.target.closest('a[data-id]'); if (a) { e.preventDefault(); show(a.dataset.id); } });
  addEventListener('hashchange', onNav);
  addEventListener('popstate', onNav);
  addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || tourOpen()) return;
    const t = e.target;
    if (t && (t.closest?.('input, textarea, select, [contenteditable], .no-arrows') || t.isContentEditable)) return;
    if (e.key === 'ArrowRight') { go(1); e.preventDefault(); }
    else if (e.key === 'ArrowLeft') { go(-1); e.preventDefault(); }
  });

  // Swipe on a touch screen: finger to the right goes back, finger to the left goes on. Ignored on controls, canvases and anything that scrolls sideways.
  let sw = null;
  const scrollsSideways = (el) => { for (let n = el; n && n !== document.body; n = n.parentElement) { const cs = getComputedStyle(n); if (/(auto|scroll)/.test(cs.overflowX) && n.scrollWidth > n.clientWidth + 2) return true; } return false; };
  addEventListener('touchstart', (e) => {
    sw = null;
    if (e.touches.length !== 1 || tourOpen()) return;
    const t = e.target;
    if (t.closest?.('input, textarea, select, canvas, [contenteditable], .no-arrows, .no-swipe') || scrollsSideways(t)) return;
    sw = { x: e.touches[0].clientX, y: e.touches[0].clientY, t: Date.now() };
  }, { passive: true });
  addEventListener('touchend', (e) => {
    if (!sw) return;
    const c = e.changedTouches[0];
    const dx = c.clientX - sw.x, dy = c.clientY - sw.y, quick = Date.now() - sw.t < 800;
    sw = null;
    if (quick && Math.abs(dx) > 70 && Math.abs(dx) > Math.abs(dy) * 1.6) { if (dx > 0 && index === 0) { if (history.length > 1) history.back(); } else go(dx > 0 ? -1 : 1); }
  }, { passive: true });

  // Two fingers dragged sideways on a touchpad (it arrives as horizontal wheel events): to the right goes back, to the left goes on.
  // At the first section, going back leaves for the page before this one. The browser's own swipe-to-navigate is told to stand aside.
  let wx = 0, wLast = 0, wLock = 0;
  addEventListener('wheel', (e) => {
    if (e.ctrlKey || tourOpen() || Math.abs(e.deltaX) <= Math.abs(e.deltaY) * 1.2) return;
    if (e.target.closest?.('input, textarea, select, canvas, .no-swipe') || scrollsSideways(e.target)) return;
    e.preventDefault();
    const now = Date.now();
    if (now - wLast > 220) wx = 0;            // a new gesture
    wLast = now;
    if (now < wLock) return;                  // the tail of the last gesture
    wx += e.deltaX;
    if (Math.abs(wx) < 80) return;
    const dir = wx < 0 ? -1 : 1;
    wx = 0; wLock = now + 700;
    if (dir < 0 && index === 0) { if (history.length > 1) history.back(); } else go(dir);
  }, { passive: false });

  const start = stages.some((s) => s.id === location.hash.slice(1)) ? location.hash.slice(1) : stages[0].id;
  show(start, { focus: false });
  return { show, go, get current() { return stages[index].id; }, setBusy(v) { busy = v; } };
}

// ── guided tour ──────────────────────────────────────────────────────────────────────────────────────────────────────
let tourEl = null;
const tourOpen = () => !!tourEl;

/**
 * @param {{stage?:string, target?:string, title:string, text:string}[]} steps
 * @param {{show:(id:string)=>void}} chrome
 */
export function startTour(steps, chrome) {
  if (tourEl) return;
  let i = 0;
  const ring = document.createElement('div');
  ring.className = 'tour-ring';
  const pop = document.createElement('div');
  pop.className = 'tour-pop';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-modal', 'false');
  pop.setAttribute('aria-labelledby', 'tour-title');
  tourEl = pop;
  document.body.append(ring, pop);
  const opener = document.activeElement;

  function place() {
    const s = steps[i];
    const el = s.target ? $(s.target) : null;
    if (el) el.scrollIntoView({ block: 'center', behavior: 'instant' });
    const r = el ? el.getBoundingClientRect() : null;
    if (r) {
      const pad = 10;
      Object.assign(ring.style, { display: 'block', left: r.left - pad + 'px', top: r.top - pad + 'px', width: r.width + pad * 2 + 'px', height: r.height + pad * 2 + 'px' });
    } else ring.style.display = 'none';
    const pw = Math.min(380, innerWidth - 24);
    pop.style.width = pw + 'px';
    const ph = pop.offsetHeight;
    let left = innerWidth / 2 - pw / 2;
    let top = innerHeight / 2 - ph / 2;
    if (r) {
      const gap = 22, top0 = 70, bottom0 = innerHeight - 76;
      const clampX = (x) => Math.min(Math.max(12, x), innerWidth - pw - 12);
      const clampY = (y) => Math.min(Math.max(top0, y), bottom0 - ph);
      if (r.bottom + gap + ph < bottom0) { top = r.bottom + gap; left = clampX(r.left); }
      else if (r.top - gap - ph > top0) { top = r.top - gap - ph; left = clampX(r.left); }
      else if (r.right + gap + pw < innerWidth - 12) { left = r.right + gap; top = clampY(r.top); }
      else if (r.left - gap - pw > 12) { left = r.left - gap - pw; top = clampY(r.top); }
      else { left = clampX(innerWidth - pw - 12); top = bottom0 - ph; }
    }
    pop.style.left = left + 'px';
    pop.style.top = top + 'px';
  }
  function render() {
    const s = steps[i];
    if (s.stage) chrome.show(s.stage, { focus: false, push: false });
    pop.innerHTML = `<p class="tour-step">${i + 1} of ${steps.length}</p><h2 id="tour-title">${s.title}</h2><p>${s.text}</p>
      <div class="tour-actions"><button type="button" class="btn ghost" data-t="skip">Skip</button><span></span>
      <button type="button" class="btn ghost" data-t="back" ${i === 0 ? 'disabled' : ''}>Back</button>
      <button type="button" class="btn primary" data-t="next">${i === steps.length - 1 ? 'Done' : 'Next'}</button></div>`;
    requestAnimationFrame(() => { place(); $('[data-t=next]', pop).focus({ preventScroll: true }); });
  }
  function close() {
    removeEventListener('keydown', onKey, true);
    removeEventListener('resize', place);
    ring.remove(); pop.remove(); tourEl = null;
    if (opener && opener.focus) opener.focus({ preventScroll: true });
  }
  function onKey(e) {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); e.stopPropagation(); step(1); }
    else if (e.key === 'ArrowLeft') { e.preventDefault(); e.stopPropagation(); step(-1); }
  }
  function step(d) {
    if (i + d < 0) return;
    if (i + d >= steps.length) return close();
    i += d; render();
  }
  pop.addEventListener('click', (e) => {
    const b = e.target.closest('[data-t]');
    if (!b) return;
    if (b.dataset.t === 'skip') close(); else step(b.dataset.t === 'next' ? 1 : -1);
  });
  addEventListener('keydown', onKey, true);
  addEventListener('resize', place);
  render();
}
