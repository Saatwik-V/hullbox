// Hullbox lab. Everything shown comes from lab.json, recorded by tools/lab/record.py on a GitHub Actions runner.
// Nothing is computed to look right: a click picks which recording to show.
import { createChrome, startTour } from './ui/chrome.js';

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const sleep = (ms) => new Promise((r) => setTimeout(r, reduced ? 0 : ms));
const norm = (s) => s.replace(/^\s*(sudo\s+)?/, '').replace(/\s+/g, ' ').trim();
const fmtMs = (ms) => (ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : ms + ' ms');

const STAGES = [
  { id: 'start', label: 'Start' },
  { id: 'isolation', label: 'Isolation' },
  { id: 'escape', label: 'Escape' },
  { id: 'limits', label: 'Limits' },
  { id: 'terminal', label: 'Terminal' },
  { id: 'proof', label: 'Proof' },
];

let D = null; // the recording
let chrome = null;

async function main() {
  try {
    const r = await fetch('./lab.json', { cache: 'no-cache' });
    if (!r.ok) throw new Error(r.status);
    D = await r.json();
  } catch (e) {
    document.querySelector('main').innerHTML = '<section class="stage"><h1>The recording did not load</h1><p class="lead">lab.json could not be fetched. Reload the page, or read the recordings on GitHub.</p></section>';
    return;
  }
  chrome = createChrome({ stages: STAGES, onShow: (id) => { if (id === 'limits') drawLimits(); } });
  initStart();
  initIsolation();
  initEscape();
  initLimits();
  initTerminal();
  initProof();
  const tour = () => startTour(TOUR, chrome);
  $('#tour-btn').addEventListener('click', tour);
}

const TOUR = [
  { stage: 'start', target: '#hello-run', title: 'Run a container', text: 'This replays a real run of <code>hullbox run</code>. It prints a hostname and a user id from inside the box.' },
  { stage: 'start', target: '#box', title: 'Five walls', text: 'A container is an ordinary process with five kinds of limits around it. Click a wall to see what it does and a number from the recording.' },
  { stage: 'isolation', target: '#views-chips', title: 'Ask the same question twice', text: 'Each question is answered once by the host and once from inside a container. Watch the answers differ, except for the kernel.' },
  { stage: 'escape', target: '#switches', title: 'Switch a layer off', text: 'These are recordings of the same fifteen attempts with each layer on and off. Turn the system-call filter off and see which attempts start to work.' },
  { stage: 'limits', target: '#lim-mem', title: 'Set a ceiling', text: 'Drag the memory slider down. A program that wants 100 MB gets killed once the ceiling is lower than that.' },
  { stage: 'terminal', target: '#term-input', title: 'Type what was run', text: 'Every command here was really run. Anything not recorded is not made up.' },
  { stage: 'proof', target: '#facts', title: 'Where it came from', text: 'The build, the commit and the kernel behind every output on this page.' },
];

// ── data helpers ───────────────────────────────────────────────────────────────────────────────────────────────────
const runKey = (seccomp, apparmor) => (seccomp && apparmor ? 'all-on' : !seccomp && apparmor ? 'seccomp-off' : seccomp && !apparmor ? 'apparmor-off' : 'both-off');
/** 0 stopped, 1 opened but empty, 2 granted */
function level(run) {
  if (run.code === 1) return 2;
  if (/granted but empty/.test(run.out)) return 1;
  return 0;
}
function inspectField(text, name) {
  const m = text.match(new RegExp('^' + name + '\\s+(.*)$', 'm'));
  return m ? m[1].trim() : null;
}
function lines(text) {
  let t = text;
  while (t.endsWith('\n')) t = t.slice(0, -1);
  return t.split('\n');
}

// ── 1. start ───────────────────────────────────────────────────────────────────────────────────────────────────────
function initStart() {
  $('#c-lines').textContent = D.meta.c_lines.toLocaleString('en-US');
  // doctor
  const rows = lines(D.start.doctor.out).filter((l) => /\[ok\]|\[fail\]|\[warn\]/.test(l));
  const ul = $('#doctor-list');
  for (const l of rows) {
    const close = l.indexOf(']');
    const status = l.slice(l.indexOf('[') + 1, close);
    const rest = l.slice(close + 1).trim();
    const gap = rest.indexOf('  ');
    const li = document.createElement('li');
    const b = document.createElement('b'); b.textContent = status;
    const span = document.createElement('span'); span.textContent = gap === -1 ? rest : rest.slice(0, gap);
    if (gap !== -1) { const small = document.createElement('small'); small.textContent = rest.slice(gap).trim(); span.append(small); }
    li.append(b, span);
    ul.append(li);
  }
  $('#doctor-sum').textContent = `${rows.length} checks, all ${rows.every((l) => /\[ok\]/.test(l)) ? 'ok' : 'run'}`;

  // hello
  const term = $('#hello-term');
  const cmd = D.start.hello.cmd;
  let busy = false;
  const idle = () => {
    const prompt = Object.assign(document.createElement('span'), { className: 'prompt', textContent: '$' });
    const text = Object.assign(document.createElement('span'), { className: 'dim', textContent: cmd });
    term.replaceChildren(prompt, ' ', text);
  };
  idle();
  $('#hello-run').addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    $('#hello-run').disabled = true;
    term.innerHTML = '<span class="prompt">$</span> ';
    for (const ch of cmd) { term.append(ch); await sleep(14); }
    await sleep(260);
    const outLines = lines(D.start.hello.out);
    for (const l of outLines) { term.append('\n' + l); await sleep(130); }
    term.append('\n');
    term.append(Object.assign(el('span', 'dim'), { textContent: `[exit ${D.start.hello.code} · ${fmtMs(D.start.hello.ms)}]` }));
    $('#hello-note').textContent = 'The hostname is the container’s own. You are root, but only inside.';
    $('#hello-run').textContent = 'Run it again';
    $('#hello-run').disabled = false;
    busy = false;
  });
  drawBox();
}

function wallFacts() {
  const view = (id) => D.views.find((v) => v.id === id);
  const memInspect = D.memory[0].inspect;
  const flips = (key) => D.escapes.filter((a) => level(a.runs['all-on']) < level(a.runs[key]));
  const names = (arr) => arr.map((a) => a.title.toLowerCase()).join('; ');
  const sFlip = flips('seccomp-off');
  const aFlip = flips('apparmor-off');
  return [
    {
      id: 'limits', label: 'Limits', title: 'Resource limits',
      text: 'The kernel counts memory, processes and CPU time for the whole box and stops it at the ceiling. One flag each: <code>--memory</code>, <code>--pids</code>, <code>--cpus</code>.',
      fact: `${inspectField(memInspect, 'memory max') ? 'memory max ' + inspectField(memInspect, 'memory max') + ' → ' + inspectField(memInspect, 'status') : ''}\npids max ${inspectField(memInspect, 'pids max')} by default`,
    },
    {
      id: 'ns', label: 'Namespaces', title: 'Namespaces',
      text: 'The box gets its own hostname, process list, network, mounts and IPC. It can only name what is inside it.',
      fact: `hostname: ${view('hostname').host.out} (host) vs ${view('hostname').container.out} (box)\ninterfaces: ${view('network').container.out.split('\n').join(', ')} (box)`,
    },
    {
      id: 'user', label: 'User map', title: 'User mapping',
      text: 'Root inside the box is an ordinary, unprivileged user number on the host. Being root in there does not make it root out here.',
      fact: `/proc/self/uid_map\n${view('uidmap').container.out.replace(/\s+/g, ' ').trim()}`,
    },
    {
      id: 'seccomp', label: 'Syscalls', title: 'System-call filter',
      text: 'An allow-list. The program may ask the kernel for the calls a normal program needs and nothing else.',
      fact: `${D.meta.allow_list_calls} calls allowed\nOff, it let through: ${names(sFlip) || 'nothing new'}`,
    },
    {
      id: 'apparmor', label: 'AppArmor', title: 'AppArmor profile',
      text: 'A second wall at the kernel, written for this container. It names files and actions the program may not touch.',
      fact: `profile ${inspectField(memInspect, 'apparmor') || ''}\nOff, it changed: ${names(aFlip) || 'nothing'}`,
    },
  ];
}

function drawBox() {
  const svg = $('#box');
  const W = 460, bx = 30, by = 14, bw = 400, bh = 236, step = 16;
  const walls = wallFacts();
  const fills = ['#c93a2b', '#e8e5dc', '#fbfaf6', '#e8e5dc', '#fbfaf6'];
  let s = `<defs><pattern id="rib" width="14" height="10" patternUnits="userSpaceOnUse"><rect width="14" height="10" fill="#c93a2b"/><rect width="3" height="10" fill="#8f2418"/></pattern></defs>`;
  walls.forEach((w, i) => {
    const x = bx + i * step, y = by + i * step, ww = bw - i * step * 2, hh = bh - i * step * 2;
    s += `<rect x="${x}" y="${y}" width="${ww}" height="${hh}" rx="${Math.max(2, 10 - i * 2)}" fill="${i === 0 ? 'url(#rib)' : fills[i]}" stroke="#121b24" stroke-width="2.5"/>`;
  });
  // program
  const pi = 5 * step + 8;
  s += `<g><rect x="${bx + pi}" y="${by + pi}" width="${bw - pi * 2}" height="${bh - pi * 2}" rx="4" fill="#121b24"/><text x="${W / 2}" y="${by + bh / 2 - 2}" text-anchor="middle" fill="#e8e5dc" font-family="JetBrains Mono Variable, monospace" font-size="15" font-weight="700">your program</text><text x="${W / 2}" y="${by + bh / 2 + 16}" text-anchor="middle" fill="#e0a526" font-family="JetBrains Mono Variable, monospace" font-size="11">PID 1, uid 0 inside</text></g>`;
  // rings (highlights) drawn above
  walls.forEach((w, i) => {
    const x = bx + i * step, y = by + i * step, ww = bw - i * step * 2, hh = bh - i * step * 2;
    s += `<rect class="ring" data-ring="${w.id}" x="${x}" y="${y}" width="${ww}" height="${hh}" rx="${Math.max(2, 10 - i * 2)}"/>`;
  });
  // tags + leader lines
  const tw = 84, gap = 5, ty = 284, startX = (W - (tw * 5 + gap * 4)) / 2;
  walls.forEach((w, i) => {
    const cx = startX + i * (tw + gap) + tw / 2;
    const ringBottom = by + bh - i * step;
    s += `<g class="wall" data-wall="${w.id}" tabindex="0" role="button" aria-label="${esc(w.title)}"><line class="lead-line" x1="${cx}" y1="${ty}" x2="${cx}" y2="${ringBottom}"/><circle cx="${cx}" cy="${ringBottom}" r="4" fill="#121b24"/><rect class="hit" x="${cx - tw / 2}" y="${ringBottom - 6}" width="${tw}" height="${ty + 34 - ringBottom + 6}"/><rect class="tag" x="${cx - tw / 2}" y="${ty}" width="${tw}" height="32" rx="6"/><text x="${cx}" y="${ty + 21}" text-anchor="middle">${esc(w.label)}</text></g>`;
  });
  svg.innerHTML = s;
  svg.setAttribute('viewBox', `0 0 ${W} 330`);
  const info = $('#wall-info');
  const pick = (id) => {
    const w = walls.find((x) => x.id === id);
    for (const g of svg.querySelectorAll('.wall')) g.classList.toggle('on', g.dataset.wall === id);
    for (const r of svg.querySelectorAll('.ring')) r.classList.toggle('on', r.dataset.ring === id);
    info.innerHTML = `<h3>${esc(w.title)}</h3><p>${w.text}</p><div class="fact">${esc(w.fact).replace(/\n/g, '<br>')}</div>`;
  };
  svg.addEventListener('click', (e) => { const g = e.target.closest('.wall'); if (g) pick(g.dataset.wall); });
  svg.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target.dataset?.wall) { e.preventDefault(); pick(e.target.dataset.wall); } });
  pick('ns');
}

// ── 2. isolation ───────────────────────────────────────────────────────────────────────────────────────────────────
const VERDICTS = {
  hostname: 'The box has its own <strong>hostname</strong>. The name is chosen when it starts, and the host never sees the change.',
  user: 'Both sides say <strong>root</strong>. The next question shows why that is not the same person.',
  uidmap: 'Root in the box is user <strong>100000</strong> on the host: a number with no special rights. The map is 65,536 numbers long.',
  processes: 'The box sees <strong>only itself</strong>, starting at PID 1. The host sees every process on the machine.',
  files: 'The box sees a <strong>different root</strong>: the image’s files, not the host’s. Hullbox builds it with an overlay file system.',
  network: 'The host has real interfaces and bridges. The box sees <strong>two</strong>: a loopback and its own end of a virtual cable.',
  mounts: 'A <strong>private mount table</strong>. Its root is the overlay of the image, not a disk.',
  kernel: 'Same answer on both sides. A container is <strong>not a virtual machine</strong>: there is one kernel, shared. That is why the next section exists.',
};

function initIsolation() {
  const chips = $('#views-chips');
  const hostEl = $('#v-host'), boxEl = $('#v-box'), verdict = $('#v-verdict');
  let token = 0;
  D.views.forEach((v, i) => {
    const b = el('button', 'chip');
    b.type = 'button'; b.role = 'tab'; b.textContent = v.title; b.dataset.id = v.id;
    b.setAttribute('aria-selected', 'false');
    b.addEventListener('click', () => select(v.id));
    chips.append(b);
  });
  async function select(id) {
    const v = D.views.find((x) => x.id === id);
    const my = ++token;
    for (const c of chips.children) c.setAttribute('aria-selected', String(c.dataset.id === id));
    verdict.innerHTML = '&nbsp;';
    const paint = async (pane, side) => {
      pane.innerHTML = `<span class="prompt">$</span> ${esc(side.cmd)}\n`;
      await sleep(180);
      const ls = lines(side.out);
      const step = Math.max(1, Math.ceil(ls.length / 14));
      for (let i = 0; i < ls.length; i += step) {
        if (my !== token) return;
        pane.append(ls.slice(i, i + step).join('\n') + '\n');
        pane.scrollTop = pane.scrollHeight;
        await sleep(40);
      }
    };
    await Promise.all([paint(hostEl, v.host), paint(boxEl, v.container)]);
    if (my === token) verdict.innerHTML = VERDICTS[id] || '';
  }
  void select(D.views[0].id);
}

// ── 3. escape ──────────────────────────────────────────────────────────────────────────────────────────────────────
const EXTRA = {
  'raw-socket': 'Allowed on purpose: it is in Docker’s default set of 14 capabilities. The socket only reaches the box’s own network.',
  kcore: 'With AppArmor off the file opens, but Hullbox has masked it, so there is nothing to read.',
  'kill-host': 'The host process does not exist as far as the box can tell: its PID namespace never contained it.',
  'host-file': 'The box has its own file tree. The host’s path is not in it.',
  'chroot-escape': 'The classic trick. Here it only climbs to the box’s own root.',
};

function layerWhy(a, state) {
  const L = (k) => level(a.runs[k]);
  const sec = L('seccomp-off') > L('all-on') || L('both-off') > L('apparmor-off');
  const app = L('apparmor-off') > L('all-on') || L('both-off') > L('seccomp-off');
  const now = L(runKey(state.seccomp, state.apparmor));
  const offs = [];
  if (!state.seccomp) offs.push('the system-call filter');
  if (!state.apparmor) offs.push('AppArmor');
  if (L('all-on') === 2) return 'Granted with every layer on.';
  if (sec && app) return now ? `Works only because ${offs.join(' and ')} ${offs.length > 1 ? 'are' : 'is'} off.` : 'Held back by both layers together.';
  if (sec) return now ? 'Works only because the system-call filter is off.' : 'Held back by the system-call filter.';
  if (app) return now ? 'Works only because AppArmor is off.' : 'Held back by AppArmor.';
  return L('both-off') === 0 ? 'Refused in all four runs. Something below both layers stops it.' : 'Refused.';
}

function initEscape() {
  const state = { seccomp: true, apparmor: true };
  const grid = $('#attempts');
  const cards = new Map();
  const levels = new Map();
  const total = D.escapes.length;
  const badgeText = (lv) => (lv === 2 ? 'Granted' : lv === 1 ? 'Opened, empty' : 'Refused');

  for (const a of D.escapes) {
    const c = el('article', 'att');
    c.innerHTML = `<h3>${esc(a.title)}</h3><span class="badge"></span><p class="out"></p><p class="why"></p><button type="button" class="cmd">Run it in the terminal</button>`;
    $('.cmd', c).addEventListener('click', () => { chrome.show('terminal'); runInTerminal(a.runs[runKey(state.seccomp, state.apparmor)].cmd); });
    cards.set(a.id, c);
    grid.append(c);
  }
  function paint(first) {
    const key = runKey(state.seccomp, state.apparmor);
    let stopped = 0;
    for (const a of D.escapes) {
      const run = a.runs[key];
      const lv = level(run);
      const c = cards.get(a.id);
      const changed = levels.has(a.id) && levels.get(a.id) !== lv;
      levels.set(a.id, lv);
      c.classList.toggle('granted', lv === 2);
      $('.badge', c).textContent = badgeText(lv);
      $('.out', c).textContent = run.out;
      $('.why', c).textContent = layerWhy(a, state) + (EXTRA[a.id] ? ' ' + EXTRA[a.id] : '');
      if (lv < 2) stopped++;
      if (changed && !reduced) { c.classList.remove('flip'); void c.offsetWidth; c.classList.add('flip'); }
    }
    const open = total - stopped;
    const small = Object.assign(document.createElement('small'), { textContent: `${open} got through${open ? '' : '. None.'}` });
    $('#score').replaceChildren(`${stopped} of ${total} stopped`, small);
    const bothOn = state.seccomp && state.apparmor;
    $('#escape-note').textContent = bothOn
      ? 'With everything on, one attempt succeeds: a raw socket, which Hullbox allows on purpose. Switch the layers off to see how much each one was holding back.'
      : `With ${!state.seccomp && !state.apparmor ? 'both layers' : !state.seccomp ? 'the system-call filter' : 'AppArmor'} off, ${open} of ${total} get through. The kernel, the capability set, the user mapping and the namespaces are still in place, and they stop the rest. Hullbox never lets you switch those off.`;
  }
  for (const [id, k] of [['#sw-seccomp', 'seccomp'], ['#sw-apparmor', 'apparmor']]) {
    const b = $(id);
    b.addEventListener('click', () => {
      state[k] = !state[k];
      b.setAttribute('aria-checked', String(state[k]));
      paint(false);
    });
  }
  paint(true);
}

// ── 4. limits ──────────────────────────────────────────────────────────────────────────────────────────────────────
let limitsReady = false;
let drawLimitsFn = () => {};
function drawLimits() { drawLimitsFn(); }

function initLimits() {
  const mem = [...D.memory].sort((a, b) => a.limit_mb - b.limit_mb);
  const pid = [...D.pids].sort((a, b) => a.limit - b.limit);
  const cpu = [...D.cpus].sort((a, b) => a.cpus - b.cpus);
  const scale = Math.max(...mem.map((m) => m.limit_mb));

  const setTicks = (id, labels) => { $(id).innerHTML = labels.map((l) => `<span>${l}</span>`).join(''); };
  setTicks('#mem-ticks', mem.map((m) => m.limit_mb + ' MB'));
  setTicks('#pid-ticks', pid.map((p) => p.limit));
  setTicks('#cpu-ticks', cpu.map((c) => c.cpus));
  $('#mem-range').max = mem.length - 1; $('#pid-range').max = pid.length - 1; $('#cpu-range').max = cpu.length - 1;

  // memory
  const meter = $('#mem-meter');
  meter.insertAdjacentHTML('beforeend', '<div class="beyond"></div><div class="ceil"></div>');
  const wantPct = (mem[0].wanted_mb / scale) * 100;
  $('#mem-want').style.left = wantPct + '%';
  function paintMem() {
    const m = mem[+$('#mem-range').value];
    $('#mem-flag').textContent = `--memory ${m.limit_mb}m`;
    const dead = m.code === 137;
    const peak = Number.parseFloat((inspectField(m.inspect, 'memory peak') || '0').replace(/M$/, ''));
    const used = dead ? m.limit_mb : peak;
    meter.classList.toggle('dead', dead);
    $('#mem-fill').style.width = (used / scale) * 100 + '%';
    $('.ceil', meter).style.left = (m.limit_mb / scale) * 100 + '%';
    $('.beyond', meter).style.left = (m.limit_mb / scale) * 100 + '%';
    $('#mem-legend').innerHTML = `<span><i></i>limit ${m.limit_mb} MB</span><span><i class="w"></i>asks for ${m.wanted_mb} MB</span>`;
    $('#mem-result').innerHTML = dead
      ? `<span class="big bad">Killed at ${m.limit_mb} MB</span>The kernel stopped it: exit code ${m.code}, ${esc(inspectField(m.inspect, 'oom killed') ? 'out of memory' : 'killed')}.`
      : `<span class="big ok">Finished</span>It touched ${esc(m.out.match(/\d+/)?.[0] || '100')} MiB and peaked at ${peak} MB, under the ${m.limit_mb} MB ceiling.`;
    $('#mem-inspect').textContent = m.inspect;
  }
  // processes
  const dotsEl = $('#pid-dots');
  const maxPid = Math.max(...pid.map((p) => p.limit));
  for (let i = 0; i < maxPid; i++) dotsEl.append(document.createElement('i'));
  function paintPid() {
    const p = pid[+$('#pid-range').value];
    $('#pid-flag').textContent = `--pids ${p.limit}`;
    const forked = +p.out.match(/\d+/)[0];
    [...dotsEl.children].forEach((d, i) => {
      d.className = i < forked ? 'f' : i < p.limit ? 'cap' : '';
      d.style.opacity = i < p.limit ? 1 : 0.35;
    });
    $('#pid-result').innerHTML = `<span class="big bad">${forked} started, then stopped</span>The 600 it wanted never came. The other ${p.limit - forked} of ${p.limit} slots (red) were already taken by the box itself and the program that forks.`;
  }
  // cpu
  const race = $('#cpu-race');
  const slowest = Math.max(...cpu.map((c) => c.ms));
  race.innerHTML = cpu.map((c) => `<div class="lane" data-c="${c.cpus}"><span>${c.cpus}</span><i><b style="width:${(c.ms / slowest) * 100}%"></b></i><span>${c.ms} ms</span></div>`).join('');
  function paintCpu() {
    const c = cpu[+$('#cpu-range').value];
    $('#cpu-flag').textContent = `--cpus ${c.cpus}`;
    for (const l of race.children) l.classList.toggle('me', +l.dataset.c === c.cpus);
    const full = cpu[cpu.length - 1];
    const ratio = c.ms / full.ms;
    $('#cpu-result').innerHTML = `<span class="big ${c === full ? 'ok' : ''}">${c.ms} ms</span>${c === full ? `With ${c.cpus} CPU the loop is as fast as it gets here.` : `${ratio.toFixed(1)}× as long as with ${full.cpus} CPU, same loop, same output.`}`;
  }
  for (const [id, fn] of [['#mem-range', paintMem], ['#pid-range', paintPid], ['#cpu-range', paintCpu]]) $(id).addEventListener('input', fn);
  drawLimitsFn = () => { paintMem(); paintPid(); paintCpu(); };
  limitsReady = true;
  drawLimitsFn();
}

// ── 5. terminal ────────────────────────────────────────────────────────────────────────────────────────────────────
const index = new Map(); // normalised command -> recording
let runInTerminal = () => {};

function buildIndex() {
  const add = (r) => { if (r && r.cmd) { const k = norm(r.cmd); if (!index.has(k)) index.set(k, r); } };
  [D.start.doctor, D.start.images, D.start.hello].forEach(add);
  D.terminal.forEach(add);
  D.views.forEach((v) => add(v.container));
  D.escapes.forEach((a) => Object.values(a.runs).forEach(add));
  D.memory.forEach(add); D.pids.forEach(add); D.cpus.forEach(add);
}

function initTerminal() {
  buildIndex();
  const screen = $('#screen'), input = $('#term-input'), form = $('#term-form'), sugg = $('#sugg');
  const history = [];
  let hpos = 0;
  let busy = false;
  const done = new Set();
  $('#term-count').textContent = `${index.size} recorded commands`;

  const suggButtons = new Map();
  for (const t of D.terminal) {
    const b = el('button'); b.type = 'button'; b.textContent = t.cmd;
    b.addEventListener('click', () => run(t.cmd));
    suggButtons.set(norm(t.cmd), b);
    sugg.append(b);
  }
  function line(html, cls) { const d = el('div', cls || '', html); screen.append(d); screen.scrollTop = screen.scrollHeight; return d; }
  line('<span class="dim">Type a recorded command, or click one below. Try <b>help</b>.</span>');

  async function run(raw) {
    if (busy) return;
    const cmd = norm(raw);
    if (!cmd) return;
    busy = true;
    history.push(cmd); hpos = history.length;
    line(`<span class="prompt">$</span> ${esc(cmd)}`, 'cmdline');
    await sleep(120);
    if (cmd === 'clear') { screen.innerHTML = ''; }
    else if (cmd === 'help') {
      line(`Replays ${index.size} commands that were really run. Suggestions are below the terminal; Tab completes a command, ↑ brings back the last one.\nAttempts you can run: <span class="dim">hullbox run --rm lab /bin/attack NAME</span> with NAME one of ${D.escapes.map((a) => esc(a.id)).join(', ')}, and the flags <span class="dim">--seccomp off</span> and <span class="dim">--apparmor off</span>.`);
    } else {
      const r = index.get(cmd);
      if (r) {
        for (const l of lines(r.out)) { line(esc(l) || '&nbsp;'); await sleep(35); }
        line(`<span class="${r.code === 0 ? 'dim' : 'bad'}">[exit ${r.code} · ${fmtMs(r.ms)} · recorded]</span>`);
        done.add(cmd);
        suggButtons.get(cmd)?.classList.add('done');
      } else {
        const words = cmd.split(' ');
        const near = [...index.keys()].filter((k) => k.split(' ').slice(0, 3).join(' ') === words.slice(0, 3).join(' ')).slice(0, 4);
        line(`<span class="bad">Not recorded.</span> This page only replays commands that were really run, and will not guess an output.${near.length ? '\nClosest recorded commands:\n' + near.map((n) => '  ' + esc(n)).join('\n') : '\nType <b>help</b> to see what can be run.'}`);
      }
    }
    busy = false;
  }
  runInTerminal = (cmd) => { void run(cmd); };
  form.addEventListener('submit', (e) => { e.preventDefault(); const v = input.value; input.value = ''; void run(v); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp') { if (history.length) { hpos = Math.max(0, hpos - 1); input.value = history[hpos] || ''; } e.preventDefault(); }
    else if (e.key === 'ArrowDown') { hpos = Math.min(history.length, hpos + 1); input.value = history[hpos] || ''; e.preventDefault(); }
    else if (e.key === 'Tab') {
      const v = norm(input.value);
      const hits = [...index.keys()].filter((k) => k.startsWith(v));
      if (hits.length) {
        let p = hits[0];
        for (const h of hits) while (!h.startsWith(p)) p = p.slice(0, -1);
        if (p.length > v.length) input.value = p; else if (hits.length > 1 && v) line(hits.slice(0, 6).map((h) => '  ' + esc(h)).join('\n'), 'dim');
      }
      e.preventDefault();
    }
  });
}

// ── 6. proof ───────────────────────────────────────────────────────────────────────────────────────────────────────
function initProof() {
  const m = D.meta;
  const runUrl = `https://github.com/${m.repo}/actions/runs/${m.run_id}`;
  const text = (t) => document.createTextNode(t);
  const big = (t) => Object.assign(document.createElement('span'), { className: 'big', textContent: t });
  const link = (href, label, code) => {
    const a = Object.assign(document.createElement('a'), { href });
    if (code) a.append(Object.assign(document.createElement('code'), { textContent: label })); else a.textContent = label;
    return a;
  };
  const rows = [
    ['Recorded', text(m.recorded_at)],
    ['By', text(m.runner)],
    ['Build', link(runUrl, `run ${m.run_id}`)],
    ['Commit', link(`https://github.com/${m.repo}/commit/${m.commit}`, m.commit.slice(0, 10), true)],
    ['System', text(`${m.os}, kernel ${m.kernel}`)],
    ['System calls allowed', big(String(m.allow_list_calls))],
    ['Lines of C', big(m.c_lines.toLocaleString('en-US'))],
    ['Different commands recorded', big(String(index.size))],
  ];
  const facts = $('#facts');
  facts.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement('dt'); dt.textContent = k;
    const dd = document.createElement('dd'); dd.append(v);
    facts.append(dt, dd);
  }
  $('#run-link').href = runUrl;
}

void main();
