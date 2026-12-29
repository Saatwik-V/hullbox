// Compare a fresh recording with the committed one. Only what must not change is compared:
// what the kernel answered to each escape attempt, which limits killed the program, exit codes, what the box can see.
// Things that always differ between runs (ids, times, host names, kernel version, PIDs) are left out.
import { readFileSync } from 'node:fs';

const errno = (out) => (out.match(/\(([A-Z]+),/) || [])[1] || (/granted but empty/.test(out) ? 'EMPTY' : /ends up at/.test(out) ? 'CONTAINED' : '?');
const level = (r) => (r.code === 1 ? 'granted' : /granted but empty/.test(r.out) ? 'empty' : 'refused');
const squash = (s) => s.replace(/\s+/g, ' ').trim();

export function summary(d) {
  const out = {};
  for (const a of d.escapes) for (const [k, r] of Object.entries(a.runs)) out[`escape ${a.id} ${k}`] = `${level(r)} ${errno(r.out)}`;
  for (const m of d.memory) out[`memory ${m.limit_mb} MB`] = `exit ${m.code}`;
  for (const p of d.pids) out[`pids ${p.limit}`] = `exit ${p.code}`;
  for (const c of d.cpus) out[`cpus ${c.cpus}`] = `exit ${c.code} ${squash(c.out)}`;
  for (const v of d.views) if (['uidmap', 'files', 'network'].includes(v.id)) out[`view ${v.id}`] = squash(v.container.out);
  for (const t of d.terminal) out[`terminal ${t.cmd}`] = `exit ${t.code}`;
  out['doctor'] = d.start.doctor.out.split('\n').filter((l) => /\[(ok|fail|warn)\]/.test(l)).map((l) => l.replace(/\s{2,}.*/, '')).join('|');
  out['allowed calls'] = String(d.meta.allow_list_calls);
  return out;
}

export function compare(fresh, committed) {
  const a = summary(fresh), b = summary(committed);
  const diffs = [];
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) if (a[k] !== b[k]) diffs.push(`${k}: recorded now "${a[k]}", file says "${b[k]}"`);
  return diffs;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [fresh, committed = new URL('../lab.json', import.meta.url).pathname] = process.argv.slice(2);
  if (!fresh) { console.error('usage: node compare.mjs FRESH.json [COMMITTED.json]'); process.exit(2); }
  const diffs = compare(JSON.parse(readFileSync(fresh, 'utf8')), JSON.parse(readFileSync(committed, 'utf8')));
  if (diffs.length) { console.error('The recording on this build differs from web/lab.json:\n  ' + diffs.join('\n  ')); process.exit(1); }
  console.log('web/lab.json matches this build\'s recording (' + Object.keys(summary(JSON.parse(readFileSync(fresh, 'utf8')))).length + ' checks)');
}
