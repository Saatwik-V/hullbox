import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compare, summary } from './compare.mjs';

const root = new URL('../', import.meta.url);
const read = (f) => readFileSync(new URL(f, root), 'utf8');
const D = JSON.parse(read('lab.json'));

test('every escape attempt was recorded in all four layer settings', () => {
  assert.equal(D.escapes.length, 15);
  for (const a of D.escapes) {
    assert.deepEqual(Object.keys(a.runs).sort(), ['all-on', 'apparmor-off', 'both-off', 'seccomp-off']);
    for (const r of Object.values(a.runs)) { assert.ok(r.cmd.startsWith('hullbox run'), a.id); assert.ok(r.out.length > 0, a.id); }
    assert.ok(a.runs['seccomp-off'].cmd.includes('--seccomp off'));
    assert.ok(a.runs['apparmor-off'].cmd.includes('--apparmor off'));
  }
});

test('with every layer on, only the raw socket gets through, and it is allowed on purpose', () => {
  const granted = D.escapes.filter((a) => a.runs['all-on'].code === 1).map((a) => a.id);
  assert.deepEqual(granted, ['raw-socket']);
});

test('the filter is what holds back io_uring and a nested user namespace', () => {
  for (const id of ['io-uring', 'nested-userns']) {
    const a = D.escapes.find((x) => x.id === id);
    assert.equal(a.runs['all-on'].code, 0);
    assert.equal(a.runs['apparmor-off'].code, 0);
    assert.equal(a.runs['seccomp-off'].code, 1);
    assert.equal(a.runs['both-off'].code, 1);
  }
});

test('limits: small memory ceilings kill the program, large ones do not', () => {
  const byMb = Object.fromEntries(D.memory.map((m) => [m.limit_mb, m.code]));
  assert.equal(byMb[16], 137); assert.equal(byMb[256], 0);
  assert.ok(D.memory.every((m) => m.inspect.includes('memory max')));
  for (const p of D.pids) assert.ok(+p.out.match(/\d+/)[0] < p.limit, 'forked fewer than the limit');
  const ms = [...D.cpus].sort((a, b) => a.cpus - b.cpus).map((c) => c.ms);
  for (let i = 1; i < ms.length; i++) assert.ok(ms[i] < ms[i - 1], 'more CPU is faster');
});

test('the metadata links back to a real build', () => {
  assert.match(D.meta.run_id, /^\d+$/);
  assert.match(D.meta.commit, /^[0-9a-f]{40}$/);
  assert.equal(D.meta.repo, 'Saatwik-V/hullbox');
  assert.ok(D.meta.allow_list_calls > 300);
});

test('the page: every id the script reaches for exists once, and the sections match the tabs', () => {
  const html = read('index.html');
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, 'ids are unique');
  const js = read('app.js');
  const stages = [...js.matchAll(/\{ id: '(\w+)', label/g)].map((m) => m[1]);
  assert.equal(stages.length, 6);
  for (const s of stages) assert.ok(ids.includes('st-' + s), 'section for ' + s);
  const used = new Set([...js.matchAll(/\$\('#([\w-]+)'\)/g)].map((m) => m[1]));
  for (const id of used) assert.ok(ids.includes(id) || ['mem-meter'].includes(id), 'missing id ' + id);
  for (const t of js.matchAll(/target: '#([\w-]+)'/g)) assert.ok(ids.includes(t[1]), 'tour target ' + t[1]);
});

test('compare: identical recordings agree, a changed outcome is caught', () => {
  assert.deepEqual(compare(D, D), []);
  const bad = JSON.parse(JSON.stringify(D));
  bad.escapes[0].runs['all-on'].code = 1;
  bad.escapes[0].runs['all-on'].out = bad.escapes[0].runs['all-on'].out.replace('refused', 'granted');
  const diffs = compare(bad, D);
  assert.equal(diffs.length, 1);
  assert.match(diffs[0], /escape mount all-on/);
  assert.ok(Object.keys(summary(D)).length > 90);
});
