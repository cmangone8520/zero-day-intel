// Security fixes, tested against real local HTTP servers and the real file system.
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { openDb } from '../lib/db.mjs';
import { fetchFeed } from '../lib/sources/http.mjs';
import { cleanNotes } from '../lib/sources/kev.mjs';

const ctx = { fetch: globalThis.fetch };
let feed;
let other;
const received = { other: [] };

const listen = (handler) => new Promise((resolve) => {
  const server = createServer(handler).listen(0, '127.0.0.1', () => resolve(server));
});
const base = (server) => `http://127.0.0.1:${server.address().port}`;

before(async () => {
  // A different origin (different port) standing in for an attacker's site.
  other = await listen((req, res) => {
    received.other.push(req.headers);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"stolen":true}');
  });
  feed = await listen((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/away') {
      res.writeHead(302, { Location: `${base(other)}/collect` });
      return res.end();
    }
    if (path === '/same') {
      res.writeHead(301, { Location: '/data' });
      return res.end();
    }
    if (path === '/loop') {
      res.writeHead(302, { Location: '/loop' });
      return res.end();
    }
    if (path === '/data') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, key: req.headers.apikey ?? null }));
    }
    if (path === '/big-declared') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '5000' });
      return res.end('x'.repeat(5000));
    }
    if (path === '/big-streamed') {
      // No Content-Length: the size is only discovered while reading.
      res.writeHead(200, { 'Content-Type': 'application/json' });
      let sent = 0;
      const timer = setInterval(() => {
        if (sent >= 20 || res.destroyed) {
          clearInterval(timer);
          return res.end();
        }
        res.write('y'.repeat(1000));
        sent++;
      }, 1);
      return undefined;
    }
    if (path === '/not-json') return res.end('<html>maintenance</html>');
    res.writeHead(404);
    return res.end();
  });
});
after(() => {
  feed.close();
  other.close();
});

test('a feed request carrying an API key refuses to follow a redirect to another site', async () => {
  received.other.length = 0;
  await assert.rejects(
    fetchFeed(ctx, `${base(feed)}/away`, { headers: { apiKey: 'NVD-SECRET' } }),
    /redirected to another site .*not followed/,
  );
  assert.equal(received.other.length, 0, 'the other site never received a request, so never saw the key');
  await assert.rejects(fetchFeed(ctx, `${base(feed)}/away`, { headers: { Authorization: 'Bearer ghp_x' } }), /another site/);
});

test('same-site redirects are still followed, with the key', async () => {
  const { body } = await fetchFeed(ctx, `${base(feed)}/same`, { headers: { apiKey: 'NVD-SECRET' } });
  assert.deepEqual(body, { ok: true, key: 'NVD-SECRET' });
  await assert.rejects(fetchFeed(ctx, `${base(feed)}/loop`, { headers: { apiKey: 'k' } }), /too many times/);
});

test('feeds without a key may still redirect elsewhere (e.g. to a CDN)', async () => {
  received.other.length = 0;
  const { body } = await fetchFeed(ctx, `${base(feed)}/away`);
  assert.deepEqual(body, { stolen: true });
  assert.equal(received.other.length, 1);
});

test('oversized responses are rejected, whether declared up front or discovered while reading', async () => {
  await assert.rejects(fetchFeed(ctx, `${base(feed)}/big-declared`, { maxBytes: 1000 }), /larger than/);
  await assert.rejects(fetchFeed(ctx, `${base(feed)}/big-streamed`, { maxBytes: 4000 }), /larger than/);
  const ok = await fetchFeed(ctx, `${base(feed)}/data`, { maxBytes: 1000 });
  assert.equal(ok.body.ok, true);
  await assert.rejects(fetchFeed(ctx, `${base(feed)}/not-json`), /isn't valid JSON/);
});

test('CISA notes: text kept, links dropped, and no slow cases', () => {
  const notes = 'Additional vendor guidance must be followed, including rotating affected credentials. For more information, please see: '
    + 'https://msrc.example/a ; https://learn.example/b ; BOD 26-04: https://www.cisa.gov/x ; Forensics Triage Requirements: https://www.cisa.gov/y ; https://nvd.nist.gov/z';
  assert.equal(cleanNotes(notes), 'Additional vendor guidance must be followed, including rotating affected credentials. '
    + 'For more information, please see BOD 26-04 Forensics Triage Requirements');
  assert.equal(cleanNotes('https://only.example/link'), '');
  assert.equal(cleanNotes(undefined), '');
  // The previous pattern took quadratic time on long runs of ":".
  for (const evil of [`${':'.repeat(200_000)}x`, `${' :'.repeat(100_000)}x`, ';'.repeat(200_000)]) {
    const start = performance.now();
    cleanNotes(evil);
    assert.ok(performance.now() - start < 250, 'linear time');
  }
});

test('a new data folder and the database files are private to your account', { skip: process.platform === 'win32' && 'POSIX file modes are not available on Windows' }, async () => {
  const dir = join(await mkdtemp(join(tmpdir(), 'zdi-perm-')), 'data');
  const db = openDb(dir);
  db.putSource('CVE-2026-1', 'kev', { cve: 'CVE-2026-1', name: 'x', dateAdded: '2026-12-01' }); // creates the -wal file
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  for (const f of ['intel.db', 'intel.db-wal', 'intel.db-shm']) assert.equal(statSync(join(dir, f)).mode & 0o777, 0o600, f);
  db.close();
});

test('an existing shared folder keeps its permissions, but files from older versions are fixed', { skip: process.platform === 'win32' && 'POSIX file modes are not available on Windows' }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'zdi-shared-'));
  chmodSync(dir, 0o755);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'intel.db-wal'), '');
  chmodSync(join(dir, 'intel.db-wal'), 0o644);
  const db = openDb(dir);
  assert.equal(statSync(dir).mode & 0o777, 0o755, 'not changed: DATA_DIR might be a shared folder');
  assert.equal(statSync(join(dir, 'intel.db')).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, 'intel.db-wal')).mode & 0o777, 0o600, 'left over from an older version');
  db.close();
});
