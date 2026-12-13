import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../lib/config.mjs';
import { openDb } from '../lib/db.mjs';
import { createIngestor } from '../lib/ingest.mjs';
import { pinnedFetch } from '../lib/sources/custom.mjs';
import { createMockFeeds, FEEDS_ENV, lookup, NOW } from './mock-feeds.mjs';

const CVE = 'CVE-2026-1001';

async function dataDir(t) {
  const dir = await mkdtemp(join(tmpdir(), 'zdi-lifecycle-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function listen(handler) {
  const http = createServer(handler);
  await new Promise((resolve, reject) => http.listen(0, '127.0.0.1', resolve).once('error', reject));
  return http;
}

const close = (http) => new Promise((resolve, reject) => http.close((e) => e ? reject(e) : resolve()));
const base = (http) => `http://127.0.0.1:${http.address().port}`;

test('Given a legacy data directory, when reopened twice, then migration preserves records and tracks new evidence', async (t) => {
  const dir = await dataDir(t);
  const initial = openDb(dir);
  const analysis = { exploitability: 'high' };
  const content = { headline: 'Saved briefing' };
  let briefingId;
  try {
    initial.putSource(CVE, 'kev', { cve: CVE, name: 'Fixture', dateAdded: '2026-12-01' }, NOW);
    initial.setAnalysis(CVE, analysis, 'fixture-model', NOW, []);
    briefingId = initial.addBriefing({ days: 7, model: 'fixture-model', itemIds: [CVE], content }, NOW);
    initial.setSetting('pageRefreshMinutes', 30);
  } finally {
    initial.close();
  }
  const legacy = new DatabaseSync(join(dir, 'intel.db'));
  try {
    legacy.exec('ALTER TABLE vulns DROP COLUMN analysis_feeds');
  } finally {
    legacy.close();
  }
  for (const reopened of [false, true]) {
    const db = openDb(dir);
    try {
      assert.deepEqual(db.get(CVE).analysis, analysis);
      assert.deepEqual(db.briefing(briefingId).content, content);
      assert.equal(db.setting('pageRefreshMinutes'), 30);
      assert.equal(db.get(CVE).analysisStale, reopened);
      if (!reopened) {
        const feedId = db.addFeed({ name: 'Fixture', url: 'https://vendor.test/rss' }, NOW);
        db.putFeedItems(feedId, [{ title: 'New evidence', link: 'https://vendor.test/item', published: null, summary: '', cves: [CVE] }], NOW);
        assert.equal(db.get(CVE).analysisStale, true);
      }
    } finally {
      db.close();
    }
  }
});

test('Given a pinned feed connection that drops mid-body, when refreshed and retried, then saved items survive and status recovers', async (t) => {
  let broken = false;
  let version = 1;
  const http = await listen((req, res) => {
    const name = new URL(req.url, 'http://fixture.test').pathname.slice(1);
    res.writeHead(200, { 'Content-Type': 'application/rss+xml' });
    if (broken && name === 'unstable') {
      res.write('<rss><channel>', () => setImmediate(() => res.destroy()));
      return;
    }
    res.end(`<rss><channel><item><title>${name} version ${version}</title><link>https://vendor.test/${name}/${version}</link></item></channel></rss>`);
  });
  t.after(() => close(http));
  const dir = await mkdtemp(join(tmpdir(), 'zdi-feed-'));
  const config = loadConfig({ ...FEEDS_ENV, DATA_DIR: dir });
  const db = openDb(config.dataDir);
  t.after(async () => { db.close(); await rm(dir, { recursive: true, force: true }); });
  const unstable = db.addFeed({ name: 'Unstable', url: 'https://vendor.test/unstable' }, NOW);
  db.addFeed({ name: 'Healthy', url: 'https://vendor.test/healthy' }, NOW);
  const mock = createMockFeeds();
  const feedFetch = pinnedFetch(async () => [{ address: '127.0.0.1', family: 4 }], {
    request: (url, opts, cb) => request({ ...opts, hostname: new URL(url).hostname, port: http.address().port, path: new URL(url).pathname }, cb),
    isBlocked: () => false,
  });
  const ingest = createIngestor({ config, db, fetchImpl: mock.fetchImpl, feedFetch, lookup, now: () => NOW });
  assert.deepEqual((await ingest.refresh()).errors, []);
  broken = true;
  version = 2;
  assert.match((await ingest.refresh()).errors[0], /^Unstable: Lost the connection to vendor\.test/);
  assert.ok(db.sourceStatus()[`feed:${unstable}`].last_error);
  const titles = () => db.feedItems({ limit: 10 }).map((item) => item.title);
  assert.ok(titles().includes('unstable version 1'));
  assert.ok(titles().includes('healthy version 2'));
  assert.ok(!titles().includes('unstable version 2'));
  broken = false;
  assert.deepEqual((await ingest.refresh()).errors, []);
  assert.equal(db.sourceStatus()[`feed:${unstable}`].last_error, null);
  assert.ok(titles().includes('unstable version 2'));
});

test('Given the production entry point, when launched with refresh enabled or disabled, then the loopback API obeys that setting', { timeout: 15_000 }, async (t) => {
  const requests = [];
  let markStarted;
  let releaseKev;
  const started = new Promise((resolve) => { markStarted = resolve; });
  const holdKev = new Promise((resolve) => { releaseKev = resolve; });
  const http = await listen(async (req, res) => {
    const [mode, source] = new URL(req.url, 'http://fixture.test').pathname.slice(1).split('/');
    requests.push([mode, source]);
    if (mode === 'enabled' && source === 'kev') {
      markStarted();
      await holdKev;
    }
    const bodies = { kev: '{"vulnerabilities":[]}', cisa: '<rss></rss>', nvd: '{"vulnerabilities":[]}', github: '[]', redhat: '[]' };
    res.end(bodies[source] ?? '{}');
  });
  t.after(() => close(http));
  async function launch(mode, hours) {
    const reservation = await listen();
    const port = reservation.address().port;
    await close(reservation);
    const dir = await mkdtemp(join(tmpdir(), 'zdi-cli-'));
    const fixture = `${base(http)}/${mode}`;
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', fileURLToPath(new URL('../server.mjs', import.meta.url))], {
      cwd: dir,
      env: {
        ...process.env, DATA_DIR: dir, PORT: String(port), REFRESH_HOURS: String(hours), OPENAI_API_KEY: '',
        KEV_URL: `${fixture}/kev`, CISA_ALERTS_URL: `${fixture}/cisa`, NVD_URL: `${fixture}/nvd`,
        GITHUB_API_URL: `${fixture}/github`, REDHAT_URL: `${fixture}/redhat`, EPSS_URL: `${fixture}/epss`,
      },
    });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    const exited = once(child, 'close');
    const lines = createInterface({ input: child.stdout });
    const waitFor = (pattern) => {
      let onLine;
      const matched = new Promise((resolve) => {
        onLine = (line) => { if (pattern.test(line)) resolve(line); };
        lines.on('line', onLine);
      });
      return Promise.race([matched, exited.then(() => { throw new Error(`App exited before ${pattern}: ${stderr}`); })])
        .finally(() => lines.off('line', onLine));
    };
    t.after(async () => {
      child.kill();
      try { await exited; } finally { await rm(dir, { recursive: true, force: true }); }
    });
    const finished = hours > 0 ? waitFor(/^Refresh finished:/) : null;
    finished?.catch(() => {});
    await waitFor(/^Zero-Day Intel running/);
    return { url: `http://127.0.0.1:${port}`, finished };
  }
  const disabled = await launch('disabled', 0);
  const enabled = await launch('enabled', 6);
  try {
    await Promise.race([started, delay(5000, undefined, { ref: false }).then(() => assert.fail('Scheduled refresh did not start'))]);
    const requested = await fetch(`${enabled.url}/api/refresh`, { method: 'POST' });
    assert.equal(requested.status, 200);
    assert.equal((await requested.json()).started, false, 'the manual request joins the scheduled refresh');
  } finally {
    releaseKev();
  }
  await Promise.race([
    enabled.finished,
    delay(5000, undefined, { ref: false }).then(() => assert.fail('Scheduled refresh did not finish')),
  ]);
  const status = async ({ url }) => (await fetch(`${url}/api/status`)).json();
  assert.equal((await status(disabled)).refresh.next, null);
  assert.equal((await status(disabled)).refresh.last, null);
  const refreshed = (await status(enabled)).refresh;
  assert.ok(refreshed.last);
  assert.deepEqual(refreshed.summary.errors, []);
  assert.deepEqual(requests, ['kev', 'cisa', 'github', 'redhat', 'nvd'].map((source) => ['enabled', source]));
});
