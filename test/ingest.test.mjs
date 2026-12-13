import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../lib/config.mjs';
import { openDb } from '../lib/db.mjs';
import { createIngestor } from '../lib/ingest.mjs';
import { fetchEpss } from '../lib/sources/epss.mjs';
import { fetchRedhat } from '../lib/sources/redhat.mjs';
import { createMockFeeds, FEEDS_ENV, NOW } from './mock-feeds.mjs';

async function setup(env = {}) {
  const mock = createMockFeeds();
  const config = loadConfig({ ...FEEDS_ENV, DATA_DIR: await mkdtemp(join(tmpdir(), 'zdi-')), GITHUB_TOKEN: 'ghp_SECRETTOKEN123', ...env });
  const db = openDb(config.dataDir);
  const ingest = createIngestor({ config, db, fetchImpl: mock.fetchImpl, now: () => NOW });
  return { mock, config, db, ingest };
}
const SINCE = new Date(NOW.getTime() - 14 * 86_400_000).toISOString();

test('Given an NVD cursor, when page two fails, then the next refresh retries from the last successful window', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'zdi-nvd-'));
  const config = loadConfig({ ...FEEDS_ENV, DATA_DIR: dir });
  const db = openDb(dir);
  t.after(async () => { db.close(); await rm(dir, { recursive: true, force: true }); });
  const mock = createMockFeeds();
  let now = NOW;
  let fail = false;
  const ingest = createIngestor({ config, db, now: () => now, fetchImpl: (url, init) => {
    const params = new URL(url).searchParams;
    if (fail && params.has('lastModStartDate') && Number(params.get('startIndex')) > 0) {
      return new Response('', { status: 503 });
    }
    return mock.fetchImpl(url, init);
  } });
  assert.deepEqual((await ingest.refresh()).errors, []);
  const cursor = db.sourceStatus().nvd.cursor;
  const ids = () => db.list({ since: SINCE, limit: 50 }).items.map((v) => v.id).sort();
  const original = ids();
  now = new Date(+NOW + 60_000);
  fail = true;
  assert.match((await ingest.refresh()).errors[0], /NVD.*503/);
  assert.equal(db.sourceStatus().nvd.cursor, cursor);
  assert.equal(db.sourceStatus().github.last_success, now.toISOString());
  assert.deepEqual(ids(), original);
  now = new Date(+NOW + 120_000);
  fail = false;
  mock.calls.length = 0;
  assert.deepEqual((await ingest.refresh()).errors, []);
  const requests = mock.calls.filter((c) => new URL(c.url).searchParams.has('lastModStartDate'));
  assert.equal(requests.length, 2);
  assert.ok(requests.every((c) => new URL(c.url).searchParams.get('lastModStartDate') === '2026-12-05T11:00:00.000'));
  assert.equal(db.sourceStatus().nvd.cursor, now.toISOString());
  assert.deepEqual(ids(), original);
});

test('Given an expired NVD cursor, when refresh runs, then it fetches the published window and keeps old KEV entries', async (t) => {
  const { mock, config, db, ingest } = await setup();
  t.after(async () => { db.close(); await rm(config.dataDir, { recursive: true, force: true }); });
  db.setSourceStatus('nvd', { cursor: '2026-01-01T00:00:00.000Z' });
  assert.deepEqual((await ingest.refresh()).errors, []);
  const nvd = mock.calls.filter((c) => c.host === 'nvd.test').map((c) => new URL(c.url).searchParams);
  assert.ok(nvd[0].has('pubStartDate'));
  assert.ok(nvd.every((p) => !p.has('lastModStartDate')));
  assert.ok(nvd.some((p) => p.get('cveId') === 'CVE-2019-0001'));
  assert.deepEqual(db.get('CVE-2019-0001').sources, ['kev', 'nvd']);
});

test('Given Red Hat and EPSS page boundaries, when fetched, then valid results on both sides are returned without fabricating scores', async () => {
  const config = loadConfig(FEEDS_ENV);
  const ids = Array.from({ length: 1001 }, (_, i) => `CVE-2026-${8000 + i}`);
  const pages = [];
  const redhat = await fetchRedhat({ config, fetch: async (url) => {
    const params = new URL(url).searchParams;
    pages.push(Number(params.get('page')));
    const size = Number(params.get('per_page'));
    return Response.json(ids.slice((pages.at(-1) - 1) * size, pages.at(-1) * size).map((CVE) => ({ CVE })));
  } }, { since: NOW });
  assert.deepEqual(pages, [1, 2]);
  assert.deepEqual(redhat.map((row) => row.cve), ids);

  const batches = [];
  const candidates = ids.slice(0, 102);
  const scores = await fetchEpss({ config, fetch: async (url) => {
    const batch = new URL(url).searchParams.get('cve').split(',');
    batches.push(batch);
    return Response.json({ data: batch.filter((id) => id !== candidates[1]).map((cve) => ({
      cve, epss: cve === candidates[100] ? 'invalid' : '0.1', percentile: '0.5', date: '2026-12-05',
    })) });
  } }, candidates);
  assert.deepEqual(batches.map((b) => b.length), [100, 2]);
  assert.deepEqual(batches.flat(), candidates);
  assert.equal(scores.size, 100);
  assert.equal(scores.has(candidates[1]), false);
  assert.equal(scores.has(candidates[100]), false);
  assert.equal(scores.get(candidates[101]).epss, 0.1);
});

test('first refresh collects, filters and merges every source', async (t) => {
  const { mock, db, ingest } = await setup();
  t.after(() => db.close());
  const summary = await ingest.refresh();
  assert.deepEqual(summary.errors, []);

  const ids = db.list({ since: SINCE, limit: 50 }).items.map((v) => v.id).sort();
  assert.deepEqual(ids, ['CVE-2019-0001', 'CVE-2026-1001', 'CVE-2026-2002', 'CVE-2026-4004', 'GHSA-aaaa-bbbb-cccc'],
    'medium/low, rejected and withdrawn items are dropped; old KEV entries outside the window are ignored');

  const top = db.list({ since: SINCE, limit: 1 }).items[0];
  assert.equal(top.id, 'CVE-2026-1001', 'the exploited, ransomware-linked CVE ranks first');
  assert.deepEqual(top.sources, ['kev', 'nvd']);
  assert.equal(top.epss, 0.94);
  assert.equal(top.ransomware, true);
  assert.equal(top.priority, 99.6);

  const merged = db.get('CVE-2026-2002');
  assert.deepEqual(merged.sources, ['nvd', 'github', 'redhat']);
  assert.equal(merged.sourceData.redhat.advisories[0], 'RHSA-2026:1234');

  const old = db.get('CVE-2019-0001');
  assert.deepEqual(old.sources, ['kev', 'nvd'], 'newly listed old CVE was looked up in NVD by ID');
  assert.ok(mock.calls.some((c) => c.url.includes('cveId=CVE-2019-0001')));

  const nvdCalls = mock.calls.filter((c) => c.host === 'nvd.test' && !c.url.includes('cveId'));
  assert.equal(nvdCalls.length, 2, 'NVD results are paged');
  assert.match(nvdCalls[0].url, /pubStartDate=2026-11-21T12%3A00%3A00\.000&/);
  assert.ok(mock.calls.filter((c) => c.host === 'gh.test').every((c) => c.headers.authorization === 'Bearer ghp_SECRETTOKEN123'));
  assert.equal(mock.calls.filter((c) => c.host === 'gh.test').length, 2, 'GitHub pagination followed');

  assert.deepEqual(db.alertsFor('CVE-2026-1001').map((a) => a.kind), ['Alert']);
  assert.equal(db.alerts().length, 2, 'the non-CISA link is ignored');
  const status = db.sourceStatus();
  for (const s of ['kev', 'cisa', 'nvd', 'github', 'redhat', 'epss']) assert.ok(status[s]?.last_success, s);
});

test('second refresh: NVD asks only for changes, GHSA entries fold into their new CVE', async (t) => {
  const { mock, db, ingest } = await setup();
  t.after(() => db.close());
  await ingest.refresh();
  db.setAnalysis('GHSA-aaaa-bbbb-cccc', { exploitability: 'low' }, 'm', NOW);
  mock.calls.length = 0;
  mock.control.githubCveForGhsa = 'CVE-2026-7007';
  await ingest.refresh();

  assert.match(mock.calls.find((c) => c.host === 'nvd.test').url, /lastModStartDate=2026-12-05T11%3A00%3A00\.000/);
  assert.equal(db.get('GHSA-aaaa-bbbb-cccc'), null);
  const moved = db.get('CVE-2026-7007');
  assert.deepEqual(moved.sources, ['github']);
  assert.equal(moved.analysis.exploitability, 'low', 'the earlier AI assessment moved with it');
  assert.ok(!mock.calls.some((c) => c.url.includes('cveId=CVE-2019-0001')), 'no repeat NVD lookups');
});

test('one failing source does not stop the others, and secrets stay out of errors', async (t) => {
  const { mock, db, ingest } = await setup();
  t.after(() => db.close());
  mock.control.fail['gh.test'] = 403;
  const summary = await ingest.refresh();
  assert.equal(summary.errors.length, 1);
  assert.match(summary.errors[0], /GitHub advisories: gh\.test returned HTTP 403 \(rate limited/);
  const status = db.sourceStatus();
  assert.ok(status.github.last_error && !status.github.last_success);
  assert.ok(status.nvd.last_success);
  assert.ok(!JSON.stringify(status).includes('SECRETTOKEN'));
  assert.ok(db.get('CVE-2026-1001'));
});

test('concurrent refresh requests share one run', async (t) => {
  const { mock, db, ingest } = await setup();
  t.after(() => db.close());
  const [a, b] = [ingest.refresh(), ingest.refresh()];
  assert.equal(a, b);
  await a;
  assert.equal(mock.calls.filter((c) => c.url === FEEDS_ENV.KEV_URL).length, 1);
});

test('KEV listing after an assessment makes it stale and queues it for re-assessment', async (t) => {
  const { mock, config, db, ingest } = await setup();
  t.after(() => db.close());
  await ingest.refresh();
  db.setAnalysis('CVE-2026-4004', { exploitability: 'medium' }, 'm', NOW);
  assert.equal(db.get('CVE-2026-4004').analysisStale, false);
  assert.ok(!db.autoAnalyzeCandidates({ since: SINCE, limit: 10 }).includes('CVE-2026-4004'));

  // CISA lists it a minute later.
  mock.control.kevExtra.push({ cveID: 'CVE-2026-4004', vendorProject: 'X', product: 'Y', vulnerabilityName: 'X Y bug', dateAdded: '2026-12-05', dueDate: '2026-12-26', shortDescription: 'z', requiredAction: 'Patch', knownRansomwareCampaignUse: 'Unknown', notes: '', cwes: [] });
  const later = new Date(NOW.getTime() + 60_000);
  await createIngestor({ config, db, fetchImpl: mock.fetchImpl, now: () => later }).refresh();

  const v = db.get('CVE-2026-4004');
  assert.equal(v.kev, true);
  assert.equal(v.analysisStale, true);
  assert.ok(db.autoAnalyzeCandidates({ since: SINCE, limit: 10 }).includes('CVE-2026-4004'));
});
