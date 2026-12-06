import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../lib/config.mjs';
import { openDb } from '../lib/db.mjs';
import { createIngestor } from '../lib/ingest.mjs';
import { createMockFeeds, FEEDS_ENV, NOW } from './mock-feeds.mjs';

async function setup(env = {}) {
  const mock = createMockFeeds();
  const config = loadConfig({ ...FEEDS_ENV, DATA_DIR: await mkdtemp(join(tmpdir(), 'zdi-')), GITHUB_TOKEN: 'ghp_SECRETTOKEN123', ...env });
  const db = openDb(config.dataDir);
  const ingest = createIngestor({ config, db, fetchImpl: mock.fetchImpl, now: () => NOW });
  return { mock, config, db, ingest };
}
const SINCE = new Date(NOW.getTime() - 14 * 86_400_000).toISOString();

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
