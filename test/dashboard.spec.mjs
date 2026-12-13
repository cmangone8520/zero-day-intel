import { expect, test as playwright } from '@playwright/test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../lib/config.mjs';
import { openDb } from '../lib/db.mjs';
import { createOpenAI } from '../lib/openai.mjs';
import { createApp } from '../server.mjs';
import { createMockFeeds, FEEDS_ENV, lookup, NOW } from './mock-feeds.mjs';

const CVE = 'CVE-2026-1001';
const test = playwright.extend({
  startDashboard: async ({}, use) => {
    const dir = await mkdtemp(join(tmpdir(), 'zdi-browser-'));
    let server;
    try {
      await use(async ({ env, fetchExtra, seed } = {}) => {
        const config = loadConfig({ ...FEEDS_ENV, DATA_DIR: dir, PAGE_REFRESH_MINUTES: '0', AUTO_ANALYZE: 'off', ...env });
        if (seed) {
          const db = openDb(dir);
          try { seed(db); } finally { db.close(); }
        }
        const mock = createMockFeeds();
        const fetchImpl = (url, init) => fetchExtra?.(new URL(url)) ?? mock.fetchImpl(url, init);
        server = createApp(config, { openai: createOpenAI(config.openai, mock.fetchImpl), fetchImpl, lookup, now: () => NOW, log: () => {} });
        await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', resolve).once('error', reject));
        return { url: `http://127.0.0.1:${server.address().port}`, refresh: server.refreshNow };
      });
    } finally {
      try {
        if (server?.listening) await new Promise((resolve) => server.close(resolve));
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }
  },
});

test('Given a fresh no-key dashboard, when browsing after refresh, then ranking, filters and pagination work', async ({ page, startDashboard }) => {
  const { url } = await startDashboard({ fetchExtra: (url) => {
    if (url.hostname !== 'nvd.test' || !url.searchParams.has('pubStartDate')) return undefined;
    const vulnerabilities = Array.from({ length: 55 }, (_, i) => ({ cve: {
      id: `CVE-2026-${5000 + i}`,
      published: '2026-12-03T12:00:00.000',
      descriptions: [{ lang: 'en', value: `Fixture package ${i}` }],
      metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8, baseSeverity: 'HIGH' } }] },
    } }));
    return Response.json({ vulnerabilities, totalResults: vulnerabilities.length });
  } });
  await page.clock.setFixedTime(NOW);
  await page.goto(url);
  await expect(page.locator('#vuln-rows')).toContainText('No data yet');
  await expect(page.getByRole('button', { name: 'Assess top 10 with AI' })).toBeDisabled();
  await page.getByRole('button', { name: 'Refresh feeds' }).click();
  const ids = page.locator('#vuln-rows .id');
  await expect(ids.first()).toHaveText(CVE);
  await page.getByRole('searchbox').fill('Fixture package');
  await expect(page.locator('#list-summary')).toHaveText('Showing 50 of 55');
  await page.getByRole('button', { name: 'Show more' }).click();
  await expect(page.locator('#list-summary')).toHaveText('Showing 55 of 55');
  expect(new Set(await ids.allTextContents()).size).toBe(55);
  await page.getByRole('searchbox').clear();
  await page.getByLabel('Exploited only').check();
  await expect(page.locator('#list-summary')).toHaveText('Showing 2 of 2');
  await expect(ids.first()).toHaveText(CVE);
  await page.locator('#vuln-rows .title-btn').first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(page.locator('#d-id')).toHaveText(CVE);
});

test('Given saved third-party text, when Sources and detail render it, then only safe links are clickable and text remains inert', async ({ page, startDashboard }) => {
  const title = '<mark>Fixture advisory</mark>';
  const goodUrl = 'https://vendor.test/advisory';
  const { url, refresh } = await startDashboard({ seed: (db) => {
    const id = db.addFeed({ name: 'Vendor fixture', url: 'https://vendor.test/rss' }, NOW);
    const evidence = { published: null, summary: '', cves: [CVE] };
    db.putFeedItems(id, [
      { ...evidence, title, link: goodUrl },
      { ...evidence, title: 'Unsupported link fixture', link: 'file:///fixture' },
    ], NOW);
  }, fetchExtra: (url) => url.hostname === 'vendor.test' ? new Response('<rss></rss>') : undefined });
  await refresh();
  await page.goto(url);
  await page.getByRole('button', { name: 'Sources', exact: true }).click();
  for (const container of ['#feed-items', '#d-body']) {
    if (container === '#d-body') {
      await page.getByRole('button', { name: 'Threats', exact: true }).click();
      await page.locator('#vuln-rows .title-btn').first().click();
    }
    const scope = page.locator(container);
    await expect(scope.getByRole('link', { name: title, exact: true })).toHaveAttribute('href', goodUrl);
    await expect(scope.getByText('Unsupported link fixture')).toBeVisible();
    await expect(scope.getByRole('link', { name: 'Unsupported link fixture' })).toHaveCount(0);
    await expect(scope.locator('mark')).toHaveCount(0);
  }
});

test('Given stale data in an open tab, when auto-refresh fails and the interval is disabled, then it does not retry', async ({ page, startDashboard }) => {
  const { url, refresh } = await startDashboard({ env: { PAGE_REFRESH_MINUTES: '20' } });
  await refresh();
  await page.clock.install({ time: new Date(+NOW + 21 * 60_000) });
  let refreshes = 0;
  await page.route('**/api/refresh', async (route) => {
    refreshes++;
    await route.fulfill({ status: 503, json: { error: 'Fixture refresh failure' } });
  });
  const failed = page.waitForResponse((res) => res.url().endsWith('/api/refresh') && res.status() === 503);
  await page.goto(url);
  await failed;
  await expect(page.locator('#refresh-text')).toContainText('refreshing shortly');

  const nextPoll = () => page.waitForResponse((res) => res.url().endsWith('/api/status'));
  let polled = nextPoll();
  await page.clock.fastForward(60_000);
  await polled;
  expect(refreshes).toBe(1);

  await page.getByRole('button', { name: 'Sources', exact: true }).click();
  await page.getByLabel('Refresh the feeds while this dashboard is open').selectOption('0');
  await expect(page.locator('#page-refresh-note')).toContainText('Chosen here');
  await expect(page.locator('#refresh-text')).not.toContainText('refreshing shortly');
  polled = nextPoll();
  await page.clock.fastForward(21 * 60_000);
  await polled;
  expect(refreshes).toBe(1);
});

test('Given seeded data and a fake model, when generating, reopening and deleting a briefing, then history reflects each action', async ({ page, startDashboard }) => {
  const { url, refresh } = await startDashboard({ env: { OPENAI_API_KEY: 'sk-test-SECRET-1234567890' } });
  await refresh();
  await page.goto(url);
  await page.getByRole('button', { name: 'Briefings', exact: true }).click();
  const headline = 'Attackers are exploiting Acme VPNs';
  await page.getByRole('button', { name: 'Write briefing' }).click();
  await expect(page.getByRole('heading', { name: headline })).toBeVisible();
  const history = page.locator('#briefing-list').getByRole('button', { name: new RegExp(headline) });
  await expect(history).toBeVisible();
  await page.reload();
  await page.getByRole('button', { name: 'Briefings', exact: true }).click();
  await history.click();
  const article = page.locator('#briefing');
  await expect(article.getByRole('heading', { name: headline })).toBeVisible();
  await expect(article.getByRole('button', { name: CVE })).toBeVisible();
  await expect(article.getByRole('button', { name: 'CVE-2099-0000' })).toHaveCount(0);
  page.once('dialog', (dialog) => dialog.accept());
  await article.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(article).toContainText('Briefing deleted');
  await expect(history).toHaveCount(0);
});
