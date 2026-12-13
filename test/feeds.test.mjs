// Feeds added on the Sources page: parsing, which addresses may be fetched, and the API and refresh around them.
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadConfig } from '../lib/config.mjs';
import { createOpenAI } from '../lib/openai.mjs';
import { checkFeedUrl, isPrivateAddress, MAX_FEEDS, MAX_ITEMS, parseFeed, pinnedFetch, publicOnly } from '../lib/sources/custom.mjs';
import { fetchFeed } from '../lib/sources/http.mjs';
import { createApp } from '../server.mjs';
import { createMockFeeds, FEEDS_ENV, lookup, NOW } from './mock-feeds.mjs';

async function startApp() {
  const mock = createMockFeeds();
  const config = loadConfig({ ...FEEDS_ENV, OPENAI_API_KEY: 'sk-test-SECRET-1234567890', DATA_DIR: await mkdtemp(join(tmpdir(), 'zdi-')) });
  const server = createApp(config, { openai: createOpenAI(config.openai, mock.fetchImpl), fetchImpl: mock.fetchImpl, lookup, now: () => NOW, log: () => {} });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const call = async (method, path, body, headers = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, body: await res.json() };
  };
  return { server, mock, call, close: () => new Promise((r) => server.close(r)) };
}

// ---------- Parsing ----------

test('RSS: newest revision kept, entities and CDATA decoded, CVEs found, unsafe links dropped', () => {
  const xml = `<rss version="2.0"><channel><title>Acme &amp; Co</title>
<item
  Revision="2"><title><![CDATA[Fix for CVE-2026-1001 &amp; more]]></title><link>https://a.example/1</link>
<description>&lt;b&gt;Also CVE-2026-2002&lt;/b&gt; and CVE-2026-2002</description><pubDate>Fri, 04 Dec 2026 09:00:00 GMT</pubDate></item>
<item><title>Older revision</title><link>https://a.example/1</link></item>
<item><title>Bad</title><link>javascript:alert(1)</link></item>
<item><title>Guid only</title><guid>https://a.example/2</guid><description /></item>
</channel></rss>`;
  const feed = parseFeed(xml);
  assert.equal(feed.title, 'Acme & Co');
  assert.equal(feed.format, 'RSS');
  assert.deepEqual(feed.items.map((i) => i.link), ['https://a.example/1', 'https://a.example/2']);
  assert.equal(feed.items[0].title, 'Fix for CVE-2026-1001 & more');
  assert.equal(feed.items[0].summary, 'Also CVE-2026-2002 and CVE-2026-2002');
  assert.deepEqual(feed.items[0].cves, ['CVE-2026-1001', 'CVE-2026-2002']);
  assert.equal(feed.items[0].published, '2026-12-04T09:00:00.000Z');
});

test('RSS 1.0 (RDF) and Atom feeds', () => {
  const rdf = parseFeed(`<?xml version="1.0"?><rdf:RDF><channel><title>Debian</title><items><rdf:Seq/></items></channel>
<item rdf:about="https://d.example/dsa-1"><title>DSA-1 openssl</title><link>https://d.example/dsa-1</link><dc:date>2026-12-01</dc:date></item></rdf:RDF>`);
  assert.equal(rdf.items.length, 1);
  assert.equal(rdf.items[0].published, '2026-12-01T00:00:00.000Z');
  const atom = parseFeed(`<feed xmlns="http://www.w3.org/2005/Atom"><title>Chrome</title><entry><title type="html">Stable update</title>
<link rel="replies" href="https://c.example/comments"/><link href="https://c.example/post"/><updated>2026-12-03T00:00:00Z</updated>
<content type="html">&lt;p&gt;Fixes CVE-2026-3003&lt;/p&gt;</content></entry></feed>`);
  assert.equal(atom.format, 'Atom');
  assert.deepEqual(atom.items.map((i) => [i.link, i.cves]), [['https://c.example/post', ['CVE-2026-3003']]]);
});

test('relative links are made absolute against the feed address and any xml:base', () => {
  const atom = parseFeed(`<feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://v.example/advisories/"><title>V</title>
<entry><title>One</title><link href="one.html"/></entry>
<entry xml:base="/psirt/"><title>Two</title><link href="two.html"/></entry>
<entry><title>Bad</title><link href="javascript:alert(1)"/></entry></feed>`, 'https://feeds.v.example/atom.xml');
  assert.deepEqual(atom.items.map((i) => i.link), ['https://v.example/advisories/one.html', 'https://v.example/psirt/two.html']);
  const rss = parseFeed('<rss><channel><item><title>R</title><link>/sa/1</link></item></channel></rss>', 'https://r.example/feed.xml');
  assert.deepEqual(rss.items.map((i) => i.link), ['https://r.example/sa/1']);
  assert.deepEqual(parseFeed('<rss><channel><item><link>/sa/1</link></item></channel></rss>').items, [], 'no base: left out');
});

test('feeds listing oldest first still give their newest items, newest first', () => {
  const day = (i) => new Date(Date.UTC(2026, 0, 1) + i * 86_400_000).toUTCString();
  const entries = Array.from({ length: 300 }, (_, i) => `<item><title>Item ${i}</title><link>https://o.example/${i}</link><pubDate>${day(i)}</pubDate></item>`);
  // A later revision of item 5 appears at the end with a newer date: that copy is kept.
  entries.push(`<item><title>Item 5, revised</title><link>https://o.example/5</link><pubDate>${day(400)}</pubDate></item>`);
  const { items } = parseFeed(`<rss><channel>${entries.join('')}</channel></rss>`);
  assert.equal(items.length, MAX_ITEMS);
  assert.equal(items[0].title, 'Item 5, revised');
  assert.equal(items[1].link, 'https://o.example/299');
  assert.equal(items.at(-1).link, 'https://o.example/101');
});

test('pages that are not feeds are refused, and broken or hostile input stays fast', () => {
  assert.throws(() => parseFeed('<!DOCTYPE html><html><body>hi</body></html>'), /doesn't return an RSS or Atom feed/);
  const started = Date.now();
  parseFeed(`<rss>${'<item '.repeat(200_000)}`);
  parseFeed(`<rss><item>${'<title'.repeat(200_000)}</item>`);
  parseFeed(`<rss>${'<item><title>x</title><link>https://a.example/x</link></item>'.repeat(5000)}`);
  assert.ok(Date.now() - started < 2000, 'parsing stays linear');
  assert.equal(parseFeed(`<rss>${Array.from({ length: 500 }, (_, i) => `<item><link>https://a.example/${i}</link></item>`).join('')}`).items.length, 200);
});

// ---------- Which addresses may be fetched ----------

test('only public HTTPS addresses can be added', () => {
  assert.equal(checkFeedUrl(' https://vendor.example/rss.xml#top '), 'https://vendor.example/rss.xml');
  for (const [url, reason] of [
    ['http://vendor.example/rss', /https/], ['ftp://vendor.example/rss', /https/], ['file:///etc/passwd', /https/],
    ['https://vendor.example:8443/rss', /standard HTTPS port/], ['https://user:pw@vendor.example/rss', /user name or password/],
    ['https://localhost/rss', /private network/], ['https://127.0.0.1/rss', /private network/], ['https://[::1]/rss', /private network/],
    ['https://10.1.2.3/rss', /private network/], ['https://169.254.169.254/latest', /private network/], ['https://printer.local/rss', /private network/],
    ['https://intranet/rss', /private network/], ['https://app.corp/rss', /private network/], ['not a url', /isn't a web address/], ['', /Enter/],
  ]) assert.throws(() => checkFeedUrl(url), reason, url);
  for (const a of ['127.0.0.1', '10.0.0.1', '172.20.0.1', '192.168.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '0.0.0.0', 'nonsense']) {
    assert.equal(isPrivateAddress(a), true, a);
  }
  for (const a of ['203.0.113.7', '8.8.8.8', '2606:4700::1111']) assert.equal(isPrivateAddress(a), false, a);
});

test('names are resolved first: one private address is enough to refuse', async () => {
  const check = publicOnly(lookup);
  await check('https://vendor.test/rss');
  await assert.rejects(check('https://internal.test/rss'), /private network/);
  await assert.rejects(check('https://rebind.test/rss'), /private network/);
  await assert.rejects(check('https://v6local.test/rss'), /private network/);
  await assert.rejects(publicOnly(async () => { throw new Error('ENOTFOUND'); })('https://nowhere.test/'), /Could not find nowhere.test/);
});

test('a redirect to a private address is refused before it is requested', async () => {
  const mock = createMockFeeds();
  const ctx = { fetch: mock.fetchImpl };
  await assert.rejects(fetchFeed(ctx, 'https://redirect.test/x', { as: 'text', checkUrl: publicOnly(lookup) }), /private network/);
  assert.ok(!mock.calls.some((c) => c.host === 'internal.test'), 'never contacted');
  const { body } = await fetchFeed(ctx, 'https://redirect.test/public', { as: 'text', checkUrl: publicOnly(lookup) });
  assert.match(body, /Acme PSIRT/, 'redirects to public sites are followed');
});

test('feed connections go only to the addresses that passed the check (no DNS rebinding)', async (t) => {
  const requests = [];
  const local = http.createServer((req, res) => {
    requests.push(req.headers.host);
    res.writeHead(200, { 'Content-Type': 'application/rss+xml', 'Content-Encoding': 'gzip' });
    res.end(gzipSync('<rss><channel><title>Local</title><item><title>CVE-2026-1001</title><link>https://feed.test/1</link></item></channel></rss>'));
  });
  await new Promise((r) => local.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => local.close(r)));
  // Plain HTTP to the local server stands in for HTTPS, keeping the address the vetted look-up chose.
  const request = (url, options, callback) => {
    const u = new URL(url);
    return http.request({ ...options, hostname: u.hostname, port: local.address().port, path: u.pathname }, callback);
  };

  // Allowed: the connection uses the looked-up address, and the compressed feed is read.
  const loopback = async () => [{ address: '127.0.0.1', family: 4 }];
  const allowAll = pinnedFetch(loopback, { request, isBlocked: () => false });
  const { body } = await fetchFeed({ fetch: allowAll }, 'https://feed.test/rss', { as: 'text' });
  assert.equal(parseFeed(body).items[0].cves[0], 'CVE-2026-1001');
  assert.equal(requests.length, 1);

  // The name is public when checked, then private when the connection looks it up again: refused, never requested.
  let lookups = 0;
  const rebinding = async () => (++lookups === 1 ? [{ address: '203.0.113.7', family: 4 }] : [{ address: '127.0.0.1', family: 4 }]);
  const ctx = { fetch: pinnedFetch(rebinding, { request }) };
  await assert.rejects(fetchFeed(ctx, 'https://feed.test/rss', { as: 'text', checkUrl: publicOnly(rebinding) }), /private network/);
  assert.equal(lookups, 2);
  assert.equal(requests.length, 1, 'no request reached the private address');
});

// ---------- API and refresh ----------

test('adding, collecting, linking, pausing, renaming and removing feeds', async (t) => {
  const app = await startApp();
  t.after(app.close);
  const { call, mock } = app;

  await t.test('suggestions are offered, and nothing is added yet', async () => {
    const r = await call('GET', '/api/feeds');
    assert.deepEqual(r.body.feeds, []);
    assert.equal(r.body.max, MAX_FEEDS);
    assert.ok(r.body.suggestions.length >= 5 && r.body.suggestions.every((s) => s.url.startsWith('https://') && !s.added));
  });

  await t.test('adding a feed downloads it once and names it from its title', async () => {
    const r = await call('POST', '/api/feeds', { url: 'https://vendor.test/rss' });
    assert.equal(r.status, 200);
    assert.equal(r.body.name, 'Acme PSIRT & Friends');
    assert.equal(r.body.items, 2);
    assert.equal(r.body.withCves, 1);
    const atom = await call('POST', '/api/feeds', { url: 'https://atom.test/feed', name: '  My\u0007 distro  ' });
    assert.equal(atom.body.name, 'My distro');
    const items = (await call('GET', '/api/feed-items')).body.items;
    assert.deepEqual(items.map((i) => i.link), ['https://vendor.test/adv/1', 'https://vendor.test/adv/2', 'https://atom.test/dsn-1']);
    assert.equal(items[0].feed, 'Acme PSIRT & Friends');
    assert.equal((await call('GET', '/api/status')).body.refresh.last, null, 'adding a feed is not a full refresh');
  });

  await t.test('wrong, duplicate and private addresses are explained, and nothing is stored', async () => {
    const cases = [
      [{ url: 'https://vendor.test/rss' }, 409, /already added/],
      [{ url: 'https://vendor.test/rss#again' }, 409, /already added/],
      [{ url: 'http://vendor.test/rss' }, 400, /https/],
      [{ url: 'https://html.test/' }, 400, /Couldn't use that feed: That address doesn't return an RSS or Atom feed/],
      [{ url: 'https://internal.test/rss' }, 400, /private network/],
      [{ url: 'https://redirect.test/x' }, 400, /private network/],
      [{ url: 'https://gone.test/rss' }, 400, /HTTP 404/],
      [{ url: 42 }, 400, /url must be text/],
      [{ url: 'https://vendor.test/other', name: 'x'.repeat(81) }, 400, /1 to 80/],
    ];
    for (const [body, status, message] of cases) {
      const r = await call('POST', '/api/feeds', body);
      assert.equal(r.status, status, JSON.stringify(body));
      assert.match(r.body.error, message);
    }
    assert.ok(!mock.calls.some((c) => c.host === 'internal.test'));
    assert.equal((await call('GET', '/api/feeds')).body.feeds.length, 2);
  });

  await t.test('other websites cannot add feeds through your browser', async () => {
    const r = await call('POST', '/api/feeds', { url: 'https://vendor.test/evil' }, { Origin: 'https://evil.example' });
    assert.equal(r.status, 403);
  });

  await t.test('a refresh collects them, links items to vulnerabilities, and the AI sees them', async () => {
    mock.calls.length = 0;
    await app.server.refreshNow();
    await new Promise((r) => setImmediate(r));
    await app.server.waitForAssessments();
    assert.ok(mock.calls.some((c) => c.host === 'vendor.test') && mock.calls.some((c) => c.host === 'atom.test'));
    const { feeds } = (await call('GET', '/api/feeds')).body;
    assert.ok(feeds.every((f) => f.status.last_success && !f.status.last_error));
    const v = (await call('GET', '/api/vulns/CVE-2026-1001')).body;
    assert.deepEqual(v.feedItems.map((i) => [i.feed, i.link]), [['Acme PSIRT & Friends', 'https://vendor.test/adv/1']]);
    const prompt = mock.calls.filter((c) => c.host === 'openai.test').map((c) => JSON.parse(c.body.messages[1].content)).find((u) => u.id === 'CVE-2026-1001');
    assert.deepEqual(prompt.other_advisories.map((a) => a.source), ['Acme PSIRT & Friends']);
    assert.deepEqual((await call('GET', '/api/vulns/CVE-2026-4004')).body.feedItems.map((i) => i.feed), ['My distro']);
  });

  await t.test('a broken feed is reported on its own and the rest still refresh', async () => {
    mock.control.fail['atom.test'] = 500;
    await app.server.refreshNow();
    delete mock.control.fail['atom.test'];
    const { feeds } = (await call('GET', '/api/feeds')).body;
    assert.match(feeds.find((f) => f.name === 'My distro').status.last_error, /HTTP 500/);
    assert.equal(feeds.find((f) => f.name.startsWith('Acme')).status.last_error, null);
    assert.equal((await call('GET', '/api/vulns/CVE-2026-1001')).status, 200, 'built-in sources still ran');
  });

  const acme = async () => (await call('GET', '/api/feeds')).body.feeds.find((f) => f.url === 'https://vendor.test/rss');

  await t.test('a paused feed is not fetched, and its items are hidden', async () => {
    const { id } = await acme();
    assert.equal((await call('GET', '/api/vulns/CVE-2026-1001')).body.analysisStale, false);
    assert.equal((await call('PUT', `/api/feeds/${id}`, { enabled: false })).body.enabled, false);
    assert.equal((await call('GET', '/api/vulns/CVE-2026-1001')).body.analysisStale, true, 'the assessment saw items now hidden');
    mock.calls.length = 0;
    await app.server.refreshNow();
    assert.ok(!mock.calls.some((c) => c.host === 'vendor.test'));
    assert.deepEqual((await call('GET', '/api/vulns/CVE-2026-1001')).body.feedItems, []);
    assert.ok(!(await call('GET', '/api/feed-items')).body.items.some((i) => i.link.startsWith('https://vendor.test')));
    await call('PUT', `/api/feeds/${id}`, { enabled: true });
    assert.equal((await call('GET', '/api/vulns/CVE-2026-1001')).body.feedItems.length, 1, 'kept while paused');
    assert.equal((await call('GET', '/api/vulns/CVE-2026-1001')).body.analysisStale, false);
  });

  await t.test('renaming checks the name; bad changes are refused', async () => {
    const { id } = await acme();
    assert.equal((await call('PUT', `/api/feeds/${id}`, { name: 'Acme' })).body.name, 'Acme');
    assert.equal((await call('PUT', `/api/feeds/${id}`, { name: '' })).status, 400);
    assert.equal((await call('PUT', `/api/feeds/${id}`, { enabled: 'yes' })).status, 400);
    assert.equal((await call('PUT', `/api/feeds/${id}`, {})).status, 400);
    assert.equal((await call('PUT', '/api/feeds/999', { enabled: true })).status, 404);
    assert.equal((await call('PUT', `/api/feeds/${id}`, { url: 'https://internal.test/' })).status, 400, 'the address cannot be changed');
  });

  await t.test('removing a feed removes its items and status', async () => {
    const { id } = await acme();
    assert.equal((await call('DELETE', `/api/feeds/${id}`)).body.deleted, true);
    assert.equal((await call('DELETE', `/api/feeds/${id}`)).status, 404);
    assert.deepEqual((await call('GET', '/api/vulns/CVE-2026-1001')).body.feedItems, []);
    assert.equal((await call('GET', '/api/status')).body.sources[`feed:${id}`], undefined);
    // Removed while a refresh is fetching it: its status isn't left behind.
    const other = (await call('GET', '/api/feeds')).body.feeds[0];
    let release;
    const host = new URL(other.url).host;
    mock.control.hold[host] = new Promise((r) => { release = r; });
    const running = app.server.refreshNow();
    while (!mock.calls.some((c) => c.host === host)) await new Promise((r) => setTimeout(r, 5));
    await call('DELETE', `/api/feeds/${other.id}`);
    release();
    delete mock.control.hold[host];
    await running;
    assert.equal((await call('GET', '/api/status')).body.sources[`feed:${other.id}`], undefined);
    assert.equal((await call('GET', '/api/feeds')).body.feeds.length, 0);
    assert.ok(!(await call('GET', '/api/feeds')).body.suggestions.some((s) => s.added));
  });

  await t.test(`at most ${MAX_FEEDS} feeds`, async () => {
    const have = (await call('GET', '/api/feeds')).body.feeds.length;
    for (let i = have; i < MAX_FEEDS; i++) assert.equal((await call('POST', '/api/feeds', { url: `https://vendor.test/rss?n=${i}` })).status, 200);
    const r = await call('POST', '/api/feeds', { url: 'https://vendor.test/rss?n=over' });
    assert.equal(r.status, 409);
    assert.match(r.body.error, /up to 25 feeds/);
  });
});
