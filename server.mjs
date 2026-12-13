// Zero-Day Intel local server: collects advisories, stores them locally, and calls OpenAI on the
// app's behalf so the API key never reaches the browser. No dependencies.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { assess, briefingInput, writeBriefing } from './lib/analysis.mjs';
import { loadConfig, SEVERITIES, PAGE_REFRESH_LIMITS } from './lib/config.mjs';
import { openDb } from './lib/db.mjs';
import { SOURCE_NAMES } from './lib/derive.mjs';
import { createIngestor } from './lib/ingest.mjs';
import { checkFeedUrl, fetchCustomFeed, MAX_FEEDS, pinnedFetch, SUGGESTED_FEEDS } from './lib/sources/custom.mjs';
import { FeedError } from './lib/sources/http.mjs';
import { createOpenAI, NotConfiguredError, OpenAIError, redact } from './lib/openai.mjs';

const PUBLIC = fileURLToPath(new URL('./public/', import.meta.url));
const JSON_LIMIT = 16 * 1024;
const DAY = 86_400_000;
const STATIC_TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
};
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    + "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};
const ID_RE = /^(CVE-\d{4}-\d{4,7}|GHSA(-[0-9a-z]{4}){3})$/;
const ASSESS_CONCURRENCY = 3;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------- Input helpers ----------

function intParam(value, name, def, min, max) {
  if (value == null || value === '') return def;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} must be a whole number from ${min} to ${max}`);
  return n;
}

async function readJson(req) {
  if (!(req.headers['content-type'] ?? '').startsWith('application/json')) {
    throw new HttpError(415, 'Send JSON with Content-Type: application/json');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > JSON_LIMIT) throw new HttpError(413, 'Request is too large');
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw new HttpError(400, 'Request body must be a JSON object');
  }
}

function send(res, status, body, headers = {}) {
  const isBuffer = Buffer.isBuffer(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Cache-Control': 'no-store',
    ...(isBuffer ? {} : { 'Content-Type': 'application/json; charset=utf-8' }),
    ...headers,
  });
  res.end(isBuffer ? body : JSON.stringify(body));
}

// ---------- App ----------

/**
 * @param options.fetchImpl  used for the advisory feeds (tests pass a mock)
 * @param options.lookup  DNS look-up for feeds added on the Sources page (tests pass a fake)
 * @param options.autoRefresh  refresh on start and on a timer (off in tests)
 */
export function createApp(config, { openai = createOpenAI(config.openai), fetchImpl, lookup, sleep, now = () => new Date(), autoRefresh = false, log = console.log } = {}) {
  const db = openDb(config.dataDir);
  // Feeds people add connect only to addresses checked as public. Tests pass fetchImpl and use it for these too.
  const feedFetch = fetchImpl ? undefined : pinnedFetch(lookup);
  const ingest = createIngestor({ config, db, fetchImpl, feedFetch, lookup, sleep, now, log });
  const sinceDays = (days) => new Date(now().getTime() - days * DAY).toISOString();
  // A value chosen in the dashboard wins over PAGE_REFRESH_MINUTES in .env.
  const pageRefreshMinutes = () => db.setting('pageRefreshMinutes') ?? config.pageRefreshMinutes;

  // ---------- AI assessments (one queue, a few at a time) ----------
  const assessing = { running: false, done: 0, total: 0, failed: 0, lastError: null };
  const queue = [];
  const queued = new Set();
  let workers = 0;

  async function assessOne(id) {
    const v = db.get(id);
    if (!v) throw new HttpError(404, 'Vulnerability not found');
    const feedItems = db.feedItemsFor(v.cve);
    const analysis = await assess(openai, v, db.alertsFor(v.cve), now(), feedItems);
    db.setAnalysis(id, analysis, openai.model, now(), feedItems);
    return db.get(id);
  }

  function enqueue(ids) {
    const fresh = ids.filter((id) => !queued.has(id));
    if (!fresh.length) return 0;
    if (!assessing.running) Object.assign(assessing, { running: true, done: 0, total: 0, failed: 0, lastError: null });
    for (const id of fresh) {
      queued.add(id);
      queue.push(id);
    }
    assessing.total += fresh.length;
    const wanted = Math.min(ASSESS_CONCURRENCY, queue.length);
    while (workers < wanted) {
      workers++;
      (async () => {
        while (queue.length) {
          const id = queue.shift();
          try {
            await assessOne(id);
          } catch (e) {
            assessing.failed++;
            assessing.lastError = redact(e.message);
            log(`Assessment of ${id} failed: ${assessing.lastError}`);
            if (e instanceof NotConfiguredError || (e instanceof OpenAIError && (e.status === 401 || e.status === 429))) {
              for (const pendingId of queue.splice(0)) queued.delete(pendingId);
            }
          } finally {
            assessing.done++;
            queued.delete(id);
          }
        }
        workers--;
        if (workers === 0) assessing.running = false;
      })();
    }
    return fresh.length;
  }

  function refreshNow() {
    const promise = ingest.refresh();
    promise.then(() => {
      if (config.autoAnalyze === 'kev' && openai.configured) {
        enqueue(db.autoAnalyzeCandidates({ since: sinceDays(config.lookbackDays), limit: 15 }));
      }
    }).catch((e) => log(`Refresh failed: ${redact(e.message)}`));
    return promise;
  }

  // ---------- Automatic refresh ----------
  let timer = null;
  const lastRefresh = () => {
    // Built-in sources only: adding a feed downloads just that feed, which isn't a refresh of everything.
    const times = Object.entries(db.sourceStatus()).filter(([source]) => !source.startsWith('feed:'))
      .map(([, s]) => s.last_attempt).filter(Boolean).sort();
    return times.at(-1) ?? null;
  };
  const nextRefresh = () => {
    if (!config.refreshHours) return null;
    const last = lastRefresh();
    return last ? new Date(Date.parse(last) + config.refreshHours * 3_600_000).toISOString() : now().toISOString();
  };
  if (autoRefresh && config.refreshHours > 0) {
    const check = () => {
      if (!ingest.state.running && Date.parse(nextRefresh()) <= now().getTime()) refreshNow();
    };
    setTimeout(check, 1000).unref();
    timer = setInterval(check, 10 * 60_000);
    timer.unref();
  }

  function listQuery(params) {
    const days = intParam(params.get('days'), 'days', config.lookbackDays, 1, 3650);
    const severity = params.get('severity') || null;
    if (severity && !SEVERITIES.includes(severity)) throw new HttpError(400, 'severity is invalid');
    const source = params.get('source') || null;
    if (source && !(source in SOURCE_NAMES)) throw new HttpError(400, 'source is invalid');
    const sort = params.get('sort') || 'priority';
    if (!['priority', 'published', 'epss', 'cvss'].includes(sort)) throw new HttpError(400, 'sort is invalid');
    const q = (params.get('q') ?? '').trim();
    if (q.length > 100) throw new HttpError(400, 'Search text must be at most 100 characters');
    const assessed = params.get('assessed');
    return {
      since: sinceDays(days),
      minSeverity: severity,
      exploited: params.get('exploited') === '1',
      source,
      q,
      assessed: assessed === '1' ? true : assessed === '0' ? false : null,
      sort,
      limit: intParam(params.get('limit'), 'limit', 50, 1, 200),
      offset: intParam(params.get('offset'), 'offset', 0, 0, 100_000),
    };
  }

  const feedUrl = (value) => {
    if (typeof value !== 'string') throw new HttpError(400, 'url must be text');
    try {
      return checkFeedUrl(value);
    } catch (e) {
      throw new HttpError(400, e.message);
    }
  };
  const feedName = (value) => {
    const name = typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim() : '';
    if (!name || name.length > 80) throw new HttpError(400, 'The name must be 1 to 80 characters');
    return name;
  };

  const routes = {
    'GET /api/status': () => ({
      ai: { configured: openai.configured, model: openai.model },
      settings: {
        lookbackDays: config.lookbackDays,
        minSeverity: config.minSeverity,
        refreshHours: config.refreshHours,
        pageRefreshMinutes: pageRefreshMinutes(),
        pageRefreshDefault: config.pageRefreshMinutes,
        pageRefreshChanged: db.setting('pageRefreshMinutes') != null,
        autoAnalyze: config.autoAnalyze,
        nvdApiKey: Boolean(config.nvdApiKey),
        githubToken: Boolean(config.githubToken),
      },
      refresh: { ...ingest.state, last: lastRefresh(), next: nextRefresh() },
      assessing: { ...assessing },
      sources: db.sourceStatus(),
    }),

    'POST /api/refresh': () => {
      const already = ingest.state.running;
      refreshNow();
      return { started: !already, refresh: { ...ingest.state } };
    },

    'GET /api/vulns': (req, params) => db.list(listQuery(params)),

    'GET /api/stats': (req, params) => {
      const days = intParam(params.get('days'), 'days', config.lookbackDays, 1, 3650);
      const severity = params.get('severity') || config.minSeverity;
      if (!SEVERITIES.includes(severity)) throw new HttpError(400, 'severity is invalid');
      return db.stats({ since: sinceDays(days), minSeverity: severity });
    },

    'POST /api/assess-top': async (req) => {
      const body = await readJson(req);
      if (!openai.configured) throw new NotConfiguredError();
      const count = intParam(body.count, 'count', 10, 1, 25);
      const days = intParam(body.days, 'days', config.lookbackDays, 1, 3650);
      const ids = db.list({ since: sinceDays(days), minSeverity: config.minSeverity, assessed: false, sort: 'priority', limit: count }).items.map((v) => v.id);
      return { queued: enqueue(ids), assessing: { ...assessing } };
    },

    // Body: { pageRefreshMinutes: 0 (off) | 5–1440 } to choose, or { pageRefreshMinutes: null } to go back to .env.
    'PUT /api/settings': async (req) => {
      const body = await readJson(req);
      if (!('pageRefreshMinutes' in body)) throw new HttpError(400, 'Nothing to change');
      const value = body.pageRefreshMinutes;
      if (value !== null) {
        const { min, max } = PAGE_REFRESH_LIMITS;
        if (!Number.isInteger(value) || (value !== 0 && (value < min || value > max))) {
          throw new HttpError(400, `pageRefreshMinutes must be 0 (off) or a whole number from ${min} to ${max}`);
        }
      }
      db.setSetting('pageRefreshMinutes', value);
      return { pageRefreshMinutes: pageRefreshMinutes(), pageRefreshDefault: config.pageRefreshMinutes, pageRefreshChanged: value !== null };
    },

    'GET /api/alerts': () => ({ alerts: db.alerts({ limit: 40 }) }),

    // ---------- Feeds added on the Sources page ----------
    'GET /api/feeds': () => {
      const status = db.sourceStatus();
      return {
        feeds: db.feeds().map((f) => ({ ...f, status: status[`feed:${f.id}`] ?? null })),
        suggestions: SUGGESTED_FEEDS.map((s) => ({ ...s, added: Boolean(db.feedByUrl(s.url)) })),
        max: MAX_FEEDS,
      };
    },
    'GET /api/feed-items': () => ({ items: db.feedItems({ limit: 30 }) }),
    // Body: { url, name? }. The feed is downloaded once first, so a wrong address is reported straight away.
    'POST /api/feeds': async (req) => {
      const body = await readJson(req);
      const url = feedUrl(body.url);
      const name = body.name == null || body.name === '' ? null : feedName(body.name);
      if (db.feedByUrl(url)) throw new HttpError(409, 'That feed is already added');
      if (db.feeds().length >= MAX_FEEDS) throw new HttpError(409, `You can add up to ${MAX_FEEDS} feeds. Remove one first.`);
      let parsed;
      try {
        parsed = await fetchCustomFeed({ fetch: fetchImpl ?? globalThis.fetch, feedFetch, lookup, config }, url);
      } catch (e) {
        if (e instanceof FeedError) throw new HttpError(400, `Couldn't use that feed: ${e.message}`);
        throw e;
      }
      if (db.feedByUrl(url)) throw new HttpError(409, 'That feed is already added');
      const id = db.addFeed({ name: name ?? (parsed.title || new URL(url).hostname), url }, now());
      db.putFeedItems(id, parsed.items, now());
      const at = now().toISOString();
      db.setSourceStatus(`feed:${id}`, { last_attempt: at, last_success: at, last_count: parsed.items.length, last_error: null });
      return { ...db.feed(id), items: parsed.items.length, withCves: parsed.items.filter((i) => i.cves.length).length, format: parsed.format };
    },

    'GET /api/briefings': () => ({ briefings: db.briefings() }),
    'POST /api/briefings': async (req) => {
      const body = await readJson(req);
      const days = intParam(body.days, 'days', 7, 1, 120);
      const since = sinceDays(days);
      // Everything CISA confirmed exploited in the period, then the highest-priority rest, up to 25.
      const picked = new Map();
      for (const v of db.list({ since, exploited: true, sort: 'priority', limit: 15 }).items) picked.set(v.id, v);
      for (const v of db.list({ since, minSeverity: config.minSeverity, sort: 'priority', limit: 40 }).items) {
        if (picked.size >= 25) break;
        picked.set(v.id, v);
      }
      if (!picked.size) throw new HttpError(409, 'No advisories in this period yet. Refresh the feeds first.');
      const items = [...picked.keys()].map((id) => db.get(id));
      const alerts = db.alerts({ limit: 40 }).filter((a) => a.published >= since && a.kind !== 'Resource').slice(0, 15);
      const content = await writeBriefing(openai, briefingInput({
        days, stats: db.stats({ since, minSeverity: config.minSeverity }), items, alerts, today: now(),
      }));
      const id = db.addBriefing({ days, model: openai.model, itemIds: items.map((v) => v.id), content }, now());
      return db.briefing(id);
    },
  };

  async function handleApi(req, path, params) {
    const vuln = path.match(/^\/api\/vulns\/([^/]+)(\/assess)?$/);
    if (vuln) {
      // CVE IDs are upper case; GitHub IDs are "GHSA-" plus lower-case groups.
      const raw = vuln[1];
      const id = /^ghsa-/i.test(raw) ? `GHSA-${raw.slice(5).toLowerCase()}` : raw.toUpperCase();
      if (!ID_RE.test(id)) throw new HttpError(404, 'Vulnerability not found');
      if (!vuln[2] && req.method === 'GET') {
        const v = db.get(id);
        if (!v) throw new HttpError(404, 'Vulnerability not found');
        return { ...v, alerts: db.alertsFor(v.cve), feedItems: db.feedItemsFor(v.cve) };
      }
      if (vuln[2] && req.method === 'POST') {
        if (!db.has(id)) throw new HttpError(404, 'Vulnerability not found');
        const v = await assessOne(id);
        return { ...v, alerts: db.alertsFor(v.cve), feedItems: db.feedItemsFor(v.cve) };
      }
      throw new HttpError(405, 'Method not allowed');
    }
    const feed = path.match(/^\/api\/feeds\/(\d{1,9})$/);
    if (feed) {
      const id = Number(feed[1]);
      if (!db.feed(id)) throw new HttpError(404, 'Feed not found');
      if (req.method === 'PUT') {
        // Body: { enabled?: boolean, name?: string }
        const body = await readJson(req);
        if (!('enabled' in body) && !('name' in body)) throw new HttpError(400, 'Nothing to change');
        if ('enabled' in body && typeof body.enabled !== 'boolean') throw new HttpError(400, 'enabled must be true or false');
        db.updateFeed(id, { enabled: body.enabled, name: 'name' in body ? feedName(body.name) : null });
        return db.feed(id);
      }
      if (req.method === 'DELETE') {
        db.deleteFeed(id);
        return { deleted: true };
      }
      throw new HttpError(405, 'Method not allowed');
    }
    const briefing = path.match(/^\/api\/briefings\/(\d{1,9})$/);
    if (briefing) {
      const id = Number(briefing[1]);
      if (req.method === 'GET') return db.briefing(id) ?? (() => { throw new HttpError(404, 'Briefing not found'); })();
      if (req.method === 'DELETE') {
        if (!db.deleteBriefing(id)) throw new HttpError(404, 'Briefing not found');
        return { deleted: true };
      }
      throw new HttpError(405, 'Method not allowed');
    }
    const route = routes[`${req.method} ${path}`];
    if (!route) throw new HttpError(404, 'Not found');
    return route(req, params);
  }

  async function serveStatic(req, res, path) {
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Method not allowed');
    const file = normalize(join(PUBLIC, path.endsWith('/') ? `${path}index.html` : path));
    if (!file.startsWith(PUBLIC) || file.includes(`${sep}.`)) throw new HttpError(404, 'Not found');
    let body;
    try {
      body = await readFile(file);
    } catch {
      throw new HttpError(404, 'Not found');
    }
    send(res, 200, req.method === 'HEAD' ? Buffer.alloc(0) : body, {
      'Content-Type': STATIC_TYPES[extname(file)] ?? 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
  }

  const server = createServer(async (req, res) => {
    try {
      // Only answer requests addressed to this machine by name, which blocks DNS-rebinding
      // attacks, and only accept changes from this app's own pages, so other websites
      // can't spend your OpenAI credit through your browser.
      const port = server.address()?.port;
      const host = req.headers.host ?? '';
      if (host !== `localhost:${port}` && host !== `127.0.0.1:${port}`) throw new HttpError(421, 'Unexpected host');
      const origin = req.headers.origin;
      if (req.method !== 'GET' && req.method !== 'HEAD' && origin !== undefined
          && origin !== `http://localhost:${port}` && origin !== `http://127.0.0.1:${port}`) {
        throw new HttpError(403, 'Cross-origin requests are not allowed');
      }
      let url;
      let path;
      try {
        url = new URL(req.url, 'http://localhost');
        path = decodeURIComponent(url.pathname);
      } catch {
        throw new HttpError(400, 'Bad request');
      }
      if (path.startsWith('/api/')) {
        send(res, 200, await handleApi(req, path, url.searchParams));
      } else {
        await serveStatic(req, res, path);
      }
    } catch (e) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (e instanceof HttpError) {
        send(res, e.status, { error: e.message });
      } else if (e instanceof NotConfiguredError) {
        send(res, 503, { error: e.message, code: 'not_configured' });
      } else if (e instanceof OpenAIError) {
        const message = e.status === 401 ? 'OpenAI rejected the API key. Check OPENAI_API_KEY in .env.'
          : e.status === 429 ? `OpenAI rate limit or quota reached: ${e.message}`
            : e.message;
        send(res, 502, { error: message, code: 'openai_error' });
      } else {
        log(redact(e?.stack ?? e));
        send(res, 500, { error: 'Something went wrong on the server' });
      }
    }
  });
  server.on('close', () => {
    clearInterval(timer);
    db.close();
  });
  server.refreshNow = refreshNow;
  server.waitForAssessments = async () => {
    while (assessing.running) await new Promise((r) => setTimeout(r, 20));
  };
  return server;
}

// Run directly: `npm start`.
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = loadConfig();
  const server = createApp(config, { autoRefresh: true });
  server.listen(config.port, '127.0.0.1', () => {
    console.log(`Zero-Day Intel running at http://localhost:${config.port}  (Ctrl+C to stop)`);
    console.log(config.openai.apiKey
      ? `OpenAI: configured (model ${config.openai.model})`
      : 'OpenAI: no API key yet. Feeds and filtering work; add OPENAI_API_KEY to .env for assessments and briefings.');
    console.log(`Collecting ${config.lookbackDays} days of advisories rated ${config.minSeverity} or above; `
      + (config.refreshHours ? `refreshing every ${config.refreshHours} h.` : 'automatic refresh is off.')
      + (config.nvdApiKey ? '' : ' Tip: a free NVD_API_KEY makes refreshes much faster.'));
  });
}
