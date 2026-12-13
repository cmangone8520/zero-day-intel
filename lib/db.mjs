// Local SQLite database (Node's built-in node:sqlite): advisories, AI assessments, briefings, feed status.
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { derive } from './derive.mjs';
import { RANK } from './severity.mjs';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS vulns (
  id TEXT PRIMARY KEY,
  cve TEXT,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  vendor TEXT,
  product TEXT,
  severity TEXT,
  severity_rank INTEGER NOT NULL DEFAULT 0,
  cvss REAL,
  cvss_vector TEXT,
  epss REAL,
  epss_pct REAL,
  epss_date TEXT,
  kev INTEGER NOT NULL DEFAULT 0,
  kev_added TEXT,
  kev_due TEXT,
  kev_seen_at TEXT,
  ransomware INTEGER NOT NULL DEFAULT 0,
  published TEXT,
  priority REAL NOT NULL DEFAULT 0,
  reasons TEXT NOT NULL DEFAULT '[]',
  source_list TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL,
  analysis TEXT,
  analysis_model TEXT,
  analyzed_at TEXT,
  analysis_feeds TEXT,
  first_seen TEXT NOT NULL,
  updated TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS vulns_priority ON vulns(priority DESC);
CREATE INDEX IF NOT EXISTS vulns_published ON vulns(published);
CREATE INDEX IF NOT EXISTS vulns_cve ON vulns(cve);
CREATE TABLE IF NOT EXISTS alerts (
  link TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  kind TEXT NOT NULL,
  published TEXT,
  summary TEXT NOT NULL,
  cves TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS briefings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created TEXT NOT NULL,
  days INTEGER NOT NULL,
  model TEXT NOT NULL,
  item_ids TEXT NOT NULL,
  content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_status (
  source TEXT PRIMARY KEY,
  last_attempt TEXT,
  last_success TEXT,
  last_count INTEGER,
  last_error TEXT,
  cursor TEXT
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- Feeds added on the Sources page, and their newest items.
CREATE TABLE IF NOT EXISTS feeds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_items (
  feed_id INTEGER NOT NULL,
  link TEXT NOT NULL,
  title TEXT NOT NULL,
  published TEXT,
  summary TEXT NOT NULL,
  cves TEXT NOT NULL,
  seen TEXT NOT NULL,
  PRIMARY KEY (feed_id, link)
);
CREATE INDEX IF NOT EXISTS feed_items_published ON feed_items(published);`;

const parse = (s, fallback = null) => {
  if (s == null) return fallback;
  try {
    return JSON.parse(s);
  } catch {
    return fallback;
  }
};
/** The feed items an AI assessment sees (the first five, as in assessmentInput), as a comparable string. */
export const MAX_FEED_EVIDENCE = 5;
export const feedEvidenceKey = (items = []) =>
  JSON.stringify(items.slice(0, MAX_FEED_EVIDENCE).map((a) => [a.link, a.title, a.published ?? null]));   // not the feed's name: renaming isn't new evidence
const likeEscape = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

function summary(row) {
  return {
    id: row.id,
    cve: row.cve,
    title: row.title,
    vendor: row.vendor,
    product: row.product,
    severity: row.severity,
    cvss: row.cvss,
    epss: row.epss,
    epssPercentile: row.epss_pct,
    kev: Boolean(row.kev),
    kevAdded: row.kev_added,
    kevDue: row.kev_due,
    ransomware: Boolean(row.ransomware),
    published: row.published,
    priority: row.priority,
    reasons: parse(row.reasons, []),
    sources: row.source_list ? row.source_list.split(',') : [],
    assessed: Boolean(row.analysis),
    exploitability: parse(row.analysis)?.exploitability ?? null,
  };
}

export function openDb(dataDir) {
  // Briefings and assessments may be internal, so only your account can read them. A new folder is created
  // private; an existing one (DATA_DIR may point at a shared folder) is left alone and the files are restricted.
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const file = join(dataDir, 'intel.db');
  const db = new DatabaseSync(file);
  // SQLite gives its -wal and -shm files the main file's permissions; fix any made by older versions too.
  for (const f of [file, `${file}-wal`, `${file}-shm`]) {
    if (existsSync(f)) chmodSync(f, 0o600);
  }
  db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA);
  // Added after the first release: the feed items an assessment saw, to tell when they change.
  if (!db.prepare('PRAGMA table_info(vulns)').all().some((c) => c.name === 'analysis_feeds')) {
    db.exec('ALTER TABLE vulns ADD COLUMN analysis_feeds TEXT');
  }

  const q = {
    get: db.prepare('SELECT * FROM vulns WHERE id = ?'),
    has: db.prepare('SELECT 1 FROM vulns WHERE id = ?'),
    del: db.prepare('DELETE FROM vulns WHERE id = ?'),
    upsert: db.prepare(`INSERT INTO vulns (id, cve, title, description, vendor, product, severity, severity_rank, cvss, cvss_vector,
        epss, epss_pct, epss_date, kev, kev_added, kev_due, kev_seen_at, ransomware, published, priority, reasons, source_list,
        sources, analysis, analysis_model, analyzed_at, analysis_feeds, first_seen, updated)
      VALUES (:id, :cve, :title, :description, :vendor, :product, :severity, :severity_rank, :cvss, :cvss_vector,
        :epss, :epss_pct, :epss_date, :kev, :kev_added, :kev_due, :kev_seen_at, :ransomware, :published, :priority, :reasons, :source_list,
        :sources, :analysis, :analysis_model, :analyzed_at, :analysis_feeds, :first_seen, :updated)
      ON CONFLICT(id) DO UPDATE SET cve = excluded.cve, title = excluded.title, description = excluded.description,
        vendor = excluded.vendor, product = excluded.product, severity = excluded.severity, severity_rank = excluded.severity_rank,
        cvss = excluded.cvss, cvss_vector = excluded.cvss_vector, epss = excluded.epss, epss_pct = excluded.epss_pct,
        epss_date = excluded.epss_date, kev = excluded.kev, kev_added = excluded.kev_added, kev_due = excluded.kev_due,
        kev_seen_at = excluded.kev_seen_at, ransomware = excluded.ransomware, published = excluded.published,
        priority = excluded.priority, reasons = excluded.reasons, source_list = excluded.source_list, sources = excluded.sources,
        analysis = excluded.analysis, analysis_model = excluded.analysis_model, analyzed_at = excluded.analyzed_at,
        analysis_feeds = excluded.analysis_feeds, updated = excluded.updated`),
  };

  /** Re-derive every computed column from the stored source data and write the row. */
  function write(id, sources, prev, { now, epss, changed = true, analysis }) {
    const firstEpss = epss ?? (prev?.epss_date ? { epss: prev.epss, percentile: prev.epss_pct, date: prev.epss_date } : null);
    const d = derive(id, sources, firstEpss);
    const nowIso = now.toISOString();
    const ai = analysis !== undefined ? analysis : prev
      ? { analysis: prev.analysis, analysis_model: prev.analysis_model, analyzed_at: prev.analyzed_at, analysis_feeds: prev.analysis_feeds ?? null }
      : { analysis: null, analysis_model: null, analyzed_at: null, analysis_feeds: null };
    q.upsert.run({
      id,
      cve: d.cve,
      title: d.title,
      description: d.description,
      vendor: d.vendor ?? null,
      product: d.product ?? null,
      severity: d.severity,
      severity_rank: RANK[d.severity] ?? 0,
      cvss: d.cvss,
      cvss_vector: d.cvssVector,
      epss: d.epss,
      epss_pct: d.epssPercentile,
      epss_date: firstEpss?.date ?? prev?.epss_date ?? null,
      kev: d.kev ? 1 : 0,
      kev_added: d.kevAdded,
      kev_due: d.kevDue,
      kev_seen_at: d.kev ? (prev?.kev_seen_at ?? nowIso) : null,
      ransomware: d.ransomware ? 1 : 0,
      published: d.published,
      priority: d.priority,
      reasons: JSON.stringify(d.reasons),
      source_list: d.sourceList.join(','),
      sources: JSON.stringify(sources),
      ...ai,
      first_seen: prev?.first_seen ?? nowIso,
      updated: changed ? nowIso : (prev?.updated ?? nowIso),
    });
  }

  function feedItemsFor(cve) {
    if (!cve) return [];
    return db.prepare(`SELECT i.link, i.title, i.published, f.name AS feed FROM feed_items i JOIN feeds f ON f.id = i.feed_id
      WHERE f.enabled = 1 AND i.cves LIKE ? ESCAPE '\\' ORDER BY COALESCE(i.published, i.seen) DESC, i.link LIMIT 10`)
      .all(`%"${likeEscape(cve)}"%`);
  }

  return {
    raw: db,
    close: () => db.close(),
    has: (id) => Boolean(q.has.get(id)),

    /** Store one source's view of a vulnerability. Returns whether anything changed. */
    putSource(id, source, data, now = new Date()) {
      const prev = q.get.get(id);
      const sources = parse(prev?.sources, {});
      if (prev && JSON.stringify(sources[source] ?? null) === JSON.stringify(data)) return { created: false, changed: false };
      sources[source] = data;
      write(id, sources, prev, { now });
      return { created: !prev, changed: true };
    },

    /** A GitHub advisory first stored by its GHSA ID that now has a CVE: fold it into the CVE's record. */
    mergeAlias(fromId, toId, now = new Date()) {
      const from = q.get.get(fromId);
      if (!from || fromId === toId) return;
      const to = q.get.get(toId);
      const sources = { ...parse(from.sources, {}), ...parse(to?.sources, {}) };
      const keepAi = to?.analysis ? undefined : { analysis: from.analysis, analysis_model: from.analysis_model, analyzed_at: from.analyzed_at, analysis_feeds: from.analysis_feeds ?? null };
      write(toId, sources, to ?? { ...from, id: toId }, { now, analysis: keepAi });
      q.del.run(fromId);
    },

    setEpss(cve, score, now = new Date()) {
      for (const prev of db.prepare('SELECT * FROM vulns WHERE cve = ?').all(cve)) {
        write(prev.id, parse(prev.sources, {}), prev, { now, epss: score, changed: false });
      }
    },

    epssCandidates({ since, today, limit = 3000 }) {
      return db.prepare(`SELECT DISTINCT cve FROM vulns WHERE cve IS NOT NULL AND (epss_date IS NULL OR epss_date < ?)
          AND (published >= ? OR kev = 1) ORDER BY priority DESC LIMIT ?`).all(today, since, limit).map((r) => r.cve);
    },

    kevWithoutNvd(limit) {
      return db.prepare(`SELECT id FROM vulns WHERE kev = 1 AND source_list NOT LIKE '%nvd%' ORDER BY kev_added DESC LIMIT ?`)
        .all(limit).map((r) => r.id);
    },

    get(id) {
      const row = q.get.get(id);
      if (!row) return null;
      return {
        ...summary(row),
        description: row.description,
        cvssVector: row.cvss_vector,
        epssDate: row.epss_date,
        sourceData: parse(row.sources, {}),
        analysis: parse(row.analysis),
        analysisModel: row.analysis_model,
        analyzedAt: row.analyzed_at,
        // The sources changed after the AI assessment was made (e.g. it was later added to CISA KEV),
        // or the items from your feeds that it was given have changed.
        analysisStale: Boolean(row.analyzed_at && (row.updated > row.analyzed_at
          || (row.analysis_feeds ?? '[]') !== feedEvidenceKey(feedItemsFor(row.cve)))),
        firstSeen: row.first_seen,
        updated: row.updated,
      };
    },

    /** feedItems: the items from your feeds the assessment was given (feedItemsFor), to notice when they change. */
    setAnalysis(id, analysis, model, now = new Date(), feedItems = []) {
      db.prepare('UPDATE vulns SET analysis = ?, analysis_model = ?, analyzed_at = ?, analysis_feeds = ? WHERE id = ?')
        .run(JSON.stringify(analysis), model, now.toISOString(), feedEvidenceKey(feedItems), id);
    },

    /** Known-exploited entries never assessed, or assessed before CISA listed them. */
    autoAnalyzeCandidates({ since, limit }) {
      return db.prepare(`SELECT id FROM vulns WHERE kev = 1 AND kev_added >= ? AND (analyzed_at IS NULL OR analyzed_at < kev_seen_at)
          ORDER BY priority DESC LIMIT ?`).all(since.slice(0, 10), limit).map((r) => r.id);
    },

    list({ since = null, minSeverity = null, exploited = false, source = null, q: text = '', assessed = null, sort = 'priority', limit = 50, offset = 0 } = {}) {
      const where = [];
      const params = [];
      if (since) {
        where.push('(published >= ? OR kev_added >= ?)');
        params.push(since, since.slice(0, 10));
      }
      if (minSeverity) {
        // Known-exploited entries always pass a severity filter: exploitation matters more than the score.
        where.push('(severity_rank >= ? OR kev = 1)');
        params.push(RANK[minSeverity]);
      }
      if (exploited) where.push('kev = 1');
      if (source) {
        where.push("(',' || source_list || ',') LIKE ?");
        params.push(`%,${source},%`);
      }
      if (assessed === true) where.push('analysis IS NOT NULL');
      if (assessed === false) where.push('analysis IS NULL');
      if (text) {
        where.push("(id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR vendor LIKE ? ESCAPE '\\' OR product LIKE ? ESCAPE '\\')");
        const like = `%${likeEscape(text)}%`;
        params.push(like, like, like, like, like);
      }
      const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const order = {
        priority: 'priority DESC, published DESC',
        published: 'published DESC',
        epss: 'epss DESC NULLS LAST, priority DESC',
        cvss: 'cvss DESC NULLS LAST, priority DESC',
      }[sort] ?? 'priority DESC';
      const total = db.prepare(`SELECT COUNT(*) AS n FROM vulns ${clause}`).get(...params).n;
      const rows = db.prepare(`SELECT * FROM vulns ${clause} ORDER BY ${order} LIMIT ? OFFSET ?`).all(...params, limit, offset);
      return { total, items: rows.map(summary) };
    },

    stats({ since, minSeverity }) {
      const sinceDay = since.slice(0, 10);
      return db.prepare(`SELECT
          COUNT(*) AS total,
          SUM(kev = 1) AS exploited,
          SUM(kev = 1 AND kev_added >= ?) AS newlyExploited,
          SUM(ransomware = 1) AS ransomware,
          SUM(severity = 'critical') AS critical,
          SUM(analysis IS NOT NULL) AS assessed
        FROM vulns WHERE (published >= ? OR kev_added >= ?) AND (severity_rank >= ? OR kev = 1)`)
        .get(sinceDay, since, sinceDay, RANK[minSeverity] ?? 0);
    },

    // ---------- CISA alerts ----------
    putAlerts(items) {
      const stmt = db.prepare(`INSERT INTO alerts (link, title, kind, published, summary, cves) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(link) DO UPDATE SET title = excluded.title, kind = excluded.kind, published = excluded.published,
        summary = excluded.summary, cves = excluded.cves`);
      for (const a of items) stmt.run(a.link, a.title, a.kind, a.published, a.summary, JSON.stringify(a.cves));
    },
    alerts({ limit = 50 } = {}) {
      return db.prepare('SELECT * FROM alerts ORDER BY published DESC LIMIT ?').all(limit)
        .map((a) => ({ ...a, cves: parse(a.cves, []) }));
    },
    alertsFor(cve) {
      if (!cve) return [];
      return db.prepare("SELECT link, title, kind, published FROM alerts WHERE cves LIKE ? ESCAPE '\\' ORDER BY published DESC LIMIT 10")
        .all(`%"${likeEscape(cve)}"%`);
    },

    // ---------- Feeds added on the Sources page ----------
    feeds() {
      return db.prepare(`SELECT f.*, COUNT(i.link) AS items FROM feeds f LEFT JOIN feed_items i ON i.feed_id = f.id
        GROUP BY f.id ORDER BY f.name COLLATE NOCASE`).all().map((f) => ({ ...f, enabled: Boolean(f.enabled) }));
    },
    feed(id) {
      const f = db.prepare('SELECT * FROM feeds WHERE id = ?').get(id);
      return f ? { ...f, enabled: Boolean(f.enabled) } : null;
    },
    feedByUrl(url) {
      return db.prepare('SELECT id FROM feeds WHERE url = ?').get(url) ?? null;
    },
    addFeed({ name, url }, now = new Date()) {
      return Number(db.prepare('INSERT INTO feeds (name, url, enabled, created) VALUES (?, ?, 1, ?)').run(name, url, now.toISOString()).lastInsertRowid);
    },
    updateFeed(id, { name, enabled }) {
      if (name != null) db.prepare('UPDATE feeds SET name = ? WHERE id = ?').run(name, id);
      if (enabled != null) db.prepare('UPDATE feeds SET enabled = ? WHERE id = ?').run(enabled ? 1 : 0, id);
    },
    deleteFeed(id) {
      db.prepare('DELETE FROM feed_items WHERE feed_id = ?').run(id);
      db.prepare('DELETE FROM source_status WHERE source = ?').run(`feed:${id}`);
      return db.prepare('DELETE FROM feeds WHERE id = ?').run(id).changes > 0;
    },
    /** Status rows of feeds that no longer exist (one removed while a refresh was fetching it). */
    pruneFeedStatus() {
      db.prepare("DELETE FROM source_status WHERE source LIKE 'feed:%' AND CAST(substr(source, 6) AS INTEGER) NOT IN (SELECT id FROM feeds)").run();
    },
    /** Stores a feed's items, keeping its newest 300. */
    putFeedItems(feedId, items, now = new Date()) {
      const stmt = db.prepare(`INSERT INTO feed_items (feed_id, link, title, published, summary, cves, seen) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(feed_id, link) DO UPDATE SET title = excluded.title, published = excluded.published, summary = excluded.summary,
        cves = excluded.cves, seen = excluded.seen`);
      for (const a of items) stmt.run(feedId, a.link, a.title, a.published, a.summary, JSON.stringify(a.cves), now.toISOString());
      db.prepare(`DELETE FROM feed_items WHERE feed_id = ? AND link NOT IN (
        SELECT link FROM feed_items WHERE feed_id = ? ORDER BY COALESCE(published, seen) DESC LIMIT 300)`).run(feedId, feedId);
    },
    feedItems({ limit = 30 } = {}) {
      return db.prepare(`SELECT i.link, i.title, i.published, i.summary, i.cves, f.name AS feed, f.id AS feed_id FROM feed_items i
        JOIN feeds f ON f.id = i.feed_id WHERE f.enabled = 1 ORDER BY COALESCE(i.published, i.seen) DESC LIMIT ?`).all(limit)
        .map((a) => ({ ...a, cves: parse(a.cves, []) }));
    },
    /** Items from your feeds that mention a CVE, shown with it and given to the AI assessment. */
    feedItemsFor,

    // ---------- Briefings ----------
    addBriefing({ days, model, itemIds, content }, now = new Date()) {
      const r = db.prepare('INSERT INTO briefings (created, days, model, item_ids, content) VALUES (?, ?, ?, ?, ?)')
        .run(now.toISOString(), days, model, JSON.stringify(itemIds), JSON.stringify(content));
      return Number(r.lastInsertRowid);
    },
    briefings() {
      return db.prepare('SELECT id, created, days, model, content FROM briefings ORDER BY id DESC LIMIT 100').all()
        .map((b) => ({ id: b.id, created: b.created, days: b.days, model: b.model, headline: parse(b.content)?.headline ?? '', riskLevel: parse(b.content)?.risk_level ?? null }));
    },
    briefing(id) {
      const b = db.prepare('SELECT * FROM briefings WHERE id = ?').get(id);
      return b ? { id: b.id, created: b.created, days: b.days, model: b.model, itemIds: parse(b.item_ids, []), content: parse(b.content) } : null;
    },
    deleteBriefing(id) {
      return db.prepare('DELETE FROM briefings WHERE id = ?').run(id).changes > 0;
    },

    // ---------- Feed status ----------
    sourceStatus() {
      return Object.fromEntries(db.prepare('SELECT * FROM source_status').all().map((s) => [s.source, s]));
    },
    setSourceStatus(source, fields) {
      const prev = db.prepare('SELECT * FROM source_status WHERE source = ?').get(source) ?? {};
      const s = { last_attempt: null, last_success: null, last_count: null, last_error: null, cursor: null, ...prev, ...fields };
      db.prepare(`INSERT INTO source_status (source, last_attempt, last_success, last_count, last_error, cursor) VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(source) DO UPDATE SET last_attempt = excluded.last_attempt, last_success = excluded.last_success,
        last_count = excluded.last_count, last_error = excluded.last_error, cursor = excluded.cursor`)
        .run(source, s.last_attempt, s.last_success, s.last_count, s.last_error, s.cursor);
    },

    // ---------- Settings changed in the dashboard (they override .env) ----------
    setting(key) {
      return parse(db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value);
    },
    setSetting(key, value) {
      if (value == null) db.prepare('DELETE FROM settings WHERE key = ?').run(key);
      else db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, JSON.stringify(value));
    },
  };
}
