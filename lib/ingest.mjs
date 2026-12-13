// Pulls every feed, keeps what matters, and merges it into the database. One refresh runs at a time.
import { atLeast, severityFromScore } from './severity.mjs';
import { fetchCisaAlerts } from './sources/cisa-alerts.mjs';
import { fetchCustomFeed } from './sources/custom.mjs';
import { fetchEpss } from './sources/epss.mjs';
import { fetchGithub } from './sources/github.mjs';
import { dayString } from './sources/http.mjs';
import { fetchKev } from './sources/kev.mjs';
import { fetchNvd, fetchNvdCve } from './sources/nvd.mjs';
import { fetchRedhat } from './sources/redhat.mjs';

const DAY = 86_400_000;
// NVD look-ups by ID for known-exploited CVEs published before the collection window.
const KEV_NVD_LOOKUPS = 40;

export function createIngestor({ config, db, fetchImpl = globalThis.fetch, feedFetch, lookup, sleep, now = () => new Date(), log = () => {} }) {
  const state = { running: false, step: null, startedAt: null, finishedAt: null, summary: null };
  let current = null;

  async function run() {
    const started = now();
    const since = new Date(started.getTime() - config.lookbackDays * DAY);
    const sinceIso = since.toISOString();
    const ctx = { fetch: fetchImpl, feedFetch, lookup, config, sleep, progress: (msg) => { state.step = msg; } };
    const summary = { new: 0, updated: 0, errors: [] };
    let kevMap = new Map();
    const count = (r) => {
      if (r.created) summary.new++;
      else if (r.changed) summary.updated++;
    };
    const keep = (severity, score, cve) => atLeast(severity ?? severityFromScore(score), config.minSeverity) || (cve && kevMap.has(cve));

    async function step(source, label, fn) {
      state.step = label;
      const attempt = now().toISOString();
      try {
        const result = await fn();
        db.setSourceStatus(source, { last_attempt: attempt, last_success: now().toISOString(), last_count: result.count, last_error: null, ...(result.cursor ? { cursor: result.cursor } : {}) });
        return true;
      } catch (e) {
        log(`${label} failed: ${e.message}`);
        summary.errors.push(`${label}: ${e.message}`);
        db.setSourceStatus(source, { last_attempt: attempt, last_error: e.message });
        return false;
      }
    }

    // The KEV catalog is downloaded first so the other sources know which CVEs are exploited.
    const kevOk = await step('kev', 'CISA Known Exploited Vulnerabilities', async () => {
      kevMap = new Map((await fetchKev(ctx)).map((k) => [k.cve, k]));
      return { count: kevMap.size };
    });

    await step('cisa', 'CISA advisories', async () => {
      const items = await fetchCisaAlerts(ctx);
      db.putAlerts(items);
      return { count: items.length };
    });

    // Feeds added on the Sources page: each has its own status, so one broken feed doesn't affect the rest.
    for (const feed of db.feeds().filter((f) => f.enabled)) {
      await step(`feed:${feed.id}`, feed.name, async () => {
        const { items } = await fetchCustomFeed(ctx, feed.url);
        if (db.feed(feed.id)) db.putFeedItems(feed.id, items, now());   // unless it was removed meanwhile
        return { count: items.length };
      });
    }

    await step('github', 'GitHub advisories', async () => {
      const items = await fetchGithub(ctx, { since });
      let kept = 0;
      for (const a of items) {
        if (!keep(a.severity, a.cvss?.score, a.cve) && !db.has(a.cve ?? a.ghsa)) continue;
        if (a.cve && db.has(a.ghsa)) db.mergeAlias(a.ghsa, a.cve, now());
        count(db.putSource(a.cve ?? a.ghsa, 'github', a, now()));
        kept++;
      }
      return { count: kept };
    });

    await step('redhat', 'Red Hat security data', async () => {
      const items = await fetchRedhat(ctx, { since });
      let kept = 0;
      for (const r of items) {
        if (!keep(r.severity, r.cvss?.score, r.cve) && !db.has(r.cve)) continue;
        count(db.putSource(r.cve, 'redhat', r, now()));
        kept++;
      }
      return { count: kept };
    });

    await step('nvd', 'NVD', async () => {
      // After the first run, only ask for CVEs changed since the last successful run (NVD allows at most 120 days).
      const cursor = db.sourceStatus().nvd?.cursor;
      const incremental = cursor && Date.parse(cursor) >= since.getTime() && started - Date.parse(cursor) < 110 * DAY;
      const items = await fetchNvd(ctx, incremental
        ? { start: new Date(Date.parse(cursor) - 3_600_000), end: started, mode: 'modified' }
        : { start: since, end: started, mode: 'published' });
      let kept = 0;
      for (const n of items) {
        const inWindow = n.published && n.published >= sinceIso;
        if (!db.has(n.cve) && !(inWindow && keep(n.maxSeverity, n.maxScore, n.cve)) && !kevMap.has(n.cve)) continue;
        count(db.putSource(n.cve, 'nvd', n, now()));
        kept++;
      }
      return { count: kept, cursor: started.toISOString() };
    });

    if (kevOk) {
      await step('kev', 'CISA Known Exploited Vulnerabilities', async () => {
        const sinceDay = dayString(since);
        for (const k of kevMap.values()) {
          if (k.dateAdded >= sinceDay || db.has(k.cve)) count(db.putSource(k.cve, 'kev', k, now()));
        }
        // Newly listed CVEs can be years old, so they won't have come in with the NVD window: look them up.
        const missing = db.kevWithoutNvd(KEV_NVD_LOOKUPS);
        for (const [i, cve] of missing.entries()) {
          state.step = `NVD details for known-exploited CVEs (${i + 1} of ${missing.length})`;
          if (i > 0) await (sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))))(config.nvdDelayMs);
          try {
            const n = await fetchNvdCve(ctx, cve);
            if (n) count(db.putSource(cve, 'nvd', n, now()));
          } catch (e) {
            log(`NVD lookup for ${cve} failed: ${e.message}`);
          }
        }
        return { count: kevMap.size };
      });
    }

    db.pruneFeedStatus();

    await step('epss', 'EPSS exploit prediction scores', async () => {
      const cves = db.epssCandidates({ since: sinceIso, today: dayString(started) });
      const scores = await fetchEpss(ctx, cves);
      for (const [cve, score] of scores) db.setEpss(cve, score, now());
      return { count: scores.size };
    });

    return summary;
  }

  return {
    state,
    /** Starts a refresh, or returns the one already running. */
    refresh() {
      if (current) return current;
      Object.assign(state, { running: true, step: 'Starting', startedAt: now().toISOString() });
      current = run()
        .then((summary) => {
          Object.assign(state, { summary, finishedAt: now().toISOString() });
          log(`Refresh finished: ${summary.new} new, ${summary.updated} updated${summary.errors.length ? `, ${summary.errors.length} source error(s)` : ''}`);
          return summary;
        })
        .finally(() => {
          Object.assign(state, { running: false, step: null });
          current = null;
        });
      return current;
    },
  };
}
