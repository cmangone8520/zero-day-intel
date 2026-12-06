// FIRST Exploit Prediction Scoring System: probability a CVE will be exploited in the next 30 days.
import { fetchFeed } from './http.mjs';

const BATCH = 100;

export async function fetchEpss(ctx, cves) {
  const scores = new Map();
  for (let i = 0; i < cves.length; i += BATCH) {
    const batch = cves.slice(i, i + BATCH);
    const { body } = await fetchFeed(ctx, `${ctx.config.feeds.epss}?cve=${batch.join(',')}&limit=${BATCH}`);
    for (const row of body?.data ?? []) {
      const epss = Number.parseFloat(row.epss);
      const percentile = Number.parseFloat(row.percentile);
      if (row.cve && Number.isFinite(epss)) scores.set(row.cve, { epss, percentile: Number.isFinite(percentile) ? percentile : null, date: row.date ?? null });
    }
    ctx.progress?.(`EPSS: ${Math.min(i + BATCH, cves.length)} of ${cves.length}`);
  }
  return scores;
}
