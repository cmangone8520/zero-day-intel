// NIST National Vulnerability Database, CVE API 2.0.
import { normalizeSeverity, RANK, severityFromScore } from '../severity.mjs';
import { clip, fetchFeed, httpUrl, isoDate, unique } from './http.mjs';

const PAGE_SIZE = 2000;
const MAX_PAGES = 40;
const nvdTime = (date) => date.toISOString().replace('Z', '');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function metrics(cve) {
  const out = [];
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
    for (const m of cve.metrics?.[key] ?? []) {
      const d = m.cvssData ?? {};
      const score = typeof d.baseScore === 'number' ? d.baseScore : null;
      out.push({
        version: String(d.version ?? key.replace('cvssMetricV', '')),
        score,
        severity: normalizeSeverity(d.baseSeverity ?? m.baseSeverity) ?? severityFromScore(score),
        vector: clip(d.vectorString, 200),
        type: m.type === 'Primary' ? 'Primary' : 'Secondary',
      });
    }
  }
  return out;
}

const versionText = (v) => {
  if (v.status && v.status !== 'affected') return null;
  const start = v.version && !['0', '*', 'n/a', '-'].includes(String(v.version)) ? String(v.version) : null;
  if (v.lessThan && v.lessThan !== '*') return start ? `${start} to before ${v.lessThan}` : `before ${v.lessThan}`;
  if (v.lessThanOrEqual && v.lessThanOrEqual !== '*') return start ? `${start} to ${v.lessThanOrEqual}` : `up to ${v.lessThanOrEqual}`;
  return start;
};

function affected(cve) {
  const out = [];
  // Current format: CNA-provided affected products.
  for (const block of cve.affected ?? []) {
    for (const a of block.affectedData ?? []) {
      if (!a.vendor && !a.product) continue;
      const versions = unique((a.versions ?? []).map(versionText)).slice(0, 8);
      out.push({ vendor: clip(a.vendor, 120), product: clip(a.product, 160), versions: versions.join(', ') });
    }
  }
  // Older format: NVD's CPE configurations.
  for (const config of cve.configurations ?? []) {
    for (const node of config.nodes ?? []) {
      for (const m of node.cpeMatch ?? []) {
        if (!m.vulnerable) continue;
        const [, , , vendor, product, version] = String(m.criteria ?? '').split(':');
        if (!vendor || !product) continue;
        const range = [
          m.versionStartIncluding && `from ${m.versionStartIncluding}`,
          m.versionEndExcluding && `before ${m.versionEndExcluding}`,
          m.versionEndIncluding && `up to ${m.versionEndIncluding}`,
        ].filter(Boolean).join(' ');
        const tidy = (s) => s.replace(/\\/g, '').replace(/_/g, ' ');
        out.push({ vendor: tidy(vendor), product: tidy(product), versions: range || (version && version !== '*' && version !== '-' ? version : '') });
      }
    }
  }
  const seen = new Set();
  return out.filter((a) => {
    const k = `${a.vendor}|${a.product}|${a.versions}`.toLowerCase();
    return !seen.has(k) && seen.add(k);
  }).slice(0, 25);
}

export function normalizeNvd(cve) {
  const all = metrics(cve);
  const best = [...all].sort((a, b) => (a.type === b.type ? 0 : a.type === 'Primary' ? -1 : 1))[0] ?? null;
  const top = all.reduce((acc, m) => ((RANK[m.severity] ?? 0) > (RANK[acc] ?? 0) ? m.severity : acc), null);
  return {
    cve: cve.id,
    status: cve.vulnStatus ?? null,
    published: isoDate(cve.published),
    lastModified: isoDate(cve.lastModified),
    description: clip((cve.descriptions ?? []).find((d) => d.lang === 'en')?.value, 4000),
    cvss: best && { version: best.version, score: best.score, severity: best.severity, vector: best.vector },
    maxSeverity: top,
    maxScore: all.reduce((acc, m) => (m.score > acc ? m.score : acc), 0) || null,
    cwes: unique((cve.weaknesses ?? []).flatMap((w) => (w.description ?? []).map((d) => d.value))
      .filter((v) => /^CWE-\d+$/.test(v))).slice(0, 10),
    affected: affected(cve),
    references: unique((cve.references ?? []).map((r) => httpUrl(r.url))).slice(0, 20),
    url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
  };
}

/** Every CVE published (or, with mode 'modified', changed) between start and end. */
export async function fetchNvd(ctx, { start, end, mode = 'published' }) {
  const headers = ctx.config.nvdApiKey ? { apiKey: ctx.config.nvdApiKey } : {};
  const [from, to] = mode === 'modified' ? ['lastModStartDate', 'lastModEndDate'] : ['pubStartDate', 'pubEndDate'];
  const results = [];
  for (let page = 0, startIndex = 0; page < MAX_PAGES; page++) {
    if (page > 0) await (ctx.sleep ?? sleep)(ctx.config.nvdDelayMs);
    const query = new URLSearchParams({ [from]: nvdTime(start), [to]: nvdTime(end), resultsPerPage: PAGE_SIZE, startIndex });
    const { body } = await fetchFeed(ctx, `${ctx.config.feeds.nvd}?${query}`, { headers, timeoutMs: 180_000 });
    const items = body?.vulnerabilities ?? [];
    for (const { cve } of items) if (cve?.id && cve.vulnStatus !== 'Rejected') results.push(normalizeNvd(cve));
    ctx.progress?.(`NVD: ${Math.min(startIndex + items.length, body.totalResults ?? 0)} of ${body.totalResults ?? 0}`);
    startIndex += items.length;
    if (!items.length || startIndex >= (body.totalResults ?? 0)) break;
  }
  return results;
}

/** One CVE by ID (used for known-exploited CVEs outside the collection window). */
export async function fetchNvdCve(ctx, cveId) {
  const headers = ctx.config.nvdApiKey ? { apiKey: ctx.config.nvdApiKey } : {};
  const { body } = await fetchFeed(ctx, `${ctx.config.feeds.nvd}?cveId=${encodeURIComponent(cveId)}`, { headers });
  const cve = body?.vulnerabilities?.[0]?.cve;
  return cve?.id ? normalizeNvd(cve) : null;
}
