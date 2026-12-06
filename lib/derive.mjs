// Combines what each source says about one vulnerability into the fields the app shows and sorts by.
import { RANK, severityFromScore } from './severity.mjs';

export const SOURCE_NAMES = { kev: 'CISA KEV', nvd: 'NVD', github: 'GitHub', redhat: 'Red Hat' };

const firstSentence = (text) => {
  const s = String(text ?? '').split(/(?<=[.!?])\s/)[0];
  return s.length > 140 ? `${s.slice(0, 139)}…` : s;
};
const maxSeverity = (...values) => values.reduce((acc, v) => ((RANK[v] ?? 0) > (RANK[acc] ?? 0) ? v : acc), null);
const earliest = (...dates) => dates.filter(Boolean).sort()[0] ?? null;

/**
 * Priority from 0 to 100, highest first. Deliberately simple and explainable:
 * known exploitation (CISA KEV) dominates, then the EPSS likelihood of exploitation, then CVSS severity.
 */
export function priorityOf({ kev, ransomware, epssPercentile, cvss, severity }) {
  const reasons = [];
  let score = 0;
  if (kev) {
    score += 50;
    reasons.push('Known exploited (CISA KEV)');
    if (ransomware) {
      score += 5;
      reasons.push('Used in ransomware campaigns');
    }
  }
  if (typeof epssPercentile === 'number') {
    score += 25 * epssPercentile;
    if (epssPercentile >= 0.9) reasons.push(`EPSS in the top ${Math.max(1, Math.round((1 - epssPercentile) * 100))}% most likely to be exploited`);
  }
  if (typeof cvss === 'number' && cvss > 0) {
    score += 2 * cvss;
    if (cvss >= 9) reasons.push(`CVSS ${cvss}`);
  } else if (severity) {
    score += { critical: 18, high: 14, medium: 8, low: 3 }[severity] ?? 0;
  }
  return { priority: Math.round(Math.min(100, score) * 10) / 10, reasons };
}

function vendorProduct({ kev, nvd, github, redhat }) {
  if (kev) return { vendor: kev.vendor, product: kev.product };
  const a = nvd?.affected?.[0];
  if (a) return { vendor: a.vendor, product: a.product };
  const p = github?.packages?.[0];
  if (p) return { vendor: p.ecosystem, product: p.name };
  if (redhat) {
    const name = redhat.packages?.[0] ?? redhat.title?.match(/^([^:\s]+):\s/)?.[1];
    return { vendor: 'Red Hat', product: name ?? null };
  }
  return { vendor: null, product: null };
}

/** Structured "affected" list from every source, before any AI. */
export function affectedFromSources({ kev, nvd, github, redhat }) {
  const out = [];
  if (kev) out.push({ vendor: kev.vendor, product: kev.product, versions: '', source: 'kev' });
  for (const a of nvd?.affected ?? []) out.push({ ...a, source: 'nvd' });
  for (const p of github?.packages ?? []) {
    out.push({ vendor: p.ecosystem, product: p.name, versions: p.vulnerable, patched: p.patched, source: 'github' });
  }
  for (const name of redhat?.packages ?? []) out.push({ vendor: 'Red Hat', product: name, versions: '', source: 'redhat' });
  const seen = new Set();
  return out.filter((a) => {
    const k = `${a.vendor}|${a.product}|${a.versions}`.toLowerCase();
    return !seen.has(k) && seen.add(k);
  }).slice(0, 40);
}

/** @param sources {kev?, nvd?, github?, redhat?}  @param epss {epss, percentile}|null from FIRST */
export function derive(id, sources, epss = null) {
  const { kev, nvd, github, redhat } = sources;
  const cvssInfo = (nvd?.cvss?.score ? nvd.cvss : null) ?? github?.cvss ?? redhat?.cvss ?? null;
  const severity = maxSeverity(nvd?.maxSeverity, github?.severity, redhat?.severity, severityFromScore(cvssInfo?.score));
  const e = epss ?? github?.epss ?? null;
  const { priority, reasons } = priorityOf({
    kev: Boolean(kev), ransomware: kev?.ransomware, epssPercentile: e?.percentile ?? undefined, cvss: cvssInfo?.score, severity,
  });
  return {
    cve: nvd?.cve ?? kev?.cve ?? github?.cve ?? redhat?.cve ?? null,
    title: kev?.name || github?.summary || redhat?.title || firstSentence(nvd?.description) || id,
    description: nvd?.description || kev?.description || github?.description || redhat?.title || '',
    ...vendorProduct(sources),
    severity,
    cvss: cvssInfo?.score ?? null,
    cvssVector: cvssInfo?.vector ?? null,
    epss: e?.epss ?? null,
    epssPercentile: e?.percentile ?? null,
    kev: Boolean(kev),
    kevAdded: kev?.dateAdded ?? null,
    kevDue: kev?.dueDate ?? null,
    ransomware: Boolean(kev?.ransomware),
    published: earliest(nvd?.published, github?.published, redhat?.published, kev?.dateAdded && `${kev.dateAdded}T00:00:00.000Z`),
    priority,
    reasons,
    sourceList: Object.keys(SOURCE_NAMES).filter((s) => sources[s]),
  };
}
