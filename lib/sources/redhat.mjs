// Red Hat Security Data API: CVEs affecting Red Hat products and the Linux packages they ship.
import { normalizeSeverity } from '../severity.mjs';
import { clip, dayString, fetchFeed, isoDate, unique } from './http.mjs';

const PAGE_SIZE = 1000;
const MAX_PAGES = 10;

export function normalizeRedhat(r) {
  const score = Number.parseFloat(r.cvss3_score);
  const pkgs = Array.isArray(r.affected_packages) ? r.affected_packages : [];
  return {
    cve: r.CVE,
    severity: normalizeSeverity(r.severity),
    published: isoDate(r.public_date),
    title: clip(r.bugzilla_description, 300),
    cvss: Number.isFinite(score) && score > 0 ? { version: '3.1', score, vector: clip(r.cvss3_scoring_vector, 200) } : null,
    cwe: /^CWE-\d+/.test(r.CWE ?? '') ? clip(r.CWE, 60) : null,
    // "kernel-0:5.14.0-427.el9" → package name
    packages: unique(pkgs.map((p) => String(p).replace(/-\d+:.*$/, ''))).slice(0, 30),
    advisories: unique((Array.isArray(r.advisories) ? r.advisories : []).filter((a) => /^RH[SBE]A-\d{4}:\d+$/.test(a))).slice(0, 20),
    url: `https://access.redhat.com/security/cve/${r.CVE}`,
  };
}

export async function fetchRedhat(ctx, { since }) {
  const results = [];
  for (let page = 1; page <= MAX_PAGES; page++) {
    const query = new URLSearchParams({ after: dayString(since), per_page: PAGE_SIZE, page });
    const { body } = await fetchFeed(ctx, `${ctx.config.feeds.redhat}/cve.json?${query}`);
    if (!Array.isArray(body)) throw new Error('The Red Hat security data API returned an unexpected format');
    for (const r of body) if (/^CVE-\d{4}-\d+$/.test(r?.CVE ?? '')) results.push(normalizeRedhat(r));
    ctx.progress?.(`Red Hat: ${results.length} CVEs`);
    if (body.length < PAGE_SIZE) break;
  }
  return results;
}
