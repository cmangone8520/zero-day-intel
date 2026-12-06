// GitHub Advisory Database: reviewed advisories for open-source packages.
import { normalizeSeverity } from '../severity.mjs';
import { clip, dayString, fetchFeed, httpUrl, isoDate, unique } from './http.mjs';

const MAX_PAGES = 30;

export function normalizeGithub(a) {
  const v4 = a.cvss_severities?.cvss_v4;
  const v3 = a.cvss_severities?.cvss_v3;
  const cvss = v4?.score > 0 ? { version: '4.0', score: v4.score, vector: clip(v4.vector_string, 200) }
    : v3?.score > 0 ? { version: '3.1', score: v3.score, vector: clip(v3.vector_string, 200) }
      : a.cvss?.score > 0 ? { version: '3.1', score: a.cvss.score, vector: clip(a.cvss.vector_string, 200) } : null;
  return {
    ghsa: a.ghsa_id,
    cve: /^CVE-\d{4}-\d+$/.test(a.cve_id ?? '') ? a.cve_id : null,
    summary: clip(a.summary, 300),
    description: clip(a.description, 4000),
    severity: normalizeSeverity(a.severity),
    cvss,
    epss: typeof a.epss?.percentage === 'number' ? { epss: a.epss.percentage, percentile: a.epss.percentile ?? null } : null,
    packages: (a.vulnerabilities ?? []).slice(0, 20).map((v) => ({
      ecosystem: clip(v.package?.ecosystem, 40),
      name: clip(v.package?.name, 200),
      vulnerable: clip(v.vulnerable_version_range, 200),
      patched: clip(v.first_patched_version, 100) || null,
    })),
    cwes: unique((a.cwes ?? []).map((c) => c.cwe_id)).slice(0, 10),
    published: isoDate(a.published_at),
    updated: isoDate(a.updated_at),
    references: unique((a.references ?? []).map(httpUrl)).slice(0, 15),
    url: httpUrl(a.html_url) ?? `https://github.com/advisories/${a.ghsa_id}`,
  };
}

const nextLink = (header) => header?.match(/<([^>]+)>;\s*rel="next"/)?.[1] ?? null;

export async function fetchGithub(ctx, { since }) {
  const headers = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (ctx.config.githubToken) headers.Authorization = `Bearer ${ctx.config.githubToken}`;
  const base = ctx.config.feeds.github;
  let url = `${base}/advisories?${new URLSearchParams({ type: 'reviewed', per_page: 100, published: `>=${dayString(since)}`, sort: 'published', direction: 'desc' })}`;
  const results = [];
  for (let page = 0; url && page < MAX_PAGES; page++) {
    const { body, headers: h } = await fetchFeed(ctx, url, { headers });
    if (!Array.isArray(body)) throw new Error('The GitHub advisories API returned an unexpected format');
    for (const a of body) if (a?.ghsa_id && !a.withdrawn_at) results.push(normalizeGithub(a));
    ctx.progress?.(`GitHub: ${results.length} advisories`);
    const next = nextLink(h.get('link'));
    // Only follow pagination links back to the same API host.
    url = next && new URL(next).origin === new URL(base).origin ? next : null;
  }
  return results;
}
