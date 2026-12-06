// CISA Known Exploited Vulnerabilities catalog: CVEs with evidence of exploitation in the wild.
import { clip, fetchFeed, httpUrl } from './http.mjs';

export async function fetchKev(ctx) {
  const { body } = await fetchFeed(ctx, ctx.config.feeds.kev);
  if (!Array.isArray(body?.vulnerabilities)) throw new Error('The CISA KEV feed has an unexpected format');
  return body.vulnerabilities
    .filter((v) => /^CVE-\d{4}-\d+$/.test(v?.cveID ?? ''))
    .map((v) => ({
      cve: v.cveID,
      vendor: clip(v.vendorProject, 120),
      product: clip(v.product, 160),
      name: clip(v.vulnerabilityName, 300),
      description: clip(v.shortDescription, 3000),
      dateAdded: v.dateAdded ?? null,
      dueDate: v.dueDate ?? null,
      requiredAction: clip(v.requiredAction, 1500),
      ransomware: v.knownRansomwareCampaignUse === 'Known',
      cwes: Array.isArray(v.cwes) ? v.cwes.slice(0, 10) : [],
      // CISA's notes often carry extra remediation steps (e.g. "rotate affected credentials"); keep the text, minus URLs.
      notes: clip(String(v.notes ?? '').replace(/https?:\/\/[^\s;]+/g, '').replace(/[\s;:]+(?=[\s;]|$)/g, ' ').replace(/\s+/g, ' '), 1000),
      links: (String(v.notes ?? '').match(/https?:\/\/[^\s;]+/g) ?? []).map(httpUrl).filter(Boolean).slice(0, 10),
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.cveID)}`,
    }));
}
