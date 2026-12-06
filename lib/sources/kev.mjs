// CISA Known Exploited Vulnerabilities catalog: CVEs with evidence of exploitation in the wild.
import { clip, fetchFeed, httpUrl } from './http.mjs';

/**
 * CISA notes are "text: URL ; URL ; label: URL". Keep the text without the URLs.
 * Uses only simple, linear-time patterns, so unusual input can't make it slow.
 */
export function cleanNotes(notes) {
  return String(notes ?? '').slice(0, 20_000)
    .replace(/https?:\/\/[^\s;]+/g, '')
    .split(';')
    .map((part) => part.replace(/\s+/g, ' ').trim().replace(/:$/, '').trim())
    .filter((part) => /[A-Za-z0-9]/.test(part))
    .join(' ');
}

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
      notes: clip(cleanNotes(v.notes), 1000),
      links: (String(v.notes ?? '').match(/https?:\/\/[^\s;]+/g) ?? []).map(httpUrl).filter(Boolean).slice(0, 10),
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(v.cveID)}`,
    }));
}
