// CISA's "All advisories" RSS feed: alerts, ICS advisories and joint cybersecurity advisories.
import { clip, CVE_RE, fetchFeed, isoDate, unique } from './http.mjs';

export const decode = (s) => String(s ?? '')
  .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
  .replace(/&#x([\da-f]+);/gi, (_, n) => String.fromCodePoint(Number.parseInt(n, 16)))
  .replace(/&quot;/g, '"').replace(/&#039;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ')
  .replace(/&amp;/g, '&');
const tag = (xml, name) => xml.match(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`))?.[1] ?? '';
export const stripTags = (html) => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

export function kindOf(link) {
  if (link.includes('/ics-medical-advisories/')) return 'ICS medical advisory';
  if (link.includes('/ics-advisories/')) return 'ICS advisory';
  if (link.includes('/cybersecurity-advisories/')) return 'Cybersecurity advisory';
  if (link.includes('/alerts/')) return 'Alert';
  return 'Resource';
}

export function parseCisaRss(xml) {
  const items = [];
  for (const [, item] of String(xml).matchAll(/<item>([\s\S]*?)<\/item>/g)) {
    const link = decode(tag(item, 'link')).trim();
    if (!/^https:\/\/(www\.)?cisa\.gov\//.test(link)) continue;
    const title = clip(stripTags(decode(tag(item, 'title'))), 300);
    const text = stripTags(decode(tag(item, 'description')));
    items.push({
      link,
      title,
      kind: kindOf(link),
      published: isoDate(decode(tag(item, 'pubDate'))),
      summary: clip(text, 600),
      cves: unique([...`${title} ${text}`.matchAll(CVE_RE)].map((m) => m[0])).slice(0, 200),
    });
  }
  return items;
}

export async function fetchCisaAlerts(ctx) {
  const { body } = await fetchFeed(ctx, ctx.config.feeds.cisaAlerts, { as: 'text' });
  if (!/<rss[\s>]/.test(body)) throw new Error('The CISA advisories feed has an unexpected format');
  return parseCisaRss(body);
}
