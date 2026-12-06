// Shared HTTP helpers for the advisory feeds.
import { redact } from '../openai.mjs';

export class FeedError extends Error {
  constructor(message, status = 0) {
    super(redact(message));
    this.status = status;
  }
}

const USER_AGENT = 'zero-day-intel/1.0 (local threat intelligence app)';

export async function fetchFeed(ctx, url, { headers = {}, timeoutMs = 90_000, as = 'json' } = {}) {
  let response;
  try {
    response = await ctx.fetch(url, {
      headers: { 'User-Agent': USER_AGENT, Accept: as === 'json' ? 'application/json' : '*/*', ...headers },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new FeedError(e.name === 'TimeoutError' ? `No response from ${new URL(url).host} in time` : `Could not reach ${new URL(url).host}`);
  }
  if (!response.ok) {
    const hint = response.status === 403 || response.status === 429 ? ' (rate limited; an API key or token raises the limit)' : '';
    throw new FeedError(`${new URL(url).host} returned HTTP ${response.status}${hint}`, response.status);
  }
  const body = as === 'json' ? await response.json().catch(() => {
    throw new FeedError(`${new URL(url).host} returned data that isn't valid JSON`);
  }) : await response.text();
  return { body, headers: response.headers };
}

/** "2026-11-28T01:16:40.240" (UTC without a zone) or any parseable date → ISO string, or null. */
export function isoDate(value) {
  if (!value) return null;
  let s = String(value).trim();
  if (/^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(s)) s += 'Z';
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

export const dayString = (date) => date.toISOString().slice(0, 10);
export const unique = (items) => [...new Set(items.filter(Boolean))];
export const clip = (text, max) => {
  const s = String(text ?? '').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
};
export const httpUrl = (u) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);
export const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/g;
