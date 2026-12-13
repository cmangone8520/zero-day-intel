// Shared HTTP helpers for the advisory feeds.
import { redact } from '../openai.mjs';

export class FeedError extends Error {
  constructor(message, status = 0) {
    super(redact(message));
    this.status = status;
  }
}

const USER_AGENT = 'zero-day-intel/1.0 (local threat intelligence app)';
// The largest normal response (an NVD page of 2,000 CVEs) is a few MB; anything far bigger is a broken or hostile feed.
export const MAX_RESPONSE_BYTES = 100 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const CREDENTIAL_HEADERS = /^(authorization|apikey|x-api-key|cookie)$/i;

/** Reads a response body, giving up once it passes maxBytes instead of holding it all in memory. */
async function readCapped(response, host, maxBytes) {
  const declared = Number(response.headers.get('content-length'));
  if (declared > maxBytes) throw new FeedError(`${host} sent a response larger than ${Math.round(maxBytes / 1048576)} MB`);
  if (!response.body) return '';
  const chunks = [];
  let size = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new FeedError(`${host} sent a response larger than ${Math.round(maxBytes / 1048576)} MB`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * GET a feed. Requests that carry a key or token only follow redirects within the same site:
 * fetch() would otherwise forward custom headers such as NVD's "apiKey" to whatever host a redirect names.
 * With checkUrl (feeds people add), every address, including each redirect, is checked before it is requested.
 */
export async function fetchFeed(ctx, url, { headers = {}, timeoutMs = 90_000, as = 'json', maxBytes = MAX_RESPONSE_BYTES, checkUrl = null } = {}) {
  const origin = new URL(url).origin;
  const hasSecret = Object.keys(headers).some((h) => CREDENTIAL_HEADERS.test(h));
  const manual = hasSecret || Boolean(checkUrl);
  const signal = AbortSignal.timeout(timeoutMs);
  let response;
  let current = url;
  for (let hop = 0; ; hop++) {
    const host = new URL(current).host;
    if (checkUrl) await checkUrl(current);
    try {
      response = await ctx.fetch(current, {
        headers: { 'User-Agent': USER_AGENT, Accept: as === 'json' ? 'application/json' : '*/*', ...headers },
        redirect: manual ? 'manual' : 'follow',
        signal,
      });
    } catch (e) {
      if (e instanceof FeedError) throw e;   // e.g. a feed's name turned out to point to a private network
      throw new FeedError(e.name === 'TimeoutError' ? `No response from ${host} in time` : `Could not reach ${host}`);
    }
    if (!manual || response.status < 300 || response.status > 399) break;
    const location = response.headers.get('location');
    await response.body?.cancel().catch(() => {});
    let next;
    try {
      next = new URL(location ?? '', current);
    } catch {
      throw new FeedError(`${host} sent an invalid redirect`);
    }
    if (hasSecret && next.origin !== origin) {
      throw new FeedError(`${host} redirected to another site (${next.host}); not followed, so your API key isn't sent there`);
    }
    if (hop >= MAX_REDIRECTS) throw new FeedError(`${host} redirected too many times`);
    current = next.href;
  }
  const host = new URL(current).host;
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    const hint = !checkUrl && (response.status === 403 || response.status === 429) ? ' (rate limited; an API key or token raises the limit)' : '';
    throw new FeedError(`${host} returned HTTP ${response.status}${hint}`, response.status);
  }
  let text;
  try {
    text = await readCapped(response, host, maxBytes);
  } catch (e) {
    if (e instanceof FeedError) throw e;
    throw new FeedError(e.name === 'TimeoutError' ? `No response from ${host} in time` : `Lost the connection to ${host}`);
  }
  if (as !== 'json') return { body: text, headers: response.headers, url: current };
  try {
    return { body: JSON.parse(text), headers: response.headers };
  } catch {
    throw new FeedError(`${host} returned data that isn't valid JSON`);
  }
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
