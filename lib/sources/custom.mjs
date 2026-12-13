// Feeds you add on the Sources page: any RSS 2.0, RSS 1.0 (RDF) or Atom feed of security advisories, such as a
// vendor's PSIRT or your Linux distribution's notices. Items are kept as advisories, and the CVEs they mention link
// them to the matching vulnerabilities.
//
// The server fetches these addresses itself, so it only ever contacts public HTTPS sites: every address (and every
// redirect) is checked, and names are resolved first, so a feed can't point the app at this computer or your network.
// The connection itself goes only to the addresses that passed that check (pinnedFetch), so a name that changes
// what it points to between the check and the request (DNS rebinding) can't get around it.
import { lookup as dnsLookup } from 'node:dns/promises';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';
import { Readable } from 'node:stream';
import zlib from 'node:zlib';
import { decode, stripTags } from './cisa-alerts.mjs';
import { clip, CVE_RE, FeedError, fetchFeed, isoDate, unique } from './http.mjs';

export const MAX_FEEDS = 25;
export const MAX_ITEMS = 200;          // per feed and refresh: the newest ones, wherever they are in the feed
const MAX_BYTES = 10 * 1024 * 1024;    // Microsoft's feed, one of the largest, is about 3.5 MB
const TIMEOUT_MS = 30_000;

// Well-known feeds offered with one click. Each was checked to be a working feed that names CVEs.
export const SUGGESTED_FEEDS = [
  { name: 'Microsoft Security Update Guide', url: 'https://api.msrc.microsoft.com/update-guide/rss', about: 'Every CVE Microsoft publishes or revises' },
  { name: 'Cisco security advisories', url: 'https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml', about: 'Cisco PSIRT advisories' },
  { name: 'Fortinet PSIRT', url: 'https://filestore.fortinet.com/fortiguard/rss/ir.xml', about: 'FortiGuard advisories for Fortinet products' },
  { name: 'Palo Alto Networks', url: 'https://security.paloaltonetworks.com/rss.xml', about: 'PAN-OS, Prisma and Cortex advisories' },
  { name: 'Ubuntu security notices', url: 'https://ubuntu.com/security/notices/rss.xml', about: 'Fixes for Ubuntu packages' },
  { name: 'Chrome Releases', url: 'https://feeds.feedburner.com/GoogleChromeReleases', about: 'Chrome updates, including security fixes' },
  { name: 'Zero Day Initiative', url: 'https://www.zerodayinitiative.com/rss/published/', about: 'Vulnerabilities disclosed by ZDI' },
];

// ---------- Which addresses may be fetched ----------

const blocked = new BlockList();
for (const [net, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]]) {
  blocked.addSubnet(net, bits, 'ipv4');
}
for (const [net, bits] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2002::', 16]]) {
  blocked.addSubnet(net, bits, 'ipv6');
}

/** True for addresses on this computer or a private network, which feeds may never use. */
export function isPrivateAddress(address) {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (mapped) return isPrivateAddress(mapped[1]);
  const family = isIP(address);
  if (!family) return true;
  return blocked.check(address, family === 4 ? 'ipv4' : 'ipv6');
}

/** Checks the form of a feed address and returns it normalised. Throws FeedError with a reason to show. */
export function checkFeedUrl(raw) {
  const text = String(raw ?? '').trim();
  if (!text) throw new FeedError('Enter the feed address');
  if (text.length > 500) throw new FeedError('The address is too long');
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new FeedError("That isn't a web address");
  }
  if (url.protocol !== 'https:') throw new FeedError('Feeds must use https://');
  if (url.username || url.password) throw new FeedError("Addresses with a user name or password aren't supported");
  if (url.port) throw new FeedError('Feeds must use the standard HTTPS port');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (isIP(host)) {
    if (isPrivateAddress(host)) throw new FeedError("Feeds can't be on this computer or a private network");
  } else if (!host.includes('.') || /(^|\.)(localhost|local|internal|intranet|lan|home|corp|localdomain|home\.arpa)$/.test(host)) {
    throw new FeedError("Feeds can't be on this computer or a private network");
  }
  url.hash = '';
  return url.href;
}

/** Returns a check for each address the app is about to fetch: its form, then every address its name resolves to. */
export function publicOnly(lookup = dnsLookup) {
  return async (href) => {
    const url = new URL(checkFeedUrl(href));
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (isIP(host)) return;
    let addresses;
    try {
      addresses = await lookup(host, { all: true, verbatim: true });
    } catch {
      throw new FeedError(`Could not find ${host}`);
    }
    if (!addresses.length || addresses.some((a) => isPrivateAddress(a.address))) throw privateHostError(host);
  };
}

const privateHostError = (host) => new FeedError(`${host} points to this computer or a private network, so it isn't fetched`);

/**
 * A look-up function for node:https that resolves a name, refuses it if any address is private, and hands only the
 * checked addresses to the connection. (A separate check followed by fetch() would let fetch resolve the name again.)
 */
export function vettedLookup(lookup = dnsLookup, isBlocked = isPrivateAddress) {
  return (hostname, options, callback) => {
    if (typeof options === 'function') [callback, options] = [options, {}];
    const host = String(hostname).replace(/^\[|\]$/g, '');
    Promise.resolve()
      .then(() => lookup(host, { all: true, verbatim: true }))
      .then((addresses) => {
        if (!addresses?.length || addresses.some((a) => isBlocked(a.address))) throw privateHostError(host);
        const wanted = options?.family ? addresses.filter((a) => a.family === options.family) : addresses;
        if (!wanted.length) throw new FeedError(`Could not find ${host}`);
        if (options?.all) callback(null, wanted.map(({ address, family }) => ({ address, family })));
        else callback(null, wanted[0].address, wanted[0].family);
      })
      .catch((e) => callback(e instanceof FeedError ? e : new FeedError(`Could not find ${host}`)));
  };
}

const DECODERS = { gzip: zlib.createGunzip, 'x-gzip': zlib.createGunzip, deflate: zlib.createInflate, br: zlib.createBrotliDecompress };
const NULL_BODY = new Set([204, 205, 304]);

/**
 * A fetch() for feeds people add, built on node:https so that every connection uses vettedLookup. It returns a
 * standard Response and never follows redirects itself (fetchFeed checks each one). The options are for the tests.
 */
export function pinnedFetch(lookup = dnsLookup, { request = https.request, isBlocked = isPrivateAddress } = {}) {
  const safeLookup = vettedLookup(lookup, isBlocked);
  return (url, { headers = {}, signal } = {}) => new Promise((resolve, reject) => {
    const req = request(url, { method: 'GET', headers: { ...headers, 'Accept-Encoding': 'gzip, deflate, br' }, lookup: safeLookup, signal, agent: false }, (res) => {
      const responseHeaders = new Headers();
      for (const [key, value] of Object.entries(res.headers)) {
        for (const v of [].concat(value ?? [])) {
          try { responseHeaders.append(key, v); } catch { /* a header fetch() would reject: leave it out */ }
        }
      }
      let body = res;
      const decoder = DECODERS[String(res.headers['content-encoding'] ?? '').trim().toLowerCase()];
      if (decoder) {
        body = res.pipe(decoder());
        res.on('error', (e) => body.destroy(e));
        responseHeaders.delete('content-encoding');
        responseHeaders.delete('content-length');   // the size limit then applies to the decompressed feed
      }
      signal?.addEventListener('abort', () => body.destroy(signal.reason), { once: true });
      const empty = NULL_BODY.has(res.statusCode) || (res.statusCode >= 300 && res.statusCode < 400);
      if (empty) res.resume();
      try {
        resolve(new Response(empty ? null : Readable.toWeb(body), { status: res.statusCode, statusText: res.statusMessage, headers: responseHeaders }));
      } catch {
        res.destroy();
        reject(new FeedError(`${new URL(url).host} sent an invalid response`));
      }
    });
    req.on('error', (e) => reject(signal?.aborted ? signal.reason : e));
    req.end();
  });
}

// ---------- Parsing ----------
// Plain string scanning with bounded patterns: no XML entities or DTDs are expanded, and odd input stays fast.

const openTag = (name) => new RegExp(`<${name}(?:\\s[^<>]{0,2000})?>`, 'g');

/** Each <name>…</name> element, in order, as its opening tag and its contents. */
function scan(xml, name, limit = Infinity) {
  const out = [];
  const open = openTag(name);
  const close = `</${name}>`;
  let m;
  while (out.length < limit && (m = open.exec(xml))) {
    if (m[0].endsWith('/>')) continue;
    const start = m.index + m[0].length;
    const end = xml.indexOf(close, start);
    if (end < 0) break;
    out.push({ tag: m[0], body: xml.slice(start, end) });
    open.lastIndex = end + close.length;
  }
  return out;
}

const elements = (xml, name, limit) => scan(xml, name, limit).map((e) => e.body);

const first = (xml, ...names) => {
  for (const name of names) {
    const [value] = elements(xml, name, 1);
    if (value != null && value.trim()) return value;
  }
  return '';
};
const attr = (tag, name) => new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i').exec(tag)?.slice(2).find((x) => x != null) ?? null;
const text = (raw) => stripTags(decode(decode(raw)));
const webLink = (value) => (/^https?:\/\/[^\s<>"]+$/i.test(value) ? value : null);

/** A link made absolute against a base (the feed's address, then any xml:base), or null if it isn't a web link. */
function absolute(value, base) {
  const v = String(value ?? '').trim();
  if (!v) return null;
  try {
    return webLink(new URL(v, base ?? undefined).href);
  } catch {
    return null;
  }
}

/** base with an element's xml:base applied, if it has one. */
function withBase(base, tag) {
  const declared = attr(tag, 'xml:base');
  if (declared == null) return base;
  try {
    return new URL(decode(declared).trim(), base ?? undefined).href;
  } catch {
    return base;
  }
}

function atomLink(entry) {
  const tags = entry.match(/<link\b[^<>]{0,2000}>/gi) ?? [];
  const pick = tags.find((t) => (attr(t, 'rel') ?? 'alternate') === 'alternate') ?? tags[0];
  return pick ? decode(attr(pick, 'href') ?? '') : '';
}

/**
 * Items of an RSS 2.0, RSS 1.0 (RDF) or Atom feed: the newest MAX_ITEMS, newest first. Returns { title, format, items }.
 * baseUrl (the address the feed was downloaded from) makes relative links absolute.
 */
export function parseFeed(xml, baseUrl = null) {
  const body = String(xml ?? '');
  const head = body.slice(0, 5000);
  const atom = /<feed[\s>]/i.test(head) && !/<rss[\s>]/i.test(head);
  if (!atom && !/<(rss|rdf:RDF)[\s>]/i.test(head)) throw new FeedError("That address doesn't return an RSS or Atom feed");
  const root = /<(feed|rss|rdf:RDF)\b[^<>]{0,2000}>/i.exec(head)?.[0] ?? '';
  const feedBase = withBase(baseUrl, root);

  // First every entry's link and date, cheaply: feeds list oldest first as often as newest first, and Microsoft's
  // repeats an advisory for each revision. Only the newest copy of each link, and the newest links, are kept.
  const byLink = new Map();
  scan(body, atom ? 'entry' : 'item').forEach(({ tag, body: entry }, index) => {
    const base = withBase(feedBase, tag);
    const link = (atom ? absolute(atomLink(entry), base) : absolute(decode(first(entry, 'link')), base))
      ?? absolute(decode(first(entry, 'guid')), base);
    if (!link) return;
    const published = isoDate(decode(first(entry, ...(atom ? ['published', 'updated'] : ['pubDate', 'dc:date'])).trim()));
    const prev = byLink.get(link);
    if (!prev || (published && (!prev.published || published > prev.published))) byLink.set(link, { link, published, entry, index });
  });
  // Dated entries newest first, then undated ones in the feed's own order.
  const chosen = [...byLink.values()].sort((a, b) => {
    if (a.published && b.published && a.published !== b.published) return a.published < b.published ? 1 : -1;
    if (Boolean(a.published) !== Boolean(b.published)) return a.published ? -1 : 1;
    return a.index - b.index;
  }).slice(0, MAX_ITEMS);

  const items = chosen.map(({ link, published, entry }) => {
    const title = clip(text(first(entry, 'title')), 300);
    const description = text(first(entry, ...(atom ? ['summary', 'content'] : ['description', 'content:encoded'])));
    return {
      link,
      title: title || link,
      published,
      summary: clip(description, 600),
      cves: unique([...`${title} ${description.slice(0, 50_000)}`.matchAll(CVE_RE)].map((x) => x[0])).slice(0, 200),
    };
  });
  const channel = atom ? body.split(/<entry[\s>]/i)[0] : body.split(/<item[\s>]/i)[0];
  return { title: clip(text(first(channel, 'title')), 80), format: atom ? 'Atom' : 'RSS', items };
}

// ---------- Fetching ----------

/**
 * Downloads and parses one feed. ctx.feedFetch is pinnedFetch in the app; the tests leave it out and pass a mock
 * ctx.fetch, with ctx.lookup in place of DNS.
 */
export async function fetchCustomFeed(ctx, url) {
  const { body, url: finalUrl } = await fetchFeed({ ...ctx, fetch: ctx.feedFetch ?? ctx.fetch }, url,
    { as: 'text', maxBytes: MAX_BYTES, timeoutMs: TIMEOUT_MS, checkUrl: publicOnly(ctx.lookup) });
  return parseFeed(body, finalUrl);
}
