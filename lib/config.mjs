// Reads settings from the environment (.env is loaded by `npm start`).
import { resolve } from 'node:path';

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];

const int = (value, fallback, min, max) => {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
};
const secret = (value) => {
  const v = (value ?? '').trim();
  // Placeholder values count as "not set".
  return /^(|sk-\.\.\.|your[-_ ]?(key|token).*|changeme)$/i.test(v) ? '' : v;
};
// How often an open dashboard refreshes the feeds: 0 (off) or 5 to 1440 minutes.
export const PAGE_REFRESH_LIMITS = { min: 5, max: 1440 };
const pageMinutes = (value) => {
  const n = int(value, 20, 0, PAGE_REFRESH_LIMITS.max);
  return n > 0 && n < PAGE_REFRESH_LIMITS.min ? PAGE_REFRESH_LIMITS.min : n;
};
const url = (value, fallback) => (value || fallback).trim().replace(/\/+$/, '');

export function loadConfig(env = process.env) {
  const minSeverity = (env.MIN_SEVERITY ?? '').trim().toLowerCase();
  return {
    port: int(env.PORT, 5200, 1, 65535),
    dataDir: resolve(env.DATA_DIR || './data'),
    openai: {
      apiKey: secret(env.OPENAI_API_KEY),
      baseUrl: url(env.OPENAI_BASE_URL, 'https://api.openai.com/v1'),
      model: (env.OPENAI_MODEL || 'gpt-6.2-sol').trim(),
    },
    nvdApiKey: secret(env.NVD_API_KEY),
    githubToken: secret(env.GITHUB_TOKEN),
    lookbackDays: int(env.LOOKBACK_DAYS, 14, 1, 120),
    minSeverity: SEVERITIES.includes(minSeverity) ? minSeverity : 'high',
    refreshHours: int(env.REFRESH_HOURS, 6, 0, 168),
    // While the dashboard is open in a browser, it refreshes the feeds this often (0 turns it off, minimum 5).
    pageRefreshMinutes: pageMinutes(env.PAGE_REFRESH_MINUTES),
    autoAnalyze: (env.AUTO_ANALYZE ?? 'kev').trim().toLowerCase() === 'off' ? 'off' : 'kev',
    // Feed locations. Only changed by the tests, which point them at a local mock.
    feeds: {
      kev: env.KEV_URL || 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      cisaAlerts: env.CISA_ALERTS_URL || 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
      nvd: url(env.NVD_URL, 'https://services.nvd.nist.gov/rest/json/cves/2.0'),
      github: url(env.GITHUB_API_URL, 'https://api.github.com'),
      redhat: url(env.REDHAT_URL, 'https://access.redhat.com/hydra/rest/securitydata'),
      epss: url(env.EPSS_URL, 'https://api.first.org/data/v1/epss'),
    },
    // Pause between NVD requests: its public limit is 5 requests per 30 seconds, or 50 with a key.
    nvdDelayMs: env.NVD_DELAY_MS !== undefined ? int(env.NVD_DELAY_MS, 0, 0, 60_000) : (secret(env.NVD_API_KEY) ? 700 : 6500),
  };
}
