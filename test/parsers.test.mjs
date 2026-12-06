import assert from 'node:assert/strict';
import { test } from 'node:test';
import { derive, priorityOf } from '../lib/derive.mjs';
import { loadConfig } from '../lib/config.mjs';
import { redact } from '../lib/openai.mjs';
import { normalizeSeverity, severityFromScore } from '../lib/severity.mjs';
import { parseCisaRss } from '../lib/sources/cisa-alerts.mjs';
import { normalizeGithub } from '../lib/sources/github.mjs';
import { isoDate } from '../lib/sources/http.mjs';
import { normalizeNvd } from '../lib/sources/nvd.mjs';
import { normalizeRedhat } from '../lib/sources/redhat.mjs';

test('severity names and CVSS bands', () => {
  assert.equal(normalizeSeverity('Important'), 'high');
  assert.equal(normalizeSeverity('moderate'), 'medium');
  assert.equal(normalizeSeverity('none'), null);
  assert.deepEqual([9, 8.9, 7, 6.9, 4, 3.9, 0].map(severityFromScore), ['critical', 'high', 'high', 'medium', 'medium', 'low', null]);
});

test('NVD dates without a zone are UTC', () => {
  assert.equal(isoDate('2026-11-28T01:16:40.240'), '2026-11-28T01:16:40.240Z');
  assert.equal(isoDate('Fri, 04 Dec 26 12:00:00 +0000'), '2026-12-04T12:00:00.000Z');
  assert.equal(isoDate('nonsense'), null);
});

test('NVD records: scores, affected products in both formats, safe references', () => {
  const n = normalizeNvd({
    id: 'CVE-2026-1', vulnStatus: 'Analyzed', published: '2026-12-01T00:00:00.000',
    descriptions: [{ lang: 'es', value: 'hola' }, { lang: 'en', value: 'Overflow in thing.' }],
    metrics: {
      cvssMetricV40: [{ type: 'Secondary', cvssData: { version: '4.0', baseScore: 9.3, baseSeverity: 'CRITICAL' } }],
      cvssMetricV31: [{ type: 'Primary', cvssData: { version: '3.1', baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N' } }],
    },
    affected: [{ affectedData: [{ vendor: 'HCL', product: 'BigFix', versions: [{ version: '<=3.7', status: 'affected' }, { version: '4.0', status: 'unaffected' }] }] }],
    configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', versionEndExcluding: '2.4.60' }, { vulnerable: false, criteria: 'cpe:2.3:o:linux:kernel:-' }] }] }],
    weaknesses: [{ description: [{ value: 'CWE-787' }, { value: 'NVD-CWE-Other' }] }],
    references: [{ url: 'https://ok.example' }, { url: 'javascript:alert(1)' }],
  });
  assert.equal(n.description, 'Overflow in thing.');
  assert.deepEqual(n.cvss, { version: '3.1', score: 7.5, severity: 'high', vector: 'CVSS:3.1/AV:N' }, 'primary score preferred');
  assert.equal(n.maxSeverity, 'critical', 'but the highest severity is kept for filtering');
  assert.deepEqual(n.affected, [
    { vendor: 'HCL', product: 'BigFix', versions: '<=3.7' },
    { vendor: 'apache', product: 'http server', versions: 'before 2.4.60' },
  ]);
  assert.deepEqual(n.cwes, ['CWE-787']);
  assert.deepEqual(n.references, ['https://ok.example']);
  assert.equal(n.published, '2026-12-01T00:00:00.000Z');
});

test('GitHub advisories: CVSS v4 preferred, packages kept', () => {
  const g = normalizeGithub({
    ghsa_id: 'GHSA-9239-v992-p74f', cve_id: 'CVE-2026-140229', summary: 'node-tar: DoS', severity: 'moderate',
    cvss_severities: { cvss_v3: { score: 0 }, cvss_v4: { score: 7.1, vector_string: 'CVSS:4.0/AV:N' } }, epss: { percentage: 0.008, percentile: 0.57 },
    vulnerabilities: [{ package: { ecosystem: 'npm', name: 'tar' }, vulnerable_version_range: '< 8.0.0', first_patched_version: '8.0.0' }],
    html_url: 'javascript:bad',
  });
  assert.equal(g.severity, 'medium');
  assert.deepEqual(g.cvss, { version: '4.0', score: 7.1, vector: 'CVSS:4.0/AV:N' });
  assert.deepEqual(g.packages, [{ ecosystem: 'npm', name: 'tar', vulnerable: '< 8.0.0', patched: '8.0.0' }]);
  assert.equal(g.url, 'https://github.com/advisories/GHSA-9239-v992-p74f', 'unsafe link replaced');
});

test('Red Hat records: package names and advisory IDs', () => {
  const r = normalizeRedhat({ CVE: 'CVE-2026-9', severity: 'important', cvss3_score: '7.8', affected_packages: ['kernel-0:5.14.0-427.el9', 'kernel-0:5.14.0-500.el9'], advisories: ['RHSA-2026:1', '<script>'] });
  assert.equal(r.severity, 'high');
  assert.deepEqual(r.packages, ['kernel']);
  assert.deepEqual(r.advisories, ['RHSA-2026:1']);
  assert.equal(r.cvss.score, 7.8);
});

test('CISA RSS: entities decoded, CVEs extracted once, non-CISA links ignored', () => {
  const items = parseCisaRss(`<rss><channel>
    <item><title>Two &amp; more</title><link>https://www.cisa.gov/news-events/ics-advisories/icsa-1</link>
      <description>&lt;p&gt;CVE-2026-1 and CVE-2026-12345 and CVE-2026-1&lt;/p&gt;</description><pubDate>Fri, 04 Dec 26 12:00:00 +0000</pubDate></item>
    <item><title>Bad</title><link>http://evil.example/</link><description></description></item>
  </channel></rss>`);
  assert.equal(items.length, 1);
  assert.equal(items[0].title, 'Two & more');
  assert.equal(items[0].kind, 'ICS advisory');
  assert.deepEqual(items[0].cves, ['CVE-2026-12345'], 'CVE-2026-1 is too short to be a CVE ID');
  assert.equal(items[0].published, '2026-12-04T12:00:00.000Z');
});

test('priority: known exploitation outranks a perfect CVSS score', () => {
  const exploited = priorityOf({ kev: true, cvss: 6.5, epssPercentile: 0.5 });
  const scary = priorityOf({ kev: false, cvss: 10, epssPercentile: 0.99 });
  assert.ok(exploited.priority > scary.priority, `${exploited.priority} > ${scary.priority}`);
  assert.equal(priorityOf({ kev: true, ransomware: true, cvss: 10, epssPercentile: 1 }).priority, 100);
  assert.deepEqual(priorityOf({ severity: 'critical' }), { priority: 18, reasons: [] });
});

test('derive: merges sources and picks the most useful fields', () => {
  const d = derive('CVE-2026-2002', {
    nvd: { cve: 'CVE-2026-2002', description: 'From NVD.', cvss: { score: 7.5, vector: 'v' }, maxSeverity: 'high', published: '2026-12-02T00:00:00.000Z', affected: [] },
    redhat: { cve: 'CVE-2026-2002', severity: 'critical', title: 'pkg: thing', published: '2026-11-30T00:00:00.000Z', packages: ['pkg'] },
  });
  assert.equal(d.severity, 'critical', 'highest severity from any source');
  assert.equal(d.published, '2026-11-30T00:00:00.000Z', 'earliest publication');
  assert.equal(d.description, 'From NVD.');
  assert.equal(d.title, 'pkg: thing');
  assert.deepEqual([d.vendor, d.product], ['Red Hat', 'pkg']);
  assert.deepEqual(d.sourceList, ['nvd', 'redhat']);
});

test('config: defaults, limits and placeholders', () => {
  const c = loadConfig({ OPENAI_API_KEY: 'sk-...', GITHUB_TOKEN: 'your-token', LOOKBACK_DAYS: '999', MIN_SEVERITY: 'bogus' });
  assert.equal(c.openai.apiKey, '');
  assert.equal(c.githubToken, '');
  assert.equal(c.openai.model, 'gpt-6.2-sol');
  assert.equal(c.lookbackDays, 120);
  assert.equal(c.minSeverity, 'high');
  assert.equal(c.nvdDelayMs, 6500, 'stays under the public NVD rate limit');
  assert.equal(loadConfig({ NVD_API_KEY: 'abc' }).nvdDelayMs, 700);
});

test('secrets are redacted from messages', () => {
  assert.equal(redact('key sk-proj-AbC123 and ghp_abcdef123 and github_pat_11AA_bb'), 'key sk-… and ghp_… and github_pat_…');
});
