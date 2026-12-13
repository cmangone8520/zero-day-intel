// Zero-Day Intel front end. All feed text is untrusted, so it is only ever inserted as text, never as HTML.

import { autoRefreshDue, minutesUntilAutoRefresh } from './auto-refresh.js';

const $ = (sel) => document.querySelector(sel);
const PAGE = 50;
const SOURCE_LABEL = { kev: 'CISA KEV', nvd: 'NVD', github: 'GitHub', redhat: 'Red Hat' };
const SOURCE_INFO = {
  kev: 'CISA Known Exploited Vulnerabilities: confirmed attacks in the wild',
  cisa: 'CISA alerts, ICS advisories and joint cybersecurity advisories',
  nvd: 'NIST National Vulnerability Database: every published CVE with CVSS scores',
  github: 'GitHub Advisory Database: reviewed advisories for open-source packages',
  redhat: 'Red Hat security data: CVEs in Red Hat products and Linux packages',
  epss: 'FIRST EPSS: probability each CVE is exploited in the next 30 days',
};
const URGENCY = { immediate: 'Act now', this_week: 'This week', this_month: 'This month', monitor: 'Monitor' };
const STATUS_TEXT = {
  actively_exploited: 'Actively exploited',
  exploitation_likely: 'Exploitation likely',
  exploitation_possible: 'Exploitation possible',
  unlikely: 'Exploitation unlikely',
};

const state = { status: null, offset: 0, items: [], total: 0, briefingId: null, openId: null, wasBusy: false, lastAssessDone: 0, autoTriggeredAt: null };

// ---------- Helpers ----------

/** Builds an element. Children are nodes or text (always inserted as text). */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const safeUrl = (u) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);
const link = (url, text) => (safeUrl(url) ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text ?? url) : text ?? '');
const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—');
const fmtDay = (day) => (day ? fmtDate(`${day}T12:00:00Z`) : '—');
const fmtPct = (p) => (p == null ? '—' : p >= 0.1 ? `${Math.round(p * 100)}%` : `${(p * 100).toFixed(1)}%`);
function ago(iso) {
  if (!iso) return 'never';
  const mins = Math.floor((Date.now() - Date.parse(iso)) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.round(hours / 24)} days ago`;
}
const sevBadge = (s) => h('span', { class: `badge sev-${s ?? 'none'}` }, s ? s[0].toUpperCase() + s.slice(1) : 'Unscored');
const priorityClass = (p) => (p >= 70 ? 'p-top' : p >= 45 ? 'p-high' : p >= 30 ? 'p-mid' : 'p-low');

let toastTimer;
function toast(message, error = false) {
  const t = $('#toast');
  t.textContent = message;
  t.className = error ? 'toast error' : 'toast';
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, error ? 7000 : 3500);
}

async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

// ---------- Navigation ----------

function show(view) {
  for (const tab of document.querySelectorAll('.tab')) {
    if (tab.dataset.view === view) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  for (const section of document.querySelectorAll('.view')) section.hidden = section.id !== `view-${view}`;
  if (view === 'briefings') loadBriefings();
  if (view === 'sources') { renderSources(); loadAlerts(); loadFeeds(); }
}

// ---------- Status, refresh and polling ----------

async function loadStatus() {
  const status = await api('/api/status');
  state.status = status;
  const r = status.refresh;
  const a = status.assessing;
  const btn = $('#refresh-btn');
  btn.disabled = r.running;
  btn.textContent = r.running ? 'Refreshing…' : 'Refresh feeds';
  let text = r.running ? (r.step ?? 'Refreshing') : `Updated ${ago(r.last)}`;
  const next = minutesUntilAutoRefresh({ minutes: status.settings.pageRefreshMinutes, running: r.running, last: r.last }, Date.now());
  if (next != null) text += next < 1 ? ' · refreshing shortly' : ` · next in ${next} min`;
  if (a.running) text += ` · AI assessing ${a.done} of ${a.total}`;
  $('#refresh-text').textContent = text;

  const banner = $('#banner');
  banner.replaceChildren();
  if (!status.ai.configured) {
    banner.append('AI assessments and briefings are off: add your OpenAI key as ', h('code', {}, 'OPENAI_API_KEY'),
      ' in the ', h('code', {}, '.env'), ' file and restart the app. Feeds, ranking and filters work without it.');
  } else if (!r.last && !r.running) {
    banner.append('No data yet. Click ', h('strong', {}, 'Refresh feeds'), ' to collect the latest advisories.');
  }
  banner.hidden = !banner.childNodes.length;
  $('#assess-top').disabled = !status.ai.configured || a.running;
  $('#b-generate').disabled = !status.ai.configured;
  if (!$('#view-sources').hidden) renderPageRefresh(status.settings);  // picks up a change made in another tab

  // When background work finishes or makes progress, refresh what's on screen.
  const busy = r.running || a.running;
  if ((state.wasBusy && !busy) || (a.running && a.done !== state.lastAssessDone)) {
    loadThreats({ keepPage: true });
    if (!$('#view-sources').hidden) { renderSources(); loadAlerts(); loadFeeds(); }
    if (state.openId && $('#detail').open) openDetail(state.openId, { quiet: true });
  }
  state.lastAssessDone = a.done;
  state.wasBusy = busy;
  return busy;
}

async function poll() {
  let busy = false;
  try {
    busy = await loadStatus();
    if (!busy && await autoRefresh()) busy = true;
  } catch {
    $('#refresh-text').textContent = 'Can’t reach the app server';
  }
  setTimeout(poll, busy ? 2500 : 30000);
}

/** Refreshes the feeds when the last refresh is older than PAGE_REFRESH_MINUTES. Returns true if one started. */
async function autoRefresh() {
  const r = state.status.refresh;
  const minutes = state.status.settings.pageRefreshMinutes;
  if (!autoRefreshDue({ minutes, running: r.running, last: r.last, triggeredAt: state.autoTriggeredAt }, Date.now())) return false;
  state.autoTriggeredAt = Date.now();
  try {
    await api('/api/refresh', { method: 'POST' });
  } catch {
    return false;
  }
  state.wasBusy = true;
  await loadStatus();
  return true;
}

$('#refresh-btn').addEventListener('click', async () => {
  try {
    await api('/api/refresh', { method: 'POST' });
    toast('Refreshing feeds. New items will appear as they arrive.');
    state.wasBusy = true;
    await loadStatus();
    setTimeout(poll, 2500);
  } catch (e) {
    toast(e.message, true);
  }
});

// ---------- Threats ----------

function filters() {
  const p = new URLSearchParams({ days: $('#f-days').value, sort: $('#f-sort').value });
  if ($('#f-q').value.trim()) p.set('q', $('#f-q').value.trim());
  if ($('#f-severity').value) p.set('severity', $('#f-severity').value);
  if ($('#f-source').value) p.set('source', $('#f-source').value);
  if ($('#f-exploited').checked) p.set('exploited', '1');
  return p;
}

async function loadStats() {
  const p = new URLSearchParams({ days: $('#f-days').value, severity: $('#f-severity').value || 'low' });
  const s = await api(`/api/stats?${p}`);
  const tile = (value, label, cls = '') => h('div', { class: `stat ${cls}` }, h('div', { class: 'value' }, String(value ?? 0)), h('div', { class: 'label' }, label));
  $('#stats').replaceChildren(
    tile(s.newlyExploited, 'Newly confirmed exploited (CISA)', s.newlyExploited ? 'alert' : ''),
    tile(s.ransomware, 'Linked to ransomware', s.ransomware ? 'alert' : ''),
    tile(s.critical, 'Rated critical'),
    tile(`${s.assessed ?? 0} / ${s.total ?? 0}`, 'Assessed by AI / total'),
  );
}

function signalBadges(v) {
  const signals = [];
  if (v.kev) signals.push(h('span', { class: 'badge b-exploited', title: v.kevAdded ? `Added to CISA KEV ${fmtDay(v.kevAdded)}` : '' }, 'Exploited'));
  if (v.ransomware) signals.push(h('span', { class: 'badge b-ransom' }, 'Ransomware'));
  if (v.assessed) signals.push(h('span', { class: 'badge b-ai', title: 'AI exploitability rating' }, `AI: ${v.exploitability ?? 'assessed'}`));
  return signals;
}

function row(v) {
  const signals = signalBadges(v);
  const where = [v.vendor, v.product].filter(Boolean).join(' · ');
  const open = () => openDetail(v.id);
  return h('tr', { onclick: (e) => { if (!e.target.closest('a,button')) open(); } },
    h('td', { class: 'num' }, h('span', { class: `priority ${priorityClass(v.priority)}`, title: v.reasons.join('\n') || 'Based on severity' }, String(Math.round(v.priority)))),
    h('td', {},
      h('button', { type: 'button', class: 'title-btn', onclick: open }, v.title),
      h('div', { class: 'sub' }, h('span', { class: 'id' }, v.id), where ? ` · ${where}` : '', ' · ', v.sources.map((s) => SOURCE_LABEL[s]).join(', ')),
      // Narrow screens hide the severity and signal columns and show them here instead.
      h('div', { class: 'm-badges' }, sevBadge(v.severity), signalBadges(v))),
    h('td', {}, sevBadge(v.severity), v.cvss ? h('div', { class: 'sub' }, `CVSS ${v.cvss}`) : ''),
    h('td', { class: 'num', title: v.epss != null ? `${(v.epss * 100).toFixed(2)}% chance of exploitation in 30 days` : 'No EPSS score yet' }, fmtPct(v.epss)),
    h('td', {}, signals),
    h('td', { class: 'date' }, fmtDate(v.published)),
  );
}

async function loadThreats({ append = false, keepPage = false } = {}) {
  const p = filters();
  const limit = keepPage ? Math.max(PAGE, state.items.length) : PAGE;
  p.set('limit', String(Math.min(200, limit)));
  p.set('offset', append ? String(state.items.length) : '0');
  try {
    const [list] = await Promise.all([api(`/api/vulns?${p}`), append ? null : loadStats()]);
    state.items = append ? [...state.items, ...list.items] : list.items;
    state.total = list.total;
    const rows = $('#vuln-rows');
    if (!state.items.length) {
      const msg = state.status?.refresh?.last ? 'Nothing matches these filters. Try a longer period or a lower severity.' : 'No data yet. Click “Refresh feeds” to collect advisories.';
      rows.replaceChildren(h('tr', {}, h('td', { colspan: '6', class: 'empty' }, msg)));
    } else if (append) {
      rows.append(...list.items.map(row));
    } else {
      rows.replaceChildren(...state.items.map(row));
    }
    $('#list-summary').textContent = state.total ? `Showing ${state.items.length} of ${state.total.toLocaleString()}` : '';
    $('#more').hidden = state.items.length >= state.total;
  } catch (e) {
    toast(e.message, true);
  }
}

let searchTimer;
$('#f-q').addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadThreats(), 300);
});
$('#filters').addEventListener('submit', (e) => { e.preventDefault(); loadThreats(); });
for (const id of ['#f-days', '#f-severity', '#f-source', '#f-sort', '#f-exploited']) $(id).addEventListener('change', () => loadThreats());
$('#more').addEventListener('click', () => loadThreats({ append: true }));

$('#assess-top').addEventListener('click', async () => {
  try {
    const r = await api('/api/assess-top', { method: 'POST', body: { count: 10, days: Number($('#f-days').value) } });
    toast(r.queued ? `Assessing ${r.queued} items with AI. Results appear as each one finishes.` : 'Everything in this period is already assessed.');
    state.wasBusy = true;
    await loadStatus();
    setTimeout(poll, 2500);
  } catch (e) {
    toast(e.message, true);
  }
});

// ---------- Detail ----------

function fact(label, value) {
  return h('div', { class: 'fact' }, h('dt', {}, label), h('dd', {}, value ?? '—'));
}

function assessmentBox(v) {
  const box = h('section', { class: 'box ai' });
  const configured = state.status?.ai?.configured;
  const btn = h('button', {
    type: 'button',
    class: v.analysis ? 'btn secondary' : 'btn',
    disabled: !configured,
    title: configured ? '' : 'Add OPENAI_API_KEY to .env to enable',
    onclick: async () => {
      btn.disabled = true;
      btn.textContent = 'Assessing…';
      try {
        render(await api(`/api/vulns/${encodeURIComponent(v.id)}/assess`, { method: 'POST' }));
        loadThreats({ keepPage: true });
      } catch (e) {
        toast(e.message, true);
        btn.disabled = false;
        btn.textContent = 'Try again';
      }
    },
  }, v.analysis ? 'Re-assess' : 'Assess with AI');
  box.append(h('div', { class: 'ai-head' }, h('h3', {}, 'AI exploitability assessment'), btn));
  const a = v.analysis;
  if (!a) {
    box.append(h('p', { class: 'muted small' }, 'Rates how exploitable this is, identifies the affected technologies and explains the business impact. Takes a few seconds.'));
    return box;
  }
  if (v.analysisStale) box.append(h('p', { class: 'stale' }, 'The advisory data changed after this assessment. Re-assess for an up-to-date view.'));
  box.append(
    h('dl', { class: 'ai-grid' },
      h('dt', {}, 'Exploitability'), h('dd', {}, sevBadge(a.exploitability), ` ${STATUS_TEXT[a.exploitation_status] ?? ''} · ${a.confidence} confidence`),
      h('dt', {}, 'Why'), h('dd', {}, a.rationale),
      h('dt', {}, 'Attack'), h('dd', {}, a.attack_vector),
      h('dt', {}, 'Attacker needs'), h('dd', {}, a.prerequisites),
      h('dt', {}, 'Business impact'), h('dd', {}, a.business_impact)),
    h('h3', {}, 'Recommended actions'),
    h('ol', {}, a.recommended_actions.map((x) => h('li', {}, x))),
  );
  if (a.affected_technologies?.length) {
    box.append(h('h3', {}, 'Affected technologies'), h('div', { class: 'mini-table' }, h('table', { class: 'affected' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Vendor'), h('th', {}, 'Product'), h('th', {}, 'Versions'), h('th', {}, 'Type'))),
      h('tbody', {}, a.affected_technologies.map((t) => h('tr', {},
        h('td', {}, t.vendor), h('td', {}, t.product), h('td', {}, t.versions || '—'), h('td', {}, t.category.replaceAll('_', ' '))))))));
  }
  box.append(h('p', { class: 'muted small' }, `${v.analysisModel ?? 'AI'} · ${fmtDate(v.analyzedAt)}. AI can be wrong: check the source advisories before acting.`));
  return box;
}

function render(v) {
  state.openId = v.id;
  $('#d-id').textContent = v.id + (v.cve && v.cve !== v.id ? ` · ${v.cve}` : '');
  $('#d-title').textContent = v.title;
  const s = v.sourceData ?? {};
  const body = $('#d-body');
  const badges = h('p', {}, sevBadge(v.severity), v.kev ? h('span', { class: 'badge b-exploited' }, 'Exploited in the wild') : '',
    v.ransomware ? h('span', { class: 'badge b-ransom' }, 'Used in ransomware') : '',
    v.sources.map((x) => h('span', { class: 'badge b-source' }, SOURCE_LABEL[x])));
  const parts = [
    badges,
    h('div', {}, h('strong', {}, `Priority ${Math.round(v.priority)} / 100`),
      v.reasons.length ? h('ul', { class: 'reasons' }, v.reasons.map((r) => h('li', {}, r))) : h('span', { class: 'muted' }, ' · based on severity')),
    h('dl', { class: 'facts' },
      fact('CVSS', v.cvss ? `${v.cvss}` : null),
      fact('EPSS (30-day)', v.epss != null ? `${(v.epss * 100).toFixed(2)}%` : null),
      fact('EPSS percentile', v.epssPercentile != null ? `${Math.round(v.epssPercentile * 100)}th` : null),
      fact('Published', fmtDate(v.published)),
      fact('Vendor', v.vendor),
      fact('Product', v.product)),
  ];
  if (s.kev) {
    parts.push(h('section', { class: 'box kev' },
      h('h3', {}, 'CISA: known exploited vulnerability'),
      h('p', {}, `Added ${fmtDay(s.kev.dateAdded)}. US federal agencies must fix it by ${fmtDay(s.kev.dueDate)}.`),
      h('p', {}, h('span', { class: 'label' }, 'Required action: '), s.kev.requiredAction),
      s.kev.ransomware ? h('p', {}, h('strong', {}, 'Known to be used in ransomware campaigns.')) : ''));
  }
  parts.push(assessmentBox(v));
  parts.push(h('h3', {}, 'Description'), h('p', { class: 'desc' }, v.description || '—'));
  if (v.cvssVector) parts.push(h('p', { class: 'muted small' }, `Vector: ${v.cvssVector}`));

  const affected = [];
  for (const a of s.nvd?.affected ?? []) affected.push([a.vendor, a.product, a.versions || '—', '—']);
  for (const p of s.github?.packages ?? []) affected.push([p.ecosystem, p.name, p.vulnerable || '—', p.patched || 'No fix yet']);
  if (affected.length) {
    parts.push(h('h3', {}, 'Affected products (from the advisories)'), h('div', { class: 'mini-table' }, h('table', { class: 'affected' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Vendor / ecosystem'), h('th', {}, 'Product / package'), h('th', {}, 'Affected'), h('th', {}, 'Fixed in'))),
      h('tbody', {}, affected.slice(0, 25).map((r) => h('tr', {}, r.map((c) => h('td', {}, c))))))));
  }
  if (s.redhat) {
    parts.push(h('h3', {}, 'Red Hat'), h('p', {}, `Red Hat rates this ${s.redhat.severity ?? 'unrated'}.`,
      s.redhat.packages.length ? ` Packages: ${s.redhat.packages.join(', ')}.` : '',
      s.redhat.advisories.length ? ` Fixes: ${s.redhat.advisories.join(', ')}.` : ''));
  }
  if (v.alerts?.length) {
    parts.push(h('h3', {}, 'CISA advisories mentioning it'), h('ul', { class: 'refs' }, v.alerts.map((a) => h('li', {}, link(a.link, a.title), ` · ${fmtDate(a.published)}`))));
  }
  if (v.feedItems?.length) {
    parts.push(h('h3', {}, 'From your feeds'), h('ul', { class: 'refs' }, v.feedItems.map((a) => h('li', {}, link(a.link, a.title), ` · ${a.feed} · ${fmtDate(a.published)}`))));
  }
  const sourceLinks = [
    s.kev && [s.kev.url, 'CISA KEV catalog'], s.nvd && [s.nvd.url, 'NVD'], s.github && [s.github.url, 'GitHub advisory'], s.redhat && [s.redhat.url, 'Red Hat CVE page'],
  ].filter(Boolean);
  parts.push(h('h3', {}, 'Sources'), h('ul', { class: 'refs' }, sourceLinks.map(([u, t]) => h('li', {}, link(u, t)))));
  const refs = [...new Set([...(s.kev?.links ?? []), ...(s.nvd?.references ?? []), ...(s.github?.references ?? [])])].filter(safeUrl).slice(0, 20);
  if (refs.length) parts.push(h('h3', {}, 'References'), h('ul', { class: 'refs' }, refs.map((u) => h('li', {}, link(u)))));
  body.replaceChildren(...parts);
}

async function openDetail(id, { quiet = false } = {}) {
  try {
    const v = await api(`/api/vulns/${encodeURIComponent(id)}`);
    render(v);
    const dialog = $('#detail');
    if (!dialog.open) {
      dialog.showModal();
      $('#d-body').scrollTop = 0;
    }
  } catch (e) {
    if (!quiet) toast(e.message, true);
  }
}
$('#d-close').addEventListener('click', () => $('#detail').close());
$('#detail').addEventListener('click', (e) => { if (e.target === e.currentTarget) e.currentTarget.close(); });
$('#detail').addEventListener('close', () => { state.openId = null; });

// ---------- Briefings ----------

async function loadBriefings() {
  try {
    const { briefings } = await api('/api/briefings');
    const list = $('#briefing-list');
    if (!briefings.length) {
      list.replaceChildren(h('li', { class: 'muted small' }, 'None yet.'));
      return;
    }
    list.replaceChildren(...briefings.map((b) => h('li', {}, h('button', {
      type: 'button',
      'data-id': b.id,
      'aria-current': b.id === state.briefingId ? 'true' : null,
      onclick: () => openBriefing(b.id),
    }, h('div', { class: 'b-head' }, b.headline || 'Briefing'), h('div', { class: 'b-meta' }, `${fmtDate(b.created)} · last ${b.days} days${b.riskLevel ? ` · ${b.riskLevel} risk` : ''}`)))));
    if (!state.briefingId) openBriefing(briefings[0].id);
  } catch (e) {
    toast(e.message, true);
  }
}

function briefingText(b) {
  const c = b.content;
  const lines = [
    `THREAT BRIEFING · ${fmtDate(b.created)} · last ${b.days} days`, '', c.headline, '',
    `Overall risk: ${c.risk_level.toUpperCase()}. ${c.risk_rationale}`, '', c.summary, '', 'KEY THREATS',
  ];
  c.key_threats.forEach((t, i) => {
    lines.push('', `${i + 1}. ${t.title} [${URGENCY[t.urgency]}]`, `   What happened: ${t.what_happened}`, `   Why it matters: ${t.why_it_matters}`, `   Action: ${t.recommended_action}`);
    if (t.ids.length) lines.push(`   References: ${t.ids.join(', ')}`);
  });
  lines.push('', 'TRENDS', ...c.trends.map((t) => `- ${t}`), '', 'RECOMMENDED ACTIONS', ...c.recommended_actions.map((t, i) => `${i + 1}. ${t}`),
    '', 'QUESTIONS FOR THE SECURITY TEAM', ...c.questions_for_security_team.map((t) => `- ${t}`),
    '', `Sources: CISA, NVD, GitHub and Red Hat advisories; FIRST EPSS. Summarized by AI (${b.model}).`);
  return lines.join('\n');
}

function renderBriefing(b) {
  state.briefingId = b.id;
  const c = b.content;
  const el = $('#briefing');
  const actions = h('div', { class: 'b-actions' },
    h('button', {
      type: 'button',
      class: 'btn secondary',
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(briefingText(b));
          toast('Copied. Paste it into an email or document.');
        } catch {
          toast('Couldn’t copy. Select the text and copy it instead.', true);
        }
      },
    }, 'Copy as text'),
    h('button', { type: 'button', class: 'btn secondary', onclick: () => window.print() }, 'Print / PDF'),
    h('button', {
      type: 'button',
      class: 'btn danger',
      onclick: async () => {
        if (!confirm('Delete this briefing?')) return;
        try {
          await api(`/api/briefings/${b.id}`, { method: 'DELETE' });
          state.briefingId = null;
          el.replaceChildren(h('p', { class: 'muted' }, 'Briefing deleted.'));
          loadBriefings();
        } catch (e) {
          toast(e.message, true);
        }
      },
    }, 'Delete'));
  el.replaceChildren(
    actions,
    h('p', { class: 'kicker' }, `Threat briefing · ${fmtDate(b.created)} · last ${b.days} days`),
    h('h1', {}, c.headline),
    h('div', { class: `risk risk-${c.risk_level}` }, h('strong', {}, `${c.risk_level} risk`), h('span', {}, c.risk_rationale)),
    h('p', {}, c.summary),
    h('h2', {}, 'Key threats'),
    ...c.key_threats.map((t) => h('div', { class: `threat u-${t.urgency}` },
      h('h4', {}, t.title, ' ', h('span', { class: `badge ${t.urgency === 'immediate' ? 'b-exploited' : 'b-source'}` }, URGENCY[t.urgency])),
      h('p', {}, h('span', { class: 'label' }, 'What happened: '), t.what_happened),
      h('p', {}, h('span', { class: 'label' }, 'Why it matters: '), t.why_it_matters),
      h('p', {}, h('span', { class: 'label' }, 'Action: '), t.recommended_action),
      t.ids.length ? h('p', { class: 'ids' }, t.ids.map((id) => h('button', { type: 'button', onclick: () => openDetail(id) }, id))) : '')),
    h('h2', {}, 'Trends'), h('ul', {}, c.trends.map((t) => h('li', {}, t))),
    h('h2', {}, 'Recommended actions'), h('ol', {}, c.recommended_actions.map((t) => h('li', {}, t))),
    h('h2', {}, 'Questions to ask the security team'), h('ul', {}, c.questions_for_security_team.map((t) => h('li', {}, t))),
    h('p', { class: 'muted small' }, `Based on ${b.itemIds.length} prioritized advisories from CISA, NVD, GitHub and Red Hat, with FIRST EPSS scores. Written by AI (${b.model}); verify key facts before acting.`),
  );
  highlightBriefing(b.id);
}

async function openBriefing(id) {
  try {
    renderBriefing(await api(`/api/briefings/${id}`));
  } catch (e) {
    toast(e.message, true);
  }
}
function highlightBriefing(id) {
  for (const btn of document.querySelectorAll('#briefing-list button')) {
    if (btn.dataset.id === String(id)) btn.setAttribute('aria-current', 'true');
    else btn.removeAttribute('aria-current');
  }
}

$('#briefing-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#b-generate');
  btn.disabled = true;
  btn.textContent = 'Writing… (up to a minute)';
  $('#briefing').replaceChildren(h('p', { class: 'muted' }, 'Reviewing the period’s most important advisories and writing the briefing…'));
  try {
    const b = await api('/api/briefings', { method: 'POST', body: { days: Number($('#b-days').value) } });
    renderBriefing(b);
    await loadBriefings();
  } catch (err) {
    $('#briefing').replaceChildren(h('p', { class: 'err' }, err.message));
  } finally {
    btn.disabled = !state.status?.ai?.configured;
    btn.textContent = 'Write briefing';
  }
});

// ---------- Sources ----------

function renderSources() {
  const st = state.status;
  if (!st) return;
  const order = ['kev', 'cisa', 'nvd', 'github', 'redhat', 'epss'];
  const names = { kev: 'CISA KEV', cisa: 'CISA advisories', nvd: 'NVD', github: 'GitHub', redhat: 'Red Hat', epss: 'EPSS' };
  $('#source-rows').replaceChildren(...order.map((key) => {
    const s = st.sources[key];
    const status = !s ? h('span', { class: 'muted' }, 'Not run yet')
      : s.last_error && (!s.last_success || s.last_attempt > s.last_success) ? h('span', { class: 'err' }, s.last_error)
        : h('span', { class: 'ok' }, 'OK');
    return h('tr', {}, h('td', {}, h('strong', {}, names[key])), h('td', { class: 'small' }, SOURCE_INFO[key]),
      h('td', { class: 'date' }, s?.last_success ? ago(s.last_success) : '—'), h('td', { class: 'num' }, s?.last_count != null ? s.last_count.toLocaleString() : '—'), h('td', {}, status));
  }));
  const set = st.settings;
  renderPageRefresh(set);
  const dl = $('#settings');
  const pair = (k, v) => [h('dt', {}, k), h('dd', {}, v)];
  dl.replaceChildren(...[
    pair('AI model', st.ai.configured ? st.ai.model : 'Not configured (OPENAI_API_KEY)'),
    pair('Collection window', `${set.lookbackDays} days (LOOKBACK_DAYS)`),
    pair('Minimum severity kept', `${set.minSeverity} (MIN_SEVERITY); CISA-confirmed exploits are always kept`),
    pair('Automatic refresh', set.refreshHours ? `Every ${set.refreshHours} hours (REFRESH_HOURS)` : 'Off'),
    pair('Automatic AI assessment', set.autoAnalyze === 'kev' ? 'New CISA-confirmed exploits (AUTO_ANALYZE)' : 'Off'),
    pair('NVD API key', set.nvdApiKey ? 'Set' : 'Not set: refreshes are slower (NVD_API_KEY, free)'),
    pair('GitHub token', set.githubToken ? 'Set' : 'Not set: 60 requests an hour limit (GITHUB_TOKEN)'),
  ].flat());
}

const minutesText = (m) => (!m ? 'off' : m % 60 === 0 ? `every ${m / 60 === 1 ? 'hour' : `${m / 60} hours`}` : `every ${m} minutes`);

function renderPageRefresh(set) {
  const select = $('#page-refresh');
  if (document.activeElement !== select) {
    const value = String(set.pageRefreshMinutes);
    // A value set in .env that isn't one of the choices still shows correctly.
    if (![...select.options].some((o) => o.value === value)) {
      select.append(h('option', { value }, minutesText(set.pageRefreshMinutes).replace(/^./, (c) => c.toUpperCase())));
    }
    select.value = value;
  }
  $('#page-refresh-reset').hidden = !set.pageRefreshChanged;
  $('#page-refresh-note').textContent = set.pageRefreshChanged
    ? `Chosen here, which overrides PAGE_REFRESH_MINUTES in .env (${minutesText(set.pageRefreshDefault)}). Applies to every open tab.`
    : 'From PAGE_REFRESH_MINUTES in .env. A choice made here is saved and applies to every open tab.';
}

async function savePageRefresh(value) {
  try {
    const saved = await api('/api/settings', { method: 'PUT', body: { pageRefreshMinutes: value } });
    state.autoTriggeredAt = null;
    toast(saved.pageRefreshMinutes ? `The feeds now refresh ${minutesText(saved.pageRefreshMinutes)} while the dashboard is open.` : 'Refreshing while the dashboard is open is off.');
  } catch (e) {
    toast(e.message, true);
  }
  await loadStatus().catch(() => {});
  renderSources();
}
$('#page-refresh').addEventListener('change', (e) => { e.target.blur(); savePageRefresh(Number(e.target.value)); });
$('#page-refresh-reset').addEventListener('click', () => savePageRefresh(null));
$('#page-refresh-form').addEventListener('submit', (e) => e.preventDefault());

async function loadAlerts() {
  try {
    const { alerts } = await api('/api/alerts');
    $('#alert-list').replaceChildren(...(alerts.length ? alerts.slice(0, 20).map((a) => h('li', {},
      link(a.link, a.title), h('div', { class: 'muted small' }, `${a.kind} · ${fmtDate(a.published)}${a.cves.length ? ` · ${a.cves.length} CVE${a.cves.length > 1 ? 's' : ''}` : ''}`)))
      : [h('li', { class: 'muted' }, 'None yet.')]));
  } catch (e) {
    toast(e.message, true);
  }
}

// ---------- Your feeds ----------

const feedStatus = (s) => (!s ? h('span', { class: 'muted' }, 'Not fetched yet')
  : s.last_error && (!s.last_success || s.last_attempt > s.last_success) ? h('span', { class: 'err' }, s.last_error)
    : h('span', { class: 'ok' }, 'OK'));

async function feedAction(promise, message) {
  try {
    await promise;
    if (message) toast(message);
  } catch (e) {
    toast(e.message, true);
  }
  loadFeeds();
}

function feedRow(f) {
  const rename = () => {
    const name = prompt('Name for this feed', f.name);
    if (name != null && name.trim() && name.trim() !== f.name) feedAction(api(`/api/feeds/${f.id}`, { method: 'PUT', body: { name: name.trim() } }));
  };
  const remove = () => {
    if (confirm(`Remove "${f.name}" and the items collected from it?`)) feedAction(api(`/api/feeds/${f.id}`, { method: 'DELETE' }), `Removed ${f.name}.`);
  };
  const toggle = () => feedAction(api(`/api/feeds/${f.id}`, { method: 'PUT', body: { enabled: !f.enabled } }),
    f.enabled ? `${f.name} is paused: it isn't fetched, and its items are hidden.` : `${f.name} is collected again from the next refresh.`);
  return h('tr', { class: f.enabled ? '' : 'paused' },
    h('td', {}, h('strong', {}, f.name), f.enabled ? '' : h('span', { class: 'muted small' }, ' (paused)'), h('div', { class: 'feed-url' }, f.url)),
    h('td', { class: 'date' }, f.status?.last_success ? ago(f.status.last_success) : '—'),
    h('td', { class: 'num' }, f.items.toLocaleString()),
    h('td', {}, f.enabled ? feedStatus(f.status) : h('span', { class: 'muted' }, 'Paused')),
    h('td', { class: 'feed-actions' },
      h('button', { type: 'button', class: 'btn secondary', onclick: toggle }, f.enabled ? 'Pause' : 'Resume'), ' ',
      h('button', { type: 'button', class: 'btn secondary', onclick: rename, 'aria-label': `Rename ${f.name}` }, 'Rename'), ' ',
      h('button', { type: 'button', class: 'btn danger', onclick: remove, 'aria-label': `Remove ${f.name}` }, 'Remove')));
}

async function addFeed(url, name, button) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = 'Checking…';
  try {
    const f = await api('/api/feeds', { method: 'POST', body: { url, ...(name ? { name } : {}) } });
    toast(`Added ${f.name}: ${f.items} item${f.items === 1 ? '' : 's'}, ${f.withCves} mentioning CVEs.`);
    return true;
  } catch (e) {
    toast(e.message, true);
    return false;
  } finally {
    button.disabled = false;
    button.textContent = label;
    loadFeeds();
  }
}

async function loadFeeds() {
  try {
    const [{ feeds, suggestions, max }, { items }] = await Promise.all([api('/api/feeds'), api('/api/feed-items')]);
    $('#feed-rows').replaceChildren(...(feeds.length ? feeds.map(feedRow)
      : [h('tr', {}, h('td', { colspan: 5, class: 'muted' }, 'No feeds yet. Add one below, or pick a suggestion.'))]));
    const full = feeds.length >= max;
    $('#feed-add').disabled = full;
    $('#feed-add').title = full ? `You can add up to ${max} feeds` : '';
    $('#feed-suggestions').replaceChildren(...suggestions.map((sg) => h('li', {},
      h('div', {}, h('strong', {}, sg.name), h('div', { class: 'muted small' }, sg.about)),
      sg.added ? h('span', { class: 'muted small' }, 'Added')
        : h('button', { type: 'button', class: 'btn secondary', disabled: full, onclick: (e) => addFeed(sg.url, sg.name, e.currentTarget) }, 'Add'))));
    $('#feed-items').replaceChildren(...(items.length ? items.map((a) => h('li', {},
      link(a.link, a.title), h('div', { class: 'muted small' }, `${a.feed} · ${fmtDate(a.published)}${a.cves.length ? ` · ${a.cves.length} CVE${a.cves.length > 1 ? 's' : ''}` : ''}`)))
      : [h('li', { class: 'muted' }, feeds.length ? 'None yet.' : 'Add a feed to see its items here.')]));
  } catch (e) {
    toast(e.message, true);
  }
}

$('#feed-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const ok = await addFeed($('#feed-url').value.trim(), $('#feed-name').value.trim(), $('#feed-add'));
  if (ok) e.target.reset();
});

// ---------- Start ----------

for (const tab of document.querySelectorAll('.tab')) tab.addEventListener('click', () => show(tab.dataset.view));
await poll();
loadThreats();
