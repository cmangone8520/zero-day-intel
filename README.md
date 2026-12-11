# Zero-Day Intel

A local threat-intelligence dashboard. It collects new vulnerability advisories from CISA, NVD,
GitHub and Red Hat, ranks them by real-world risk, and uses OpenAI to assess exploitability,
identify affected technologies, and write plain-language briefings for leadership.

It runs on your computer only (`http://localhost:5200`). There are no dependencies to install.

## What it does

- **Collects** from:
  - **CISA Known Exploited Vulnerabilities (KEV)**: confirmed attacks in the wild, which is the strongest zero-day signal.
  - **CISA advisories**: alerts, industrial-control (ICS) advisories and joint advisories, linked to the CVEs they mention.
  - **NVD**: every newly published CVE, with CVSS scores and affected products.
  - **GitHub Advisory Database**: reviewed advisories for open-source packages, with fixed versions.
  - **Red Hat security data**: CVEs affecting Red Hat products and Linux packages, with fixes (RHSAs).
  - **FIRST EPSS**: the probability each CVE is exploited in the next 30 days.
- **Merges** everything about one CVE into a single record and **ranks** it from 0 to 100. CISA-confirmed
  exploitation counts most, then EPSS likelihood, then CVSS severity. Hover over a priority to see why.
- **AI assessment** (per vulnerability): exploitability rating, exploitation status, attack vector,
  prerequisites, affected vendors/products/versions, business impact and recommended actions.
  New CISA-confirmed exploits are assessed automatically after each refresh.
- **Executive briefings**: a one-page summary of the period's most important threats in business
  language, with urgency, actions and questions to ask the security team. Copy it as text or print it to PDF.
- **Filters**: search by CVE, product or vendor, and filter by period, severity, source or "Exploited only".
  Sort by priority, newest, EPSS or CVSS.
- **Stays current**: while the dashboard is open, the feeds refresh every 20 minutes by default and the
  list updates on its own. Change how often on the **Sources** tab.

## Setup

Requires Node.js 22.13 or later. Check with `node --version`. On Windows, follow [WINDOWS-11-SETUP.md](WINDOWS-11-SETUP.md).

```sh
git clone https://github.com/cmangone8520/zero-day-intel.git
cd zero-day-intel
cp -n .env.example .env    # creates .env if you don't have one; then set OPENAI_API_KEY in it
npm start
```

Open http://localhost:5200. Stop the app with Ctrl+C.

The first refresh starts automatically. Without an NVD API key it takes a few minutes, because NVD
allows only 5 requests every 30 seconds. Later refreshes only ask for what changed, so they're quicker.

## Refreshing

- **While the dashboard is open**, the feeds refresh every 20 minutes and the list updates on its own.
  The header shows when the next refresh is due, for example "Updated 5 min ago · next in 15 min".
- **To change how often**, use the control on the **Sources** tab: off, or every 5 minutes up to every
  4 hours. It takes effect at once, applies to every open tab, and is kept after restarts. It overrides
  `PAGE_REFRESH_MINUTES` in `.env`. Choose **Use .env setting** to switch back.
- **With no dashboard open**, the app still refreshes every 6 hours (`REFRESH_HOURS`).
- **Refresh feeds** in the header starts one at any time.

Any refresh restarts the clock. Several open tabs share one refresh, because the app runs one at a time.

Without an OpenAI key, collection, ranking and filtering still work; assessments and briefings are switched off.

## Configuration

Settings live in `.env` (see `.env.example` for the full list with defaults). Restart the app after
changing it. The refresh interval can also be changed on the **Sources** tab, which shows the current
settings.

| Setting | Default | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | — | Your OpenAI API key. Required for AI assessments and briefings. |
| `OPENAI_MODEL` | `gpt-6.2-sol` | Chat model. Must support structured outputs. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | A different OpenAI-compatible API address. |
| `NVD_API_KEY` | — | Optional, free. Makes refreshes about 10× faster. [Request one](https://nvd.nist.gov/developers/request-an-api-key). |
| `GITHUB_TOKEN` | — | Optional. Raises GitHub's limit from 60 to 5,000 requests an hour. No scopes needed. |
| `LOOKBACK_DAYS` | `14` | How many days of advisories to collect (1–120). |
| `MIN_SEVERITY` | `high` | Ignore NVD, GitHub and Red Hat items below this. CISA-confirmed exploits are always kept. |
| `REFRESH_HOURS` | `6` | Refresh this often while the app runs, even with no dashboard open (`0` turns it off). |
| `PAGE_REFRESH_MINUTES` | `20` | While a dashboard is open, refresh this often (`0` turns it off, minimum 5). A choice made on the **Sources** tab overrides this. |
| `AUTO_ANALYZE` | `kev` | Automatically assess new CISA-confirmed exploits with AI, or `off`. |
| `PORT` | `5200` | Local port. |
| `DATA_DIR` | `./data` | Where the local database (`intel.db`) is kept. Only your user account can read it. |

## Keeping keys safe

- `.env` and `data/` are listed in `.gitignore` and are never committed.
- Keys stay on the server side of the app; the browser never receives them, and they are masked in error messages.
- The app listens only on `127.0.0.1` and rejects requests from other websites, so a web page you
  visit can't use your OpenAI credit or read your data through your browser.

## Costs

Feeds are free. Refreshing more often doesn't cost anything or create more AI requests. Each AI
assessment and each briefing is one OpenAI request. Automatic assessment covers
only new CISA-confirmed exploits, usually a handful a day. "Assess top 10" runs ten requests. Set
`AUTO_ANALYZE=off` to assess only on request.

## How to read the results

- **Exploited**: CISA has evidence of attacks in the wild. Treat these first, regardless of score.
- **EPSS**: the estimated chance of exploitation in the next 30 days. Above ~10% is unusually high.
- **AI assessments can be wrong.** They are based only on the advisory data shown alongside them;
  check the linked source advisories before acting.
- The app doesn't know which products your organization runs, so briefings phrase exposure as "if we use…".

## Troubleshooting

| Problem | What to do |
|---|---|
| `npm start` fails with an error about `node:sqlite` or `--env-file-if-exists` | Node.js is too old. Install 22.13 or later. |
| `EADDRINUSE` when starting | Port 5200 is in use, perhaps by another copy of the app. Stop it, or set a different `PORT` in `.env`. |
| A banner says AI assessments are off | `OPENAI_API_KEY` is missing or still a placeholder in `.env`. Set it and restart. |
| "OpenAI rejected the API key" | The key is wrong or was revoked. Create a new one in your OpenAI account. |
| A feed shows an error on the **Sources** tab | Usually a temporary outage or rate limit at that source. The next refresh tries again. Without `GITHUB_TOKEN`, GitHub allows 60 requests an hour. |
| Refreshes are slow | Add a free `NVD_API_KEY`. |
| "Unexpected host" | Open the app as `http://localhost:5200` or `http://127.0.0.1:5200`. |

## Development

```sh
npm test
```

The tests use fake versions of every feed and of OpenAI, so they don't need network access or a key.

Code layout:

- `server.mjs`: the HTTP server and API routes
- `lib/config.mjs`: settings from `.env`
- `lib/sources/`: one module per feed, plus `http.mjs`, the shared download helpers
- `lib/ingest.mjs`: refresh orchestration
- `lib/derive.mjs` and `lib/severity.mjs`: merging, severity and priority scoring
- `lib/db.mjs`: the SQLite database (Node's built-in `node:sqlite`), including settings changed in the dashboard
- `lib/openai.mjs`: the OpenAI client
- `lib/analysis.mjs`: AI prompts and schemas
- `public/`: the web interface; `public/auto-refresh.js` decides when an open dashboard refreshes
