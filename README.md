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

## Setup

Requires Node.js 22.13 or later.

```sh
cp .env.example .env    # then edit .env and set OPENAI_API_KEY
npm start
```

Open http://localhost:5200. The first refresh starts automatically. Without an NVD API key it takes
a few minutes, because NVD allows only 5 requests every 30 seconds.

While the page is open, the feeds refresh every 20 minutes and the list updates on its own. The header
shows when the next refresh is due. Change how often on the **Sources** tab. With the page closed, the app still refreshes every 6 hours (`REFRESH_HOURS`).

Without an OpenAI key, collection, ranking and filtering still work; assessments and briefings are switched off.

## Configuration

All settings live in `.env` (see `.env.example` for the full list with defaults):

| Setting | Default | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | — | Your OpenAI API key. Required for AI assessments and briefings. |
| `OPENAI_MODEL` | `gpt-6.2-sol` | Chat model. Must support structured outputs. |
| `NVD_API_KEY` | — | Optional, free. Makes refreshes about 10× faster. [Request one](https://nvd.nist.gov/developers/request-an-api-key). |
| `GITHUB_TOKEN` | — | Optional. Raises GitHub's limit from 60 to 5,000 requests an hour. No scopes needed. |
| `LOOKBACK_DAYS` | `14` | How many days of advisories to collect (1–120). |
| `MIN_SEVERITY` | `high` | Ignore NVD, GitHub and Red Hat items below this. CISA-confirmed exploits are always kept. |
| `REFRESH_HOURS` | `6` | Automatic refresh interval while the app runs (`0` turns it off). |
| `PAGE_REFRESH_MINUTES` | `20` | While the dashboard is open in a browser, refresh this often (`0` turns it off, minimum 5). Any refresh restarts the clock, and several open tabs share one refresh. You can also change it on the **Sources** tab, which saves your choice and overrides this setting. |
| `AUTO_ANALYZE` | `kev` | Automatically assess new CISA-confirmed exploits with AI, or `off`. |
| `PORT` | `5200` | Local port. |
| `DATA_DIR` | `./data` | Where the local database (`intel.db`) is kept. |

## Keeping keys safe

- `.env` and `data/` are listed in `.gitignore` and are never committed.
- Keys stay on the server side of the app; the browser never receives them, and they are masked in error messages.
- The app listens only on `127.0.0.1` and rejects requests from other websites, so a web page you
  visit can't use your OpenAI credit or read your data through your browser.

## Costs

Feeds are free. Each AI assessment and each briefing is one OpenAI request. Automatic assessment covers
only new CISA-confirmed exploits, usually a handful a day. "Assess top 10" runs ten requests. Set
`AUTO_ANALYZE=off` to assess only on request.

## How to read the results

- **Exploited**: CISA has evidence of attacks in the wild. Treat these first, regardless of score.
- **EPSS**: the estimated chance of exploitation in the next 30 days. Above ~10% is unusually high.
- **AI assessments can be wrong.** They are based only on the advisory data shown alongside them;
  check the linked source advisories before acting.
- The app doesn't know which products your organization runs, so briefings phrase exposure as "if we use…".

## Development

```sh
npm test
```

The tests use fake versions of every feed and of OpenAI, so they don't need network access or a key.

Code layout:

- `server.mjs`: the HTTP server and API routes
- `lib/sources/`: one module per feed
- `lib/ingest.mjs`: refresh orchestration
- `lib/derive.mjs`: merging and priority scoring
- `lib/db.mjs`: the SQLite database (Node's built-in `node:sqlite`)
- `lib/analysis.mjs`: AI prompts and schemas
- `public/`: the web interface
