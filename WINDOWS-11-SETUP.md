# Setting up Zero-Day Intel on Windows 11

Zero-Day Intel is a threat-intelligence dashboard. You use it in your web browser at http://localhost:5200.
- **Collects** new vulnerability advisories from CISA, NVD, GitHub and Red Hat, plus EPSS scores.
- **Ranks** them by real-world risk.
- **Uses OpenAI** to assess how exploitable each one is and to write executive briefings.

- **Code:** https://github.com/cmangone8520/zero-day-intel
- **Version this guide was written for:** `main` at commit `bf510da`, December 2026.
- **Time:** about 10 minutes, plus a few minutes for the first data refresh.

It runs directly on Windows: it needs only Node.js, with no other packages. The commands below are for **PowerShell** (Windows Terminal opens it by default).

This version hasn't been tested on Windows itself; it was built and tested on macOS. If you hit a Windows-specific problem, [running it in WSL](#alternative-run-it-in-wsl) is a fallback.

## Before you start: check with IT

- **Sending data to OpenAI:** AI assessments and briefings send public advisory text to OpenAI. No company data is sent, but check whether your company allows OpenAI. If it doesn't, leave the key out: collecting, ranking and filtering still work.
- **Your API key:** create a separate OpenAI key for this computer instead of copying your personal one, or use a company key if that's the policy.
- **The network:** the app downloads from the sites listed under [Company networks](#company-networks). A proxy or firewall may need to allow them.

## 1. Install Node.js and Git

| Software | Version needed | Tested with |
|---|---|---|
| Node.js | 22.13 or later | 24.14.1 |
| Git | any recent version | 2.20 |

In **PowerShell**:

```powershell
winget install OpenJS.NodeJS.LTS
winget install Git.Git
```

If `winget` is blocked, use the installers from https://nodejs.org (LTS) and https://git-scm.com. Your company's software portal may also offer them.

Close and reopen PowerShell, then check:

```powershell
node --version     # must be v22.13 or later
git --version
```

## 2. Get the code

```powershell
mkdir $HOME\code -Force
cd $HOME\code
git clone https://github.com/cmangone8520/zero-day-intel.git
cd zero-day-intel
```

This puts the app in `C:\Users\<you>\code\zero-day-intel`. Folders under your user profile are readable only by you, which keeps your keys and data private. Avoid OneDrive-synced folders: syncing can interfere with the app's live database.

The repository is public, so cloning needs no sign-in.

## 3. Configure

Create your settings file and open it in Notepad:

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Set your OpenAI key, then save:

```
OPENAI_API_KEY=sk-...your key...
```

Two free, optional settings are worth adding:

| Setting | Why | Where to get it |
|---|---|---|
| `NVD_API_KEY` | Makes refreshes about 10× faster. | https://nvd.nist.gov/developers/request-an-api-key |
| `GITHUB_TOKEN` | Raises GitHub's limit from 60 to 5,000 requests an hour. Needs no permissions. | GitHub, Settings, Developer settings, Personal access tokens (fine-grained, no permissions) |

Other settings, with their defaults:

| Setting | Default | What it does |
|---|---|---|
| `OPENAI_MODEL` | `gpt-6.2-sol` | The model for assessments and briefings. |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | A different OpenAI-compatible address, for example a company gateway. |
| `LOOKBACK_DAYS` | `14` | How many days of advisories to collect (1–120). |
| `MIN_SEVERITY` | `high` | Skip NVD, GitHub and Red Hat items below this. CISA-confirmed exploits are always kept. |
| `REFRESH_HOURS` | `6` | Refresh this often while the app runs, even with no dashboard open. `0` turns it off. |
| `PAGE_REFRESH_MINUTES` | `20` | Refresh this often while a dashboard is open. You can also change it on the Sources tab. |
| `AUTO_ANALYZE` | `kev` | Assess new CISA-confirmed exploits with AI automatically, or `off`. |
| `PORT` | `5200` | The port the app runs on. |
| `DATA_DIR` | `./data` | Where the database is kept. |

`.env` is never committed to Git. Never paste your keys into a file that is.

## 4. Start it

```powershell
cd $HOME\code\zero-day-intel
npm start
```

If PowerShell says **running scripts is disabled on this system**, type `npm.cmd start` instead. That's a common Windows default, and `npm.cmd` avoids it without changing any security settings.

There's no `npm install` step. Open http://localhost:5200 in your browser. Keep the PowerShell window open while you use the app, and stop it with Ctrl+C.

The first refresh starts by itself. It takes a few minutes without an NVD key, because NVD allows only 5 requests every 30 seconds. Later refreshes only ask for what changed. While the dashboard is open, it refreshes every 20 minutes.

If Windows Firewall asks about Node.js, you can choose **Cancel**. The app only accepts connections from this computer.

## 5. Check it works

1. Open the **Sources** tab. After the first refresh, every feed should say **OK**, with a count of items.
2. On the **Threats** tab, open an advisory and choose **Assess with AI**. It takes a few seconds.
3. Optionally, run the tests with `npm test` (or `npm.cmd test`). They don't need a network connection or a key. Two tests check Unix file permissions, which Windows doesn't have, so expect those to fail on Windows. Everything else should pass.

If a feed shows an error, see [Company networks](#company-networks).

## 6. Bring your data from the Mac (optional)

Without your old data, the first refresh collects the last 14 days of advisories again. What you'd lose is your AI assessments and briefings, plus the feeds you added and the refresh interval if you changed it on the Sources tab. To keep them:

1. On the Mac, stop Zero-Day Intel (Ctrl+C).
2. Copy the folder `~/code/zero-day-intel/data` to a USB drive or another approved transfer method. It's about 25 MB.
3. On Windows, make sure Zero-Day Intel isn't running.
4. Copy the `data` folder into `C:\Users\<you>\code\zero-day-intel\`. Replace the existing `data` folder if there is one.
5. Start the app.

The database file works on any operating system.

## Company networks

The app downloads from these sites. A proxy or firewall needs to allow them:

| Site | Used for |
|---|---|
| `www.cisa.gov` | CISA KEV and advisories |
| `services.nvd.nist.gov` | NVD |
| `api.github.com` | GitHub advisories |
| `access.redhat.com` | Red Hat security data |
| `api.first.org` | EPSS scores |
| `api.openai.com` | AI assessments and briefings |

**Certificate errors.** If feeds fail with errors such as "unable to get local issuer certificate" or "self-signed certificate in certificate chain", your network inspects TLS traffic. Node.js doesn't use the Windows certificate store by default. Tell it to, in the same PowerShell window:

```powershell
$env:NODE_OPTIONS = "--use-system-ca"     # Node.js 22.15 or later
npm start
```

If that doesn't help, ask IT for the company's root certificate as a `.pem` file and use it directly:

```powershell
$env:NODE_EXTRA_CA_CERTS = "C:\path\to\company-root.pem"
npm start
```

**Proxy.** If web traffic must go through a proxy, set it before starting. This works on Node.js 24.5 or later:

```powershell
$env:HTTPS_PROXY = "http://proxy.example.com:8080"   # your company's proxy address
$env:NODE_USE_ENV_PROXY = "1"
npm start
```

These settings last only for that PowerShell window. To keep them, set them as user environment variables: in the Start menu, search for **Edit environment variables for your account**.

## Troubleshooting

| Problem | What to do |
|---|---|
| "running scripts is disabled on this system" | Use `npm.cmd start`, or start it without npm: `node --env-file-if-exists=.env server.mjs` |
| `node` or `git` isn't recognized | Close and reopen PowerShell after installing. If it still isn't found, reinstall and keep "Add to PATH" selected. |
| `npm start` fails mentioning `node:sqlite` or `--env-file-if-exists` | Node.js is too old. Install 22.13 or later. |
| `EADDRINUSE` | Port 5200 is in use. Stop the other program, or set a different `PORT` in `.env`. |
| A banner says AI assessments are off | `OPENAI_API_KEY` is missing or a placeholder. Fix it in `.env` and restart. |
| "OpenAI rejected the API key" | The key is wrong or revoked. Create a new one. |
| A feed shows an error on the Sources tab | Usually a short outage or a rate limit. The next refresh tries again. Behind a company network, see above. |
| Refreshes are slow | Add `NVD_API_KEY`. |
| "Unexpected host" | Open the app as `http://localhost:5200` or `http://127.0.0.1:5200`. |
| "database is locked" or errors while OneDrive syncs | Move the folder out of OneDrive, for example to `C:\Users\<you>\code`. |

## Keeping it up to date

```powershell
cd $HOME\code\zero-day-intel
git pull
```

Then restart the app.

## Alternative: run it in WSL

If something doesn't work on Windows itself, run Zero-Day Intel in WSL (Ubuntu on Windows), the same way as QuantumShield:
1. Install WSL and Node.js as in steps 1 and 2 of the [QuantumShield Windows guide](https://github.com/cmangone8520/quantumshield/blob/main/WINDOWS-11-SETUP.md).
2. In Ubuntu, follow this guide's steps 2–4 with the Linux commands:

   ```bash
   git clone https://github.com/cmangone8520/zero-day-intel.git ~/code/zero-day-intel
   cd ~/code/zero-day-intel
   cp -n .env.example .env
   nano .env
   chmod 600 .env
   npm start
   ```

3. Open http://localhost:5200 in your Windows browser.
