# PhishSecure

PhishSecure protects Indian internet users from fake bank websites, scam messages, spoofed emails and dangerous downloads, and explains every warning in plain English and Hindi.

It has two parts:

- **PhishSecure Desktop** (`engine/`): a Windows tray app that runs the scanning engine, a local API on `127.0.0.1:8000`, the download guard and quarantine.
- **PhishSecure Browser Companion** (`extension/`): a Chrome extension that asks the desktop app about every website before it loads, checks login pages after they load, and shows a full warning page for dangerous sites.

B.Tech CSE (Cybersecurity) major project, JECRC University, 2026.

## 1. Install

Needs Windows 10/11, Python 3.11 or newer, and Google Chrome.

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Optional keys go in a `.env` file in the project folder (never committed). Each one is optional: without it, that check is skipped and the app still works.

```
GEMINI_API_KEY=...        # Google AI Studio: friendly English + Hindi explanations
GEMINI_MODEL=...          # the current Flash model name from Google AI Studio
SAFE_BROWSING_KEY=...     # Google Cloud: Safe Browsing API
VT_API_KEY=...            # VirusTotal (free community account): file hash lookups
```

Train the URL model once (about 2 minutes). Download the PhiUSIIL Phishing URL dataset from the UCI Machine Learning Repository into `ml/data/` first.

```powershell
python ml/train.py
```

Without `ml/model.joblib`, Layer 3 is simply skipped.

## 2. Run

```powershell
python -m engine           # window + tray icon + local API + download guard
python -m engine --tray    # same, but start hidden in the tray
```

Only one copy can run: it needs port 8000. Quit from the tray icon (or Ctrl+C in the terminal).

## 3. Load and pair the Chrome extension

1. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and pick the `extension/` folder. The extension ID must be `labojjnhjagomhppbjblnjejdgphhagi` (fixed by the `"key"` in `manifest.json`).
2. In the PhishSecure window, open **Settings → Browser extension (pairing)** and click **Copy token**.
3. Click the PhishSecure icon in Chrome's toolbar, paste the token and click **Pair**. The popup should say the engine is online and paired.

Badges on the toolbar icon: **SAFE** (green), **WARN** (yellow), **STOP** (red, the warning page is shown), **OFF** (grey, the app is not running: nothing is ever blocked), **PAIR** (grey, not paired yet).

After pulling new code: restart `python -m engine` and click the reload button on the extension in `chrome://extensions`.

## 4. Demo steps

All "fake" sites below use made-up names on endings reserved for testing (`.example`, `.test`), so they can never be real websites. "Bharat Demo Bank" is a fictional bank.

1. **Real bank (safe).** Open `https://sbi.bank.in` → green **SAFE** badge.
2. **Fake bank link (blocked before it loads).** Open `http://sbi-kyc-update.example/login` → warning page, score 85: SBI's name on a site that isn't SBI's, plus pressure words (`kyc`, `update`, `login`), explained in English and Hindi.
3. **Fake login page (Layer 5 page check).** Start the demo page (see below) and open `http://bdb-netbanking-kyc.test/verify-account/login`. The address alone only looks suspicious (yellow **WARN**). Once the page loads, PhishSecure sees a password box under the "Bharat Demo Bank" title on a site that isn't the bank's (+30) and a form that sends your details to another site (+15), and switches to the warning page. For contrast, `http://netbanking.bharatdemobank.example/` shows the same page on the bank's (fictional) official domain and stays **SAFE**.
4. **Scam message.** In the app's **Message check** tab (or the extension popup), paste: *This is a CBI officer. A parcel in your name contains drugs. You are under digital arrest. Do not tell anyone and pay the fine immediately.* → **Scam**, 95.
5. **Dangerous download.** Download the EICAR test file (eicar.org) into `Downloads` or `C:\PhishSecureDemo`. It is quarantined, and a notification appears. Windows Defender deletes EICAR on sight: add exclusions for `C:\PhishSecureDemo` and `%LOCALAPPDATA%\PhishSecure\quarantine` only while you test, then remove them. A copy of `notepad.exe` renamed to `invoice.pdf.exe` is caught without VirusTotal (double extension).
6. **Spoofed email.** In the **Email check** tab, click **Open .eml file…** and pick `tests/fixtures/spoofed_sbi_alerts.eml` → **Dangerous**. In Gmail, open any email → ⋮ → **Show original** to see the banner on a real message.

### Starting the demo bank page

```powershell
python -m tools.demo_site --chrome
```

This serves the page on `127.0.0.1:8080` only and opens a **separate demo Chrome window** in which the two demo names point to that server (Chrome's `--host-resolver-rules` switch; no system settings change and no admin rights). The first time only, load the extension unpacked and pair it in that window too (the demo profile is kept in `%LOCALAPPDATA%\PhishSecure\demo-chrome-profile`). Close that Chrome window, then press Ctrl+C to stop the server.

Without `--chrome` (`python -m tools.demo_site`), only the server starts. To use your normal Chrome instead, add this line to `C:\Windows\System32\drivers\etc\hosts` as administrator, open `http://bdb-netbanking-kyc.test:8080/verify-account/login`, and remove the line after the demo:

```
127.0.0.1  bdb-netbanking-kyc.test  netbanking.bharatdemobank.example
```

The demo page never sends anything: its form points to a reserved `.example` name, and `demo.js` cancels the submit.

## 5. "Protect my whole PC" (DNS switch)

**Settings → Protect my whole PC** (or the tray menu) makes every app on the PC use Cloudflare's malware-blocking DNS: `1.1.1.2`, `1.0.0.2`, `2606:4700:4700::1112`, `2606:4700:4700::1002`.

- Windows shows a **UAC prompt** ("Do you want to allow this app to make changes?") each time the switch changes. Only `engine/dns_helper_elevated.py` runs as admin, with fixed commands.
- Your current DNS settings are saved first in `%LOCALAPPDATA%\PhishSecure\protect_backup.json`, and put back exactly (automatic stays automatic) when you switch it **off** or **quit** PhishSecure.
- **Pause 10 minutes** turns it off for hotel, railway or airport Wi-Fi login pages, then back on (another UAC prompt; a notification tells you first).
- VPN connections are never changed. If a VPN (or other software) answers DNS instead of Cloudflare, Settings shows a warning.
- Windows DNS-over-HTTPS is not turned on (Windows could swap in Cloudflare's unfiltered address).

### Check your DNS before and after

```powershell
Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 | Where-Object ServerAddresses | Format-Table InterfaceAlias, AddressFamily, ServerAddresses
Resolve-DnsName malware.testcategory.com -DnsOnly -Type A
```

In the first table, AddressFamily `2` = IPv4 and `23` = IPv6 (the `fec0:...` lines are Windows' placeholders on unused connections and can be ignored). When protection is on, your connection shows the Cloudflare addresses, and `malware.testcategory.com` (Cloudflare's test name) answers `0.0.0.0`. When it is off, you see your own servers again (often your router, e.g. `192.168.0.1`), and the test name gets a normal address.

### Restore DNS by hand (if anything goes wrong)

Open **PowerShell as administrator** (Start → type PowerShell → right-click → Run as administrator). For each connection (`Wi-Fi`, `Ethernet`, ...):

```powershell
# Back to "get DNS automatically" (what most home PCs use):
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
Clear-DnsClientCache
```

If you had typed in your own DNS servers before, `%LOCALAPPDATA%\PhishSecure\protect_backup.json` lists them (`"ipv4"` / `"ipv6"`; an empty list means automatic). Put them back with, for example, `Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses ("9.9.9.9","149.112.112.112")`. Afterwards, delete `protect_backup.json` so PhishSecure shows the switch as off.

Without PowerShell: Settings → Network & internet → Wi-Fi (or Ethernet) → Hardware properties → DNS server assignment → Edit → **Automatic (DHCP)**.

## 6. Commands

| Command | What it does |
|---|---|
| `python -m engine` | Run the full app (window, tray, API, download guard) |
| `python -m uvicorn engine.api:app --host 127.0.0.1 --port 8000 --reload` | API only, for development |
| `python ml/train.py` | Train and evaluate the URL model (results in `ml/results/`) |
| `python -m tools.demo_site --chrome` | Serve the fictional Bharat Demo Bank page and open a demo Chrome window |
| `python -m tools.make_extension_icons` | Redraw the extension icons from the tray icon |
| `python -m pytest -q` | Run all tests |
| `python -m pytest -q -s tests/test_url_accuracy.py` | Print the accuracy table for `data/test_urls.csv` |
| `python -m ruff check . && python -m ruff format --check .` | Lint |

## 7. How a website is checked

Cheapest checks first; it stops as soon as the verdict is certain. Score 0-29 = safe, 30-69 = suspicious, 70-100 = dangerous. Every point has an English + Hindi reason (`engine/scoring.py`).

| Layer | Check |
|---|---|
| L1 | Official registry: listed bank / UPI / government domains, and `.bank.in`, `.gov.in`, `.nic.in` |
| L2 | Lookalikes: brand names on other sites, look-alike letters, one-letter changes, number addresses, `@`, risky endings; L2b hidden redirect URLs and attack code |
| L3 | ML model on the URL text (HistGradientBoosting, up to +30) |
| L4 | Cloudflare 1.1.1.2 DNS, OpenPhish, Google Safe Browsing, domain and certificate age |
| L5 | Page check after loading: password box + brand in the title on an unofficial site, forms posting to another site |
| L6 | Download guard: file name tricks, file type, signature, VirusTotal hash, quarantine |
| L7 | Email check: sender authentication, mismatched addresses, brand in the sender name, links |

Results for the report: `ml/results/` (model metrics and plots, `test_urls_results.csv`) and `docs/benchmarks.md`.

## Project structure

- `engine/`: desktop app: API, detection layers, download guard, email and message checks, tray + window
- `extension/`: Chrome MV3 extension (vanilla JS, no build step)
- `ml/`: feature extraction (shared by training and the engine), training script, results
- `data/`: official domains, brand list, labelled test URLs
- `demo/`: the fictional Bharat Demo Bank page
- `tools/`: demo server, icon maker
- `docs/`: PRD, tech stack, design system, security, benchmarks, progress
