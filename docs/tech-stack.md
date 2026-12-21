# Tech Stack: PhishSecure

> Generated 2026-12-09. Pin versions where it matters. After phase 1, run `pip freeze > requirements.txt` and treat that file as the source of truth for versions.

## Platform

- **OS:** Windows 11 Pro (the demo laptop has admin rights)
- **Browser:** Google Chrome (current stable), Manifest V3
- **Python:** 3.11+

## Desktop app + engine (Python)

| Concern | Choice | Notes |
|---|---|---|
| Local API | FastAPI + uvicorn | Bind to **127.0.0.1:8000 only**. Pydantic models for every request. |
| App window | CustomTkinter | Pure Python, so the founder can read and defend it. Tabs: History, Quarantine, Email check, Message check, Settings. |
| Tray icon | pystray (+ Pillow for the icon) | Run with `run_detached()`. |
| Notifications | plyer | Windows toast notifications. |
| Folder events | watchdog | Event-driven only, **no polling loops**. |
| Storage | SQLite (stdlib `sqlite3`) | Verdict cache, DNS cache (TTL 1 h), history, quarantine index. |
| URL parsing | tldextract (use the bundled suffix list snapshot), rapidfuzz, confusable_homoglyphs | |
| DNS | dnspython | Single resolver: **1.1.1.2** (fallback 1.0.0.2), timeout 1.5 s. |
| Domain info | python-whois / RDAP via httpx | Only for scores 30–69, timeout 3 s. |
| HTTP client | httpx | Timeouts on every call. |
| File type | filetype (magic bytes) | Never trust the extension alone. |
| Signatures | PowerShell `Get-AuthenticodeSignature` via subprocess, fixed arguments | Programs only. |
| Email parsing | stdlib `email` (policy=default) | |
| LLM | google-genai | Model name: `GEMINI_MODEL` env, else the Settings box (`config.json`), else `gemini-3.5-flash-lite` (`config.DEFAULT_GEMINI_MODEL`). |
| Config | python-dotenv | Keys from `.env` / the environment first. |
| Key storage | keyring (Windows Credential Manager) | Keys saved in Settings → API keys. Pure Python, lazily imported. `engine/api_keys.py`. |

### Threading model (important on Windows)

- **Main thread:** CustomTkinter root (hidden with `withdraw()` until opened from the tray). Tk must own the main thread.
- **Background threads:** uvicorn server, watchdog observer, 2 hashing workers (below-normal priority via psutil), the VirusTotal queue worker (4 requests/min).
- pystray runs with `run_detached()`. Any UI update from another thread must go through `root.after(...)`.

## Browser extension (JavaScript, no build step)

| Concern | Choice |
|---|---|
| Manifest | MV3, with a fixed `"key"` so the extension ID is stable (the API checks it) |
| Permissions | `webNavigation`, `tabs`, `storage`, `scripting`; host permissions `<all_urls>` and `http://127.0.0.1:8000/*` |
| Files | `background.js` (service worker), `warning.html/js`, `popup.html/js`, `content.js` (page check + scareware signals), `gmail_original.js` + `gmail_banner.css` (only on `https://mail.google.com/*view=om*`), `styles.css`, `icons/` |
| Style | Plain HTML/CSS/vanilla JS, heavily commented. No frameworks, no bundler, no remote code or CDN (MV3 forbids remote code; fonts must be local or system). |
| Service worker | MV3 workers sleep after ~30 s idle. Keep no state in globals; use `chrome.storage.session`. |

## Machine learning

| Item | Choice |
|---|---|
| Libraries | scikit-learn, pandas, numpy, joblib, matplotlib (plots for the report) |
| Dataset | UCI PhiUSIIL Phishing URL dataset (~235k URLs), stored in `ml/data/` (gitignored) |
| Features | Lexical only, computable live from the URL string (length, digits ratio, special chars, entropy, TLD, subdomain count, …). One shared `ml/features.py` is used by both training and the engine, so the features can't drift. |
| Model | **HistGradientBoostingClassifier** (production). Compare with RandomForest and LogisticRegression in the report. |
| Split | 80/20 stratified, `random_state=42` |
| Outputs | `ml/model.joblib`, `ml/results/` (metrics JSON, comparison table CSV, confusion matrix PNG, ROC PNG, model size + latency) |
| Loading | Lazy-load on first use |

## External services

| Service | Key (`.env` or Settings → API keys) | Limits / notes |
|---|---|---|
| Gemini API | `GEMINI_API_KEY`, `GEMINI_MODEL` | Free tier. Send reasons + domain only. Cache per domain. |
| Google Safe Browsing v4 | `SAFE_BROWSING_KEY` | Free |
| VirusTotal Public API v3 | `VT_API_KEY` | **4 requests/min, 500/day, non-commercial.** `GET /files/{sha256}` first. Upload (`POST /files` ≤ 32 MB, `/files/upload_url` ≤ 650 MB) only with user consent. |
| OpenPhish community feed | none | Download, cache locally, refresh every few hours |
| Cloudflare DNS | none | 1.1.1.2 / 1.0.0.2 / 2606:4700:4700::1112 / ::1002. A block returns `0.0.0.0`. |

## File policy (Layer 6)

- **Ignore:** `.crdownload`, `.part`, `.partial`, `.tmp`, `.download` until they're renamed; 0-byte files; the app's own quarantine folder.
- **Wait** until the file size is stable and the file can be opened before scanning.
- **Always, any size:** real type from magic bytes vs extension, double extensions, Mark-of-the-Web (`Zone.Identifier` stream → `HostUrl`/`ReferrerUrl`) through Layers 1–4, Authenticode signature for programs.
- **SHA-256:** every file ≤ 5 GB, in 1 MB chunks.
- **> 5 GB:** programs/scripts are still hashed **and** flagged "unusually large program (possible binary padding, MITRE T1027.001)"; archives/disk images (zip, rar, 7z, iso, img) have their inner programs hashed; **plain media only** skips the full hash.
- **VirusTotal lookup:** risky types only (exe, msi, dll, scr, bat, cmd, ps1, js, vbs, lnk, jar, apk, zip, rar, 7z, iso, docm, xlsm, pdf, plus anything whose magic bytes say "program").
- **No battery/power exceptions.** Hashing is never postponed.

## "Protect my whole PC" (DNS switch)

- An elevated helper script runs via `ShellExecuteW(None, "runas", ...)`, with **fixed** PowerShell commands and no user-supplied strings.
- Back up each active adapter's DNS to `%LOCALAPPDATA%\PhishSecure\protect_backup.json`.
- `Set-DnsClientServerAddress -InterfaceIndex <i> -ServerAddresses ("1.1.1.2","1.0.0.2","2606:4700:4700::1112","2606:4700:4700::1002")`, then `Clear-DnsClientCache`, then a verification lookup.
- Off: restore from the backup, or `-ResetServerAddresses`.
- **Do not** enable Windows DoH for 1.1.1.2 (Windows may swap in the unfiltered template).
- Re-apply when a new adapter appears (event-driven). "Pause 10 minutes" for captive portals. Warn when a VPN overrides DNS.

## Package manager & tooling

- **Package manager:** pip + venv (`.venv/`)
- **Lint/format:** ruff (`ruff check`, `ruff format`)
- **Testing:** pytest (`tests/`), with `data/test_urls.csv` (~40 labelled URLs)

## Commands

| Task | Command |
|---|---|
| Install | `python -m venv .venv && .venv\Scripts\activate && python -m pip install -r requirements.txt` |
| Run app (tray + API + watcher) | `python -m engine` |
| API only, auto-reload | `python -m uvicorn engine.api:app --host 127.0.0.1 --port 8000 --reload` |
| Train model | `python ml/train.py` |
| Test | `python -m pytest -q` |
| Lint | `python -m ruff check . && python -m ruff format --check .` |
| Load extension | `chrome://extensions` → Developer mode → Load unpacked → `extension/` |
| Build (optional, not needed for submission) | `pyinstaller --onedir --name PhishSecure engine/__main__.py` |

## Project structure

```
phishsecure/
  engine/
    __main__.py          starts Tk (main thread), tray, API, watcher
    api.py               FastAPI routes + origin/token check
    config.py  db.py  scoring.py  explain.py
    layers/              official.py lookalike.py url_payloads.py ml_model.py intel.py page.py
    download_guard/      watcher.py hasher.py filechecks.py virustotal.py quarantine.py
    email_check.py  message_check.py  dns_switch.py  dns_helper_elevated.py
    ui/                  tray.py window.py
  extension/             manifest.json background.js warning.* popup.* content.js gmail_original.js gmail_banner.css styles.css icons/
  ml/                    train.py features.py model.joblib results/ data/(gitignored)
  data/                  official_domains.json brands.json test_urls.csv
  tests/
  docs/
  requirements.txt  .env (gitignored)  .gitignore  README.md
```

## Notes / rationale

- **One DNS provider, by founder decision:** minimal traffic and overhead. Its gaps are covered by L1–L3 and the feeds.
- **HistGradientBoosting over Random Forest:** in benchmarks on synthetic data of the same shape it gave a 0.4 MB file and 0.6 ms per prediction, against 148 MB / 4.8 ms / 227 MB RAM for a default 100-tree Random Forest, at similar accuracy.
- **No Gmail API:** OAuth setup and token storage cost more than an hour. The "Show original" page already exposes the raw message.
- **Desktop app + extension (the AdGuard pattern):** the app sees files from every program; the extension sees full URLs and page behaviour, which an app can't without HTTPS interception.
