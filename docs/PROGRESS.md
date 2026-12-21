# PhishSecure build progress

Each phase stops so the founder can test it. Tick items only after they are tested.

## Phase 1: Engine core
- [x] Layer 1: official registry (`engine/layers/official.py`, `data/official_domains.json`, `data/brands.json`)
- [x] Layer 2: lookalike detector (`engine/layers/lookalike.py`)
- [x] Layer 2b: hidden URLs + attack code in URLs (`engine/layers/url_payloads.py`)
- [x] Layer 4: Cloudflare 1.1.1.2 DNS, OpenPhish, Safe Browsing, RDAP + certificate age (`engine/layers/intel.py`)
- [x] All points/thresholds in `engine/scoring.py`, every point has an EN + HI reason
- [x] `POST /scan` + `GET /health` with Host / Origin / pairing-token checks (`engine/api.py`)
- [x] Gemini explanations with template fallback; empty keys are skipped (`engine/explain.py`)
- [x] Tests (`pytest -q`) and lint (`ruff`) pass
- [ ] Founder tested the 3 demo URLs from PowerShell

## Phase 2: ML URL model (Layer 3)
- [x] `ml/features.py` (shared by training and engine): 25 lexical features from the raw URL only; scheme and leading `www.` ignored (label leaks in PhiUSIIL)
- [x] `ml/train.py`: HistGradientBoosting vs RandomForest vs LogisticRegression on PhiUSIIL
- [x] Metrics, confusion matrix, ROC, size + latency in `ml/results/` (`metrics.json`, `comparison.csv`, `confusion_matrix.png`, `roc.png`)
- [x] Bias check + fix: legitimate URLs had a path 0% of the time (phishing 28.2%), and were 100% `https://www.`. Before the fix all 5 check URLs scored 100; after, 3-16 (0 ML points)
- [x] Integrate as Layer 3 (`engine/layers/ml_model.py`): lazy-loaded, up to +30 (only when probability >= 0.5), never on an official domain, skipped if `ml/model.joblib` is missing
- [x] Tests (`python -m pytest -q`, 56 pass) and lint (`python -m ruff`) pass
- [ ] Founder ran `python ml/train.py` and checked the plots / table
- [ ] Founder tested Layer 3 via `POST /scan`

Notes
- `ml/model.joblib` is gitignored (`*.joblib`): run `python ml/train.py` once after cloning (about 2 min).
- scikit-learn pinned to 1.9.1: Windows App Control blocks a DLL in 1.10.0 on this PC.
- With the model loaded, the demo URL `http://203.0.113.7/verify-account` scores 70 (dangerous), not 40 (suspicious): rules 40 + ML 30. Tests stub the model, so they still expect "suspicious".
- Honest accuracy is lower than the 99% often quoted for PhiUSIIL, because those numbers use leaky columns (page content, https, www). Ours uses the URL string only.

## Phase 3: Message checker
- [x] `engine/message_check.py` + `POST /check-message` (token required, text 1-5,000 chars). Verdicts: safe / suspicious / scam (same 30 / 70 thresholds)
- [x] Links in the message (up to 5, with or without `http://`) go through the URL layers via `scanner.assess_url()`; the riskiest link adds its own score. Names like "Mr.Sharma" and email addresses are not treated as links
- [x] Scam phrase groups in `engine/scoring.py` (`MESSAGE_PATTERNS`), English + Hinglish + Devanagari: urgency +15, account-block threat +20, KYC/PAN/Aadhaar +25, OTP/PIN/CVV request +35, refund/prize +20, police/agency claim +20, "digital arrest" / arrest / drugs parcel +60, remote-control app / `.apk` +30. Each group counts once; the reason shows what matched
- [x] OTP safety tips ("Do not share your OTP", "OTP kisi ko mat batao") are not counted as requests
- [x] Gemini explanation with a message-specific prompt; only our reason sentences are sent, never the message text. Template fallback is never cached (only Gemini answers are). Message text is not stored
- [x] Tests (`python -m pytest -q`, 72 pass) and lint (`python -m ruff`) pass
- [ ] Founder tested the 3 demo messages from PowerShell

## Phase 4: Desktop app
- [x] `python -m engine` = Tk window (main thread) + pystray tray (`run_detached`) + uvicorn on a background thread (`engine/app.py`). Other threads update the UI only via `ui_call()` = `root.after(0, ...)`. Quit (tray) / Ctrl+C stops watcher → hashers → VirusTotal worker → API → tray → Tk, in that order
- [x] Port check: if 127.0.0.1:8000 is taken, an English + Hindi error dialog explains it and the app exits (plus a backstop if uvicorn fails later)
- [x] Window (`engine/ui/window.py`): History, Quarantine (Restore / Delete with confirmation), Email check (placeholder until Phase 6), Message check (runs `check_message` on a worker thread), Settings (watched folders, extra folder editable live, service status, greyed whole-PC switch)
- [x] Download guard (Layer 6, `engine/download_guard/`): watchdog + 2 s quiet timer per file (no polling), 2 hasher threads at below-normal priority, file policy from `docs/tech-stack.md` (ignore temp/0-byte, name tricks, magic bytes, Mark-of-the-Web → Layers 1-4, Authenticode via fixed PowerShell command with the path in an env var, SHA-256 in 1 MB pieces, > 5 GB rules incl. zip limits)
- [x] VirusTotal hash lookups only (no upload code), 4/min queue worker, SQLite cache (24 h found / 1 h not found); failures = unknown
- [x] File points in `engine/scoring.py` (founder-approved): double extension +50, type mismatch +40, right-to-left name +60, unsigned +10, bad signature +40, > 5 GB program +30, VirusTotal ≥ 3 engines +100 / 1-2 engines +40, download page = its own URL score. `com` added to the VirusTotal type list
- [x] Quarantine: `%LOCALAPPDATA%\PhishSecure\quarantine\<sha256>.quarantined`, read-only, SQLite row; Restore marks the hash trusted so it is not caught again
- [x] Notifications (plyer) for suspicious / dangerous files, English + Hindi
- [x] History: every checked file; websites and messages only when not safe; message text never stored; max 1,000 rows
- [x] Watched: Downloads (Windows known-folder API) + extra folder (default `C:\PhishSecureDemo`, created if missing)
- [x] Tests (`python -m pytest -q`, 115 pass) and lint (`python -m ruff`) pass; app smoke-tested (API /health 200, fake `test.pdf.exe` quarantined at 90, clean shutdown, second launch shows the port error)
- [ ] Founder tested (a) notepad copy as `invoice.pdf.exe` in Downloads
- [ ] Founder tested (b) EICAR in `C:\PhishSecureDemo` via VirusTotal

Notes
- Stop the standalone `uvicorn` window before `python -m engine`; both want port 8000.
- `python -m engine --tray` starts hidden in the tray (for start-with-Windows later). Without it the window opens on start.
- Windows Defender deletes EICAR on sight: add exclusions for `C:\PhishSecureDemo` and `%LOCALAPPDATA%\PhishSecure\quarantine` only while testing, then remove them.
- A copied (not downloaded) file has no Mark-of-the-Web, so no source-page check for it.
- Not in Phase 4: VirusTotal upload (needs consent gate), `/scan-file`, start-with-Windows, whole-PC switch / Pause (Phase 7).

## Phase 5: Chrome extension
- [x] Fix: History / Message check reason text wraps at the card's real width (was a fixed 600 px, cut off long Hindi lines); Settings tab now scrolls
- [x] `extension/manifest.json`: MV3, fixed `"key"` → ID `labojjnhjagomhppbjblnjejdgphhagi`, permissions exactly as in `docs/tech-stack.md`, strict CSP (`script-src 'self'`)
- [x] `config.EXTENSION_ID`; `config.json` gets it filled in when `extension_id` is empty (Phase 1-4 installs had ""). Origin/Host/token checks unchanged
- [x] `GET /pair-check` (token required, returns `{"paired": true}`) for the extension's Pair button
- [x] Navigation hook (`background.js`): `webNavigation.onBeforeNavigate` (main frame) → `POST /scan`; `onCommitted` + `tabs.onUpdated` catch redirects; stale answers ignored; dangerous → tab sent to `warning.html`
- [x] Badges per tab: SAFE (green) / WARN (yellow) / STOP (red) / OFF (grey, engine offline) / PAIR (grey) / … (checking); tooltip has the verdict word in English + Hindi and the score
- [x] Engine offline / timeout / error = grey badge, never blocks. Timeouts: health 2 s, scan 8 s, message 10 s
- [x] Warning page: 270° score dial, verdict chip, English + Hindi explanation, all reasons, "Go back to safety" (New Tab) and a small "Proceed anyway" link with confirm → host bypassed until Chrome closes (`chrome.storage.session`)
- [x] Popup (360 px): engine status, pairing box, current site verdict + top 3 reasons (updates live via `storage.onChanged`), message checker (`POST /check-message`), Unpair
- [x] No state in service-worker globals: token in `storage.local`, per-tab verdicts + bypass list in `storage.session`. Only `background.js` talks to the engine. All text via `textContent`
- [x] Settings tab: "Browser extension (pairing)" section with masked token, Show / Copy token, allowed extension ID
- [x] Extension icons from the tray drawing (`python -m tools.make_extension_icons`)
- [x] `tests/test_extension.py`: ID matches the key, permissions, no innerHTML/eval/remote URLs in extension code, our origin accepted + CORS, `/pair-check`, old config upgraded. Tests (`python -m pytest -q`, 123 pass) and lint (`python -m ruff`) pass
- [ ] Founder loaded the extension unpacked and paired it
- [ ] Founder tested `https://sbi.bank.in` (SAFE), `http://sbi-kyc-update.in/login` (blocked), `https://example.com/redirect?url=http://free-gift.top/claim` (WARN)

Notes
- Restart `python -m engine` after pulling Phase 5: the running app loaded the old `config.json` (empty `extension_id`) and has no `/pair-check`.
- The extension private key is in `%LOCALAPPDATA%\PhishSecure\extension_private_key.pem` (not in git, `*.pem` ignored). Unpacked loading doesn't need it; it is only needed to pack a `.crx` with the same ID.
- MV3 can't pause a page load, so the check races the page: a cached verdict wins easily; a first-time check (DNS, RDAP) can take 1-3 s, so a dangerous page may flash before the warning page replaces it.
- Every http/https navigation is sent to the local engine (127.0.0.1 only); what the engine sends outside is unchanged (domain to DNS / Safe Browsing / RDAP). Non-safe sites appear in the app's History.
- `scripting` permission is declared now (tech-stack list) but only used from Phase 7 (`content.js`).

## Phase 6: Email check (Layer 7)
- [x] `engine/email_check.py` (stdlib `email`, policy=default): headers only or a whole email; never rendered. No From address -> `NotAnEmail` (API 400 `not_an_email`)
- [x] Sender checks from the **top** `Authentication-Results` header only (a scammer can add fake ones lower down); comments `( ... )` ignored; one passing DKIM signature is enough; `Received-SPF` used when SPF is missing
- [x] From vs Reply-To vs Return-Path compared by registered domain; brand in the display name ("SBI Alerts") on a non-official domain; sender domain through Layers 1 + 2 (offline); Received hops (count + first server, information only)
- [x] Body links (HTML `href` + plain text, attachments skipped) through Layers 1-4, first link of each site, max 5; the riskiest adds its own score (same as the message checker, now shared via `message_check.check_links` / `link_reason`)
- [x] Email points in `engine/scoring.py` (founder-approved, Phase 6; the PRD gives no numbers): SPF fail +20, SPF softfail +10, DKIM fail +20, DMARC fail +30, Reply-To on another domain +20, Return-Path on another domain +10, brand in sender name on a wrong domain +40, sender domain = its own L1+L2 score. Plain-language EN + HI texts (no "SPF/DKIM" jargon)
- [x] `POST /check-email` (token + Origin + Host checks, body `raw` <= 1 MB). Gemini gets only our reason sentences (they name domains), never the email, subject or addresses
- [x] History: not-safe emails only, stored as "Email: from <domain>" + reasons. History tab now re-reads the list every time it is clicked (Gmail checks arrive from the API thread)
- [x] App Email check tab: paste box (with a Gmail "Show original" hint), "Check email", "Open .eml file…" (read only, 1 MB limit), result card with chip, EN + HI explanation, all reasons. Message and email results share one card builder
- [x] Gmail banner: `extension/gmail_original.js` + `gmail_banner.css`, content script only on `https://mail.google.com/*` with `view=om` in the address. Reads `<pre id="raw_message_text">` (fallback: longest `<pre>` containing "From:"), waits with a MutationObserver (max 10 s, no polling), sends it to `background.js` -> `POST /check-email` (15 s timeout). States: checking / result / not paired / engine offline / not an email. Close button, top 3 reasons + "Show more"
- [x] `background.js`: `checkEmail` accepted only from a tab whose real URL is `mail.google.com` with `view=om`; content scripts can send nothing else (all other messages need our own extension pages)
- [x] Fixtures (fictional domains only, documentation IPs): `tests/fixtures/spoofed_sbi_alerts.eml` (dangerous, 100) and `tests/fixtures/clean_email.eml` (safe, 0)
- [x] Fix: addresses ending in something not in the Public Suffix List (`.example`, `.test`) collapsed to "example"; now the last part is used as the ending (`ParsedURL.suffix_known` = False), and the message checker still needs a real ending for bare links ("Mr.Sharma" is not a link)
- [x] Tests (`python -m pytest -q`, 152 pass) and lint (`python -m ruff`) pass; Email tab smoke-tested (spoofed fixture, "not an email" message, History card)
- [x] Founder decisions (Phase 6, 2026-12-10):
  - Email points approved as proposed (values above)
  - Gmail `content_scripts` entry approved (`https://mail.google.com/*` + `view=om` only; permissions and `"key"` unchanged)
  - Raw-email flow approved: the Show original text goes only to the app on this PC (127.0.0.1); only reason sentences (with domains) may go to Gemini
- [ ] Founder tested the app tab: both fixtures via "Open .eml file…", and pasted headers
- [ ] Founder reloaded the extension and tested the Gmail "Show original" banner

Notes
- Reload the extension in `chrome://extensions` (version 0.6.0) and restart `python -m engine` after pulling Phase 6.
- Manifest change: a `content_scripts` entry for Gmail's "Show original" page (planned in `docs/tech-stack.md`). Permissions and `"key"` are unchanged.
- New data flow: on "Show original" the raw email goes to the app on this PC only (127.0.0.1). Link and sender domains go out exactly like `/scan` and `/check-message` (DNS, Safe Browsing, RDAP), and the reason sentences (with domains) go to Gemini when it is configured.
- Drag-and-drop of `.eml` files is not built (Tk has no native drop support without an extra library); the "Open .eml file…" button does the same job.
- Real banks often send alerts from a different domain than their website (e.g. a `.net` alerts domain). If such a domain is not in `data/official_domains.json`, a real alert with the bank's name gets "brand in sender name" (+40, suspicious). Add verified alert domains to the list.
- The ML model is unreliable on endings it never saw (`.example`): `https://library.college-mail.example/my-loans` got +30 (99%). The clean fixture uses `https://collegemail.example/loans` (0). Tests stub the model.
- Gmail's "Show original" HTML is not documented by Google; if the banner says it can't find the email text, Gmail changed the page.

## Phase 7a: Finishing (page check, demo, test set, benchmarks, README)
- [x] Layer 5 page check (`engine/layers/page.py`): password box + brand in the page title on a non-official site +30; a form that POSTs to another registered domain +15 (counted once per page). Official sites (Layer 1) are never checked. Points + EN/HI texts in `engine/scoring.py`. The other site's name is left out of the reason text, so no new page data can reach Gemini
- [x] Brand in title: short brands (<= 4 letters) only as a whole word ("Praxis" is not "Axis"); longer brands also match with spaces removed ("Bharat Demo Bank" -> `bharatdemobank`)
- [x] `POST /check-page` (same token / Origin / Host checks; title <= 300 chars, <= 10 form targets, extra fields rejected) -> `scanner.scan_page()`: URL verdict (usually cached) + page reasons, re-scored. Not cached (the page can change); title and form addresses are not stored. Not-safe results go to History
- [x] `extension/content.js`: reads only the title, "is there a password box" and the POST forms' full action addresses. Injected by `background.js` with `chrome.scripting.executeScript` on `webNavigation.onCompleted` (main frame), only when the URL verdict is in, not dangerous and not official. Also started when a slow URL verdict arrives after the page already finished loading. Dangerous -> warning page (the "Proceed anyway" bypass still applies). **No manifest permission added** (`scripting` + `<all_urls>` were already declared); not added to `content_scripts` either. Manifest version 0.7.0
- [x] Fictional brand: `"bharatdemobank": "Bharat Demo Bank"` in `data/brands.json`; its only official domain is `bharatdemobank.example` (reserved, RFC 2606)
- [x] Demo page `demo/bharat_demo_bank/` (original green/marigold design, "BDB" monogram, a "Fictional demo page" strip; form posts to `https://bdb-secure-verify.example/collect`, `demo.js` cancels the submit). `python -m tools.demo_site [--chrome]` serves it on 127.0.0.1:8080 only; `--chrome` opens a separate Chrome profile with `--host-resolver-rules` mapping `bdb-netbanking-kyc.test` and `netbanking.bharatdemobank.example` to it (no admin, no system change). Hosts-file alternative in README
- [x] Demo scores: `http://bdb-netbanking-kyc.test/verify-account/login` URL alone = 30 rules (+ ML ~28 with the model) -> WARN; after the page loads +30 +15 -> 75 without ML / 100 with ML -> warning page. `http://netbanking.bharatdemobank.example/` = official -> SAFE, page check skipped
- [x] `data/test_urls.csv`: 40 URLs (20 real legitimate sites on official domains; 20 phishing-style on `.example` / `.test` / `.invalid` names and RFC 5737 documentation IPs, never real phishing). `tests/test_url_accuracy.py` runs L1 + L2 (+ L3 if the model exists), prints the table and saves `ml/results/test_urls_results.csv` (+ per-URL `test_urls_detail.csv`). Rules: accuracy 0.95, precision 1.0, recall 0.90, F1 0.947 (TP 18, FP 0, TN 20, FN 2) after the subdomain-brand fix below (was 0.925 / 1.0 / 0.85 / 0.919, FN 3). Rules + ML: 1.0 on all four
- [x] `docs/benchmarks.md`: measured on this laptop (Ryzen 5 5600H). `/scan` 222 ms uncached / 12 ms cached (median of 20), model 155 KB, load 136-162 ms (+1.2-1.5 s scikit-learn import), predict ~1 ms, SHA-256 1 GB 1.10 s, idle RAM 124 MB working set, 167 tests (173 after the subdomain fix)
- [x] README rewritten: install, run, load + pair the extension, demo steps, demo page, commands (all `python -m`)
- [x] Fix (found by the accuracy test): a brand used as a whole subdomain label or hyphen-separated word on an unofficial site (`sbi.secure-login.example`, `hdfcbank.verify-kyc.example`, `sbi-kyc.portal.example`) now gets Layer 1's `brand_unofficial` +60 (`official.find_subdomain_brand`). Exact words only: `sbin`, `kotakmahindra`, `praxis` are not matched. Official domains and their subdomains are checked first and stay official. Layer 2's looser `brand_in_subdomain` +10 is skipped when this fires (no double count), and Layer 2 still checks the site name for lookalikes (`sbi.icicbank.example` gets both). `login.axisbank.verify-account.example` went from 25 (missed) to 75
- [x] Tests (`python -m pytest -q`, 173 pass) and lint (`python -m ruff`) pass
- [ ] Founder reviewed the `data/official_domains.json` recommendations (see the Phase 7a report; nothing was deleted)
- [ ] Founder restarted `python -m engine`, reloaded the extension (0.7.0) and ran the demo page

Notes
- The rules + ML score of 1.0 is flattering: the model gives high phishing scores to almost any URL on an ending it never saw (`.example`, `.test`), and all phishing rows use such endings (the only safe choice). Quote the rules-only row as the honest figure, and the ML numbers from `ml/results/metrics.json`.
- The rules now miss 2 phishing rows on purpose: two "no brand, few signs" pages (15 each). Layers 3-5 exist for these.
- Possible false positive of the subdomain rule: a real third-party site that puts a brand word in a subdomain (e.g. a support portal like `<brand>.helpdesk-vendor.com`) now scores 60 (suspicious) instead of 10. Add such a domain to `data/official_domains.json` only after verifying it.
- The page check runs once when the page has finished loading. A password box added later by the page's scripts (single-page apps) is not seen. Pages Chrome doesn't let extensions script (Chrome Web Store, error pages) are skipped.
- Reload the extension (0.7.0) and restart `python -m engine` after pulling: the running app has no `/check-page`, and the extension simply keeps the URL verdict until it does.

## Phase 7b: "Protect my whole PC" (DNS switch)
- [x] `engine/dns_helper_elevated.py`: the ONLY code that runs as admin. Started as `pythonw.exe -I -B <helper> on|off <data folder>` through UAC (`ShellExecuteExW`, verb `runas`). Standard library only. Fixed PowerShell commands only (`LIST` / `SET` / `RESET` / `CLEAR_CACHE` constants); the two values a command needs (connection number, server list) go in through environment variables after Python checks them (whole number; every server parsed by `ipaddress`). PowerShell started by its full `%SystemRoot%` path, never through PATH. The helper finds the connections itself; the app passes no adapter data
- [x] On: back up first (`%LOCALAPPDATA%\PhishSecure\protect_backup.json`, keyed by connection GUID, written atomically), then `Set-DnsClientServerAddress` with 1.1.1.2, 1.0.0.2, 2606:4700:4700::1112, 2606:4700:4700::1002 (IPv4 pair only if Windows refuses IPv6 on that connection), then `Clear-DnsClientCache`. The backup records what the user TYPED IN (registry `NameServer`, IPv4 + IPv6), so "automatic (DHCP)" is restored as automatic, not frozen to the router's address. A connection already in the backup is never backed up again (the Cloudflare values can't overwrite the originals). Nothing connected = nothing changed, no backup
- [x] Off: for each backed-up connection (found again by GUID, as numbers change after a restart) `-ResetServerAddresses`, then the user's own servers if they had any; clear cache; delete the backup. If any connection fails, the backup is kept so nothing is lost. Unplugged connections are skipped and reported
- [x] Only connected, non-VPN, non-virtual connections are changed (VPN words: Surfshark/OpenVPN/WireGuard/... ; VirtualBox/VMware/loopback/WSL skipped). On this laptop: only `Wi-Fi` (Surfshark and VirtualBox adapters are left alone)
- [x] No Windows DoH: no DoH cmdlet is ever run (Windows could switch to Cloudflare's unfiltered DoH template)
- [x] `engine/dns_switch.py` (app side, not admin): waits for the helper on a background thread (`WaitForSingleObject` on the process handle, no polling, 180 s limit). UAC "No" = nothing changed, shown as such. Verification lookup after switching on: Windows' own resolver (`getaddrinfo`, 5 s) for Cloudflare's test name `malware.testcategory.com`: `0.0.0.0` = "the malware filter is working"; a real address = VPN / other software answers DNS -> warning (toast + Settings). Connected VPNs are always listed with a plain-language warning
- [x] Pause 10 minutes: "off" now + a one-shot `threading.Timer`; when it fires, a toast says a Windows prompt is coming, then "on". "Turn back on now" button while paused. Quit while paused cancels the timer (DNS is already the user's own)
- [x] New connections (event-driven): `NotifyIpInterfaceChange` callback -> 3 s quiet timer -> re-read; if protection is on and a connected non-VPN connection isn't using Cloudflare, a toast announces it and the switch runs "on" (one UAC prompt). Each connection is offered once per session (declining never loops)
- [x] Quit (tray -> Quit or Ctrl+C): the user's own DNS is restored FIRST (one UAC prompt), then the rest shuts down. If the user clicks No or it fails, an EN + HI message explains how to restore later; the backup stays, so the switch shows "on" at the next start
- [x] Settings tab: working switch, Pause 10 minutes / Turn back on now, status lines in English + Hindi (on / off / paused until HH:MM / waiting for Windows permission / clicked No / failed / VPN warning / filter checked). Tray menu: "Protect my whole PC" (ticked when on) and "Pause protection 10 minutes"; tray tooltip shows "whole PC on / paused"
- [x] Tests (`tests/test_dns_switch.py`, 30 tests): fixed commands, checked values, tampered backup refused, backup-before-change, never overwriting the original backup, IPv6 fallback, exact restore (DHCP vs typed-in, new connection numbers), failed restore keeps the backup, helper arguments, UAC "No", no prompt when there is nothing to undo, quit restores, pause/resume, new-connection prompt once, VPN warning. `conftest.py` makes the real `run_elevated` and `run_powershell` raise in every test, so no test can show a UAC prompt or change DNS. Read-only listing checked on this laptop
- [x] Tests (`python -m pytest -q`, 203 pass) and lint (`python -m ruff`) pass. No elevated command was run during the build
- [ ] Founder tested switch on / verify / off, Pause, quit-restores, UAC "No" (steps in the Phase 7b report)

Notes
- Founder's DNS before testing (2026-12-10): Wi-Fi = automatic (DHCP), `192.168.0.1`; `malware.testcategory.com` -> `104.18.4.35` / `104.18.5.35` (not filtered).
- Known limits (for the viva): (1) the helper file lives in the project folder on the Desktop, which the user can write to; a real installer would put it in Program Files so only admins can change the code that UAC runs. (2) The backup file is in `%LOCALAPPDATA%` (as in `docs/tech-stack.md`), also user-writable; the helper accepts only valid IP addresses from it, so the worst a tampered file can do is set other DNS servers after a UAC prompt. (3) If Windows shuts down or the app is killed while protection is on, DNS stays on Cloudflare (safe) and the switch shows "on" at the next start. (4) Over-the-shoulder UAC (a standard account typing an admin password) is not supported: the helper writes to the admin's own `%LOCALAPPDATA%`.
- Chrome's own "Use secure DNS" can bypass Windows DNS. The extension still checks every website; the whole-PC switch is for the other apps.
- Not done from PRD L4a: "skip the engine's own 1.1.1.2 query when the switch is on". The engine still asks 1.1.1.2 directly (same single provider, one query per new domain, cached 1 h). Using Windows' resolver instead would need a lookup without a timeout (`getaddrinfo`), which breaks the "every network call has a timeout" rule.

## Phase 8: Public-release prep (bring-your-own API keys)
- [x] `engine/api_keys.py`: key lookup = environment / `.env` first (empty value = not set), then Windows Credential Manager (`keyring`, service `PhishSecure`). Never raises (any keyring problem = "no key"); keyring imported lazily; only the error type is ever logged; keys are never put in `os.environ`, `config.json`, logs or History. Cached keyring read, cleared on Save / Remove, so a saved key works from the next check with no restart
- [x] `engine/config.py`: `get_settings()` reads through `api_keys`. Gemini model = env `GEMINI_MODEL`, then Settings box (`config.json` `gemini_model`, not secret), then `DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"` (the founder's choice; the alias `gemini-flash-latest` was not in their key's model list; the Model box stays so it can be changed). MIT `LICENSE` added (Arjun Sharma and Varishtha Joshi); README clone URL uses `YOUR-USERNAME`
- [x] Settings → **API keys (optional)**: per service a masked box + Save / Remove / Test + EN/HI status (active from .env / active from Credential Manager / not set). The box is emptied after Save. Remove only deletes the Credential Manager copy (a `.env` key is explained, not touched). Test runs on a background thread (`engine/key_check.py`): Gemini "Reply OK", Safe Browsing `example.com`, VirusTotal lookup of the public EICAR hash; 10 s timeouts; plain-language results (works / rejected / limit used / offline / model not found)
- [x] First-run card in Settings (EN + HI): the app already protects without keys, and what each key adds. Hidden once any key is active, or after "Got it" (`keys_card_dismissed` in `config.json`)
- [x] `keyring==25.7.0` added to `requirements.txt`. Import and a save / read / delete round-trip checked under Windows App Control (Python 3.14.10, backend `WinVaultKeyring`); its dependencies are pure Python (pywin32-ctypes, jaraco.*, more-itertools)
- [x] Tests: `tests/test_no_keys.py` (scan, safe scan, file check, message check, email check, `/health`, all with empty keys: no errors, template EN + HI text, no Gemini / VirusTotal / Safe Browsing call is made) and `tests/test_api_keys.py` (env beats keyring, empty env falls through, save / remove effect at once, bad values refused, broken keyring = no key, key never in `config.json` / logs / `repr` / `os.environ`, Test button status mapping). `tests/conftest.py` gives every test an empty in-memory Credential Manager: no test reads or writes the real one. **248 pass** (207 before), ruff clean
- [x] ML model: `.gitignore` exception `!ml/model.joblib` (158,748 bytes), so a fresh clone has Layer 3. README explains the pinned scikit-learn 1.9.1, the pickle caveat and the retrain steps
- [x] README: Setup (clone, venv, `python -m pip install`, `python -m engine`, extension, `.env` or Settings), Getting API keys (optional), What works without keys, never-commit-`.env` note. `docs/security.md` and `docs/tech-stack.md` updated
- [x] Secret scan (all 12 commits incl. reflog + working tree; script printed locations only): no `AIza…` key, no 64-hex key, no pairing token, no private-key header in any commit. `.env` is ignored and was never committed; `.env.example` is the only env file ever added. No `.pem` / `.key` / `.db` / `config.json` ever committed. `extension/manifest.json` `"key"` is a public key (`MIIBIj…`). The only hits were this phase's own files (a test dummy shaped like a Google key, fixed; the public EICAR hash in `key_check.py`)
- [ ] Founder: click through Settings → API keys in the real window (Save → status turns Active with no restart, Test, Remove, first-run card appears with no keys)
- [ ] Founder: decisions listed in the Phase 8 report (screenshots with personal data, report PDF, commit email, Gemini default model, licence, branch name)

Notes
- `report/screenshots/app_settings.png` shows the OLD Settings tab ("Services: ready"). Retake it if the report should show the new API keys section.
- A pattern scan can't find a key with no recognisable shape. `.env` was never opened (founder's rule), so its real values were not compared with the history.

## Future scope
- Scareware lock detector (founder decision 2026-12-10: not built). Would detect fake "your PC is infected" pages that trap the user (fullscreen + keyboard lock, repeated alert/confirm dialogs, Back-button hijack, `beforeunload` traps, "call support" text with a phone number) and close the tab when 2 or more signals fire.
- Page check for password boxes that appear after loading (a MutationObserver in `content.js`).

## Decision 2026-12-10: the ML model alone can never make a URL suspicious
- Seen in History: `https://claude.ai/chat/<id>` scored Suspicious 30/100 from Layer 3 alone ("100% match"), with no other signal. The model only judges a link's shape, and a long random ID on a normal site looks like phishing to it.
- Rule (`engine/scoring.py`, `ML_ALONE_MAX_POINTS = SAFE_BELOW - 1` = 29, applied in `apply_ml_alone_cap()` inside `total_score()`): if no other layer added points, the ML points are capped at 29 (reason text kept), so the verdict stays safe. If any other layer added points, the model keeps its full points (up to +30) as before.
- The L4c domain-age gate still uses the raw sum, so an ML-only 30 still triggers the domain-age check (a brand-new domain adds its points as before). Layer 5 (`scan_page`) asks the model again for its full points when the page check adds points.
- Tests: long random-ID URL on a normal domain stays safe (29); `http://sbi-kyc-update.in/login` still dangerous; the Bharat Demo Bank login page still dangerous (ML keeps +30). `test_urls` accuracy re-run: unchanged (rules 0.95, rules+ML 1.0, 0 FP), since every ML-flagged phishing row also has rule points. 207 tests pass, ruff clean.
