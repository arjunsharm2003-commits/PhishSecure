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

## Phase 7: Finishing
- [ ] Layer 5 page check
- [ ] "Protect my whole PC" DNS switch
- [ ] Scareware lock detector (only if confirmed)
- [ ] `data/test_urls.csv` + full tests
- [ ] Fictional "Bharat Demo Bank" demo page
- [ ] README update
