# Product Requirements Document: PhishSecure

> Generated 2026-12-09 from `docs/brief.md`. Agents should consult this file to understand *what* to build and *why*. `tech-stack.md` covers *how*.

## 1. Overview

PhishSecure protects Indian internet users from fake bank websites, scam messages, spoofed emails and dangerous downloads, and explains every warning in plain English and Hindi. **PhishSecure Desktop** (a Windows tray app) runs the scanning engine, watches the Downloads folder, quarantines bad files and controls a system-wide DNS switch. The **PhishSecure Browser Companion** (a Chrome extension) asks the desktop app about every website before it loads and shows the warning page.

**Target users:** everyday Indian internet users who bank online, use UPI and receive SMS, WhatsApp messages and emails.

**Problem this solves:** most fraud starts with a convincing fake. Existing free tools only block already-reported sites and rarely explain why. PhishSecure catches brand-new scams through India-specific rules (RBI's `.bank.in`), lookalike detection and an ML model, and explains every verdict.

## 2. Goals & success criteria

- A dangerous link is blocked **before the page renders**, with a score and reasons.
- Every verdict comes with at least one human-readable reason and an English + Hindi explanation.
- A malicious download (the EICAR test file) is quarantined within seconds of finishing, with a notification.
- The ML model reports real accuracy, precision, recall, F1 and a confusion matrix on the PhiUSIIL test split.
- The app idles at about 0% CPU, and stays under about 200 MB of RAM with the model loaded.
- Core link checks (Layers 1–3) still work offline.
- The 7-step demo (see section 6) runs end to end on the demo laptop.

## 3. Core features (v1 scope)

### Scoring

Points add up and are capped at 100. **< 30 safe · 30–69 suspicious · ≥ 70 dangerous.** Run the cheapest checks first and stop early once the verdict is certain: cache → Layers 1–2 → DNS → ML → feeds → domain info.

| # | Feature | Description | Priority |
|---|---|---|---|
| L1 | Official registry | Allow-list of real bank/UPI/gov domains (`data/official_domains.json`). `.bank.in`, `.gov.in` and `.nic.in` are trusted unless other layers disagree. **Bank/brand name on a domain that is neither allow-listed nor `.bank.in` → +60.** | Must |
| L2 | Lookalike detector | Skeleton match (rn→m, vv→w, cl→d, 0→o, 1→l, Unicode confusables such as Cyrillic а→a) **+75**; one edit from a brand +45; punycode +35; IP host +30; `@` in URL +20; pressure keywords up to +20; risky TLD +15; brand in subdomain, ≥2 hyphens or >4 subdomain levels +8–10 each. | Must |
| L2b | Hidden-URL checks | Unpack URLs hidden in query parameters (`?url=`, `?redirect=`, `?next=`, …) and score the inner URL too (open-redirect abuse). Flag attack payloads in the URL (`<script`, `javascript:`, `onerror=`, encoded variants). | Must (≈15 min) |
| L3 | ML URL model | HistGradientBoosting on lexical URL features, trained on PhiUSIIL. Probability contributes **up to +30**. | Must |
| L4a | DNS reputation | **One provider only: Cloudflare 1.1.1.2.** One query per new domain, cached 1 h. Answer `0.0.0.0` → **+60**. Timeout/SERVFAIL = unknown, never "blocked". Skipped when the whole-PC switch is on (Windows already resolves through 1.1.1.2; the system answer is used instead). | Must |
| L4b | Threat feeds | Google Safe Browsing v4 and the OpenPhish feed. A hit sets the score to **100**. | Must |
| L4c | Domain info | Only if the score is 30–69: domain under 30 days old (RDAP/WHOIS) +25; TLS certificate under 7 days old +10. | Must |
| L5 | Page check | From the content script: a password field plus a brand in the title on a non-official domain +30; a form posting to another domain +15. | Should |
| L6 | Download guard | The desktop app watches the Downloads folder, hashes finished files, looks up VirusTotal, runs local file checks and quarantines bad files. Full policy in `tech-stack.md` §File policy. | Must |
| L7 | Email check | Paste headers or drop/open a `.eml` file in the app. Checks SPF/DKIM/DMARC results, From vs Return-Path vs Reply-To, the Received hops, a brand in the display name on a wrong domain, and all links via Layers 1–4. | Must |
| L7b | Gmail one-click | The extension runs only on Gmail's "Show original" page (`view=om`), sends the raw message to the app and shows a verdict banner. | Should |
| W | Warning page | A full-screen block page: score dial, reasons, English + Hindi explanation, "Go back to safety", and a small "Proceed anyway" link that adds a session-only bypass. | Must |
| X | Explanations | Gemini turns the reasons into one English and one Hindi sentence, cached per domain. If Gemini is unavailable, fall back to template text. | Must |
| M | Message checker | Paste an SMS/WhatsApp message (Hinglish too) → scam / suspicious / safe with reasons. | Should |
| T | Tray app | Starts with Windows, tray icon with status, notifications, and an app window with History, Quarantine, Email check, Message check and Settings. | Must |
| Q | Quarantine | Bad files are moved to the app's quarantine folder (renamed and made non-executable), with restore/delete from the app window. | Must |
| P | "Protect my whole PC" | A switch in Settings and the tray menu that sets Windows DNS to Cloudflare 1.1.1.2 (IPv4 + IPv6) via an elevated helper, with backup/restore, re-apply on new adapters, "Pause 10 minutes", and a VPN warning. | Should |
| S | Scareware lock detector | **PENDING CONFIRMATION.** Detects fake "your PC is infected" pages that trap the user: fullscreen + keyboard lock, repeated alert/confirm dialogs, history flooding (Back-button hijack), `beforeunload` traps, "call support" text with a phone number. When ≥2 signals fire, exit fullscreen, close the tab from the extension and show the warning page. | Should (if confirmed) |

**Cut order if behind schedule:** S → L7b → L5 → M → P. Never cut L1–L4, L6, L7 paste/upload, W, X or T.

## 4. Explicitly out of scope

- Any website or hosted web service
- Gmail API / OAuth, automatic inbox scanning, Outlook integration
- Querying more than one DNS resolver
- Kernel/minifilter drivers, or blocking a file before it can run
- Running, sandboxing or deobfuscating page JavaScript (dynamic analysis)
- Checking where a page sends data / blocking third-party requests (future scope)
- HTTPS interception, root certificates, local DNS proxy
- Firefox, Edge, Android, iOS, macOS, Linux
- User accounts, cloud sync, telemetry
- Battery/power-saving exceptions to scanning

## 5. Screens & interfaces

| Surface | Purpose | Key elements |
|---|---|---|
| `extension/warning.html` | Block page for dangerous URLs | Score dial, verdict, reasons with points, English + Hindi sentences, Go back / Proceed anyway |
| Extension popup | Current-site status + quick tools | Verdict badge for the current tab, "Check a message" box, engine online/offline |
| Gmail "Show original" banner | Email verdict inside Gmail | Verdict, top reasons, link to the full result in the app |
| App window: History | What was checked or caught | Table of URL/file/email, verdict, time, reasons |
| App window: Quarantine | Manage caught files | File, original path, detections, Restore / Delete |
| App window: Email check | Paste or drop headers / `.eml` | Input area, result with reasons |
| App window: Message check | Paste an SMS/WhatsApp message | Input area, verdict |
| App window: Settings | Toggles and status | Whole-PC switch, Pause 10 min, VirusTotal upload consent default, API key status |
| Tray menu | Quick control | Status, Open PhishSecure, Protect whole PC on/off, Pause, Quit |
| Local API (`127.0.0.1:8000`) | Extension ↔ app | `POST /scan`, `/check-message`, `/check-email`, `/scan-file`, `GET /health`, `GET /docs` |

## 6. User flows

1. **Link click:** the user clicks a link → the extension intercepts the navigation → `POST /scan` → safe: green badge, page loads · suspicious: yellow badge · dangerous: tab redirected to `warning.html` before the page renders.
2. **Download:** the file finishes (temp file renamed) → the watcher fires → real type + local checks → SHA-256 → cache → VirusTotal lookup (risky types) → malicious: moved to quarantine, with a notification.
3. **Email:** the user clicks "Show original" in Gmail → the banner shows the verdict. Or: paste headers / drop `.eml` into the app → verdict with reasons.
4. **Demo script:** real SBI site (green) → fake "SBI KYC" link (blocked, Hindi reason) → fictional-bank login page (L5) → "digital arrest" SMS (scam) → EICAR download (quarantined) → spoofed email via Show original → whole-PC switch on, a known bad domain fails in every app.

## 7. Non-functional requirements

- **Performance:** idle CPU ≈ 0% (event-driven, no polling); rule layers ≈ 16 µs/URL; ML ≈ 0.6 ms/URL; SHA-256 in 1 MB chunks (≈30 MB RAM regardless of file size); ML model lazy-loaded; RAM < 200 MB; the `/scan` p95 for a cached or offline verdict < 50 ms.
- **Accessibility:** the warning page and popup are keyboard navigable, have visible focus and WCAG AA contrast, and never use colour as the only signal (always show the verdict word).
- **SEO:** not applicable.
- **Browser/device support:** Chrome (current stable) on Windows 11. Python 3.11+.
- **Resilience:** if the engine is offline, the extension shows a grey "engine offline" badge and never blocks browsing. Every network call has a timeout and fails to "unknown", never to "dangerous".
- **Explainability:** every point added to a score has a reason string.

## 8. Open questions

- **Scareware lock detector (S):** in v1 or future scope? Currently written as "Should, pending confirmation".
- **Design system:** colours and fonts are defaults (see `design-system.md`). Confirm or adjust.
- **Report metrics:** re-measure performance on the demo laptop. The figures above come from a test server with synthetic data.
