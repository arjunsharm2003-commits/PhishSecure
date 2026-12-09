# Claude Code Instructions: PhishSecure

PhishSecure protects Indian users from phishing sites, scam messages, spoofed emails and malicious downloads, and explains every verdict in English and Hindi. It's a **Windows desktop tray app (Python)** that runs the scanning engine and a localhost API, plus a **Chrome MV3 extension (vanilla JS)** that checks each URL before it loads. B.Tech major project, solo founder, ~24 h build. The founder must be able to explain every file in a viva, so favour simple, readable, commented code over cleverness.

## Commands

| Task | Command |
|---|---|
| Install | `python -m venv .venv && .venv\Scripts\activate && python -m pip install -r requirements.txt` |
| Run app | `python -m engine` |
| API only | `python -m uvicorn engine.api:app --host 127.0.0.1 --port 8000 --reload` |
| Train model | `python ml/train.py` |
| Test | `python -m pytest -q` |
| Lint | `python -m ruff check . && python -m ruff format --check .` |
| Extension | Load unpacked from `extension/` in `chrome://extensions` |

## Stack

Python 3.11+ · FastAPI/uvicorn on 127.0.0.1:8000 · CustomTkinter + pystray + plyer · watchdog · SQLite · scikit-learn HistGradientBoosting · dnspython (Cloudflare 1.1.1.2 only) · google-genai · Chrome MV3 extension in vanilla JS, no build step. Full detail: `docs/tech-stack.md`.

## Build in phases, stop after each for the founder to test

1. Engine: Layers 1, 2 (+ hidden-URL checks), 4 + `POST /scan` + Gemini explanations with a template fallback
2. ML: `ml/features.py`, `ml/train.py`, metrics/plots in `ml/results/`, integration as Layer 3
3. `POST /check-message`
4. Tray app + app window + download guard (Layer 6) + quarantine
5. Chrome extension: navigation hook, warning page, popup, pairing token
6. Email check (Layer 7): app paste/upload, then Gmail "Show original" banner
7. Layer 5 page check, whole-PC DNS switch, scareware detector (only if confirmed), tests, fictional demo page, README

Cut order if behind: scareware → Gmail one-click → Layer 5 → message checker → whole-PC switch.

## Conventions

- Scoring points and thresholds are defined in `docs/PRD.md` §3. Keep them in **one** `engine/scoring.py` config, and give every point a reason string.
- **ONE DNS provider only: Cloudflare 1.1.1.2.** Never add Quad9/Google/OpenDNS or parallel resolver queries.
- Event-driven only: no `while True: sleep()` polling loops anywhere. Cache aggressively (SQLite). Cheapest checks first, stop early.
- Tk owns the main thread. uvicorn, watchdog, hashers and the VT queue run on background threads; UI updates go through `root.after`.
- `ml/features.py` is shared by training and the engine. Never duplicate feature code.
- No battery/power-saving exceptions to scanning. File policy is in `docs/tech-stack.md`.
- Every network call has a timeout; a failure means "unknown", never "dangerous", never a crash.
- Extension: vanilla JS, no frameworks, no CDN/remote code, `textContent` not `innerHTML`, no state in service-worker globals.
- User-facing text is plain language; the Hindi line appears under the English one. Design tokens: `docs/design-system.md`.

## Boundaries

- Ask before changing: the API origin/token/Host checks, the elevated DNS helper, quarantine logic, the VirusTotal upload consent gate, manifest permissions/`"key"`, and anything that sends new data off the device.
- Never commit `.env`, datasets, quarantine samples or keys. Never download real malware; use the EICAR test file.
- The demo phishing page uses only the fictional "Bharat Demo Bank". Never copy a real bank's design.
- Don't add out-of-scope features (`docs/PRD.md` §4) even if they seem helpful.

## Reference docs

- Product requirements: `docs/PRD.md`
- Tech stack detail: `docs/tech-stack.md`
- Design system: `docs/design-system.md`
- Security requirements: `docs/security.md`
- Source brief and decisions: `docs/brief.md`

<!-- This file is self-contained for Claude Code and does not import an AGENTS.md from elsewhere. An equivalent AGENTS.md exists in the sibling Antigravity-Codex/ folder, so the shared sections above (stack, conventions, boundaries) now live in two places. Update both when the project changes, or they will drift apart. -->
