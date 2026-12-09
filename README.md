# PhishSecure

PhishSecure protects Indian internet users from fake bank websites, scam messages, spoofed emails and dangerous downloads, and explains every warning in plain English and Hindi. It is a Windows desktop tray app (the scanning engine) plus a Chrome extension that checks every website before it opens.

## Getting started

```bash
python -m venv .venv && .venv\Scripts\activate && python -m pip install -r requirements.txt
python ml/train.py        # first time only: trains the URL model
python -m engine          # starts the tray app, local API and download guard
```

Then in Chrome, go to `chrome://extensions` → Developer mode → **Load unpacked** → select `extension/`, and pair it from PhishSecure → Settings.

Create a `.env` file in the project root (it's never committed):

```
GEMINI_API_KEY=...
GEMINI_MODEL=...          # current Flash model name from Google AI Studio
SAFE_BROWSING_KEY=...
VT_API_KEY=...
```

Accounts needed: Google AI Studio (Gemini), Google Cloud (Safe Browsing API), VirusTotal (free community account). Dataset: download the PhiUSIIL Phishing URL dataset from the UCI Machine Learning Repository into `ml/data/`.

## Scripts

| Command | Description |
|---|---|
| `python -m engine` | Run the full app (tray, API, watcher) |
| `python -m uvicorn engine.api:app --host 127.0.0.1 --port 8000 --reload` | API only, for development |
| `python ml/train.py` | Train and evaluate the URL model |
| `python -m pytest -q` | Run tests |
| `python -m ruff check . && python -m ruff format --check .` | Lint |

## Project structure

- `engine/` — Python desktop app: API, detection layers, download guard, email/message checks, DNS switch, tray + window
- `extension/` — Chrome MV3 extension (vanilla JS)
- `ml/` — feature extraction, training script, model, results
- `data/` — official domains, brand list, labelled test URLs
- `docs/` — PRD, tech stack, design system, security

## Tech stack

Python 3.11 + FastAPI + CustomTkinter + scikit-learn, with a vanilla-JS Chrome MV3 extension. See `docs/tech-stack.md` for detail.

B.Tech CSE (Cybersecurity) major project, JECRC University, 2026.
