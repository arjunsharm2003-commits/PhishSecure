---
paths:
  - "engine/api.py"
  - "engine/dns_switch.py"
  - "engine/dns_helper_elevated.py"
  - "engine/download_guard/**"
  - "engine/email_check.py"
  - "extension/**"
---

# Security Rules (scoped)

Full detail: `docs/security.md`. This file loads only when Claude Code works inside the paths above.

- The API binds to `127.0.0.1` only, and every request must pass the extension Origin check, the `X-PhishSecure-Token` header and the Host-header check. Never loosen CORS to `*`.
- The elevated DNS helper runs fixed PowerShell commands only. Never interpolate API input, file names or user text into a command, and never use `shell=True`.
- Treat every scanned file as hostile: read only, never execute or open it; archives have path-traversal and zip-bomb limits (≤1,000 entries, ≤2 GB, ≤3 levels).
- VirusTotal uploads happen only after an explicit user click. Default to hash lookups only.
- Extension code uses `textContent`, never `innerHTML`, for anything from the engine, the URL or email content. No remote scripts.
- Never log, print or send API keys or the pairing token. Flag any change that sends new data off the device for human review.
