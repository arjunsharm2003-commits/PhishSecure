# Security Requirements: PhishSecure

> Generated 2026-12-09. This is the canonical version. `.claude/rules/security.md` is a scoped pointer to this file, not a separate source of truth. PhishSecure is itself a security product running with high privilege on users' machines, so treat it as an attack target.

## Data sensitivity

- **No accounts, no payments, no cloud backend.**
- Handled locally, and sensitive: the user's browsing (URLs), downloaded files, email headers and bodies, and pasted SMS/WhatsApp text. All of it stays on the device, in SQLite under `%LOCALAPPDATA%\PhishSecure\`.
- **Allowed to leave the device:** domain names (Cloudflare DNS, Safe Browsing, RDAP), file SHA-256 hashes (VirusTotal), short reason strings + the domain (Gemini), and message text **only when the user explicitly submits it** to the message checker.
- **Never leaves the device:** browsing history, page content, file contents (unless the user clicks "upload to VirusTotal"), full emails, personal documents.
- No telemetry or analytics of any kind.

## Authentication & authorization

There are no user accounts. The trust boundary is the **local API**:

- Bind only to `127.0.0.1:8000`, never `0.0.0.0`.
- Any website can try to `fetch("http://127.0.0.1:8000/...")`. The API must accept only the extension:
  - Check the `Origin` header equals `chrome-extension://<fixed extension id>` (the ID is stable through the manifest `"key"`).
  - Require the custom header `X-PhishSecure-Token`, a random 32-byte secret generated on first run and stored in `%LOCALAPPDATA%\PhishSecure\config.json`. The extension gets it once through a pairing step in Settings. The custom header also forces a CORS preflight.
  - CORS: allow only the extension origin. No wildcard.
  - Check the `Host` header is `127.0.0.1:8000` or `localhost:8000` (DNS-rebinding defence).
- The elevated DNS helper runs **only fixed commands**. It never builds PowerShell from user input or API input.

## Secrets & environment variables

- Every user brings their own keys, and every key is optional. Lookup order (`engine/api_keys.py`): environment / `.env` (`GEMINI_API_KEY`, `SAFE_BROWSING_KEY`, `VT_API_KEY`, loaded with python-dotenv; an empty value counts as not set), then **Windows Credential Manager** (service name `PhishSecure`, through `keyring`) for keys saved in Settings → API keys.
- Keys saved in Settings go only to Credential Manager: never the project folder, `config.json`, logs, History or `os.environ` (so child processes can't inherit them). A Credential Manager failure means "no key", never a crash. Only the error type is ever logged.
- The Settings **Test** buttons send the key plus a public harmless value (the word "OK", `example.com`, the SHA-256 of the public EICAR file) to the same service the key belongs to, only when the user clicks. No user data is sent.
- `GEMINI_MODEL` is not a secret: it may also be set in Settings (stored in `config.json` as `gemini_model`).
- `.env` (and `.env.*` except `.env.example`), `ml/data/`, `*.joblib` (except the 155 KB `ml/model.joblib`, committed so a fresh clone works; a joblib file is a pickle, so only load models from a repo you trust), `*.pem`, `%LOCALAPPDATA%` data and any quarantine samples are in `.gitignore`.
- Tests never touch the real Credential Manager or `.env` (`tests/conftest.py`).
- **Never** hard-code a key, print a key, log a key, or send a key to the extension.
- The API token is not a key in `.env`; it's generated per install.

## Input handling & validation

- Every API body is a Pydantic model with limits: URL ≤ 2,048 chars; message ≤ 5,000 chars; email ≤ 1 MB; page info ≤ 64 KB.
- `/scan-file` takes a path: resolve it, require an existing regular file, **read only**, never execute or open it with the default handler.
- Treat every scanned file as hostile:
  - Archives: no extraction to disk outside a temp folder; ignore path-traversal names (`..`, absolute paths); limits: ≤ 1,000 entries, ≤ 2 GB total uncompressed, ≤ 3 nesting levels (zip-bomb defence); skip encrypted entries.
  - Parse with libraries only; never `eval`, `exec`, `pickle.load` or `shell=True` on anything derived from input.
- **Quarantine:** move to `%LOCALAPPDATA%\PhishSecure\quarantine\`, rename to `<sha256>.quarantined`, set read-only, and record the original path and hash in SQLite. Restore only through an explicit user action.
- Extension: render all engine data with `textContent`, never `innerHTML`. The warning page reads the URL from its own query string and must escape it.
- Email/HTML bodies are parsed for links only. Never render them.
- Network calls: timeouts on every call; failures give "unknown", never "dangerous" and never a crash.

## Dependencies

- Pin versions in `requirements.txt` (`pip freeze` after phase 1).
- Run `pip-audit` before adding a new package; prefer the stdlib or already-listed packages.
- Avoid unmaintained packages (no release in 2+ years) and anything that needs remote code at runtime.
- Extension: no third-party JS libraries, no CDN, no remote scripts (also an MV3 rule).

## Boundaries — do not touch without explicit approval

- `engine/api.py` origin/token/Host checks
- `engine/dns_switch.py` and `engine/dns_helper_elevated.py` (elevated code)
- `engine/download_guard/quarantine.py`
- The VirusTotal **upload** path (must stay consent-gated)
- Anything that would add a new outbound destination or send more data off the device
- The manifest's permissions and `"key"`

## Testing & demo safety

- Use the **EICAR test file** for the download-guard demo. Never download or store live malware on the demo laptop.
- The demo phishing page impersonates only the fictional "Bharat Demo Bank", never a real bank's design or name.
- Only scan or test domains and files you own or that are public test resources.

## Compliance notes

- VirusTotal's public API is for non-commercial use, which fits an academic project. A commercial release (e.g. under Encrova) would need a premium licence.
- India's DPDP Act 2023: the data-minimisation design (local processing, hash/domain-only lookups) is consistent with it. No formal compliance claim is made.
