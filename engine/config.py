"""Configuration: file paths, API keys from .env, and the per-install pairing token.

Keys are read from environment variables (python-dotenv copies .env into them).
They are never printed, logged or returned by the API.
"""

import json
import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# --- Paths -----------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_FILES_DIR = PROJECT_ROOT / "data"  # official_domains.json, brands.json (shipped with app)

# Load .env once. Tests set PHISHSECURE_SKIP_DOTENV so real keys are never used in tests.
# A missing .env file is fine: every key then counts as "not configured".
if not os.getenv("PHISHSECURE_SKIP_DOTENV"):
    load_dotenv(PROJECT_ROOT / ".env")

# --- Local API -------------------------------------------------------------
API_HOST = "127.0.0.1"  # never 0.0.0.0: the API must not be reachable from the network
API_PORT = 8000
ALLOWED_HOSTS = {f"127.0.0.1:{API_PORT}", f"localhost:{API_PORT}"}  # DNS-rebinding defence
TOKEN_HEADER = "X-PhishSecure-Token"


def data_dir() -> Path:
    """Folder for runtime data: %LOCALAPPDATA%\\PhishSecure (tests override it)."""
    override = os.getenv("PHISHSECURE_DATA_DIR")
    if override:
        folder = Path(override)
    else:
        base = os.getenv("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        folder = Path(base) / "PhishSecure"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


# --- API keys --------------------------------------------------------------
@dataclass(frozen=True)
class Settings:
    """API keys. repr=False on every key so printing Settings never shows a secret."""

    gemini_api_key: str = field(default="", repr=False)
    gemini_model: str = ""
    safe_browsing_key: str = field(default="", repr=False)
    vt_api_key: str = field(default="", repr=False)

    @property
    def gemini_enabled(self) -> bool:
        return bool(self.gemini_api_key and self.gemini_model)

    @property
    def safe_browsing_enabled(self) -> bool:
        return bool(self.safe_browsing_key)

    @property
    def virustotal_enabled(self) -> bool:
        return bool(self.vt_api_key)


def get_settings() -> Settings:
    """Read the keys from the environment. An empty or missing key means 'skip that service'."""
    return Settings(
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "").strip(),
        safe_browsing_key=os.getenv("SAFE_BROWSING_KEY", "").strip(),
        vt_api_key=os.getenv("VT_API_KEY", "").strip(),
    )


# --- Pairing token + extension ID (config.json) ----------------------------
@lru_cache(maxsize=4)
def _load_app_config(path_text: str) -> dict:
    """Load config.json, creating the random API token on first run.

    Cached per path so we read the file once, not on every request.
    """
    path = Path(path_text)
    config: dict = {}
    if path.exists():
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            config = {}  # corrupt file: start again with a fresh token
    if not config.get("api_token"):
        config["api_token"] = secrets.token_hex(32)  # 32 random bytes = 64 hex characters
        config.setdefault("extension_id", "")  # filled in during Phase 5 (extension pairing)
        path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return config


def _app_config() -> dict:
    return _load_app_config(str(data_dir() / "config.json"))


def api_token() -> str:
    """The secret the extension must send in the X-PhishSecure-Token header."""
    return _app_config()["api_token"]


def allowed_origins() -> list[str]:
    """Browser origins allowed to call the API: only our Chrome extension."""
    extension_id = str(_app_config().get("extension_id", "")).strip()
    return [f"chrome-extension://{extension_id}"] if extension_id else []
