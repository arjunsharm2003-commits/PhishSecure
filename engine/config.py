"""Configuration: file paths, API keys, and the per-install pairing token.

Keys come from environment variables (python-dotenv copies .env into them) or, if none
is set, from Windows Credential Manager (see engine/api_keys.py). They are never
printed, logged, written to config.json or returned by the API.
"""

import json
import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

from engine import api_keys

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

# The Chrome extension's ID. Chrome derives it from the public "key" in
# extension/manifest.json (SHA-256 of the key, first 32 hex digits, 0-f mapped to a-p),
# so it is the same on every PC. tests/test_extension.py re-computes it to prove it matches.
EXTENSION_ID = "labojjnhjagomhppbjblnjejdgphhagi"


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


# Used when neither GEMINI_MODEL nor the Settings tab names a model. (The alias
# "gemini-flash-latest" was not in the founder's key's model list, so a fixed name is used.
# If Google retires it, type another name in Settings -> API keys -> Model.)
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def gemini_model() -> str:
    """The Gemini model name (not a secret): GEMINI_MODEL, then Settings, then the default."""
    from_env = os.getenv("GEMINI_MODEL", "").strip()
    if from_env:
        return from_env
    return str(app_setting("gemini_model", "") or "").strip() or DEFAULT_GEMINI_MODEL


def get_settings() -> Settings:
    """Read the keys now (never cached here), so a key saved in Settings works at once.

    api_keys looks in the environment / .env first, then Windows Credential Manager.
    An empty key means 'skip that service'.
    """
    return Settings(
        gemini_api_key=api_keys.get_key("gemini"),
        gemini_model=gemini_model(),
        safe_browsing_key=api_keys.get_key("safe_browsing"),
        vt_api_key=api_keys.get_key("virustotal"),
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
    changed = False
    if not config.get("api_token"):
        config["api_token"] = secrets.token_hex(32)  # 32 random bytes = 64 hex characters
        changed = True
    if not config.get("extension_id"):
        # Our fixed extension ID (see EXTENSION_ID). Installs from Phase 1-4 have "" here,
        # which would block every browser origin, so it is filled in once.
        config["extension_id"] = EXTENSION_ID
        changed = True
    if changed:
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


# --- App settings stored in config.json (Phase 4) ----------------------------
DEFAULT_EXTRA_WATCH_FOLDER = r"C:\PhishSecureDemo"  # demo folder, changeable in Settings


def app_setting(key: str, default=None):
    """Read one setting from config.json (e.g. extra_watch_folder)."""
    return _app_config().get(key, default)


def save_app_setting(key: str, value) -> None:
    """Write one setting to config.json and forget the cached copy so it is re-read."""
    path = data_dir() / "config.json"
    current = dict(_app_config())
    current[key] = value
    path.write_text(json.dumps(current, indent=2), encoding="utf-8")
    _load_app_config.cache_clear()


def quarantine_dir() -> Path:
    r"""%LOCALAPPDATA%\PhishSecure\quarantine: where dangerous files are moved."""
    folder = data_dir() / "quarantine"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def downloads_folder() -> Path:
    """The user's real Downloads folder (it can be moved, e.g. to D: or OneDrive).

    Asks Windows through SHGetKnownFolderPath; falls back to ~/Downloads.
    """
    try:
        import ctypes
        import uuid
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("data", ctypes.c_byte * 16)]

        downloads_id = GUID()
        downloads_id.data[:] = uuid.UUID("374DE290-123F-4565-9164-39C4925E467B").bytes_le
        path_pointer = ctypes.c_wchar_p()
        result = ctypes.windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(downloads_id), 0, None, ctypes.byref(path_pointer)
        )
        if result == 0 and path_pointer.value:
            folder = Path(path_pointer.value)
            ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(path_pointer, wintypes.LPVOID))
            return folder
    except (AttributeError, OSError, ValueError):
        pass  # not Windows, or the call failed
    return Path.home() / "Downloads"


def extra_watch_folder() -> str:
    """The extra folder to watch ("" means none)."""
    return str(app_setting("extra_watch_folder", DEFAULT_EXTRA_WATCH_FOLDER) or "").strip()


def watch_folders() -> list[Path]:
    """Downloads plus the extra folder. The extra folder is created if it is missing."""
    folders = [downloads_folder()]
    extra = extra_watch_folder()
    if extra:
        extra_path = Path(extra)
        try:
            extra_path.mkdir(parents=True, exist_ok=True)
            folders.append(extra_path)
        except OSError:
            pass  # e.g. no permission: the Settings tab shows it is not being watched
    return [folder for folder in folders if folder.is_dir()]
