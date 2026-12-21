"""Where the optional API keys come from, and how the user saves them.

Order of lookup, for each service:
  1. the environment (this includes everything in .env, which config.py copies into it),
  2. Windows Credential Manager, through the `keyring` library.
An empty value counts as "not set", so a copied .env.example with empty keys is fine.

Keys saved from the Settings tab go ONLY to Credential Manager. They are never written
to the project folder, config.json, the logs or History, and they are never put into
os.environ (so programs we start, like PowerShell, can't inherit them).

A keyring problem never crashes the app: it just means "no key", and that check is skipped.
Nothing in this file logs or returns a key except get_key(), which the engine calls.
"""

import logging
import os
import threading

log = logging.getLogger(__name__)

KEYRING_SERVICE = "PhishSecure"  # the name shown in Windows Credential Manager
MAX_KEY_LENGTH = 512

# service -> environment variable (the same names as in .env.example)
ENV_NAMES = {
    "gemini": "GEMINI_API_KEY",
    "safe_browsing": "SAFE_BROWSING_KEY",
    "virustotal": "VT_API_KEY",
}

# service -> (name, what it adds in English, what it adds in Hindi). Shown in Settings.
SERVICE_INFO = {
    "gemini": (
        "Gemini explanations",
        "Writes friendlier explanations of each warning in English and Hindi.",
        "हर चेतावनी की आसान अंग्रेज़ी और हिंदी व्याख्या लिखता है।",
    ),
    "safe_browsing": (
        "Google Safe Browsing",
        "Checks websites against Google's list of known dangerous sites.",
        "वेबसाइट को Google की खतरनाक साइटों की सूची से मिलाता है।",
    ),
    "virustotal": (
        "VirusTotal",
        "Checks the fingerprint of risky downloads against many antivirus engines. "
        "The file itself is never sent.",
        "जोखिम भरे डाउनलोड का फ़िंगरप्रिंट कई एंटीवायरस से मिलाता है। फ़ाइल कभी नहीं भेजी जाती।",
    ),
}

# The card shown in Settings when no key is active (plain language, English then Hindi).
NO_KEY_CARD_EN = (
    "PhishSecure already protects you without any keys: it checks bank and government "
    "websites, look-alike addresses, scam messages, spoofed emails and risky downloads on "
    "this PC. Keys are optional extras, and you bring your own:"
)
NO_KEY_CARD_HI = (
    "PhishSecure बिना किसी key के भी आपको बचाता है: यह बैंक और सरकारी वेबसाइट, नकली पते, "
    "स्कैम संदेश, नकली ईमेल और जोखिम भरे डाउनलोड इसी PC पर जाँचता है। Keys वैकल्पिक अतिरिक्त "
    "सुविधाएँ हैं, और आप अपनी key खुद लाते हैं:"
)

_lock = threading.Lock()
_cache: dict[str, str] = {}  # keyring answers only (env is looked at on every call)


# --- The three keyring calls. Tests replace these, so they never touch the real PC. ---
def _keyring_read(service: str) -> str:
    import keyring  # imported here: faster start, and a missing keyring can't stop the app

    return keyring.get_password(KEYRING_SERVICE, service) or ""


def _keyring_write(service: str, value: str) -> None:
    import keyring

    keyring.set_password(KEYRING_SERVICE, service, value)


def _keyring_delete(service: str) -> None:
    import keyring
    from keyring.errors import PasswordDeleteError

    try:
        keyring.delete_password(KEYRING_SERVICE, service)
    except PasswordDeleteError:
        pass  # nothing was saved: already what the caller wants


# --- Reading ---------------------------------------------------------------------
def _env_key(service: str) -> str:
    return os.getenv(ENV_NAMES[service], "").strip()


def _saved_key(service: str) -> str:
    """The key saved in Credential Manager ("" if none or if keyring fails)."""
    with _lock:
        if service in _cache:
            return _cache[service]
    try:
        value = _keyring_read(service).strip()
    except Exception as error:  # no backend, locked vault, ... -> "no key", never a crash
        log.info("Could not read the %s key from Credential Manager (%s)", service, _name(error))
        value = ""
    with _lock:
        _cache[service] = value
    return value


def get_key(service: str) -> str:
    """The key to use, or "" to skip that service. Environment/.env wins over Credential Manager."""
    return _env_key(service) or _saved_key(service)


def key_source(service: str) -> str:
    """ "env" (environment or .env), "keyring" (Credential Manager) or "none"."""
    if _env_key(service):
        return "env"
    if _saved_key(service):
        return "keyring"
    return "none"


def any_active() -> bool:
    return any(key_source(service) != "none" for service in ENV_NAMES)


# --- Writing ---------------------------------------------------------------------
def check_value(value: str) -> tuple[str, str] | None:
    """None if the text looks like a key, otherwise a plain (English, Hindi) problem."""
    if not value:
        return ("Paste a key first.", "पहले key पेस्ट करें।")
    if len(value) > MAX_KEY_LENGTH:
        return ("That is too long to be a key.", "यह किसी key के लिए बहुत लंबा है।")
    if not value.isprintable() or any(ch.isspace() for ch in value):
        return (
            "A key has no spaces or line breaks. Copy it again.",
            "Key में स्पेस या नई पंक्ति नहीं होती। इसे दोबारा कॉपी करें।",
        )
    return None


def save_key(service: str, value: str) -> tuple[str, str] | None:
    """Save a key in Credential Manager. None = saved; otherwise (English, Hindi) problem.
    It is used from the very next scan: no restart."""
    value = value.strip()
    problem = check_value(value)
    if problem:
        return problem
    try:
        _keyring_write(service, value)
    except Exception as error:
        log.warning("Could not save the %s key (%s)", service, _name(error))
        return (
            "Windows Credential Manager would not save the key.",
            "Windows Credential Manager key को सेव नहीं कर सका।",
        )
    with _lock:
        _cache[service] = value
    return None


def remove_key(service: str) -> bool:
    """Delete the saved key. Returns True if the service is STILL active afterwards
    (a key in .env or the environment is not ours to delete)."""
    try:
        _keyring_delete(service)
    except Exception as error:
        log.warning("Could not remove the %s key (%s)", service, _name(error))
    with _lock:
        _cache[service] = ""
    return key_source(service) != "none"


def forget_cache() -> None:
    """Drop what was read from Credential Manager (used by tests)."""
    with _lock:
        _cache.clear()


# --- Plain-language status for the Settings tab -------------------------------------
def describe(service: str) -> tuple[str, str]:
    """(English, Hindi) status line for one service."""
    source = key_source(service)
    if source == "none":
        return (
            "Not set: this check is skipped.",
            "सेट नहीं है: यह जाँच छोड़ दी जाती है।",
        )
    if source == "env":
        return (
            "Active (key from .env or the environment).",
            "चालू (key .env या एनवायरनमेंट से)।",
        )
    return (
        "Active (key saved in Windows Credential Manager).",
        "चालू (key Windows Credential Manager में सेव है)।",
    )


def _name(error: Exception) -> str:
    """Only the error's type is ever logged: its message could contain request details."""
    return type(error).__name__
