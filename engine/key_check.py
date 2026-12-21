"""The Test button next to each key in Settings: "does this key work?"

Each test makes ONE small request to the service the key belongs to. It sends the key
and a public, harmless value (the word "OK", the host example.com, or the SHA-256 of the
public EICAR test file). No user data leaves the PC. Every call has a timeout, and the
key is never logged or returned: a failure becomes a plain sentence.

run_test() blocks for up to ~10 s, so the window calls it on a background thread.
"""

import logging

import httpx

from engine.download_guard import virustotal
from engine.layers import intel

log = logging.getLogger(__name__)

TIMEOUT_SECONDS = 10
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# (ok, English, Hindi)
Outcome = tuple[bool, str, str]

_WORKS = (True, "The key works.", "Key सही काम कर रही है।")
_REJECTED = (
    False,
    "Google or VirusTotal did not accept this key. Check that you copied all of it.",
    "इस key को स्वीकार नहीं किया गया। देखें कि आपने पूरी key कॉपी की है।",
)
_QUOTA = (
    False,
    "The key is accepted, but its free limit is used up for now. Try again later.",
    "Key सही है, पर अभी उसकी मुफ़्त सीमा पूरी हो गई है। बाद में फिर कोशिश करें।",
)
_OFFLINE = (
    False,
    "Could not reach the service. Check your internet and try again.",
    "सेवा तक नहीं पहुँच सके। इंटरनेट देखें और फिर कोशिश करें।",
)
_NO_MODEL = (
    False,
    "The key is accepted, but this model name was not found. Check the Model box.",
    "Key सही है, पर यह मॉडल नाम नहीं मिला। Model वाला खाना देखें।",
)


def _by_status(code: int) -> Outcome:
    """Map an HTTP status to a plain outcome."""
    if code in (200, 404):  # 404 is only used by VirusTotal ("hash not found" = key works)
        return _WORKS
    if code in (400, 401, 403):
        return _REJECTED
    if code == 429:
        return _QUOTA
    return (
        False,
        f"The service answered with an unexpected error (HTTP {code}).",
        f"सेवा ने अनपेक्षित त्रुटि दी (HTTP {code})।",
    )


def check_safe_browsing(key: str) -> Outcome:
    body = {
        "client": {"clientId": "phishsecure", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": "https://example.com/"}],
        },
    }
    try:
        response = httpx.post(
            intel.SAFE_BROWSING_URL,
            json=body,
            headers={"X-Goog-Api-Key": key},  # header, not URL: can't show up in error text
            timeout=TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        log.info("Safe Browsing key test failed (%s)", type(error).__name__)
        return _OFFLINE
    return _WORKS if response.status_code == 200 else _by_status(response.status_code)


def check_virustotal(key: str) -> Outcome:
    try:
        response = httpx.get(
            virustotal.FILE_URL.format(sha256=EICAR_SHA256),
            headers={"x-apikey": key},
            timeout=TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as error:
        log.info("VirusTotal key test failed (%s)", type(error).__name__)
        return _OFFLINE
    return _by_status(response.status_code)


def check_gemini(key: str, model: str) -> Outcome:
    from google import genai  # imported here, like in explain.py: only when needed
    from google.genai import types

    try:
        client = genai.Client(
            api_key=key, http_options=types.HttpOptions(timeout=TIMEOUT_SECONDS * 1000)
        )
        client.models.generate_content(
            model=model,
            contents="Reply with the single word OK.",
            config=types.GenerateContentConfig(max_output_tokens=16, temperature=0),
        )
    except Exception as error:  # any problem at all becomes a sentence, never a crash
        status = getattr(error, "code", None)  # set on google.genai API errors
        log.info("Gemini key test failed (%s, HTTP %s)", type(error).__name__, status)
        if status == 404:
            return _NO_MODEL
        if isinstance(status, int):
            return _by_status(status)
        return _OFFLINE
    return _WORKS


def run_test(service: str, key: str, model: str = "") -> Outcome:
    """Test one key. `model` is only used for Gemini."""
    if not key:
        return (False, "There is no key to test.", "जाँचने के लिए कोई key नहीं है।")
    if service == "gemini":
        return check_gemini(key, model)
    if service == "safe_browsing":
        return check_safe_browsing(key)
    if service == "virustotal":
        return check_virustotal(key)
    raise ValueError(f"unknown service: {service}")
