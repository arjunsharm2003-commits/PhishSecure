"""Layer 2b: things hidden inside a URL.

1. Hidden URLs: links like https://good.com/out?url=https://evil.in send you on to
   another site (open-redirect abuse). We pull out the inner URL so the scanner can score it.
2. Attack code: <script, javascript:, onerror= ... (also %-encoded) inside the link.
"""

import html
import re
from urllib.parse import parse_qsl, unquote_plus

from engine.scoring import Reason, make_reason
from engine.url_utils import ParsedURL

LAYER = "L2b hidden URL"

# Query parameter names commonly used for redirects.
REDIRECT_PARAMS = {
    "url", "u", "q", "redirect", "redirect_uri", "redirect_url", "redirecturl",
    "next", "target", "dest", "destination", "continue", "return", "returnto",
    "return_url", "returnurl", "goto", "link", "out", "r", "to",
}  # fmt: skip

ATTACK_PATTERNS = [
    "<script", "javascript:", "vbscript:", "onerror=", "onload=", "onmouseover=",
    "data:text/html", "<iframe", "<svg", "document.cookie",
]  # fmt: skip

MAX_HIDDEN_URLS = 3
_LOOKS_LIKE_URL = re.compile(r"^(https?:)?//|^www\.", re.IGNORECASE)


def fully_decode(text: str, rounds: int = 3) -> str:
    """Undo %-encoding and &html; escapes, several times (attackers double-encode)."""
    for _ in range(rounds):
        decoded = html.unescape(unquote_plus(text))
        if decoded == text:
            break
        text = decoded
    return text


def find_attack_payloads(raw_url: str) -> list[Reason]:
    # Remove spaces/tabs that attackers insert, e.g. "java script:" or "on error =".
    decoded = re.sub(r"\s+", "", fully_decode(raw_url).lower())
    if any(pattern in decoded for pattern in ATTACK_PATTERNS):
        return [make_reason("attack_payload", LAYER)]
    return []


def find_hidden_urls(parsed: ParsedURL) -> list[str]:
    """Return URLs hidden in the query string that point to a *different* site."""
    if "?" not in parsed.path_query:
        return []
    query = parsed.path_query.split("?", 1)[1]
    found: list[str] = []
    for key, value in parse_qsl(query, keep_blank_values=False):
        value = fully_decode(value).strip()
        if not _LOOKS_LIKE_URL.match(value):
            continue
        if key.lower() not in REDIRECT_PARAMS and not value.lower().startswith("http"):
            continue
        if value.startswith("//"):
            value = "http:" + value
        found.append(value)
        if len(found) >= MAX_HIDDEN_URLS:
            break
    return found
