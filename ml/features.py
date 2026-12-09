"""Lexical URL features: ONE function shared by training (ml/train.py) and the engine (Layer 3).

Every feature is computed from the raw URL string only, so the engine can compute
exactly the same numbers live, offline, in well under a millisecond.

Two things are deliberately NOT features, because in the PhiUSIIL dataset they leak the
label (every legitimate URL there is "https://www.<site>" with no path):
  * the scheme (http / https)  -> ignored
  * a leading "www."           -> removed before any host feature is computed
If we kept them, the model would learn "no www = phishing", which is wrong in real life
(accounts.google.com, github.com, sbi.bank.in all have no "www").
"""

import math
import re
from collections import Counter

from engine.url_utils import parse_url

# The order of this list IS the order of the feature vector. The saved model stores
# this list too, and the engine refuses a model whose list does not match.
FEATURE_NAMES = [
    # --- host (the website name) ---
    "host_length",  # characters in the host, without "www."
    "subdomain_levels",  # parts before the site name: "a.b.example.com" -> 2
    "site_name_length",  # "example" in example.co.in
    "suffix_length",  # "co.in" -> 5
    "host_digits",  # how many digits 0-9 in the host
    "host_hyphens",  # how many "-" in the host
    "host_entropy",  # randomness of the host letters (random names score high)
    "site_name_vowel_ratio",  # real words have vowels; "xkqzrt" does not
    "site_name_longest_consonant_run",  # "bcdfgh" -> 6
    "is_ip",  # host is a number address like 203.0.113.7
    "has_port",  # ":8080" after the host
    "has_at_sign",  # "user@host" trick
    "suffix_is_com",  # ".com" (the most common ending for both classes)
    "suffix_is_country",  # two-letter country ending: .in, .uk, .co.in, ...
    "host_suspicious_words",  # words like "secure", "verify", "wallet" inside the host
    "free_hosting",  # hosted on a free/self-service platform (firebaseapp.com, ipfs, ...)
    # --- path + query (everything after the host) ---
    "path_length",  # 0 for a bare homepage
    "path_depth",  # number of "/" sections: /a/b/c -> 3
    "query_params",  # number of key=value pairs after "?"
    "path_digit_ratio",  # share of digits in the path
    "path_special_chars",  # characters like = & % _ ~ . - ; ,
    "path_longest_token",  # longest run of letters/digits (random tokens are long)
    "path_entropy",  # randomness of the path
    "percent_encoded",  # "%2F"-style encoded characters
    "has_double_slash",  # "//" inside the path (redirect trick)
]

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxz]+")
_SPECIAL = set("=&%_~.-;,!*'()+$")
_PORT = re.compile(r":\d+$")  # "example.com:8080" (netloc ends in a port number)

# Words that phishing sites put in their HOST name to look official. Only the host is
# checked: real sites often have /login or /account in the path.
HOST_SUSPICIOUS_WORDS = (
    "secure", "verify", "verification", "account", "login", "signin", "update", "confirm",
    "wallet", "auth", "support", "service", "recovery", "unlock", "billing", "payment",
    "webscr", "banking", "kyc", "reward", "claim", "gift", "bonus", "crypto", "airdrop",
)  # fmt: skip

# Platforms where anyone can publish a page for free under the platform's name.
FREE_HOSTING = (
    "firebaseapp.com", "web.app", "ipfs", "000webhostapp.com", "weebly.com", "wixsite.com",
    "github.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "glitch.me",
    "herokuapp.com", "blogspot.com", "sites.google.com", "repl.co", "webflow.io",
    "square.site", "godaddysites.com", "r2.dev", "azurewebsites.net", "appspot.com",
)  # fmt: skip


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character (0 for empty text)."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def url_features(raw_url: str) -> list[float]:
    """Turn one URL string into a fixed-length list of numbers (same order as FEATURE_NAMES)."""
    parsed = parse_url(raw_url)

    # Host without a leading "www." (see the module docstring for why).
    host = parsed.ascii_host.lower()
    if host.startswith("www."):
        host = host[4:]
    subdomain = parsed.subdomain.lower()
    if subdomain == "www":
        subdomain = ""
    elif subdomain.startswith("www."):
        subdomain = subdomain[4:]
    site = parsed.domain.lower()

    # Path + query, with a bare "/" counted as "no path".
    path = parsed.path_query if parsed.scheme in ("http", "https") else ""
    if path == "/":
        path = ""
    path_lower = path.lower()
    path_only = path_lower.split("?", 1)[0]
    query = path_lower.split("?", 1)[1] if "?" in path_lower else ""

    tokens = [t for t in _TOKEN_SPLIT.split(path_lower) if t]
    consonant_runs = _CONSONANT_RUN.findall(site)
    letters_in_site = [c for c in site if c.isalpha()]

    return [
        # host
        len(host),
        len(subdomain.split(".")) if subdomain else 0,
        len(site),
        len(parsed.suffix),
        sum(c.isdigit() for c in host),
        host.count("-"),
        _entropy(host),
        (sum(c in "aeiou" for c in letters_in_site) / len(letters_in_site))
        if letters_in_site
        else 0.0,
        max((len(r) for r in consonant_runs), default=0),
        int(parsed.is_ip),
        int(bool(_PORT.search(parsed.netloc))),
        int("@" in parsed.netloc),
        int(parsed.suffix == "com"),
        int(len(parsed.suffix.rsplit(".", 1)[-1]) == 2),
        sum(word in host for word in HOST_SUSPICIOUS_WORDS),
        int(any(platform in host for platform in FREE_HOSTING)),
        # path + query
        len(path),
        len([p for p in path_only.split("/") if p]),
        len([q for q in query.split("&") if q]),
        (sum(c.isdigit() for c in path) / len(path)) if path else 0.0,
        sum(c in _SPECIAL for c in path),
        max((len(t) for t in tokens), default=0),
        _entropy(path_lower),
        path.count("%"),
        int("//" in path_only),
    ]
