"""Split a URL into the parts the layers need (host, site name, suffix, words, ...).

tldextract uses its bundled copy of the Public Suffix List (no download), so this
works offline. We add "bank.in" because RBI's new suffix is not in that snapshot.
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract

_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(),  # never download the list: use the bundled snapshot
    cache_dir=None,  # no cache files on disk
    extra_suffixes=("bank.in",),
)

_NON_WEB_SCHEMES = ("javascript:", "data:", "vbscript:", "mailto:", "file:", "about:")


@dataclass
class ParsedURL:
    original: str  # exactly what was submitted (trimmed)
    normalized: str  # cache key: scheme://host/path?query with a lowercase host
    scheme: str
    netloc: str  # "user@host:port" part, used for the '@' check
    host: str  # human-readable host, e.g. "аxis.com" (Unicode letters kept)
    ascii_host: str  # DNS form, e.g. "xn--xis-8cd.com" (used for network lookups)
    is_ip: bool
    subdomain: str  # "www" in www.example.co.in
    domain: str  # "example": the registered site name
    suffix: str  # "co.in"
    suffix_known: bool  # False when the ending is not in the Public Suffix List (e.g. ".example")
    registered_domain: str  # "example.co.in"
    path_query: str  # "/login?x=1"
    words: list[str]  # lowercase words from the whole URL, for keyword checks


def _to_unicode(host: str) -> str:
    """Turn punycode (xn--...) back into readable letters, if possible."""
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host  # already Unicode, or invalid punycode


def _to_ascii(host: str) -> str:
    """Turn Unicode letters into punycode (the form DNS uses), if possible."""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def parse_url(raw: str) -> ParsedURL:
    text = raw.strip()
    # "example.com/login" has no scheme: assume http so urlsplit finds the host.
    # (javascript:, data:, ... have no "://" but are real schemes, so keep them.)
    if "://" not in text and not text.lower().startswith(_NON_WEB_SCHEMES):
        text = "http://" + text

    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".")  # hostname is already lowercase
    host = _to_unicode(host)
    ascii_host = _to_ascii(host)

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if host and not is_ip:
        ext = _EXTRACT(host)
        subdomain, domain, suffix = ext.subdomain, ext.domain, ext.suffix
        suffix_known = bool(suffix)
        if not suffix and "." in host:
            # Ending not in the Public Suffix List (e.g. the reserved test endings .example
            # and .test used by our fictional demo domains): treat the last part as the
            # ending, so "mail.demo-bank.example" -> site name "demo-bank", ending "example".
            labels = host.split(".")
            subdomain, domain, suffix = ".".join(labels[:-2]), labels[-2], labels[-1]
    else:
        subdomain, domain, suffix, suffix_known = "", host, "", False
    registered = f"{domain}.{suffix}" if suffix else domain

    path_query = parts.path or "/"
    if parts.query:
        path_query += "?" + parts.query

    if scheme in ("http", "https") and host:
        normalized = f"{scheme}://{host}{path_query}"
    else:
        normalized = text  # javascript:, data:, ... are kept as-is

    words = [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]

    return ParsedURL(
        original=raw.strip(),
        normalized=normalized,
        scheme=scheme,
        netloc=parts.netloc,
        host=host,
        ascii_host=ascii_host,
        is_ip=is_ip,
        subdomain=subdomain,
        domain=domain,
        suffix=suffix,
        suffix_known=suffix_known,
        registered_domain=registered,
        path_query=path_query,
        words=words,
    )
