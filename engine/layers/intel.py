"""Layer 4: live threat intelligence.

L4a  DNS reputation   - ONE provider only: Cloudflare 1.1.1.2 (answers 0.0.0.0 for bad sites).
L4b  Threat feeds     - OpenPhish community feed (local copy) + Google Safe Browsing v4.
L4c  Domain info      - domain age via RDAP, TLS certificate age.

Rule for every function here: it has a timeout, and any failure returns "unknown"
(or None). A network problem must never make a site "dangerous" or crash the scan.
"""

import logging
import socket
import ssl
import threading
import time
from datetime import UTC, datetime

import dns.exception
import dns.resolver
import httpx

from engine import config, db, scoring
from engine.url_utils import ParsedURL

log = logging.getLogger(__name__)

# --- L4a: Cloudflare DNS ---------------------------------------------------
CLOUDFLARE_DNS = ["1.1.1.2", "1.0.0.2"]  # same provider: the second is only tried on timeout
DNS_TIMEOUT_SECONDS = 1.5


def dns_check(host: str) -> str:
    """Ask Cloudflare 1.1.1.2 about a host. Returns "blocked", "ok" or "unknown"."""
    cached = db.get_dns(host, scoring.DNS_CACHE_SECONDS)
    if cached:
        return cached
    resolver = dns.resolver.Resolver(configure=False)  # ignore the PC's own DNS settings
    resolver.nameservers = CLOUDFLARE_DNS
    resolver.timeout = DNS_TIMEOUT_SECONDS  # per server
    resolver.lifetime = DNS_TIMEOUT_SECONDS * 2  # whole query
    try:
        answer = resolver.resolve(host, "A")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return "unknown"  # no such site / no answer: not evidence of blocking
    except (dns.exception.DNSException, OSError) as error:
        log.info("DNS check failed (%s)", type(error).__name__)
        return "unknown"
    status = "blocked" if any(r.address == "0.0.0.0" for r in answer) else "ok"
    db.save_dns(host, status)
    return status


# --- L4b: OpenPhish feed ---------------------------------------------------
OPENPHISH_URL = "https://openphish.com/feed.txt"
OPENPHISH_MAX_AGE_SECONDS = 6 * 60 * 60
_feed_lock = threading.Lock()
_feed = {"urls": frozenset(), "hosts": frozenset(), "loaded_mtime": 0.0, "refreshing": False}


def _feed_path():
    return config.data_dir() / "openphish.txt"


def _strip_url(url: str) -> str:
    """Compare URLs without scheme and trailing slash: "http://a.in/x/" -> "a.in/x"."""
    url = url.strip().lower()
    url = url.split("://", 1)[-1]
    return url.rstrip("/")


def _load_feed_file() -> None:
    """(Re)load the local feed copy into memory if the file changed."""
    path = _feed_path()
    if not path.exists():
        return
    mtime = path.stat().st_mtime
    if mtime == _feed["loaded_mtime"]:
        return
    urls, hosts = set(), set()
    for line in path.read_text("utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        stripped = _strip_url(line)
        urls.add(stripped)
        if "/" not in stripped:  # the whole site is listed, not just one page
            hosts.add(stripped)
    with _feed_lock:
        _feed.update(urls=frozenset(urls), hosts=frozenset(hosts), loaded_mtime=mtime)


def _download_feed() -> None:
    try:
        response = httpx.get(OPENPHISH_URL, timeout=10, follow_redirects=True)
        response.raise_for_status()
        _feed_path().write_text(response.text, encoding="utf-8")
        _load_feed_file()
    except (httpx.HTTPError, OSError) as error:
        log.info("OpenPhish feed download failed (%s); using the old copy", type(error).__name__)
    finally:
        with _feed_lock:
            _feed["refreshing"] = False


def refresh_openphish_async() -> None:
    """Start ONE background download if the local copy is missing or older than 6 h.

    Called at API start-up and on each scan; there is no polling loop.
    """
    path = _feed_path()
    stale = not path.exists() or time.time() - path.stat().st_mtime > OPENPHISH_MAX_AGE_SECONDS
    with _feed_lock:
        if not stale or _feed["refreshing"]:
            return
        _feed["refreshing"] = True
    threading.Thread(target=_download_feed, name="openphish-refresh", daemon=True).start()


def openphish_lookup(parsed: ParsedURL) -> bool:
    _load_feed_file()
    refresh_openphish_async()
    page = _strip_url(f"{parsed.host}{parsed.path_query}")
    return page in _feed["urls"] or parsed.host in _feed["hosts"]


# --- L4b: Google Safe Browsing ---------------------------------------------
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def safe_browsing_check(ascii_host: str) -> str:
    """Returns "hit", "clean" or "unknown". Sends only the site address, never the full URL."""
    settings = config.get_settings()
    if not settings.safe_browsing_enabled:
        return "unknown"
    body = {
        "client": {"clientId": "phishsecure", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{ascii_host}/"}, {"url": f"https://{ascii_host}/"}],
        },
    }
    try:
        # The key goes in a header (not the URL) so it can't appear in error messages.
        response = httpx.post(
            SAFE_BROWSING_URL,
            json=body,
            headers={"X-Goog-Api-Key": settings.safe_browsing_key},
            timeout=3,
        )
        response.raise_for_status()
        return "hit" if response.json().get("matches") else "clean"
    except (httpx.HTTPError, ValueError) as error:
        log.info("Safe Browsing check failed (%s)", type(error).__name__)
        return "unknown"


# --- L4c: domain age (RDAP) and certificate age ----------------------------
def domain_age_days(registered_domain: str) -> int | None:
    """Days since the domain was registered, from RDAP. None if unknown."""
    try:
        response = httpx.get(
            f"https://rdap.org/domain/{registered_domain}", timeout=3, follow_redirects=True
        )
        response.raise_for_status()
        for event in response.json().get("events", []):
            if event.get("eventAction") == "registration":
                created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                return (datetime.now(UTC) - created).days
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        log.info("RDAP lookup failed (%s)", type(error).__name__)
    return None


def cert_age_days(ascii_host: str) -> int | None:
    """Days since the site's TLS certificate was issued. None if unknown."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((ascii_host, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=ascii_host) as tls:
                cert = tls.getpeercert()
        issued = ssl.cert_time_to_seconds(cert["notBefore"])
        return int((time.time() - issued) // 86400)
    except (OSError, ssl.SSLError, KeyError, ValueError, TypeError) as error:
        log.info("Certificate check failed (%s)", type(error).__name__)
        return None
