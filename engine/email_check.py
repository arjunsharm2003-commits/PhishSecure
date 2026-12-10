"""Layer 7: email check (POST /check-email, the app's Email check tab, the Gmail banner).

Input: the raw email as text: either only the headers, or the whole message (a .eml
file, or the text on Gmail's "Show original" page). Parsed with Python's own `email`
package (policy=default). The email is NEVER rendered or opened: we only read headers
and pull links out of the text.

Checks (points and texts in engine/scoring.py, all English + Hindi):
  1. Sender security checks from the TOP "Authentication-Results" header (the one added
     by the user's own mail provider, e.g. Gmail): SPF, DKIM, DMARC.
     A scammer can write fake Authentication-Results lines further down the email, so
     only the first (newest) one is trusted.
  2. From vs Reply-To vs Return-Path: compared by registered domain (e.g. "sbi.co.in").
  3. A bank / brand name in the sender's display name ("SBI Alerts") on a domain that is
     not that brand's official one (Layer 1 data).
  4. The sender's domain itself through the offline URL rules (Layers 1 + 2).
  5. The Received hops: how many mail servers it passed and which one was first (info).
  6. Links in the body through Layers 1-4 (like the message checker). The riskiest one
     adds its own score.

Nothing from the email is stored: History keeps only the verdict, score, reasons and the
sender's domain. Gemini gets only our reason sentences (which name domains, never the
email text, subject or addresses).
"""

import email
import email.policy
import hashlib
import re
import time
from email.message import EmailMessage
from html.parser import HTMLParser

from engine import db, explain, message_check, scanner, scoring
from engine.layers import official
from engine.scoring import Reason, make_reason, total_score, verdict_for
from engine.url_utils import parse_url

LAYER = "L7 email check"
MAX_EMAIL_CHARS = 1_000_000  # docs/security.md: email <= 1 MB
MAX_EMAIL_BYTES = 1_000_000  # the same limit for a .eml file opened in the app

# "spf=fail", "dkim=pass", "dmarc=fail" inside an Authentication-Results header.
_AUTH_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_COMMENT = re.compile(r"\([^()]*\)")  # "(google.com: domain of ...)" comments
# "from mail.example.com (mail.example.com [203.0.113.9])" at the start of a Received line
_RECEIVED_FROM = re.compile(r"^\s*from\s+([^\s;()]+)", re.IGNORECASE)
# Layer 1/2 reasons that already mean "a brand name is in the sender's address".
_BRAND_CODES = {"brand_unofficial", "skeleton_match", "one_edit", "brand_in_subdomain"}


class NotAnEmail(ValueError):
    """The text has no usable From address, so it isn't an email's headers."""


# --- Small helpers -----------------------------------------------------------
def _site(domain: str) -> str:
    """Registered domain ("alerts.sbi.co.in" -> "sbi.co.in") for comparing addresses."""
    return parse_url(domain).registered_domain if domain else ""


def _first_address(message: EmailMessage, header: str) -> tuple[str, str]:
    """(display name, domain) of the first address in a header, or ("", "").

    Malformed headers are common in scam mail, so any parsing problem means "not found".
    """
    try:
        value = message[header]
        if value is None:
            return "", ""
        addresses = getattr(value, "addresses", ())
        if addresses:
            return addresses[0].display_name or "", (addresses[0].domain or "").lower()
        # Return-Path is not parsed as an address header: "<bounce@x.example>"
        match = re.search(r"@([A-Za-z0-9.-]+)", str(value))
        return "", match.group(1).lower().rstrip(".") if match else ""
    except (IndexError, ValueError, TypeError, AttributeError):
        return "", ""


def parse(raw: str) -> EmailMessage:
    """Parse pasted headers / a whole email. Raises NotAnEmail if there is no From address."""
    # People often paste with blank lines or spaces in front; headers must start at line 1.
    message = email.message_from_string(raw.lstrip(), policy=email.policy.default)
    if not _first_address(message, "From")[1]:
        raise NotAnEmail("No sender (From) address found")
    return message  # type: ignore[return-value]  (policy=default gives an EmailMessage)


# --- 1. Sender security checks (SPF, DKIM, DMARC) -------------------------------
def auth_results(message: EmailMessage) -> dict[str, str]:
    """{"spf": "pass" | "fail" | ..., "dkim": ..., "dmarc": ...}; "none" if not reported.

    Uses only the TOP Authentication-Results header (added by the receiving mail server).
    DKIM can have several signatures: one "pass" is enough.
    """
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    headers = message.get_all("Authentication-Results") or []
    if headers:
        text = _COMMENT.sub(" ", str(headers[0]))
        for method, value in _AUTH_RESULT.findall(text):
            method, value = method.lower(), value.lower()
            if results[method] in ("none", "") or value == "pass":
                results[method] = value
    if results["spf"] == "none":
        # Some providers only add "Received-SPF: fail (...)". Its first word is the result.
        received_spf = message.get("Received-SPF")
        if received_spf:
            words = str(received_spf).split()
            if words:
                results["spf"] = words[0].lower()
    return results


def _auth_reasons(results: dict[str, str], from_domain: str) -> list[Reason]:
    reasons = []
    if results["spf"] == "fail":
        reasons.append(make_reason("email_spf_fail", LAYER, domain=from_domain))
    elif results["spf"] == "softfail":
        reasons.append(make_reason("email_spf_softfail", LAYER, domain=from_domain))
    if results["dkim"] == "fail":
        reasons.append(make_reason("email_dkim_fail", LAYER))
    if results["dmarc"] == "fail":
        reasons.append(make_reason("email_dmarc_fail", LAYER, domain=from_domain))
    if reasons:
        return reasons
    # No failures. "Passed" needs DMARC or DKIM to pass (SPF alone checks the bounce address).
    if results["dmarc"] == "pass" or results["dkim"] == "pass":
        return [make_reason("email_auth_pass", LAYER, domain=from_domain)]
    if all(value == "none" for value in results.values()):
        return [make_reason("email_auth_missing", LAYER)]
    return []  # e.g. "neutral" / "temperror": unknown, so no points either way


# --- 2-4. Who is it from? ---------------------------------------------------------
def _address_reasons(message: EmailMessage, from_domain: str) -> list[Reason]:
    """Reply-To and Return-Path compared with From (by registered domain)."""
    reasons = []
    from_site = _site(from_domain)
    reply_domain = _first_address(message, "Reply-To")[1]
    if reply_domain and _site(reply_domain) != from_site:
        reasons.append(
            make_reason(
                "email_reply_to_mismatch",
                LAYER,
                reply_domain=reply_domain,
                from_domain=from_domain,
            )
        )
    return_domain = _first_address(message, "Return-Path")[1]
    if return_domain and _site(return_domain) != from_site:
        reasons.append(
            make_reason(
                "email_return_path_mismatch",
                LAYER,
                return_domain=return_domain,
                from_domain=from_domain,
            )
        )
    return reasons


def _sender_reasons(display_name: str, from_domain: str) -> list[Reason]:
    """The sender's domain through Layers 1 + 2, and a brand in the display name."""
    reasons = []
    parsed = parse_url(from_domain)
    domain_reasons, is_official, _ = scanner.rule_layers(parsed)
    domain_score = total_score(domain_reasons)
    if domain_score > 0:
        top = max(domain_reasons, key=lambda r: r.points)
        reasons.append(
            make_reason(
                "email_sender_domain",
                LAYER,
                points=domain_score,
                domain=from_domain,
                score=domain_score,
                top_en=top.text_en,
                top_hi=top.text_hi,
            )
        )
    # A brand in the display name only counts on a non-official domain, and not twice:
    # if the domain check above already found a brand in the address, that is enough.
    if is_official or not display_name or any(r.code in _BRAND_CODES for r in domain_reasons):
        return reasons
    # "SBI Alerts" -> "sbi-alerts", so find_brand sees the words like parts of an address.
    words = re.sub(r"[^a-z0-9]+", "-", display_name.lower()).strip("-")
    brand = official.find_brand(words) or official.find_brand(words.replace("-", ""))
    if brand:
        name = official.brands()[brand]
        reasons.append(make_reason("email_brand_name", LAYER, brand=name, domain=from_domain))
    return reasons


# --- 5. Received hops ---------------------------------------------------------------
def _hop_reason(message: EmailMessage) -> Reason:
    """Information only (0 points): how many servers, and the first (oldest) one.

    Each server adds its Received line at the TOP, so the last line is the first server.
    """
    hops = message.get_all("Received") or []
    if not hops:
        return make_reason("email_no_hops", LAYER)
    match = _RECEIVED_FROM.match(str(hops[-1]))
    first = match.group(1) if match else "unknown"
    return make_reason("email_hops", LAYER, count=len(hops), first=first[:80])


# --- 6. Links in the body -------------------------------------------------------------
class _LinkCollector(HTMLParser):
    """Collects href="..." from <a> and <area> tags. Only parses; never renders or fetches."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        if tag in ("a", "area"):
            for name, value in attrs:
                if name == "href" and value:
                    self.links.append(value.strip())


def _part_text(part: EmailMessage) -> str:
    try:
        return str(part.get_content())
    except (LookupError, ValueError, AttributeError):  # unknown charset, broken encoding
        payload = part.get_payload(decode=True)
        return payload.decode("utf-8", "replace") if isinstance(payload, bytes) else ""


def find_links(message: EmailMessage) -> list[str]:
    """Up to MAX_EMAIL_LINKS links from the body: the first link of each different site.
    Attachments are skipped. Only http(s) and bare web addresses count (no mailto: etc.)."""
    candidates: list[str] = []
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type == "text/html":
            collector = _LinkCollector()
            try:
                collector.feed(_part_text(part))
            except (AssertionError, ValueError):  # badly broken HTML: keep what we have
                pass
            candidates += [
                link for link in collector.links if link.lower().startswith(("http", "www."))
            ]
        elif content_type == "text/plain":
            candidates += message_check.find_links(_part_text(part))

    links, sites = [], set()
    for link in candidates:
        site = parse_url(link).registered_domain
        if site and site not in sites:
            sites.add(site)
            links.append(link[:2048])
        if len(links) == scoring.MAX_EMAIL_LINKS:
            break
    return links


# --- The whole check ----------------------------------------------------------------
def _explanation_key(reasons: list[Reason]) -> str:
    """Cache key for Gemini's explanation, built from our reasons (not the email)."""
    joined = "\n".join(sorted(f"{r.code}|{r.text_en}" for r in reasons))
    return "email:" + hashlib.sha256(joined.encode()).hexdigest()[:16]


def check_email(raw: str) -> dict:
    """Check one email (headers only, or the whole message). Raises NotAnEmail."""
    started = time.perf_counter()
    message = parse(raw[:MAX_EMAIL_CHARS])
    display_name, from_domain = _first_address(message, "From")

    auth = auth_results(message)
    reasons = _auth_reasons(auth, from_domain)
    reasons += _address_reasons(message, from_domain)
    reasons += _sender_reasons(display_name, from_domain)
    reasons.append(_hop_reason(message))

    links, checked = message_check.check_links(find_links(message))
    riskiest = message_check.link_reason(links, LAYER)
    if riskiest:
        reasons.append(riskiest)

    score = total_score(reasons)
    verdict = verdict_for(score)
    if not any(r.points for r in reasons):
        reasons.append(make_reason("no_warning_signs", "summary"))
    reasons.sort(key=lambda r: r.points, reverse=True)
    reason_dicts = [r.to_dict() for r in reasons]

    # History tab: warnings only, and only the sender's domain (no subject, no text).
    if verdict != "safe":
        db.add_history("email", f"from {from_domain}", verdict, score, reason_dicts)

    return {
        "from_domain": from_domain,
        "score": score,
        "verdict": verdict,
        "auth": auth,
        "reasons": reason_dicts,
        "links": links,
        "explanation": explain.explain(_explanation_key(reasons), verdict, reasons, kind="email"),
        "checked_layers": [
            "L7 sender checks (SPF, DKIM, DMARC)",
            "L7 From / Reply-To / Return-Path",
            "L7 sender name and domain (L1 + L2)",
            "L7 Received hops",
        ]
        + checked,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
    }


def read_eml_file(path) -> str:
    """Read a .eml file for the app (read only, never opened with another program)."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_EMAIL_BYTES + 1)
    if len(data) > MAX_EMAIL_BYTES:
        raise ValueError("too_big")
    # Emails are ASCII on the wire (non-ASCII parts are encoded), so any odd byte is
    # just replaced rather than failing.
    return data.decode("utf-8", "replace")
