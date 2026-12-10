"""Layer 5: page check (what the page itself asks for, after it has loaded).

The extension's content.js reads three facts from the open page and sends them here:
  - the page title (e.g. "Bharat Demo Bank - Net Banking Login")
  - whether the page has a password box (<input type="password">)
  - where its POST forms send what you type (the form's full "action" address)

Two rules from docs/PRD.md section 3:
  - password box + a brand name in the title, on a site that is NOT official   -> +30
  - a form that POSTs to a different website (another registered domain)       -> +15

Nothing here touches the network. The title and form addresses are never stored.
"""

import re

from engine import scoring
from engine.layers import official
from engine.scoring import Reason, make_reason
from engine.url_utils import ParsedURL, parse_url

LAYER = "L5 page check"


def find_brand_in_title(title: str) -> str | None:
    """Return the brand word found in a page title, or None.

    Short brands (4 letters or fewer, e.g. "sbi", "hdfc") must be a whole word, because
    titles are normal sentences ("Axis" should not match "Praxis"). Longer brands are
    searched with spaces and punctuation removed, so the brand "bharatdemobank" also
    matches the title "Bharat Demo Bank | Login".
    """
    text = title.lower()
    words = set(re.split(r"[^a-z0-9]+", text))
    squashed = re.sub(r"[^a-z0-9]+", "", text)
    for brand in sorted(official.brands(), key=len, reverse=True):  # longest first
        if len(brand) <= 4:
            if brand in words:
                return brand
        elif brand in squashed:
            return brand
    return None


def other_site_targets(parsed: ParsedURL, form_targets: list[str]) -> list[str]:
    """The form targets that go to a different registered domain than the page itself.

    Subdomains of the same site are fine (login.example.com -> api.example.com).
    Targets that are not web addresses (e.g. "javascript:") are ignored.
    """
    others = []
    for target in form_targets[: scoring.MAX_PAGE_FORMS]:
        target_parsed = parse_url(target)
        if target_parsed.scheme not in ("http", "https") or not target_parsed.host:
            continue
        if target_parsed.registered_domain != parsed.registered_domain:
            others.append(target_parsed.registered_domain)
    return others


def check(
    parsed: ParsedURL,
    title: str,
    has_password: bool,
    form_targets: list[str],
) -> list[Reason]:
    """Run Layer 5 for one page. Returns the reasons (an empty list = nothing found)."""
    is_official, _ = official.is_official(parsed)
    if is_official:
        return []  # a real bank's login page is supposed to ask for a password

    reasons = []
    if has_password:
        brand = find_brand_in_title(title)
        if brand:
            reasons.append(
                make_reason("page_password_brand", LAYER, brand=official.brands()[brand])
            )
    if other_site_targets(parsed, form_targets):
        # Counted once per page, however many forms send data elsewhere. The other
        # site's name is NOT put in the text: reason texts may go to Gemini, and that
        # would send a new piece of page data off the device.
        reasons.append(make_reason("page_form_elsewhere", LAYER))
    return reasons
