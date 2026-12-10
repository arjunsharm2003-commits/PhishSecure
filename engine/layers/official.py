"""Layer 1: official registry.

- Host on our allow-list (data/official_domains.json) -> official.
- Host ending in .bank.in / .gov.in / .nic.in -> official (RBI / government only).
- Otherwise, a bank or brand name inside the site name -> +60 ("brand on an unofficial site").
- Or, a brand used as a whole part of the subdomain (sbi.secure-login.example,
  hdfcbank-kyc.verify.example) -> the same +60. Counted once, whichever is found first.
"""

import json
from functools import lru_cache

from engine import config
from engine.scoring import TRUSTED_SUFFIXES, Reason, make_reason
from engine.url_utils import ParsedURL

LAYER = "L1 official registry"


@lru_cache(maxsize=1)
def official_domains() -> frozenset[str]:
    data = json.loads((config.DATA_FILES_DIR / "official_domains.json").read_text("utf-8"))
    return frozenset(d.lower() for d in data["domains"])


@lru_cache(maxsize=1)
def brands() -> dict[str, str]:
    """Brand word -> display name, e.g. "sbi" -> "State Bank of India"."""
    data = json.loads((config.DATA_FILES_DIR / "brands.json").read_text("utf-8"))
    return {k.lower(): v for k, v in data["brands"].items()}


def find_brand(label: str) -> str | None:
    """Return the brand word found in one part of an address (e.g. "sbi-kyc-update"), or None.

    Short brands (4 letters or fewer) must be a whole word or start a word, so that
    "axis" does not match "praxis". Longer brands may appear anywhere.
    """
    label = label.lower()
    words = label.split("-")
    # Check longest brands first so "hdfcbank" wins over "hdfc".
    for brand in sorted(brands(), key=len, reverse=True):
        if len(brand) <= 4:
            if any(w == brand or w.startswith(brand) for w in words):
                return brand
        elif brand in label:
            return brand
    return None


def find_subdomain_brand(parsed: ParsedURL) -> str | None:
    """Return a brand used as a WHOLE part of the subdomain, or None.

    The subdomain is split at dots and hyphens, and a part must equal a brand word
    exactly: "sbi.secure-login" and "hdfcbank-kyc.verify" match, but "sbin" or
    "kotakmahindra" do not (they only contain a brand). Only call this for a site that
    is not official: real subdomains like retail.onlinesbi.sbi never get here.
    """
    known = brands()
    for label in parsed.subdomain.lower().split("."):
        for word in label.split("-"):
            if word in known:
                return word
    return None


def is_official(parsed: ParsedURL) -> tuple[bool, Reason | None]:
    host = parsed.host
    if not host or parsed.is_ip:
        return False, None
    for domain in official_domains():
        if host == domain or host.endswith("." + domain):
            return True, make_reason("official_site", LAYER)
    for suffix in TRUSTED_SUFFIXES:
        if host.endswith(suffix):
            return True, make_reason("official_suffix", LAYER, suffix=suffix)
    return False, None


def check(parsed: ParsedURL) -> tuple[bool, list[Reason], str | None]:
    """Run Layer 1. Returns (is_official, reasons, brand_found_in_site_name)."""
    official, reason = is_official(parsed)
    if official:
        return True, [reason], None
    if not parsed.host or parsed.is_ip:
        return False, [], None
    brand = find_brand(parsed.domain)
    if brand:
        return False, [make_reason("brand_unofficial", LAYER, brand=brands()[brand])], brand
    # The brand is not in the site name, but a whole part of the subdomain is a brand.
    # (The third value stays None: it means "brand in the SITE NAME", which tells
    # Layer 2 to skip its lookalike check of the site name. That check must still run.)
    sub_brand = find_subdomain_brand(parsed)
    if sub_brand:
        return False, [make_reason("brand_unofficial", LAYER, brand=brands()[sub_brand])], None
    return False, [], None
