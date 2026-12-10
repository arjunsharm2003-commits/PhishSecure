"""The URL scan pipeline. Cheapest checks first, stop as soon as the verdict is certain.

cache -> L1 official -> L2 lookalike + L2b hidden URLs -> (stop if dangerous)
      -> L4a DNS -> L3 ML model -> L4b feeds -> L4c domain info (only if 30-69)
      -> explanation   (order from docs/PRD.md section 3)

scan_page() adds Layer 5 (the page check) once the page has loaded in Chrome.
"""

import time

from engine import config, db, explain, scoring
from engine.layers import intel, lookalike, ml_model, official, page, url_payloads
from engine.scoring import Reason, make_reason, total_score, verdict_for
from engine.url_utils import ParsedURL, parse_url


def rule_layers(parsed: ParsedURL, depth: int = 0) -> tuple[list[Reason], bool, list[str]]:
    """Offline layers (L1, L2, L2b). Returns (reasons, is_official, layers_checked)."""
    reasons = url_payloads.find_attack_payloads(parsed.original)
    checked = ["L2b attack code"]

    is_official, l1_reasons, brand = official.check(parsed)
    reasons += l1_reasons
    checked.append(official.LAYER)

    if not is_official:
        reasons += lookalike.check(parsed, brand_already_found=brand is not None)
        checked.append(lookalike.LAYER)

    # Hidden URLs are checked one level deep only (a hidden URL inside a hidden URL is ignored).
    if depth == 0:
        checked.append(url_payloads.LAYER)
        for inner_url in url_payloads.find_hidden_urls(parsed):
            inner = parse_url(inner_url)
            if not inner.host or inner.registered_domain == parsed.registered_domain:
                continue  # same site: not a redirect to somewhere else
            reasons.append(make_reason("hidden_url", url_payloads.LAYER, inner=inner.host))
            inner_reasons, _, _ = rule_layers(inner, depth=1)
            inner_score = total_score(inner_reasons)
            if inner_score > 0:
                reasons.append(
                    make_reason(
                        "hidden_url_risk",
                        url_payloads.LAYER,
                        points=inner_score,
                        inner_score=inner_score,
                    )
                )
    return reasons, is_official, checked


def _intel_layers(parsed: ParsedURL, reasons: list[Reason], is_official: bool) -> list[str]:
    """DNS, ML and online layers (L4a, L3, L4b, L4c).

    Adds to `reasons` in place, stops once the site is dangerous.
    """
    checked: list[str] = []

    # L4a: Cloudflare DNS (needs a name, not an IP address)
    if not parsed.is_ip:
        checked.append("L4a DNS (Cloudflare 1.1.1.2)")
        if intel.dns_check(parsed.ascii_host) == "blocked":
            reasons.append(make_reason("dns_blocked", "L4a DNS"))
    if total_score(reasons) >= scoring.DANGEROUS_AT:
        return checked

    # L3: ML model (offline, loaded on first use). Never adds points to an official site.
    if is_official:
        checked.append("L3 ML model: skipped (official site)")
    elif ml_model.is_available():
        checked.append(ml_model.LAYER)
        reasons.extend(ml_model.check(parsed, is_official))
        if total_score(reasons) >= scoring.DANGEROUS_AT:
            return checked
    else:
        checked.append("L3 ML model: skipped (no model, run ml/train.py)")

    # L4b: threat feeds. A hit sets the score to 100.
    checked.append("L4b OpenPhish")
    if intel.openphish_lookup(parsed):
        reasons.append(make_reason("feed_hit", "L4b threat feed", source="OpenPhish"))
        return checked
    if config.get_settings().safe_browsing_enabled:
        checked.append("L4b Safe Browsing")
        if intel.safe_browsing_check(parsed.ascii_host) == "hit":
            reasons.append(
                make_reason("feed_hit", "L4b threat feed", source="Google Safe Browsing")
            )
            return checked
    else:
        checked.append("L4b Safe Browsing: skipped (no key)")

    # L4c: domain info, only when the verdict is still undecided (30-69).
    # Raw sum here (no ML-alone cap): if the model alone gives 30, the domain-age check
    # still runs, so a brand-new domain can add its points as before.
    score = sum(r.points for r in reasons)
    if not is_official and not parsed.is_ip and scoring.SAFE_BELOW <= score < scoring.DANGEROUS_AT:
        checked.append("L4c domain info")
        age = intel.domain_age_days(parsed.registered_domain)
        if age is not None and age < scoring.NEW_DOMAIN_DAYS:
            reasons.append(make_reason("new_domain", "L4c domain info", days=age))
        cert_age = intel.cert_age_days(parsed.ascii_host)
        if cert_age is not None and cert_age < scoring.NEW_CERTIFICATE_DAYS:
            reasons.append(make_reason("new_certificate", "L4c domain info", days=cert_age))
    return checked


def assess_url(parsed: ParsedURL) -> tuple[list[Reason], list[str]]:
    """Run all URL layers (no cache, no explanation). Returns (reasons, layers_checked).

    Used by scan_url() and by the message checker for links inside a message.
    """
    reasons, is_official, checked = rule_layers(parsed)

    # Stop early: if the offline layers already say "dangerous", skip the network.
    if total_score(reasons) < scoring.DANGEROUS_AT and parsed.host:
        checked += _intel_layers(parsed, reasons, is_official)
    else:
        checked.append("L4 skipped (already dangerous)")
    return reasons, checked


def scan_url(raw_url: str) -> dict:
    """Scan one URL and return a JSON-ready result."""
    started = time.perf_counter()
    parsed = parse_url(raw_url)

    cached = db.get_verdict(parsed.normalized, scoring.VERDICT_CACHE_SECONDS)
    if cached:
        cached["cached"] = True
        cached["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return cached

    reasons, checked = assess_url(parsed)
    reasons = scoring.apply_ml_alone_cap(reasons)  # so the shown points match the score
    score = total_score(reasons)
    verdict = verdict_for(score)
    if not reasons:
        reasons.append(make_reason("no_warning_signs", "summary"))

    # Strongest reasons first, so the warning page shows the most important one on top.
    reasons.sort(key=lambda r: r.points, reverse=True)
    domain = parsed.registered_domain or parsed.host or parsed.scheme

    result = {
        "url": parsed.normalized,
        "domain": domain,
        "score": score,
        "verdict": verdict,
        "reasons": [r.to_dict() for r in reasons],
        "explanation": explain.explain(domain, verdict, reasons),
        "checked_layers": checked,
        "cached": False,
    }
    # Don't cache a template *fallback*: Gemini may work next time, and a cached result
    # would hide its explanation for an hour. Safe sites always use the fixed template
    # (Gemini is never asked), so caching those loses nothing.
    if verdict == "safe" or result["explanation"]["source"] == "gemini":
        db.save_verdict(parsed.normalized, result)
    # History tab: only warnings are recorded (not every safe site the user visits).
    if verdict != "safe":
        db.add_history("url", parsed.normalized, verdict, score, result["reasons"])
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return result


def scan_page(raw_url: str, title: str, has_password: bool, form_targets: list[str]) -> dict:
    """Layer 5: the URL verdict (usually cached by the /scan a moment earlier) plus what
    the loaded page asks for. Returns the same shape as scan_url().

    The page result is NOT cached: the same address can show a different page later.
    The title and form addresses are used here only; they are never stored or sent.
    """
    started = time.perf_counter()
    url_result = scan_url(raw_url)
    parsed = parse_url(raw_url)
    page_reasons = page.check(parsed, title, has_password, form_targets)

    result = dict(url_result)
    result["checked_layers"] = [*url_result["checked_layers"], page.LAYER]
    if page_reasons:
        # Rebuild the score from the URL reasons + the page reasons.
        reasons = [Reason(**r) for r in url_result["reasons"] if r["code"] != "no_warning_signs"]
        if any(r.code == "ml_model" for r in reasons):
            # The URL result may hold the model's points capped at 29 (ML alone). Now that
            # the page check adds points too, ask the model again (offline) for its full
            # points, as the ML-alone cap no longer applies.
            reasons = [r for r in reasons if r.code != "ml_model"]
            reasons += ml_model.check(parsed, is_official=False)
        reasons += page_reasons
        reasons.sort(key=lambda r: r.points, reverse=True)
        score = total_score(reasons)
        verdict = verdict_for(score)
        result.update(
            score=score,
            verdict=verdict,
            reasons=[r.to_dict() for r in reasons],
            explanation=explain.explain(result["domain"], verdict, reasons),
            cached=False,
        )
        if verdict != "safe":
            db.add_history("url", parsed.normalized, verdict, score, result["reasons"])
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return result
