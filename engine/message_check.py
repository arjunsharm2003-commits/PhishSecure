"""Scam-message checker for pasted SMS / WhatsApp text (POST /check-message).

Two kinds of checks, both explained in English + Hindi:
  1. Links inside the message go through the same URL layers as POST /scan
     (scanner.assess_url). The riskiest link adds its own score.
  2. Scam phrases (English, Hinglish, Devanagari Hindi) from scoring.MESSAGE_PATTERNS:
     urgency, account-block threats, KYC, OTP/PIN requests, refunds/prizes,
     police/agency claims, "digital arrest", remote-control apps.

Points and thresholds live in engine/scoring.py. The message text is never stored and
never sent to Gemini: only our reason sentences are.
"""

import hashlib
import re
import time

from engine import db, explain, scanner, scoring
from engine.scoring import Reason, make_reason, total_score, verdict_for
from engine.url_utils import parse_url

LAYER = "Message check"

# Links with a scheme or "www.", or bare domains such as "sbi-kyc.in/login".
_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
_TRAILING_PUNCTUATION = ".,;:!?)]}'\""
_ZERO_WIDTH = re.compile(r"[​-‍﻿]")  # invisible characters scammers insert
_NEGATION = re.compile(scoring.NEGATION)
_PATTERNS = {
    code: [re.compile(p, re.IGNORECASE) for p in patterns]
    for code, patterns in scoring.MESSAGE_PATTERNS.items()
}
MAX_SHOWN_MATCHES = 3
MAX_MATCH_CHARS = 40


def _clean(text: str) -> str:
    """Lowercase, drop invisible characters and squeeze spaces/newlines into one space."""
    text = _ZERO_WIDTH.sub("", text).lower()
    return re.sub(r"\s+", " ", text).strip()


def find_links(text: str) -> list[str]:
    """Return up to MAX_MESSAGE_LINKS unique links found in the message, in order."""
    links: list[str] = []
    for match in _URL_RE.finditer(text):
        if match.start() > 0 and text[match.start() - 1] == "@":
            continue  # the domain part of an email address, not a link
        link = match.group(0).rstrip(_TRAILING_PUNCTUATION)
        has_scheme = link.lower().startswith(("http://", "https://", "www."))
        # A bare word like "Mr.Sharma" is not a link: it needs a real suffix (.in, .com ...)
        if not has_scheme and not parse_url(link).suffix_known:
            continue
        if link not in links:
            links.append(link)
        if len(links) == scoring.MAX_MESSAGE_LINKS:
            break
    return links


def _short(phrase: str) -> str:
    phrase = phrase.strip()
    return phrase if len(phrase) <= MAX_MATCH_CHARS else phrase[: MAX_MATCH_CHARS - 1] + "…"


def find_scam_phrases(text: str) -> list[Reason]:
    """One Reason per pattern group that matched, listing what matched."""
    cleaned = _clean(text)
    reasons = []
    for code, patterns in _PATTERNS.items():
        found: list[str] = []
        for pattern in patterns:
            for match in pattern.finditer(cleaned):
                if code == "msg_otp_request":
                    # "Do not share your OTP" / "OTP kisi ko mat batao" is a safety tip,
                    # not a request: look for a negation just before or inside the match.
                    window = cleaned[max(0, match.start() - 25) : match.end()]
                    if _NEGATION.search(window):
                        continue
                phrase = _short(match.group(0))
                if phrase not in found:
                    found.append(phrase)
        if found:
            shown = ", ".join(f"'{p}'" for p in found[:MAX_SHOWN_MATCHES])
            reasons.append(make_reason(code, LAYER, matches=shown))
    return reasons


def check_links(links: list[str]) -> tuple[list[dict], list[str]]:
    """Run each link through the URL layers. Returns (link results, layers checked).
    Also used by the email check (engine/email_check.py)."""
    results, checked = [], []
    for link in links:
        parsed = parse_url(link)
        reasons, layers = scanner.assess_url(parsed)
        reasons.sort(key=lambda r: r.points, reverse=True)
        score = total_score(reasons)
        results.append(
            {
                "url": parsed.normalized,
                "domain": parsed.registered_domain or parsed.host,
                "score": score,
                "verdict": verdict_for(score),
                "reasons": [r.to_dict() for r in reasons],
            }
        )
        checked += [layer for layer in layers if layer not in checked]
    return results, checked


def link_reason(link_results: list[dict], layer: str = LAYER) -> Reason | None:
    """The riskiest link adds its own score to the message or email (only one link counts)."""
    risky = [link for link in link_results if link["score"] > 0]
    if not risky:
        return None
    worst = max(risky, key=lambda link: link["score"])
    top = worst["reasons"][0]  # already sorted, strongest first
    word_en, word_hi = scoring.LINK_VERDICT_WORDS[worst["verdict"]]
    return make_reason(
        "msg_link",
        layer,
        points=worst["score"],
        domain=worst["domain"],
        score=worst["score"],
        link_verdict=word_en,
        link_verdict_hi=word_hi,
        top_en=top["text_en"],
        top_hi=top["text_hi"],
    )


def _explanation_key(reasons: list[Reason]) -> str:
    """Cache key for Gemini's explanation, built from our reasons (not the message)."""
    joined = "\n".join(sorted(f"{r.code}|{r.text_en}" for r in reasons))
    return "message:" + hashlib.sha256(joined.encode()).hexdigest()[:16]


def check_message(text: str) -> dict:
    """Check one pasted message and return a JSON-ready result."""
    started = time.perf_counter()

    links, checked = check_links(find_links(text))
    reasons = find_scam_phrases(text)
    riskiest = link_reason(links)
    if riskiest:
        reasons.append(riskiest)

    score = total_score(reasons)
    verdict = verdict_for(score)
    if verdict == "dangerous":
        verdict = "scam"  # messages are "scam", websites are "dangerous"
    if not reasons:
        reasons.append(make_reason("no_warning_signs", "summary"))
    reasons.sort(key=lambda r: r.points, reverse=True)
    reason_dicts = [r.to_dict() for r in reasons]

    # History tab: warnings only, and never the message text itself.
    if verdict != "safe":
        db.add_history("message", "(message text not stored)", verdict, score, reason_dicts)

    return {
        "score": score,
        "verdict": verdict,
        "reasons": reason_dicts,
        "links": links,
        # Not cached here: only Gemini answers are cached (inside explain), templates never.
        "explanation": explain.explain(_explanation_key(reasons), verdict, reasons, kind="message"),
        "checked_layers": ["Message patterns (English, Hinglish, Hindi)"] + checked,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
    }
