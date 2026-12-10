"""English + Hindi explanation of a verdict.

Gemini writes one friendly sentence in each language from the reasons. If Gemini is
not configured, slow or failing, we build the sentences from templates instead.
Only the domain and the English reason texts are sent to Gemini.
"""

import json
import logging

from engine import config, db, scoring
from engine.scoring import Reason

log = logging.getLogger(__name__)

# google-genai also sends this timeout to Google as the request deadline, and Google
# rejects anything under 10 s (400 INVALID_ARGUMENT). So 10 s is the lowest valid value.
GEMINI_TIMEOUT_MS = 10_000
MAX_SENTENCE_CHARS = 400

PROMPT = """You help everyday Indian internet users understand website warnings.
Website: {domain}
Verdict: {verdict}
Reasons found by our checks:
{reasons}

Write ONE short, calm sentence (under 30 words) in plain English telling the user what
this means and what to do, and the same sentence in simple Hindi (Devanagari script).
No jargon, no all-caps, no emojis. Reply with JSON only: {{"en": "...", "hi": "..."}}"""

# For pasted SMS/WhatsApp messages. The message text itself is NOT sent, only our reasons.
MESSAGE_PROMPT = """You help everyday Indian people spot scam SMS and WhatsApp messages.
A user pasted a message into our checker.
Verdict: {verdict}
Reasons found by our checks:
{reasons}

Write ONE short, calm sentence (under 30 words) in plain English telling the user what
this means and what to do, and the same sentence in simple Hindi (Devanagari script).
No jargon, no all-caps, no emojis. Reply with JSON only: {{"en": "...", "hi": "..."}}"""

# For emails. The email itself is NOT sent, only our reasons (which name domains only).
EMAIL_PROMPT = """You help everyday Indian people spot fake and spoofed emails.
A user asked our app to check an email.
Verdict: {verdict}
Reasons found by our checks:
{reasons}

Write ONE short, calm sentence (under 30 words) in plain English telling the user what
this means and what to do, and the same sentence in simple Hindi (Devanagari script).
No jargon, no all-caps, no emojis. Reply with JSON only: {{"en": "...", "hi": "..."}}"""

# kind -> (opening sentences per verdict, Gemini prompt). "website" is the default.
_KINDS = {
    "website": (scoring.VERDICT_TEXTS, PROMPT),
    "message": (scoring.MESSAGE_VERDICT_TEXTS, MESSAGE_PROMPT),
    "email": (scoring.EMAIL_VERDICT_TEXTS, EMAIL_PROMPT),
}


def template(verdict: str, reasons: list[Reason], kind: str = "website") -> dict:
    """Explanation built only from our own texts (works offline, never fails)."""
    texts = _KINDS[kind][0]
    opening_en, opening_hi = texts[verdict]
    if verdict == "safe" or not reasons:
        return {"en": opening_en, "hi": opening_hi, "source": "template"}
    top = max(reasons, key=lambda r: r.points)
    return {
        "en": f"{opening_en} {top.text_en}",
        "hi": f"{opening_hi} {top.text_hi}",
        "source": "template",
    }


def _ask_gemini(domain: str, verdict: str, reasons: list[Reason], kind: str = "website") -> dict:
    # Imported here so the app starts fast and only loads the library when needed.
    from google import genai
    from google.genai import types

    settings = config.get_settings()
    client = genai.Client(
        api_key=settings.gemini_api_key,
        http_options=types.HttpOptions(timeout=GEMINI_TIMEOUT_MS),
    )
    reason_lines = "\n".join(f"- {r.text_en}" for r in reasons if r.points > 0)
    prompt_template = _KINDS[kind][1]
    if kind == "website":
        prompt = prompt_template.format(domain=domain, verdict=verdict, reasons=reason_lines)
    else:
        prompt = prompt_template.format(verdict=verdict, reasons=reason_lines)
    response = client.models.generate_content(
        model=settings.gemini_model,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.2,
            max_output_tokens=1024,
        ),
    )
    data = json.loads(response.text or "")
    en, hi = data.get("en"), data.get("hi")
    if not (isinstance(en, str) and isinstance(hi, str) and en.strip() and hi.strip()):
        raise ValueError("Gemini reply was missing a sentence")
    return {"en": en.strip()[:MAX_SENTENCE_CHARS], "hi": hi.strip()[:MAX_SENTENCE_CHARS]}


def explain(domain: str, verdict: str, reasons: list[Reason], kind: str = "website") -> dict:
    """Return {"en", "hi", "source"} where source is "gemini" or "template".

    kind is "website" (domain = the site), or "message" / "email" (domain = a cache key
    built from the reasons, so the message or email is never stored or sent).
    Only Gemini answers are cached; a template fallback is never saved, so Gemini can
    answer next time.
    """
    # Safe results get the fixed sentence: saves free-tier quota and keeps safe scans fast.
    if verdict == "safe" or not config.get_settings().gemini_enabled:
        return template(verdict, reasons, kind)

    cached = db.get_explanation(domain, verdict, scoring.EXPLANATION_CACHE_SECONDS)
    if cached:
        return {**cached, "source": "gemini"}

    try:
        sentences = _ask_gemini(domain, verdict, reasons, kind)
    except Exception as error:  # any Gemini problem at all means "use the template"
        # Log only the error type and HTTP status code, never the message: messages from
        # HTTP libraries can contain request details. The key is never logged.
        status = getattr(error, "code", None)  # set on google.genai API errors, e.g. 400
        log.warning(
            "Gemini failed: %s.%s (HTTP status %s); using template text",
            type(error).__module__,
            type(error).__name__,
            status if isinstance(status, int) else "n/a",
        )
        return template(verdict, reasons, kind)

    db.save_explanation(domain, verdict, sentences["en"], sentences["hi"])
    return {**sentences, "source": "gemini"}
