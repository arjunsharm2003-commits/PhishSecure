"""Layer 2: lookalike detector.

Catches addresses built to *look* like a brand (paytrn.com, аxis.com with a Cyrillic а,
icicbank.com) plus other structural warning signs (IP address, '@', pressure words, ...).
"""

import unicodedata

from rapidfuzz.distance import OSA

from engine import scoring
from engine.layers.official import brands, find_brand, find_subdomain_brand
from engine.scoring import Reason, make_reason
from engine.url_utils import ParsedURL

LAYER = "L2 lookalike"

# Letters from other alphabets that look like Latin letters (Cyrillic and Greek).
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k",
    "м": "m", "т": "t", "в": "b", "н": "h", "ո": "n", "ս": "u", "ɡ": "g",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "κ": "k", "ι": "i", "ε": "e",
    "0": "o", "1": "l",
}  # fmt: skip

# Letter pairs that look like one letter on screen.
LOOKALIKE_PAIRS = [("rn", "m"), ("vv", "w"), ("cl", "d")]


def skeleton(text: str) -> str:
    """Reduce text to how it *looks*: "pаytrn" (Cyrillic а) -> "paytm"."""
    # Split accented letters (é -> e + accent) and drop the accent marks.
    text = unicodedata.normalize("NFKD", text.lower())
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = "".join(CONFUSABLES.get(ch, ch) for ch in text)
    for pair, single in LOOKALIKE_PAIRS:
        text = text.replace(pair, single)
    return text


def _lookalike_reason(label: str) -> Reason | None:
    """Compare each word of the site name with each brand by look, then by spelling."""
    words = [w for w in label.lower().split("-") if w]
    candidates = words + ([label.lower()] if len(words) > 1 else [])
    for brand, display in brands().items():
        brand_skeleton = skeleton(brand)
        for word in candidates:
            if word == brand:
                continue  # exact brand is Layer 1's job, not a lookalike
            word_skeleton = skeleton(word)
            # Same look: whole word, or (for longer brands) inside the word.
            if word_skeleton == brand_skeleton or (
                len(brand) >= 5 and brand_skeleton in word_skeleton and brand not in word
            ):
                return make_reason("skeleton_match", LAYER, brand=display)
    for brand, display in brands().items():
        if len(brand) < scoring.ONE_EDIT_MIN_BRAND_LENGTH:
            continue
        for word in candidates:
            # OSA distance counts a swapped pair of letters ("bnak" vs "bank") as one edit.
            if word != brand and OSA.distance(word, brand) == 1:
                return make_reason("one_edit", LAYER, brand=display)
    return None


def check(parsed: ParsedURL, brand_already_found: bool) -> list[Reason]:
    reasons: list[Reason] = []

    if parsed.host:
        if parsed.is_ip:
            reasons.append(make_reason("ip_host", LAYER))
        else:
            if not brand_already_found:
                lookalike = _lookalike_reason(parsed.domain)
                if lookalike:
                    reasons.append(lookalike)
            if any(label.startswith("xn--") for label in parsed.ascii_host.split(".")):
                reasons.append(make_reason("punycode", LAYER))
            if parsed.suffix.split(".")[-1] in scoring.RISKY_TLDS:
                reasons.append(make_reason("risky_tld", LAYER, tld=parsed.suffix.split(".")[-1]))
            # Skipped when Layer 1 already gave +60 for a whole-word brand in the
            # subdomain (find_subdomain_brand): the same fact must not count twice.
            # This +10 rule is looser (e.g. "sbin" starts with "sbi") and stays for those.
            if not brand_already_found and parsed.subdomain and not find_subdomain_brand(parsed):
                for part in parsed.subdomain.split("."):
                    brand = find_brand(part)
                    if brand:
                        reasons.append(
                            make_reason("brand_in_subdomain", LAYER, brand=brands()[brand])
                        )
                        break
            if parsed.domain.count("-") >= scoring.MIN_HYPHENS:
                reasons.append(make_reason("many_hyphens", LAYER))
            if len(parsed.host.split(".")) > scoring.MAX_HOST_LABELS:
                reasons.append(make_reason("deep_subdomains", LAYER))

    if "@" in parsed.netloc:
        reasons.append(make_reason("at_sign", LAYER))

    found = [w for w in dict.fromkeys(parsed.words) if w in scoring.PRESSURE_KEYWORDS]
    if found:
        points = min(len(found) * scoring.POINTS["pressure_keyword"], scoring.PRESSURE_KEYWORD_CAP)
        reasons.append(
            make_reason("pressure_keyword", LAYER, points=points, keywords=", ".join(found))
        )

    return reasons
