"""Scoring configuration: every point value, threshold and reason text in ONE place.

Numbers come from docs/PRD.md section 3. Each point added to a score is a Reason
with an English and a Hindi sentence, so every verdict can be explained.
"""

from dataclasses import asdict, dataclass

# --- Verdict thresholds ----------------------------------------------------
SAFE_BELOW = 30  # score < 30  -> safe
DANGEROUS_AT = 70  # score >= 70 -> dangerous (30-69 -> suspicious)
MAX_SCORE = 100  # points add up and are capped here

# --- Points per check ------------------------------------------------------
POINTS = {
    # Layer 1: official registry
    "official_site": 0,
    "official_suffix": 0,
    "brand_unofficial": 60,
    # Layer 2: lookalike detector
    "skeleton_match": 75,
    "one_edit": 45,
    "punycode": 35,
    "ip_host": 30,
    "at_sign": 20,
    "pressure_keyword": 5,  # per keyword, capped by PRESSURE_KEYWORD_CAP
    "risky_tld": 15,
    "brand_in_subdomain": 10,
    "many_hyphens": 10,
    "deep_subdomains": 8,
    # Layer 2b: hidden URLs and attack code in the URL
    "hidden_url": 10,  # plus the hidden URL's own score (hidden_url_risk)
    "hidden_url_risk": 0,  # points = the inner URL's score, set at runtime
    "attack_payload": 40,  # founder-approved value (PRD gives no number)
    # Layer 3: ML URL model (points = ML_MAX_POINTS x probability, set at runtime)
    "ml_model": 0,
    # Layer 4: live threat intelligence
    "dns_blocked": 60,
    "feed_hit": 100,
    "new_domain": 25,
    "new_certificate": 10,
    # Shown when nothing else was found
    "no_warning_signs": 0,
}
PRESSURE_KEYWORD_CAP = 20

# --- Rule details ----------------------------------------------------------
# RBI-restricted and government suffixes: only real banks / government can register these.
TRUSTED_SUFFIXES = (".bank.in", ".gov.in", ".nic.in")

# Words scammers use to rush people. Matched as whole words anywhere in the URL.
PRESSURE_KEYWORDS = {
    "kyc", "update", "verify", "verification", "login", "signin", "account",
    "suspend", "suspended", "blocked", "urgent", "reward", "free", "gift",
    "refund", "otp", "pan", "secure", "bonus", "claim", "prize", "lottery",
    "expire", "expired", "reactivate", "unlock", "cashback", "wallet",
    "password", "netbanking",
}  # fmt: skip

# Top-level domains that are cheap and commonly abused by scam sites.
RISKY_TLDS = {
    "xyz", "top", "click", "buzz", "tk", "ml", "ga", "cf", "gq", "work", "live",
    "icu", "cyou", "rest", "monster", "sbs", "cfd", "lol", "support", "shop",
    "online", "site", "fun", "loan", "win", "bid", "kim", "link",
}  # fmt: skip

MIN_HYPHENS = 2  # site name with this many hyphens or more -> many_hyphens
MAX_HOST_LABELS = 4  # host with more parts than this (a.b.c.d.com = 5) -> deep_subdomains
ONE_EDIT_MIN_BRAND_LENGTH = 5  # short brands give too many false one-letter matches
# Layer 3: the model's phishing probability (0-1) becomes up to ML_MAX_POINTS points.
# Below ML_MIN_PROBABILITY the model adds nothing (it is not "more phishing than not").
# Never added to a domain that Layer 1 marks as official.
ML_MAX_POINTS = 30
ML_MIN_PROBABILITY = 0.5
NEW_DOMAIN_DAYS = 30
NEW_CERTIFICATE_DAYS = 7

# Cache lifetimes (seconds)
VERDICT_CACHE_SECONDS = 60 * 60
DNS_CACHE_SECONDS = 60 * 60
EXPLANATION_CACHE_SECONDS = 7 * 24 * 60 * 60

# --- Reason texts (English, Hindi) -----------------------------------------
# {placeholders} are filled in by make_reason().
TEXTS = {
    "official_site": (
        "This is a listed official website.",
        "यह एक सूचीबद्ध आधिकारिक वेबसाइट है।",
    ),
    "official_suffix": (
        "This address ends in {suffix}, which only registered banks or government bodies can use.",
        "यह पता {suffix} पर खत्म होता है, जिसे केवल पंजीकृत बैंक या सरकारी संस्थाएँ इस्तेमाल कर सकती हैं।",
    ),
    "brand_unofficial": (
        "It uses the name '{brand}' but is not that organisation's official website.",
        "इसमें '{brand}' का नाम है, लेकिन यह उसकी आधिकारिक वेबसाइट नहीं है।",
    ),
    "skeleton_match": (
        "The address is made to look like '{brand}' using similar-looking letters.",
        "यह पता मिलते-जुलते अक्षरों से '{brand}' जैसा दिखाया गया है।",
    ),
    "one_edit": (
        "The address is just one letter away from '{brand}', a common trick.",
        "यह पता '{brand}' से सिर्फ़ एक अक्षर अलग है, यह एक आम धोखा है।",
    ),
    "punycode": (
        "The address uses special international letters that can hide a fake name.",
        "इस पते में ऐसे विशेष अक्षर हैं जो नकली नाम छिपा सकते हैं।",
    ),
    "ip_host": (
        "The link uses a number address instead of a website name.",
        "इस लिंक में वेबसाइट के नाम की जगह सिर्फ़ नंबर वाला पता है।",
    ),
    "at_sign": (
        "The link contains '@', which can hide where it really goes.",
        "लिंक में '@' है, जिससे असली पता छिप सकता है।",
    ),
    "pressure_keyword": (
        "The link uses pressure words such as: {keywords}.",
        "लिंक में दबाव डालने वाले शब्द हैं, जैसे: {keywords}।",
    ),
    "risky_tld": (
        "The address ends in '.{tld}', which scam sites often use.",
        "यह पता '.{tld}' पर खत्म होता है, जो अक्सर धोखाधड़ी वाली साइटें इस्तेमाल करती हैं।",
    ),
    "brand_in_subdomain": (
        "'{brand}' appears only in the first part of the address, not in the real site name.",
        "'{brand}' सिर्फ़ पते के शुरुआती हिस्से में है, असली साइट के नाम में नहीं।",
    ),
    "many_hyphens": (
        "The site name has many hyphens (-), which is common in fake sites.",
        "साइट के नाम में कई हाइफ़न (-) हैं, जो नकली साइटों में आम है।",
    ),
    "deep_subdomains": (
        "The address has an unusually long chain of parts.",
        "इस पते में असामान्य रूप से बहुत सारे हिस्से हैं।",
    ),
    "hidden_url": (
        "This link quietly sends you on to another site: {inner}.",
        "यह लिंक आपको चुपचाप दूसरी साइट पर भेजता है: {inner}।",
    ),
    "hidden_url_risk": (
        "That hidden destination looks risky too (score {inner_score}).",
        "वह छिपा हुआ पता भी खतरनाक लगता है (स्कोर {inner_score})।",
    ),
    "attack_payload": (
        "The link contains hidden attack code.",
        "लिंक में हमला करने वाला छिपा हुआ कोड है।",
    ),
    "ml_model": (
        "Our AI model finds this link's shape similar to known phishing links ({percent}% match).",
        "हमारे AI मॉडल को इस लिंक की बनावट जानी-पहचानी फ़िशिंग लिंक जैसी लगती है ({percent}% मेल)।",
    ),
    "dns_blocked": (
        "Cloudflare's security service has blocked this site as harmful.",
        "Cloudflare की सुरक्षा सेवा ने इस साइट को हानिकारक मानकर ब्लॉक किया है।",
    ),
    "feed_hit": (
        "This site is on a list of reported phishing sites ({source}).",
        "यह साइट रिपोर्ट की गई फ़िशिंग साइटों की सूची में है ({source})।",
    ),
    "new_domain": (
        "This website was created only {days} days ago.",
        "यह वेबसाइट सिर्फ़ {days} दिन पहले बनाई गई है।",
    ),
    "new_certificate": (
        "Its security certificate was issued only {days} days ago.",
        "इसका सुरक्षा प्रमाणपत्र सिर्फ़ {days} दिन पहले जारी हुआ है।",
    ),
    "no_warning_signs": (
        "No warning signs were found.",
        "कोई खतरे का संकेत नहीं मिला।",
    ),
}

# Opening sentence of the template explanation, per verdict (English, Hindi).
VERDICT_TEXTS = {
    "safe": ("This site looks safe.", "यह साइट सुरक्षित लगती है।"),
    "suspicious": (
        "Be careful: this site looks suspicious.",
        "सावधान रहें: यह साइट संदिग्ध लगती है।",
    ),
    "dangerous": (
        "Do not enter any details: this looks like a fake or harmful site.",
        "कोई भी जानकारी न डालें: यह साइट नकली या हानिकारक लगती है।",
    ),
}


# --- Helpers ---------------------------------------------------------------
@dataclass
class Reason:
    """One finding: which check fired, how many points it adds, and why (EN + HI)."""

    code: str
    layer: str
    points: int
    text_en: str
    text_hi: str

    def to_dict(self) -> dict:
        return asdict(self)


def make_reason(code: str, layer: str, points: int | None = None, **details) -> Reason:
    """Build a Reason from the tables above. `points` overrides the default when given."""
    text_en, text_hi = TEXTS[code]
    return Reason(
        code=code,
        layer=layer,
        points=POINTS[code] if points is None else points,
        text_en=text_en.format(**details),
        text_hi=text_hi.format(**details),
    )


def total_score(reasons: list[Reason]) -> int:
    """Add up the points and cap at MAX_SCORE."""
    return max(0, min(MAX_SCORE, sum(r.points for r in reasons)))


def verdict_for(score: int) -> str:
    if score >= DANGEROUS_AT:
        return "dangerous"
    if score >= SAFE_BELOW:
        return "suspicious"
    return "safe"
