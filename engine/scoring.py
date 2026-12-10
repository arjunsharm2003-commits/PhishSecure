"""Scoring configuration: every point value, threshold and reason text in ONE place.

Numbers come from docs/PRD.md section 3. Each point added to a score is a Reason
with an English and a Hindi sentence, so every verdict can be explained.
"""

from dataclasses import asdict, dataclass, replace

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
    # Layer 5: page check (from the extension's content.js, docs/PRD.md section 3)
    "page_password_brand": 30,  # password box + a brand in the page title, unofficial site
    "page_form_elsewhere": 15,  # a form that POSTs what you type to a different website
    # Message checker (POST /check-message). Each pattern group counts once.
    "msg_link": 0,  # points = the riskiest link's own URL score, set at runtime
    "msg_urgency": 15,
    "msg_account_threat": 20,
    "msg_kyc": 25,
    "msg_otp_request": 35,
    "msg_refund_prize": 20,
    "msg_authority": 20,
    "msg_digital_arrest": 60,
    "msg_remote_app": 30,
    # Layer 6: download guard (founder-approved values, Phase 4; the PRD gives no numbers)
    "rtlo_name": 60,  # hidden right-to-left character that reverses part of the name
    "double_extension": 50,  # e.g. invoice.pdf.exe
    "type_mismatch": 40,  # name says document/picture, magic bytes say program
    "unsigned_program": 10,
    "bad_signature": 40,  # signature present but tampered / not trusted
    "large_program": 30,  # > 5 GB program: possible binary padding (MITRE T1027.001)
    "vt_malicious": 100,  # VT_MALICIOUS_AT or more VirusTotal engines flag it
    "vt_few_detections": 40,  # 1 to VT_MALICIOUS_AT - 1 engines flag it
    "file_source_url": 0,  # points = the download page's own URL score, set at runtime
    "trusted_by_user": 0,  # the user restored this exact file from quarantine before
    # Layer 7: email check. PROPOSED values (Phase 6): the PRD gives no numbers, so the
    # founder should confirm or adjust these.
    "email_spf_fail": 20,  # sent from a server the sender's domain has not approved
    "email_spf_softfail": 10,  # the domain "doesn't fully vouch" for that server
    "email_dkim_fail": 20,  # the digital seal (signature) is broken
    "email_dmarc_fail": 30,  # failed the domain's own anti-forgery policy: strongest sign
    "email_reply_to_mismatch": 20,  # replies go to a different domain than the sender's
    "email_return_path_mismatch": 10,  # bounce address differs (common in bulk mail: low)
    "email_brand_name": 40,  # "SBI Alerts" as the name, but not an official SBI address
    "email_sender_domain": 0,  # points = the sender domain's own L1+L2 score, set at runtime
    "email_auth_pass": 0,  # information: passed the security checks
    "email_auth_missing": 0,  # information: no check results in the pasted headers
    "email_hops": 0,  # information: how many mail servers it passed through
    "email_no_hops": 0,  # information: no Received headers at all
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
# The ML model ALONE can never make a URL suspicious. If no other layer added points,
# the model's points are capped at 29 (one below SAFE_BELOW), so the verdict stays "safe".
# Why: the model judges only the link's shape, and long random IDs on normal sites
# (e.g. https://claude.ai/chat/<id>) can look "100% phishing" to it. If any other layer
# added points, the model keeps its full points (up to ML_MAX_POINTS).
ML_ALONE_MAX_POINTS = SAFE_BELOW - 1
# Layer 5: at most this many form targets are looked at per page (a page with hundreds of
# forms is unusual; the extension also cuts the list to this length).
MAX_PAGE_FORMS = 10
NEW_DOMAIN_DAYS = 30
NEW_CERTIFICATE_DAYS = 7

# --- Message checker patterns ----------------------------------------------
# Regular expressions, matched case-insensitively on the lowercased message.
# English, Hinglish (Hindi in Latin letters) and a few Devanagari words. Each group adds
# its points ONCE, however many of its patterns match; the matched words are shown.
# \b is a word boundary, so "kyc" matches "KYC" but not "kycx".
NEGATION = r"\b(not|never|don'?t|mat|na|nahi|nahin)\b|मत|नहीं"  # "do NOT share your OTP"
MESSAGE_PATTERNS = {
    "msg_urgency": [
        r"\burgent(ly)?\b",
        r"\bimmediately\b",
        r"\bwithin \d+ ?(hours?|hrs?|minutes?|mins?)\b",
        r"\blast (chance|warning|reminder)\b",
        r"\bexpires? today\b",
        r"\btoday itself\b",
        r"\bturant\b",
        r"\bjaldi( se)?\b",
        r"\babhi (click|call|update|pay)\b",
        r"\baaj (hi|raat tak)\b",
        r"तुरंत",
        r"जल्दी",
    ],
    "msg_account_threat": [
        r"\b(account|a/c|card|sim|number|connection|wallet)\b.{0,40}\b(will be |is |has been )?"
        r"(blocked|suspended|deactivated|closed|disconnected|frozen)\b",
        r"\b(block|band|bandh|suspend|deactivate|cut) (ho|kar) "
        r"(jayega|jaayega|jayegi|diya jayega)\b",
        r"\bbijli (kat|cut)\b",
        r"\belectricity\b.{0,40}\bdisconnect",
        r"बंद हो जाएगा",
    ],
    "msg_kyc": [
        r"\b(re-?)?kyc\b",
        r"\bpan( card)?\b.{0,30}\b(update|link|verify|expired?)\b",
        r"\baadhaa?r\b.{0,30}\b(update|link|verify)\b",
        r"केवाईसी",
    ],
    "msg_otp_request": [
        r"\b(share|send|tell|give|forward|reply with|batao|bataiye|bata do|bhejo|bhej do|"
        r"de do|dijiye)\b.{0,40}\b(otp|upi pin|mpin|cvv|atm pin|password)\b",
        r"\b(otp|upi pin|mpin|cvv|atm pin|password)\b.{0,40}\b(share|send|tell|give|forward|"
        r"batao|bataiye|bata do|bhejo|bhej do|de do|dijiye)\b",
        r"ओटीपी.{0,30}(बताएं|बताइए|भेजें|शेयर)",
    ],
    "msg_refund_prize": [
        r"\brefund\b",
        r"\bcash ?back\b",
        r"\blottery\b",
        r"\bprize\b",
        r"\bjackpot\b",
        r"\byou (have|'ve) won\b",
        r"\bkbc\b",
        r"\breward points?\b",
        r"\binaam\b",
        r"\b(jeeta|jeete|jeeti)\b",
        r"इनाम",
        r"लॉटरी",
    ],
    "msg_authority": [
        r"\bcbi\b",
        r"\bnarcotics\b",
        r"\bncb\b",
        r"\bcustoms\b",
        r"\bcyber ?crime\b",
        r"\btrai\b",
        r"\b(police|ed) (officer|department|station|se)\b",
        r"\bcrime branch\b",
        r"पुलिस",
        r"सीबीआई",
    ],
    "msg_digital_arrest": [
        r"\bdigital(ly)? arrest",
        r"\barrest warrant\b",
        r"\bmoney laundering\b",
        r"\b(giraftaar|giraftar|girftar|girftaar|gireftar)\b",
        r"\bfir\b.{0,30}\b(registered|darj|filed)\b",
        r"\bcase darj\b",
        r"\bparcel\b.{0,60}\b(drugs?|mdma|ganja|illegal|passports?)\b",
        r"\b(stay|rahiye|rahna) on (the )?video call\b",
        r"डिजिटल अरेस्ट",
        r"गिरफ्तार",
    ],
    "msg_remote_app": [
        r"\banydesk\b",
        r"\bteamviewer\b",
        r"\bquick ?support\b",
        r"\brustdesk\b",
        r"\bscreen ?shar(e|ing)\b.{0,30}\bapp\b",
        r"\.apk\b",
    ],
}
MAX_MESSAGE_LINKS = 5  # links checked per message (each goes through the URL layers)
MAX_EMAIL_LINKS = 5  # links checked per email (the first link of each different site)

# --- Download guard (Layer 6) ------------------------------------------------
# A dangerous file (score >= DANGEROUS_AT) is quarantined; suspicious ones only get a toast.
HASH_LIMIT_BYTES = 5 * 1024**3  # 5 GB: above this, plain media skips the full hash
HASH_CHUNK_BYTES = 1024 * 1024  # hash in 1 MB pieces (about the same RAM for any file size)
VT_MALICIOUS_AT = 3  # this many VirusTotal engines saying "malicious" -> vt_malicious
VT_REQUESTS_PER_MINUTE = 4  # VirusTotal public API limit
VT_RESULT_CACHE_SECONDS = 24 * 60 * 60  # a known hash: re-check once a day
VT_NOT_FOUND_CACHE_SECONDS = 60 * 60  # an unknown hash: VirusTotal may learn it soon
FILE_SETTLE_SECONDS = 2.0  # a file must be quiet this long before it is checked
HISTORY_MAX_ROWS = 1000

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
    "page_password_brand": (
        "This page asks for your password and calls itself '{brand}', "
        "but it is not that organisation's official website.",
        "यह पेज आपका पासवर्ड माँगता है और ख़ुद को '{brand}' बताता है, लेकिन यह उसकी आधिकारिक वेबसाइट नहीं है।",
    ),
    "page_form_elsewhere": (
        "A form on this page sends what you type to a different website.",
        "इस पेज का एक फ़ॉर्म आपकी भरी हुई जानकारी किसी दूसरी वेबसाइट को भेजता है।",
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
    "msg_link": (
        "It contains a link to {domain} that looks {link_verdict} (score {score}). {top_en}",
        "इसमें {domain} का लिंक है जो {link_verdict_hi} लगता है (स्कोर {score})। {top_hi}",
    ),
    "msg_urgency": (
        "It tries to rush you ({matches}). Real banks don't pressure you like this.",
        "यह आपको जल्दबाज़ी में डालने की कोशिश करता है ({matches})। असली बैंक ऐसा दबाव नहीं डालते।",
    ),
    "msg_account_threat": (
        "It threatens that your account or service will be blocked ({matches}).",
        "इसमें धमकी है कि आपका खाता या सेवा बंद हो जाएगी ({matches})।",
    ),
    "msg_kyc": (
        "It asks you to update KYC, PAN or Aadhaar ({matches}), a very common scam.",
        "इसमें KYC, PAN या आधार अपडेट करने को कहा गया है ({matches}), यह एक बहुत आम धोखा है।",
    ),
    "msg_otp_request": (
        "It asks for a secret code such as an OTP or PIN ({matches}). Never share these.",
        "इसमें OTP या PIN जैसा गुप्त कोड माँगा गया है ({matches})। इन्हें कभी किसी को न बताएं।",
    ),
    "msg_refund_prize": (
        "It promises a refund, prize or cashback ({matches}), a common bait.",
        "इसमें रिफ़ंड, इनाम या कैशबैक का वादा है ({matches}), यह एक आम लालच है।",
    ),
    "msg_authority": (
        "It claims to be from police or a government agency ({matches}).",
        "इसमें पुलिस या किसी सरकारी एजेंसी से होने का दावा है ({matches})।",
    ),
    "msg_digital_arrest": (
        "It talks about arrest or a legal case ({matches}). 'Digital arrest' does not exist; "
        "police never arrest anyone on a video call.",
        "इसमें गिरफ्तारी या केस की बात है ({matches})। 'डिजिटल अरेस्ट' जैसा कुछ नहीं होता; "
        "पुलिस वीडियो कॉल पर किसी को गिरफ्तार नहीं करती।",
    ),
    "msg_remote_app": (
        "It asks you to install a remote-control or unknown app ({matches}).",
        "इसमें रिमोट-कंट्रोल या अनजान ऐप इंस्टॉल करने को कहा गया है ({matches})।",
    ),
    # Layer 6: download guard
    "rtlo_name": (
        "The file name contains a hidden character that reverses the text, to hide its real type.",
        "फ़ाइल के नाम में एक छिपा हुआ अक्षर है जो नाम को उल्टा दिखाता है, ताकि असली प्रकार छिप जाए।",
    ),
    "double_extension": (
        "The name ends in '.{decoy}.{real}': it pretends to be a .{decoy} file but is a "
        ".{real} file.",
        "नाम '.{decoy}.{real}' पर खत्म होता है: यह .{decoy} फ़ाइल होने का दिखावा करती है, पर असल में "
        ".{real} फ़ाइल है।",
    ),
    "type_mismatch": (
        "The name says .{claimed}, but the file's contents show it is a program.",
        "नाम में .{claimed} लिखा है, लेकिन फ़ाइल के अंदर देखने पर यह एक प्रोग्राम है।",
    ),
    "unsigned_program": (
        "This program has no digital signature, so its maker can't be confirmed.",
        "इस प्रोग्राम पर कोई डिजिटल हस्ताक्षर नहीं है, इसलिए इसे बनाने वाले की पुष्टि नहीं हो सकती।",
    ),
    "bad_signature": (
        "This program's digital signature is broken or not trusted ({status}).",
        "इस प्रोग्राम का डिजिटल हस्ताक्षर टूटा हुआ है या भरोसेमंद नहीं है ({status})।",
    ),
    "large_program": (
        "This program is unusually large ({size_gb} GB). Malware is sometimes padded to dodge "
        "virus scanners.",
        "यह प्रोग्राम असामान्य रूप से बड़ा है ({size_gb} GB)। वायरस स्कैनर से बचने के लिए मैलवेयर को "
        "कभी-कभी बड़ा किया जाता है।",
    ),
    "vt_malicious": (
        "VirusTotal: {count} antivirus engines say this file is harmful.",
        "VirusTotal: {count} एंटीवायरस इंजन इस फ़ाइल को हानिकारक बताते हैं।",
    ),
    "vt_few_detections": (
        "VirusTotal: {count} antivirus engine(s) flag this file.",
        "VirusTotal: {count} एंटीवायरस इंजन इस फ़ाइल पर चेतावनी देते हैं।",
    ),
    "file_source_url": (
        "It was downloaded from {domain}, which looks {link_verdict} (score {score}).",
        "यह {domain} से डाउनलोड हुई है, जो {link_verdict_hi} लगती है (स्कोर {score})।",
    ),
    "trusted_by_user": (
        "You restored this exact file from quarantine earlier, so it is trusted.",
        "आपने यही फ़ाइल पहले क्वारंटीन से वापस की थी, इसलिए इस पर भरोसा किया गया है।",
    ),
    # Layer 7: email check (plain words, no "SPF/DKIM" jargon: docs/design-system.md)
    "email_spf_fail": (
        "It was sent from a mail server that {domain} has not approved.",
        "यह ऐसे मेल सर्वर से भेजा गया है जिसे {domain} ने मंज़ूरी नहीं दी है।",
    ),
    "email_spf_softfail": (
        "{domain} does not fully vouch for the mail server that sent it.",
        "{domain} इसे भेजने वाले मेल सर्वर की पूरी तरह पुष्टि नहीं करता।",
    ),
    "email_dkim_fail": (
        "Its digital seal is broken, so it may be fake or may have been changed on the way.",
        "इसकी डिजिटल मुहर टूटी हुई है, इसलिए यह नकली हो सकता है या रास्ते में बदला गया हो सकता है।",
    ),
    "email_dmarc_fail": (
        "It failed {domain}'s own anti-forgery check: a strong sign the sender is faked.",
        "यह {domain} की अपनी नकल-रोधी जाँच में फ़ेल हुआ: यह नकली भेजने वाले का पक्का संकेत है।",
    ),
    "email_reply_to_mismatch": (
        "If you reply, your answer goes to {reply_domain}, not to the sender's {from_domain}.",
        "जवाब देने पर आपका जवाब {reply_domain} पर जाएगा, भेजने वाले के {from_domain} पर नहीं।",
    ),
    "email_return_path_mismatch": (
        "Its hidden return address uses {return_domain}, not the sender's {from_domain}.",
        "इसका छिपा हुआ वापसी पता {return_domain} है, भेजने वाले का {from_domain} नहीं।",
    ),
    "email_brand_name": (
        "The sender's name says '{brand}', but it comes from {domain}, which is not "
        "{brand}'s official address.",
        "भेजने वाले के नाम में '{brand}' लिखा है, लेकिन यह {domain} से आया है, जो {brand} का "
        "आधिकारिक पता नहीं है।",
    ),
    "email_sender_domain": (
        "The sender's address ({domain}) has warning signs (score {score}). {top_en}",
        "भेजने वाले के पते ({domain}) में खतरे के संकेत हैं (स्कोर {score})। {top_hi}",
    ),
    "email_auth_pass": (
        "It passed the security checks for the sender's address ({domain}).",
        "यह भेजने वाले के पते ({domain}) की सुरक्षा जाँच में पास हुआ।",
    ),
    "email_auth_missing": (
        "We couldn't find the sender security check results. Paste the full headers "
        "(in Gmail: More > Show original).",
        "भेजने वाले की सुरक्षा जाँच के नतीजे नहीं मिले। पूरे हेडर पेस्ट करें (Gmail में: More > Show original)।",
    ),
    "email_hops": (
        "It passed through {count} mail server(s) on the way; the first was {first}.",
        "यह रास्ते में {count} मेल सर्वर से होकर आया; पहला सर्वर {first} था।",
    ),
    "email_no_hops": (
        "The headers list no mail servers, so we couldn't trace where it came from.",
        "हेडर में कोई मेल सर्वर नहीं है, इसलिए यह पता नहीं चल सका कि यह कहाँ से आया।",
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


# Message verdicts: same thresholds, but "dangerous" is called "scam" for messages.
MESSAGE_VERDICT_TEXTS = {
    "safe": ("This message looks safe.", "यह मैसेज सुरक्षित लगता है।"),
    "suspicious": (
        "Be careful: this message looks suspicious.",
        "सावधान रहें: यह मैसेज संदिग्ध लगता है।",
    ),
    "scam": (
        "This looks like a scam message: do not click its links, call back or share any code.",
        "यह धोखाधड़ी वाला मैसेज लगता है: इसके लिंक न खोलें, कॉल न करें और कोई कोड न बताएं।",
    ),
}
# File verdicts: same thresholds and words as websites (English, Hindi).
FILE_VERDICT_TEXTS = {
    "safe": ("This file looks safe.", "यह फ़ाइल सुरक्षित लगती है।"),
    "suspicious": (
        "Be careful: this file looks suspicious. Don't open it unless you trust the sender.",
        "सावधान रहें: यह फ़ाइल संदिग्ध लगती है। भरोसा न हो तो इसे न खोलें।",
    ),
    "dangerous": (
        "This file looks harmful, so PhishSecure moved it to quarantine.",
        "यह फ़ाइल हानिकारक लगती है, इसलिए PhishSecure ने इसे क्वारंटीन में रख दिया है।",
    ),
}
# Email verdicts: same thresholds and words as websites (English, Hindi).
EMAIL_VERDICT_TEXTS = {
    "safe": ("This email looks safe.", "यह ईमेल सुरक्षित लगता है।"),
    "suspicious": (
        "Be careful: this email looks suspicious. Don't click its links or reply with any details.",
        "सावधान रहें: यह ईमेल संदिग्ध लगता है। इसके लिंक न खोलें और जवाब में कोई जानकारी न दें।",
    ),
    "dangerous": (
        "This looks like a fake email: do not click its links, open its attachments or reply.",
        "यह नकली ईमेल लगता है: इसके लिंक न खोलें, अटैचमेंट न खोलें और जवाब न दें।",
    ),
}
# Words used inside the msg_link reason for the link's own verdict (English, Hindi).
LINK_VERDICT_WORDS = {
    "safe": ("safe", "सुरक्षित"),
    "suspicious": ("suspicious", "संदिग्ध"),
    "dangerous": ("dangerous", "खतरनाक"),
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


def apply_ml_alone_cap(reasons: list[Reason]) -> list[Reason]:
    """If the ML model is the ONLY reason with points, cap it at ML_ALONE_MAX_POINTS.

    Returns a new list (the model's reason text is kept, only its points change).
    If any other reason added points, the list is returned unchanged.
    """
    others_added_points = any(r.points > 0 for r in reasons if r.code != "ml_model")
    if others_added_points:
        return list(reasons)
    return [
        replace(r, points=min(r.points, ML_ALONE_MAX_POINTS)) if r.code == "ml_model" else r
        for r in reasons
    ]


def total_score(reasons: list[Reason]) -> int:
    """Add up the points (ML-alone cap applied) and cap at MAX_SCORE."""
    points = sum(r.points for r in apply_ml_alone_cap(reasons))
    return max(0, min(MAX_SCORE, points))


def verdict_for(score: int) -> str:
    if score >= DANGEROUS_AT:
        return "dangerous"
    if score >= SAFE_BELOW:
        return "suspicious"
    return "safe"
