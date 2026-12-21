# ruff: noqa: E501  (long lines here are report text and table rows; splitting them hurts readability)
"""The text of the PhishSecure major project report.

report/build_report.py creates the document and calls write_body(r, data) once per
version. `r` is the Report object (methods: h1, h2, h3, p, bullets, numbered, code,
figure, table). `data` holds the measured numbers (ml/results/, a fresh pytest run).

Rules followed here:
* Every number comes from `data`, engine/scoring.py, docs/benchmarks.md or a command run
  for this report; nothing is rounded up. Anything missing is marked [MISSING: ...].
* Only features that work now (docs/PROGRESS.md) are described as features; the rest is
  in Future Scope.
* Figures and tables are numbered by chapter, and the text refers to every one of them.
* Markup inside text: **bold**, *italic*, `code`.
"""

import re
import sys
from pathlib import Path

REPORT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = REPORT_DIR.parent
sys.path.insert(0, str(PROJECT_ROOT))

from engine import scoring  # noqa: E402  (the real point values, so the report can't drift)

FIG = REPORT_DIR / "figures"
SHOT = REPORT_DIR / "screenshots"
ML = PROJECT_ROOT / "ml" / "results"
P = scoring.POINTS

KEYWORDS = (
    "Homoglyph detection; Gradient boosting; Email spoofing; Protective DNS; "
    "Explainable warnings; Indian online banking; Browser security"
)

ABBREVIATIONS = [
    ("API", "Application Programming Interface"),
    ("AUC", "Area Under the Curve"),
    ("CPU", "Central Processing Unit"),
    ("CSV", "Comma-Separated Values"),
    ("DFD", "Data Flow Diagram"),
    ("DKIM", "DomainKeys Identified Mail"),
    ("DMARC", "Domain-based Message Authentication, Reporting and Conformance"),
    ("DNS", "Domain Name System"),
    ("DoH", "DNS over HTTPS"),
    ("EICAR", "European Institute for Computer Antivirus Research (its harmless test file)"),
    ("ER", "Entity Relationship"),
    ("HGB", "HistGradientBoosting (classifier)"),
    ("HTTP", "Hypertext Transfer Protocol"),
    ("HTTPS", "Hypertext Transfer Protocol Secure"),
    ("IP", "Internet Protocol"),
    ("JSON", "JavaScript Object Notation"),
    ("KYC", "Know Your Customer"),
    ("LLM", "Large Language Model"),
    ("LR", "Logistic Regression"),
    ("ML", "Machine Learning"),
    ("MV3", "Chrome Extensions Manifest Version 3"),
    ("OTP", "One-Time Password"),
    ("PR", "Precision-Recall"),
    ("RAM", "Random Access Memory"),
    ("RBI", "Reserve Bank of India"),
    ("RDAP", "Registration Data Access Protocol"),
    ("RF", "Random Forest"),
    ("RFC", "Request for Comments"),
    ("ROC", "Receiver Operating Characteristic"),
    ("SHA-256", "Secure Hash Algorithm, 256-bit"),
    ("SMS", "Short Message Service"),
    ("SPF", "Sender Policy Framework"),
    ("SQL", "Structured Query Language"),
    ("TLD", "Top-Level Domain"),
    ("TLS", "Transport Layer Security"),
    ("UAC", "User Account Control (Windows)"),
    ("UCI", "University of California, Irvine (Machine Learning Repository)"),
    ("UI", "User Interface"),
    ("UML", "Unified Modeling Language"),
    ("UPI", "Unified Payments Interface"),
    ("URL", "Uniform Resource Locator"),
    ("VPN", "Virtual Private Network"),
    ("VT", "VirusTotal"),
]


# --- number helpers ------------------------------------------------------------------
def pct(x: float) -> str:
    return f"{x * 100:.2f}%"


def models(data) -> dict:
    return data["metrics"]["models"]


def requirement_versions() -> dict[str, str]:
    """Package versions pinned in requirements.txt (the tested versions)."""
    versions = {}
    for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9_.\-\[\]]+)==([\w.]+)", line.strip())
        if match:
            versions[match.group(1).split("[")[0].lower()] = match.group(2)
    return versions


def abstract_text(data) -> str:
    hgb = models(data)["HistGradientBoosting"]["test_original"]
    rules = data["test_urls"][0]
    passed = data["pytest"]["passed"]
    tests = f"{passed} automated tests pass" if passed else "[MISSING: test count]"
    return (
        "Online fraud in India usually starts with something that looks real: a fake bank "
        "login page, a KYC-update SMS, an email that claims to come from a bank, or a download "
        "that hides a program. Free tools mostly block sites that someone has already reported "
        "and rarely say why. This project builds PhishSecure, a Windows desktop application "
        "with a Chrome extension that checks every website before it opens, checks finished "
        "downloads, and checks pasted messages and emails. Seven layers add points, each with "
        "a reason: an official-domain list that trusts RBI's .bank.in, lookalike and homoglyph "
        "detection, a machine-learning URL model, Cloudflare DNS and threat feeds, a page "
        "check, a download guard with VirusTotal hash lookups, and SPF, DKIM and DMARC email "
        "checks. Every verdict is explained in English and Hindi using the Gemini API, with a "
        "template fallback. The system uses Python, FastAPI, SQLite, scikit-learn and plain "
        "JavaScript. Using only the URL string, the HistGradientBoosting model reaches "
        f"{pct(hgb['accuracy'])} accuracy on the PhiUSIIL test split. On a labelled set of 40 "
        f"URLs, the rule layers alone caught {rules['tp']} of 20 synthetic phishing URLs with "
        f"{rules['fp']} false alarms on 20 real sites, and {tests}."
    )


# =====================================================================================
def write_body(r, data) -> None:
    chapter1(r)
    chapter2(r)
    chapter3(r)
    chapter4(r, data)
    chapter5(r, data)
    chapter6(r, data)
    references(r)
    appendices(r)


# =====================================================================================
# CHAPTER 1
# =====================================================================================
def chapter1(r) -> None:
    r.h1("CHAPTER 1: INTRODUCTION", "1")
    r.p(
        "This chapter explains why we built PhishSecure. It describes the kinds of online "
        "fraud that ordinary Indian users face, states the problem we set out to solve, lists "
        "our objectives, and draws a clear line around what the project does and does not do."
    )
    r.h2("1.1 Background of the Study")
    r.p(
        "More and more Indians bank, pay bills and shop online, and almost everyone now uses "
        "UPI on a phone. The same convenience has made online fraud common. Most of these "
        "frauds do not break into a computer with clever code. They simply trick a person into "
        "typing a password, sharing an OTP, or running a file. The attacker's main tool is "
        "something that looks real."
    )
    r.h3("1.1.1 Phishing and Fake Bank Websites")
    r.p(
        "Phishing is the practice of making a fake copy of a trusted website, such as a bank's "
        "net banking login page, and getting people to enter their details on it. The fake site "
        "lives on an address that looks close to the real one: the bank's name with extra words "
        "(`sbi-kyc-update.in`), one wrong letter (`icicbank.com`), a digit in place of a letter "
        "(`amaz0n`), or a letter from another alphabet that looks the same on screen, like the "
        'Cyrillic "а" in place of the Latin "a". These sites are cheap to make and are often '
        "used for only a few hours before they are abandoned, so a list of known bad sites is "
        "always a little behind."
    )
    r.h3('1.1.2 UPI, KYC and "Digital Arrest" Scams by SMS and WhatsApp')
    r.p(
        'Many attacks begin with a message rather than a website. Typical examples are "Your '
        'KYC has expired, your account will be blocked today, update now" with a link, a '
        '"refund" or "cashback" that needs a UPI PIN, or a message asking the user to install '
        'a screen-sharing app. A newer and very frightening pattern is the "digital arrest" '
        "scam, where the caller pretends to be from the police, CBI or customs, claims that a "
        "parcel in the victim's name contains drugs, and keeps the victim on a video call until "
        "money is transferred. These messages are often written in Hinglish (Hindi in Latin "
        "letters), so a tool that understands only formal English misses them."
    )
    r.h3("1.1.3 Spoofed Email")
    r.p(
        'Email lets anyone write any name in the From line. A scam email can show "SBI Alerts" '
        "as the sender while the real address is on a completely different domain, or it can "
        "ask the reader to reply to a third address. Email providers record the results of "
        "sender checks called SPF, DKIM and DMARC in the message headers, but ordinary users "
        "never see these headers and would not know how to read them."
    )
    r.h3("1.1.4 Malicious Downloads")
    r.p(
        'Some attacks deliver a file instead of a link: an "invoice" that is really a '
        "program (`invoice.pdf.exe`), a file whose name hides its real ending with a special "
        "right-to-left character, or a cracked app that carries malware. Attackers sometimes "
        "pad a program to several gigabytes so that scanners skip it as too large; MITRE "
        "ATT&CK lists this as technique T1027.001, Binary Padding [8]."
    )
    r.h3("1.1.5 RBI's .bank.in Domain")
    r.p(
        "The Reserve Bank of India has asked banks to move their websites to the restricted "
        "`.bank.in` domain, which only verified banks can register [3]. For a protection tool "
        "this is very useful: an address that ends in `.bank.in` can be trusted, and a bank's "
        "name on any other unknown address is a strong warning sign. Very few tools use this "
        "trust anchor today, and it is one of the main ideas of our project."
    )
    r.p(
        "Figure 1.1 shows how these pieces join into one attack. A scam SMS creates urgency "
        "(step 1), the user taps the link (step 2) and lands on a fake bank page on a lookalike "
        "domain (step 3). The user types the user ID, password and the OTP (step 4), the "
        "attacker immediately uses them on the real bank (step 5) and moves the money out "
        "(step 6). The dashed notes mark where PhishSecure can break the chain: the message "
        "checker at step 1, the URL check before the page loads at step 2, and the page check "
        "once the fake login form appears at step 3."
    )
    r.figure("1.1", FIG / "fig1_1_attack_chain.png",
             "A typical phishing attack chain (scam SMS, fake site, stolen credentials or OTP)",
             width=5.6)  # fmt: skip

    r.h2("1.2 Problem Statement")
    r.p(
        "Free protection that ordinary users have today works mainly from lists of sites that "
        "have already been reported. A brand-new fake bank page, a lookalike address or a "
        "scam message in Hinglish is usually not on any list yet. When a tool does block "
        "something, it rarely explains why in simple language, and almost never in Hindi, so "
        "users either ignore the warning or do not learn to spot the next scam. Message, "
        "email and download checks are also scattered across different products."
    )
    r.p(
        "The problem we address is therefore: **to build a single, free tool for Indian users "
        "on Windows that checks websites before they open, scam messages, emails and "
        "downloads; that catches new scams and not only reported ones; and that explains "
        "every verdict with clear reasons in English and Hindi, without sending the user's "
        "private content to outside services.**"
    )

    r.h2("1.3 Objectives of the Project")
    r.numbered(
        [
            "Check every website the user opens in Chrome and block a dangerous one with a "
            "warning page, using a score from 0 to 100 and a list of reasons.",
            "Use India-specific knowledge: trust official bank and government domains "
            "(including RBI's `.bank.in`) and flag a bank's name on any other domain.",
            "Detect lookalike addresses (letters from other alphabets, one-letter changes, "
            "hidden redirect links) without needing any online list.",
            "Train and honestly evaluate a machine-learning URL model on the public PhiUSIIL "
            "dataset, and use it only as one signal among many.",
            "Check finished downloads automatically, look up their hash on VirusTotal and move "
            "dangerous files to a quarantine folder from which they can be restored.",
            "Check pasted SMS/WhatsApp messages (English, Hinglish and Hindi) and emails "
            "(sender checks, mismatched addresses, links), including a one-click check inside "
            'Gmail\'s "Show original" page.',
            "Explain every verdict in one English and one Hindi sentence, and keep working with "
            "template sentences when the online language model is unavailable.",
            "Stay light: no polling loops, cache results, and keep memory use under about 200 MB.",
        ]
    )

    r.h2("1.4 Scope of the Project")
    r.h3("1.4.1 In Scope")
    r.p(
        "The project consists of two parts that work together. **PhishSecure Desktop** is a "
        "Windows 11 tray application written in Python. It runs the scanning engine and a "
        "local web API on `127.0.0.1:8000`, watches the Downloads folder, keeps a quarantine, "
        "and offers History, Quarantine, Email check, Message check and Settings screens. It "
        'also has a "Protect my whole PC" switch that points Windows DNS at Cloudflare\'s '
        "malware-blocking resolver. **PhishSecure Browser Companion** is a Chrome extension "
        "(Manifest V3, plain JavaScript) that sends every page address to the desktop app, "
        "shows a coloured badge, replaces dangerous pages with a warning page, checks login "
        'pages after they load, and adds a verdict banner to Gmail\'s "Show original" page.'
    )
    r.h3("1.4.2 Out of Scope")
    r.p("The following were deliberately left out of this version (docs/PRD.md, section 4):")
    r.bullets(
        [
            "Any website or hosted web service (the college rules do not allow a website as the "
            "project, and all checking happens on the user's own PC).",
            "The Gmail API, OAuth sign-in, automatic inbox scanning and Outlook integration.",
            "Asking more than one DNS resolver (only Cloudflare 1.1.1.2 is used).",
            "Kernel or minifilter drivers, and blocking a file before it can run.",
            "Running, sandboxing or de-obfuscating page JavaScript, and checking where a page "
            "sends its data.",
            "HTTPS interception, installing a root certificate, or a local DNS proxy.",
            "Firefox, Edge, Android, iOS, macOS and Linux.",
            "User accounts, cloud sync and telemetry.",
            "Battery or power-saving exceptions to scanning.",
        ]
    )


# =====================================================================================
# CHAPTER 2
# =====================================================================================
def chapter2(r) -> None:
    r.h1("CHAPTER 2: LITERATURE REVIEW / ANALYSIS", "2")
    r.p(
        "Before designing PhishSecure we studied the main ways phishing and malware are "
        "detected today. This chapter summarises that work, compares it with our approach, "
        "and checks whether the project is feasible."
    )
    r.h2("2.1 Related Work")
    r.h3("2.1.1 Blocklists: Google Safe Browsing and OpenPhish")
    r.p(
        "The most widely used defence is a blocklist. Google Safe Browsing keeps lists of "
        "unsafe web resources that browsers and apps can query through its API [5]; Chrome "
        "uses it to show its red warning page. OpenPhish publishes a free community feed of "
        "phishing URLs that it has found [6]. Blocklists are very accurate for sites they "
        "contain, but a site is only added after it has been discovered and verified. A "
        "phishing page that is minutes old, or one sent to only a few people, is not yet on "
        "the list. PhishSecure uses both sources (Layer 4b): a hit sets the score to 100, but "
        "the other layers are there for everything the lists have not seen yet."
    )
    r.h3("2.1.2 Machine-Learning URL Classifiers and the PhiUSIIL Dataset")
    r.p(
        "A second line of work trains a classifier to tell phishing URLs from legitimate ones. "
        "Lexical features, which are computed from the URL text only (length, number of "
        "digits, hyphens, sub-domains, randomness of the letters), are popular because they "
        "need no network access and are fast. Prasad and Chandra published the PhiUSIIL "
        "dataset of about 235 thousand labelled URLs together with many pre-computed "
        "features, including features taken from the downloaded page [1], [2]. Very high "
        "accuracies, around 99% and above, are often quoted for this dataset [1] "
        "[VERIFY: exact figure reported in [1]]. When we examined the data we found why: "
        "every legitimate URL in it is a bare `https://www.<site>` home page with no path, "
        "while many phishing URLs have paths. A model can reach high accuracy just by "
        'learning "has a path" or "no www", which is useless on real links such as '
        "`https://sbi.bank.in/login`. Section 4.4.7 explains how we removed this bias."
    )
    r.p(
        "For the model itself we compared three scikit-learn classifiers [10]: Logistic "
        "Regression, a Random Forest, and HistGradientBoosting, which is scikit-learn's "
        "histogram-based gradient boosting, inspired by LightGBM [17]."
    )
    r.h3("2.1.3 Protective DNS")
    r.p(
        "Protective DNS resolvers refuse to resolve domains known to be malicious. "
        'Cloudflare\'s "1.1.1.1 for Families" service offers the resolver 1.1.1.2, which '
        "blocks malware domains by answering `0.0.0.0` [7]. It works for every program on the "
        "PC, not only the browser, and costs nothing. Its limits are the same as a blocklist's, "
        "and it gives the user no explanation: the page simply fails to load. PhishSecure "
        "asks 1.1.1.2 about each new domain (Layer 4a, one query, cached for an hour) and "
        "offers an optional switch that sets the whole PC's DNS to it."
    )
    r.h3("2.1.4 Email Authentication: SPF, DKIM and DMARC")
    r.p(
        "Three standards let a receiving mail server check where an email really came from. "
        "SPF lets a domain list the servers allowed to send its mail [11]. DKIM adds a "
        "digital signature to each message that the receiver can verify against the "
        "sender's published key [12]. DMARC tells receivers what to do when these checks "
        "fail and ties them to the domain shown in the From line [13]. The receiving server "
        "writes its results into an `Authentication-Results` header [18]. Gmail and other "
        "providers use these results internally, but the user only sees them by opening the "
        "raw message. PhishSecure reads the top `Authentication-Results` header and turns "
        "failures into plain-language reasons."
    )
    r.h3("2.1.5 Browser Extensions and Desktop Tools")
    r.p(
        "Chrome extensions can see every address the user visits. Since Manifest V3, "
        "extensions run their background code in a service worker that Chrome stops when it "
        "is idle, and must not load remote code [9]. MV3 also does not let an ordinary "
        "extension hold a page load while it waits for an outside check, which matters for "
        "our design (Section 6.3). Desktop antivirus products, on the other hand, can watch "
        "files from every program. VirusTotal aggregates many antivirus engines and offers a "
        "public API that looks up a file by its SHA-256 hash [4]. To spot lookalike "
        'characters we used the idea of a "skeleton" from Unicode\'s security mechanisms '
        "standard [14]: two strings are confusable if they reduce to the same skeleton."
    )
    r.p(
        "PhishSecure combines both sides in the same way some commercial products pair a "
        "desktop app with a browser assistant: the desktop app sees files and can change "
        "system DNS, and the extension sees full URLs and page contents without needing to "
        "intercept HTTPS."
    )

    r.h2("2.2 Comparative Study")
    r.p(
        "Table 2.1 compares PhishSecure with the approaches described above. We have only "
        "filled in what we could state accurately; cells we could not confirm from the "
        "providers' documentation are marked [VERIFY]."
    )
    y, n = "Yes", "No"
    r.table(
        "2.1",
        "Comparison of PhishSecure with existing approaches",
        [
            "Feature",
            "Safe Browsing in Chrome",
            "Protective DNS (1.1.1.2)",
            "Lexical ML research models",
            "Gmail built-in checks",
            "PhishSecure",
        ],  # fmt: skip
        [
            [
                "Blocks known phishing / malware sites",
                y,
                y,
                "Not a product",
                "n/a",
                f"{y} (feeds + DNS)",
            ],  # fmt: skip
            [
                "Catches new lookalike domains not on any list",
                "[VERIFY]",
                n,
                "Partly",
                "n/a",
                f"{y} (rules + ML)",
            ],  # fmt: skip
            ["Trusts RBI's .bank.in / flags brand on other domains", n, n, n, "n/a", y],
            [
                "Gives specific reasons for a verdict",
                "[VERIFY]",
                n,
                n,
                "[VERIFY]",
                f"{y}, every point",
            ],  # fmt: skip
            ["Explanation in Hindi", "[VERIFY]", n, n, "[VERIFY]", y],
            ["Checks pasted SMS / WhatsApp text", n, n, n, n, y],
            ["Reads SPF / DKIM / DMARC for the user", n, n, n, "Internally", y],
            [
                "Checks downloaded files",
                "[VERIFY]",
                n,
                n,
                "[VERIFY]",
                f"{y} (hash + local checks)",
            ],  # fmt: skip
            ["Protects apps other than the browser", n, y, n, n, "Optional DNS switch"],
            ["Works without internet", "[VERIFY]", n, y, n, "Layers 1-3"],
            ["Cost to the user", "Free", "Free", "n/a", "Free", "Free"],
        ],
        [1.35, 0.85, 0.8, 0.8, 0.8, 1.15],
        font_size=8.5,
    )

    r.h2("2.3 Feasibility Study")
    r.h3("2.3.1 Technical Feasibility")
    r.p(
        "Everything needed is available as mature open-source software. Python has FastAPI "
        "for a small local API, CustomTkinter for a desktop window, pystray for the tray icon, "
        "watchdog for file-system events, scikit-learn for the model and the standard "
        "`email` and `sqlite3` modules. Chrome's extension APIs (`webNavigation`, `tabs`, "
        "`storage`, `scripting`) give the extension everything it needs without a build "
        "step. A full rule check runs offline, and the model predicts in about a millisecond "
        "(Section 5.4). The main technical risk was Windows App Control on the development "
        "laptop, which blocked a DLL in scikit-learn 1.10.0; pinning version 1.9.1 solved it. "
        "The same check was done for every library before it was adopted."
    )
    r.h3("2.3.2 Economic Feasibility")
    r.p(
        "The project costs nothing to build or to run for a single user. All libraries are "
        "free and open source. The outside services are used within their free tiers: "
        "Google Safe Browsing, the Gemini API free tier, the VirusTotal public API (4 "
        "requests per minute, 500 per day, non-commercial use [4]), the OpenPhish community "
        "feed and Cloudflare's public resolver. Every key is optional: without a key the "
        'matching check is skipped and reported as "unknown", never as "dangerous". No '
        "paid service, server or domain name is needed, because everything runs on the "
        "user's own PC."
    )
    r.h3("2.3.3 Operational Feasibility")
    r.p(
        "The target users are not security experts, so the tool must work without "
        "configuration. After installation the user loads the extension once and pastes a "
        "pairing code; from then on every website is checked automatically and downloads "
        "are checked in the background. Warnings use plain words, a coloured badge that "
        "always shows the verdict word as well (so colour is never the only signal), and "
        "one English and one Hindi sentence. If the desktop app is not running, the "
        "extension shows a grey badge and never blocks browsing, so a problem with "
        "PhishSecure cannot stop the user from working."
    )


# =====================================================================================
# CHAPTER 3
# =====================================================================================
def chapter3(r) -> None:
    r.h1("CHAPTER 3: SYSTEM DESIGN", "3")
    r.p(
        "This chapter describes how PhishSecure is put together: the main components, the "
        "scan pipeline and its scoring, the UML and data flow diagrams, and the SQLite "
        "database."
    )
    r.h2("3.1 System Architecture")
    r.h3("3.1.1 Components")
    r.p(
        "Figure 3.1 shows the three groups of components. On the left is Chrome with our "
        "extension. Its service worker (`background.js`) is the only part that talks to the "
        "desktop app; the warning page, the popup, the page-check script (`content.js`) and "
        "the Gmail banner script all go through it. In the middle is the desktop app. Its "
        "local API accepts requests only on `127.0.0.1:8000`, only with the right Host header, "
        "only from our extension's origin, and only with the pairing token. Behind it, the "
        "scan engine runs the detection layers, the download guard watches the Downloads "
        "folder, the tray icon and window give the user control, and the DNS switch changes "
        "Windows DNS through a small helper that runs with administrator rights. All results "
        "and caches are kept in one SQLite file. On the right are the outside services. They "
        "receive only a domain name, a file hash, or our own reason sentences; never the "
        "user's messages, emails or page contents."
    )
    r.figure("3.1", FIG / "fig3_1_architecture.png",
             "Architecture of the desktop app, Chrome extension and external services")  # fmt: skip
    r.h3("3.1.2 Scan Pipeline and Scoring")
    r.p(
        f"Every check adds points, and every point comes with an English and a Hindi reason. "
        f"The points add up and are capped at {scoring.MAX_SCORE}. A score below "
        f"{scoring.SAFE_BELOW} is **safe**, {scoring.SAFE_BELOW} to {scoring.DANGEROUS_AT - 1} "
        f"is **suspicious**, and {scoring.DANGEROUS_AT} or more is **dangerous**. Figure 3.2 "
        "shows the order in which the layers run for a website. The cheapest checks run "
        "first: the verdict cache, then the offline Layers 1, 2 and 2b. If the score is "
        "already dangerous at that point, the pipeline stops early and the network is never "
        "used. Otherwise the DNS check, the ML model and the threat feeds run, each followed "
        "by the same early-stop test. Domain age and certificate age (Layer 4c) are slow, so "
        "they are only checked when the verdict is still undecided (30-69). Layer 5, the page "
        "check, runs later, after the page has loaded in Chrome. Layers 6 (files) and 7 "
        "(email) are separate entry points that reuse Layers 1-4 for any address they find."
    )
    r.figure("3.2", FIG / "fig3_2_pipeline.png",
             "The scan pipeline for a website, with points, thresholds and early stop",
             width=5.3)  # fmt: skip
    r.p(
        "Table 3.1 lists the website points. All of them are defined in one file, "
        "`engine/scoring.py`, so that the report, the tests and the running app always use "
        "the same values."
    )
    r.table(
        "3.1",
        "Points per check for a website (from engine/scoring.py)",
        ["Layer", "Check", "Points"],
        [
            [
                "L1 Official registry",
                "Domain on the allow-list, or ends in .bank.in / .gov.in / .nic.in",
                "0 (official)",
            ],  # fmt: skip
            [
                "L1 Official registry",
                "Bank or brand name on an unofficial domain",
                f"+{P['brand_unofficial']}",
            ],  # fmt: skip
            [
                "L2 Lookalike",
                "Looks the same as a brand (skeleton match)",
                f"+{P['skeleton_match']}",
            ],  # fmt: skip
            ["L2 Lookalike", "One letter away from a brand", f"+{P['one_edit']}"],
            ["L2 Lookalike", "Punycode (xn--) in the address", f"+{P['punycode']}"],
            ["L2 Lookalike", "Number (IP) address instead of a name", f"+{P['ip_host']}"],
            ["L2 Lookalike", "'@' in the address", f"+{P['at_sign']}"],
            [
                "L2 Lookalike",
                f"Pressure words (+{P['pressure_keyword']} each)",
                f"up to +{scoring.PRESSURE_KEYWORD_CAP}",
            ],  # fmt: skip
            ["L2 Lookalike", "Risky top-level domain (.xyz, .top, ...)", f"+{P['risky_tld']}"],
            [
                "L2 Lookalike",
                "Brand in sub-domain / 2+ hyphens / more than 4 host parts",
                f"+{P['brand_in_subdomain']} / +{P['many_hyphens']} / +{P['deep_subdomains']}",
            ],  # fmt: skip
            [
                "L2b Hidden URL",
                "Redirect to another site hidden in the query",
                f"+{P['hidden_url']} + inner score",
            ],  # fmt: skip
            [
                "L2b Hidden URL",
                "Attack code (<script, javascript:, onerror=)",
                f"+{P['attack_payload']}",
            ],  # fmt: skip
            [
                "L3 ML model",
                f"Probability >= {scoring.ML_MIN_PROBABILITY}: {scoring.ML_MAX_POINTS} x probability",
                f"up to +{scoring.ML_MAX_POINTS}",
            ],  # fmt: skip
            ["L4a DNS", "Cloudflare 1.1.1.2 answers 0.0.0.0", f"+{P['dns_blocked']}"],
            ["L4b Threat feeds", "Listed by OpenPhish or Google Safe Browsing", "score = 100"],
            [
                "L4c Domain info",
                f"Domain under {scoring.NEW_DOMAIN_DAYS} days / certificate under {scoring.NEW_CERTIFICATE_DAYS} days old",  # fmt: skip
                f"+{P['new_domain']} / +{P['new_certificate']}",
            ],  # fmt: skip
            [
                "L5 Page check",
                "Password box + brand in title on an unofficial site",
                f"+{P['page_password_brand']}",
            ],  # fmt: skip
            [
                "L5 Page check",
                "Form sends what you type to another website",
                f"+{P['page_form_elsewhere']}",
            ],  # fmt: skip
        ],
        [1.2, 3.35, 1.15],
        font_size=9,
    )

    r.h2("3.2 UML Diagrams")
    r.h3("3.2.1 Use Case Diagram")
    r.p(
        "Figure 3.3 shows what the user can do with PhishSecure. Some use cases happen "
        "automatically: opening a website triggers a URL check and downloading a file "
        "triggers a file check. Others are explicit: checking a message, an email (in the "
        "app or in Gmail), restoring or deleting a quarantined file, pairing the extension, "
        "viewing History, and turning whole-PC protection on, off or pausing it. Two outside "
        "actors take part: the online threat services, which receive only domains and file "
        "hashes (dashed lines), and the Gemini API, which receives only our reason sentences "
        "(dotted lines)."
    )
    r.figure("3.3", FIG / "fig3_3_use_case.png", "Use case diagram of PhishSecure", width=5.4)
    r.h3("3.2.2 Activity Diagram (URL Check)")
    r.p(
        "Figure 3.4 follows one website visit. If the engine is offline or the extension is "
        "not paired, the badge turns grey and the page loads normally, so PhishSecure never "
        "blocks browsing by mistake. Otherwise the extension posts the address to `/scan`. A "
        "cached verdict is returned at once; a new address goes through the layers. A safe "
        "verdict gives a green badge and a suspicious one a yellow WARN badge; in both cases "
        "the page check runs once the page has loaded and may still turn the verdict into "
        "dangerous. A dangerous verdict sends the tab to the warning page, where the user can "
        "go back to safety or, after a confirmation, proceed anyway for the rest of the "
        "browser session."
    )
    r.figure("3.4", FIG / "fig3_4_activity.png", "Activity diagram of a URL check", width=5.4)
    r.h3("3.2.3 Sequence Diagram")
    r.p(
        "Figure 3.5 shows the same flow as messages between the parts, for a dangerous link "
        "that is not yet cached. Chrome reports the navigation (2), the extension calls the "
        "API with the pairing token (3), the engine misses the cache (4, 5), runs the offline "
        "layers (6), asks the online services about the domain only (7, 8), saves the verdict "
        "and a History entry (9) and returns the score, verdict, reasons and explanation "
        "(10). The extension stores the verdict in `chrome.storage.session` (never in a "
        "service-worker variable, because Chrome may stop the worker at any time) and "
        "redirects the tab to the warning page (11, 12), which shows the user the score dial "
        "and the reasons in English and Hindi (13)."
    )
    r.figure("3.5", FIG / "fig3_5_sequence.png",
             "Sequence diagram: user opens a link, extension, /scan, verdict, warning page",
             width=5.6)  # fmt: skip

    r.h2("3.3 Data Flow Diagram (DFD)")
    r.h3("3.3.1 DFD Level 0")
    r.p(
        "The context diagram in Figure 3.6 treats PhishSecure as one process. The user sends "
        "URLs, messages, emails and settings and receives verdicts, reasons, English and Hindi "
        "text and alerts. Chrome supplies page details and raw emails from Gmail's \"Show "
        'original" page, and the Downloads folder supplies new files. Domains and file hashes '
        "go to the online threat services and their reputation comes back. Only reason "
        "sentences go to Gemini, which returns the two explanation sentences. The DNS switch "
        "is the only flow that changes the system: it writes DNS server settings to Windows."
    )
    r.figure("3.6", FIG / "fig3_6_dfd0.png", "Data flow diagram, Level 0 (context diagram)")
    r.h3("3.3.2 DFD Level 1")
    r.p(
        "Figure 3.7 opens the system into seven processes and five data stores. Process 1.0 "
        "checks every request (Host, Origin and token) and routes it. Process 2.0 scans URLs "
        "using the caches in D1; processes 3.0 (page check) and 4.0 (messages and emails) both "
        "reuse it for any address they find. Process 5.0 guards downloads, reads and writes "
        "the quarantine and trusted-file lists (D3) and the VirusTotal cache (D4), and also "
        "sends a file's source page to 2.0. Process 6.0 builds the explanation from the "
        "reasons, using D5 so that Gemini is asked only once per domain and verdict. "
        "Not-safe results are written to History (D2). Process 7.0 is separate: it changes "
        "Windows DNS when the user switches whole-PC protection on or off."
    )
    r.figure("3.7", FIG / "fig3_7_dfd1.png", "Data flow diagram, Level 1", width=5.5)

    r.h2("3.4 ER Diagram")
    r.p(
        "PhishSecure keeps all its data in one SQLite file in the user's local application "
        "data folder. Figure 3.8 shows the seven tables. They are deliberately simple and "
        "mostly independent: three are caches (verdicts, DNS answers, explanations), one is "
        "the VirusTotal cache, one is History, and two belong to the quarantine. There are "
        "no SQL foreign keys, because caches expire on their own and History is capped at "
        f"{scoring.HISTORY_MAX_ROWS:,} rows; the dashed lines show logical links where two "
        "tables hold the same value (for example, a quarantined file's SHA-256 can also be "
        "in the VirusTotal cache and, after a restore, in the trusted list)."
    )
    r.figure("3.8", FIG / "fig3_8_er.png", "ER diagram of the SQLite database", width=5.6)

    r.h2("3.5 Database Design")
    r.p(
        "Tables 3.2 to 3.8 describe each table. The column names and types are copied from "
        "the schema in `engine/db.py`. Times are stored as Unix time (seconds) in a REAL "
        "column, and lists such as reasons are stored as JSON text."
    )
    w = [1.2, 1.2, 3.3]
    tables = [
        (
            "3.2",
            "verdict_cache: one row per scanned URL (kept for 1 hour)",
            [
                ["url", "TEXT, PK", "The normalised URL"],
                [
                    "result",
                    "TEXT",
                    "The full scan result as JSON (score, verdict, reasons, explanation)",
                ],  # fmt: skip
                ["created", "REAL", "When it was saved; older than 1 hour = scan again"],
            ],
        ),
        (
            "3.3",
            "dns_cache: Cloudflare 1.1.1.2 answers (kept for 1 hour)",
            [
                ["host", "TEXT, PK", "The host name that was looked up"],
                ["status", "TEXT", '"blocked" (answer 0.0.0.0) or "ok"'],
                ["created", "REAL", "When the answer was received"],
            ],
        ),
        (
            "3.4",
            "explain_cache: Gemini explanations (kept for 7 days)",
            [
                ["domain", "TEXT, PK", "Registered domain the explanation is about"],
                ["verdict", "TEXT, PK", "safe / suspicious / dangerous (part of the key)"],
                ["en", "TEXT", "English sentence"],
                ["hi", "TEXT", "Hindi sentence"],
                ["created", "REAL", "When Gemini answered"],
            ],
        ),
        (
            "3.5",
            "history: what was checked or caught (max 1,000 rows)",
            [
                ["id", "INTEGER, PK", "Auto-increment row number"],
                ["kind", "TEXT", '"url", "file", "message" or "email"'],
                [
                    "target",
                    "TEXT",
                    'URL, file path, "Email: from <domain>" or "(text not stored)"',
                ],  # fmt: skip
                ["verdict", "TEXT", "The verdict word"],
                ["score", "INTEGER", "0 to 100"],
                ["reasons", "TEXT", "JSON list of reasons with points"],
                ["created", "REAL", "When it happened"],
            ],
        ),
        (
            "3.6",
            "file_cache: VirusTotal answers per file hash",
            [
                ["sha256", "TEXT, PK", "SHA-256 of the file (the only thing sent to VirusTotal)"],
                [
                    "result",
                    "TEXT",
                    "JSON: found / not found and the number of engines that flag it",
                ],
                ["created", "REAL", "Kept 24 hours if found, 1 hour if not found"],
            ],
        ),
        (
            "3.7",
            "quarantine: files moved to the quarantine folder",
            [
                ["id", "INTEGER, PK", "Auto-increment row number"],
                ["sha256", "TEXT", "Hash of the file"],
                ["original_path", "TEXT", "Where the file was, so it can be restored"],
                ["stored_name", "TEXT", "Name inside the quarantine folder (<sha256>.quarantined)"],
                ["score", "INTEGER", "The file's score"],
                ["reasons", "TEXT", "JSON list of reasons"],
                ["status", "TEXT", '"quarantined", "restored" or "deleted"'],
                ["created", "REAL", "When it was quarantined"],
            ],
        ),
        (
            "3.8",
            "trusted_files: hashes the user restored",
            [
                ["sha256", "TEXT, PK", "Hash of a file the user restored; never quarantined again"],
                ["created", "REAL", "When it was restored"],
            ],
        ),
    ]
    for number, caption, rows in tables:
        r.table(number, caption, ["Column", "Type", "Purpose"], rows, w)


# =====================================================================================
# CHAPTER 4
# =====================================================================================
def chapter4(r, data) -> None:
    v = requirement_versions()
    r.h1("CHAPTER 4: IMPLEMENTATION", "4")
    r.p(
        "This chapter describes how PhishSecure was built: the tools, the system "
        "requirements, each module, and the main algorithms, including the machine-learning "
        "model."
    )
    r.h2("4.1 Tools & Technologies Used")
    r.p(
        "Table 4.1 lists the tools we used. Versions are the ones pinned in "
        "`requirements.txt`, which were installed and tested on the development laptop."
    )
    r.table(
        "4.1",
        "Tools and technologies used",
        ["Area", "Tool (version)", "Why we used it"],
        [
            [
                "Language",
                "Python 3.14.10 (project needs 3.11+)",
                "Readable; one language for the engine, app and ML",
            ],  # fmt: skip
            [
                "Local API",
                f"FastAPI {v.get('fastapi')}, uvicorn {v.get('uvicorn')}",
                "Small typed API on 127.0.0.1 with request models",
            ],  # fmt: skip
            [
                "Desktop UI",
                f"CustomTkinter {v.get('customtkinter')}, pystray {v.get('pystray')}, plyer {v.get('plyer')}",
                "Window, tray icon and Windows notifications in pure Python",
            ],  # fmt: skip
            [
                "File events",
                f"watchdog {v.get('watchdog')}, filetype {v.get('filetype')}",
                "Event-driven folder watching; real file type from magic bytes",
            ],  # fmt: skip
            [
                "URL parsing",
                f"tldextract {v.get('tldextract')}, RapidFuzz {v.get('rapidfuzz')}",
                "Registered domain via the Public Suffix List; edit distance",
            ],  # fmt: skip
            [
                "Network",
                f"dnspython {v.get('dnspython')}, httpx {v.get('httpx')}",
                "One DNS resolver (1.1.1.2); HTTP with timeouts",
            ],  # fmt: skip
            [
                "Machine learning",
                f"scikit-learn {v.get('scikit-learn')}, numpy {v.get('numpy')}, pandas {v.get('pandas')}, joblib {v.get('joblib')}",
                "Training, evaluation and the saved model",
            ],  # fmt: skip
            ["Plots", f"matplotlib {v.get('matplotlib')}", "Report graphs and diagrams"],
            [
                "Explanations",
                f"google-genai {v.get('google-genai')}",
                "Gemini API client (free tier)",
            ],
            [
                "Storage",
                "SQLite (Python sqlite3)",
                "Caches, History and quarantine index in one file",
            ],  # fmt: skip
            [
                "Extension",
                "Chrome MV3, plain JavaScript, HTML, CSS",
                "No framework and no build step; easy to review",
            ],  # fmt: skip
            [
                "Testing / lint",
                f"pytest {v.get('pytest')}, ruff {v.get('ruff')}",
                "Automated tests; style and error checks",
            ],  # fmt: skip
            ["Report", f"python-docx {v.get('python-docx')}", "Builds this report from code"],
            ["Version control", "Git 2.56.0", "One commit per finished phase"],
        ],
        [1.0, 2.2, 2.5],
        font_size=9,
    )
    r.h3("4.1.1 Version Control with Git")
    r.p(
        f"The project was built in phases (engine, ML model, message checker, desktop app, "
        f"extension, email check, finishing work, whole-PC switch), and each phase was "
        f"committed only after its tests passed. The repository has {data['commits']} commits "
        "at the time of writing. Figure 4.1 shows the log with one commit per phase. "
        "Figure 4.2 shows that the working tree was clean when the screenshots were taken, "
        "so every screenshot matches committed code. Figure 4.3 shows that the `.env` file "
        "with the API keys, the virtual environment and the dataset are ignored by Git and "
        "are never committed."
    )
    r.figure("4.1", SHOT / "git_log.png", "Git log: one commit per finished phase")
    r.figure("4.2", SHOT / "git_status_clean.png",
             "git status: a clean working tree, so the screenshots match committed code",
             width=4.0)  # fmt: skip
    r.figure("4.3", SHOT / "git_ignore_env.png",
             "API keys (.env), the virtual environment and the dataset are ignored by Git",
             width=5.0)  # fmt: skip

    r.h2("4.2 System Requirements")
    r.h3("4.2.1 Hardware")
    r.p(
        "Table 4.2 gives the minimum hardware we recommend. It is based on our measurements "
        "on the development laptop (Section 5.4): the app uses about 124 MB of RAM when idle "
        "and the model file is 155 KB, so ordinary laptops are enough. Table 4.3 lists the "
        "real specification of the development laptop, read with PowerShell's "
        "`Get-CimInstance` on the day this report was built."
    )
    r.table(
        "4.2",
        "Recommended minimum hardware",
        ["Component", "Minimum", "Reason"],
        [
            ["Processor", "64-bit dual-core x86-64", "Python 3.11+ and Chrome on Windows 11"],
            ["Memory", "4 GB RAM", "Windows 11 + Chrome; PhishSecure itself idles at ~124 MB"],
            ["Disk", "About 1 GB free", "Python environment, libraries and the SQLite file"],
            [
                "Network",
                "Internet connection (optional)",
                "Layers 1-3 work offline; Layer 4, VirusTotal and Gemini need it",
            ],  # fmt: skip
        ],
        [1.1, 1.8, 2.8],
    )
    r.table(
        "4.3",
        "Development laptop (measured with Get-CimInstance)",
        ["Component", "Specification"],
        [
            ["Model", "HP Victus 15.6 inch gaming laptop"],
            [
                "Processor",
                "AMD Ryzen 5 5600H with Radeon Graphics, 6 cores / 12 threads, 3.3 GHz base",
            ],  # fmt: skip
            ["Memory", "16 GB (16,473,391,104 bytes reported)"],
            ["Storage", "Crucial CT1000P3PSSD8, 1 TB NVMe SSD"],
            ["Graphics", "AMD Radeon RX 6500M + integrated Radeon Graphics"],
            ["Operating system", "Windows 11 Pro, 64-bit, version 10.0.26300"],
        ],
        [1.4, 4.3],
    )
    r.h3("4.2.2 Software")
    r.p("Table 4.4 lists the software needed to run PhishSecure.")
    r.table(
        "4.4",
        "Software requirements",
        ["Software", "Version", "Used for"],
        [
            ["Windows", "Windows 11 (64-bit)", "Desktop app, Downloads folder, DNS switch"],
            ["Python", "3.11 or newer (tested on 3.14.10)", "Engine, API, app, model"],
            [
                "Google Chrome",
                "Current stable (tested on 158.0.8127.108)",
                "Extension (Manifest V3)",
            ],  # fmt: skip
            ["Python packages", "As pinned in requirements.txt", "Installed with python -m pip"],
            ["Git", "Any recent version", "Getting the code"],
            [
                "API keys (optional)",
                "Gemini, Safe Browsing, VirusTotal",
                "Explanations and online checks",
            ],  # fmt: skip
        ],
        [1.4, 2.2, 2.1],
    )

    r.h2("4.3 Modules Description")
    r.h3("4.3.1 Scanning Engine and Layers")
    r.p(
        "The engine lives in the `engine/` folder. `url_utils.py` parses an address once into "
        "its parts (scheme, host, sub-domain, site name, ending, path) using the Public "
        "Suffix List, so `retail.onlinesbi.sbi` and `sbi.co.in` are split correctly. "
        "`scanner.py` runs the layers in the order of Figure 3.2. Each layer is a small file "
        "in `engine/layers/`:"
    )
    r.bullets(
        [
            f"**Layer 1, official.py:** checks the address against {data['official_domains']} "
            f"official domains in `data/official_domains.json` and the trusted endings, and looks "
            f"for any of {data['brands']} brand words (banks, UPI apps, government services) from "
            "`data/brands.json` on an unofficial site.",
            "**Layer 2, lookalike.py:** the skeleton and one-edit comparisons (Section 4.4.2) "
            "and the structural signs: IP address, '@', punycode, pressure words, risky endings, "
            "hyphens and deep sub-domains.",
            "**Layer 2b, url_payloads.py:** unpacks redirect targets hidden in the query string "
            "and looks for attack code (Section 4.4.3).",
            "**Layer 3, ml_model.py:** loads the model the first time it is needed and turns its "
            "probability into points (Section 4.4.7).",
            "**Layer 4, intel.py:** one DNS query to Cloudflare 1.1.1.2 (timeout 1.5 s, cached 1 "
            "hour), the OpenPhish feed (downloaded and kept locally), Google Safe Browsing, and "
            "RDAP and TLS-certificate age for undecided scores.",
            "**Layer 5, page.py:** judges what the extension reports about a loaded page "
            "(Section 4.3.6).",
        ]
    )
    r.p(
        'Every network call has a timeout, and any failure is treated as "unknown", which '
        "adds no points. A problem with an outside service can therefore never make a safe "
        "site look dangerous, and never crashes the app."
    )
    r.h3("4.3.2 Local API and Pairing Token")
    r.p(
        "`engine/api.py` is a FastAPI application served by uvicorn on `127.0.0.1:8000` only "
        "(never `0.0.0.0`, so other computers on the network cannot reach it). Its routes are "
        "`GET /health`, `GET /pair-check`, `POST /scan`, `POST /check-page`, "
        "`POST /check-message` and `POST /check-email`. Three checks protect it:"
    )
    r.numbered(
        [
            "The Host header must be `127.0.0.1:8000` or `localhost:8000`. This stops DNS "
            "rebinding, where a website makes its own domain point to 127.0.0.1.",
            "If an Origin header is present, it must be our extension's origin. Browsers always "
            "send an Origin on cross-site POST requests, so a website cannot call the API.",
            "Every route except `/health` needs the pairing token in the `X-PhishSecure-Token` "
            "header. The token is 32 random bytes (64 hex characters) created on first start "
            "with Python's `secrets` module and compared in constant time. The user copies it "
            "from the app's Settings tab into the extension once.",
        ]
    )
    r.p(
        "Requests are checked by Pydantic models (for example, a URL may be at most a fixed "
        "length and a pasted message 1 to 5,000 characters), and `/health` never reveals the "
        "token or any keys."
    )
    r.h3("4.3.3 Tray App, App Window and Threading Model")
    r.p(
        "`python -m engine` starts the desktop app (`engine/app.py`). Tkinter must own the "
        "main thread on Windows, so the CustomTkinter window runs there; everything else runs "
        "on background threads, as Figure 4.4 shows. The uvicorn API server, the pystray "
        "tray icon, the watchdog folder observer and its quiet-timers, two hashing threads at "
        "below-normal priority, the VirusTotal queue worker and the DNS-switch waiter all run "
        "in the background. None of them touches the window directly: they call "
        "`ui_call(fn)`, which uses `root.after(0, fn)` to hand the work to the main thread. "
        "There is no `while True: sleep()` loop anywhere; every thread waits for an event, a "
        "queue item or a timer, which is why the app uses almost no CPU when idle."
    )
    r.figure("4.4", FIG / "fig4_4_threading.png", "Threading model of the desktop app")
    r.p(
        "The window has five tabs: History (not-safe websites, messages and emails, and every "
        "checked file), Quarantine (Restore or Delete, each with a confirmation), Email "
        "check, Message check and Settings (watched folders, service status, the pairing "
        "token and the whole-PC switch). If port 8000 is already in use, the app explains "
        "this in English and Hindi and exits instead of failing silently. On Quit, the "
        "threads are stopped in a fixed order and, if whole-PC protection is on, the user's "
        "own DNS settings are restored first."
    )
    r.h3("4.3.4 Download Guard and Quarantine")
    r.p(
        "The download guard (Layer 6, `engine/download_guard/`) follows the flowchart in "
        "Figure 4.5. The watchdog observer reports file events in the Downloads folder and "
        "one extra folder. Unfinished downloads (`.crdownload`, `.part`, `.tmp`), empty files "
        "and the quarantine folder itself are ignored. A file is checked only after it has "
        f"been quiet for {scoring.FILE_SETTLE_SECONDS:g} seconds and can be opened, using a "
        "one-shot timer per file instead of polling. The local checks (name tricks, real type, "
        "the source page recorded in Windows' Mark-of-the-Web, and the Authenticode signature "
        "for programs) always run, whatever the size. Then the file is hashed and, for risky "
        "types, its hash is looked up on VirusTotal."
    )
    r.figure("4.5", FIG / "fig4_5_download_guard.png", "Download guard flowchart (Layer 6)",
             width=5.0)  # fmt: skip
    r.p(
        "A dangerous file is moved to the quarantine folder in the user's local application "
        "data, renamed to `<sha256>.quarantined` (so a double-click cannot run it), made "
        "read-only and recorded in the `quarantine` table with its original path and "
        "reasons. A suspicious file only triggers a notification. Restore puts the file back "
        "(choosing a free name if needed) and adds its hash to `trusted_files`, so the same "
        "file is not caught again; Delete removes it. Both need an explicit click and a "
        "confirmation in the app window."
    )
    r.h3("4.3.5 Chrome Extension")
    r.p(
        "The extension (`extension/`) is plain JavaScript with no framework, no bundler and "
        "no remote code; its content security policy allows only its own scripts. Its "
        "permissions are exactly `webNavigation`, `tabs`, `storage` and `scripting`, with host "
        'access to all sites and to `http://127.0.0.1:8000`. A fixed `"key"` in the manifest '
        "keeps the extension ID the same on every PC, which the API's Origin check relies on."
    )
    r.bullets(
        [
            "**Navigation hook:** `background.js` listens to `webNavigation.onBeforeNavigate` "
            "for main-frame http/https addresses and posts each one to `/scan` (timeout 8 s). "
            "`onCommitted` and `tabs.onUpdated` catch redirects, and answers for an old address "
            "are ignored.",
            "**Badges:** SAFE (green), WARN (yellow), STOP (red), OFF (grey, engine offline), "
            'PAIR (grey) and "..." (checking). The tooltip shows the verdict word in English '
            "and Hindi and the score.",
            "**Warning page:** a score dial, the verdict, the English and Hindi explanation, "
            'every reason with its points, a large "Go back to safety" button and a small '
            '"Proceed anyway" link that asks for confirmation and then allows that site until '
            "Chrome is closed.",
            "**Popup:** engine status, pairing box, the current site's verdict with its top "
            "three reasons, and a message checker.",
            "**State:** the token is kept in `chrome.storage.local`, and per-tab verdicts and "
            "the bypass list in `chrome.storage.session`. Nothing is kept in service-worker "
            "variables, because MV3 stops the worker when idle. All text is inserted with "
            "`textContent`, never `innerHTML`.",
        ]
    )
    r.h3("4.3.6 Layer 5: Page Check")
    r.p(
        "When a page finishes loading and its URL verdict is not dangerous and not official, "
        "`background.js` injects `content.js` with `chrome.scripting.executeScript`. The "
        "script reads only three things: the page title, whether the page has a password box, "
        "and the full target addresses of forms that POST data. `POST /check-page` combines "
        "these with the URL verdict. A password box under a title that names a brand, on a "
        f"site that is not that brand's, adds +{P['page_password_brand']}; a form that sends "
        f"what the user types to a different registered domain adds "
        f"+{P['page_form_elsewhere']}. The title and form addresses are used only for this "
        "check; they are not stored and not sent anywhere. To test this without copying any "
        'real bank, we made a fictional "Bharat Demo Bank" page with its own design, served '
        "only on 127.0.0.1, whose form points to a reserved `.example` address and is "
        "cancelled by its own script."
    )
    r.h3("4.3.7 Message Checker")
    r.p(
        "`engine/message_check.py` checks a pasted SMS or WhatsApp message (`POST "
        "/check-message`, or the Message check tab). It looks for groups of scam phrases in "
        "English, Hinglish and Devanagari Hindi; each group counts once, and the reason shows "
        "the words that matched (Table 4.5). Up to "
        f"{scoring.MAX_MESSAGE_LINKS} links in the message, written with or without "
        "`http://`, are scanned by the same URL layers, and the riskiest link adds its own "
        'score. Safety tips such as "Do not share your OTP" or "OTP kisi ko mat batao" are '
        "recognised by a negation check and are not counted as requests. The message text is "
        "never stored and never sent to Gemini; only our reason sentences are."
    )
    groups = [
        ("msg_urgency", "Urgency", "urgent, immediately, within 2 hours, turant, jaldi"),
        (
            "msg_account_threat",
            "Account-block threat",
            "account will be blocked, band ho jayega, bijli kat",
        ),  # fmt: skip
        ("msg_kyc", "KYC / PAN / Aadhaar update", "KYC, re-KYC, PAN update, Aadhaar link"),
        ("msg_otp_request", "Asks for OTP / PIN / CVV", "share your OTP, UPI PIN batao, send CVV"),
        ("msg_refund_prize", "Refund / prize", "refund, cashback, lottery, you have won, KBC"),
        (
            "msg_authority",
            "Police / agency claim",
            "CBI, narcotics, customs, cyber crime, police officer",
        ),  # fmt: skip
        (
            "msg_digital_arrest",
            '"Digital arrest" / arrest',
            "digital arrest, arrest warrant, parcel with drugs, giraftaar",
        ),  # fmt: skip
        ("msg_remote_app", "Remote-control app", "AnyDesk, TeamViewer, QuickSupport, .apk"),
    ]
    r.table(
        "4.5",
        "Scam phrase groups in the message checker (from engine/scoring.py)",
        ["Group", "Example words matched", "Points"],
        [[name, examples, f"+{P[code]}"] for code, name, examples in groups],
        [1.7, 3.3, 0.7],
    )
    r.h3('4.3.8 Email Checker and the Gmail "Show original" Banner')
    r.p(
        "`engine/email_check.py` checks either just the headers or a whole raw email, parsed "
        "with Python's standard `email` module and never rendered. Figure 4.6 shows the flow. "
        "There are two ways in. In the app, the user pastes the headers or opens an `.eml` "
        'file (up to 1 MB). In Chrome, when the user opens Gmail\'s "Show original" page, '
        "`gmail_original.js` reads the raw message from the page and sends it through "
        "`background.js` to `POST /check-email`; a banner then shows the verdict and the top "
        "three reasons at the top of the page. The background script accepts this request "
        "only from a tab whose real address is Gmail with `view=om`. Text without a From "
        'address is rejected as "not an email". The checks and their points are described '
        "in Section 4.4.6."
    )
    r.figure("4.6", FIG / "fig4_6_email_flow.png", "Email check flow (Layer 7)", width=5.3)
    r.h3("4.3.9 Gemini Explanations with Template Fallback")
    r.p(
        "`engine/explain.py` turns the reasons into one calm English sentence and the same "
        "sentence in simple Hindi. For a suspicious or dangerous verdict it sends Gemini only "
        "the domain, the verdict and our English reason sentences, asks for a reply in JSON, "
        "and stores the answer in `explain_cache` for 7 days per domain and verdict. Safe "
        "sites never go to Gemini. If no key is set, or Gemini is slow (10 s limit) or "
        "returns something unusable, the engine builds both sentences from fixed templates "
        "in `engine/scoring.py`, so every verdict always has an explanation. A template "
        "result is not cached, so the next scan can try Gemini again."
    )
    r.h3("4.3.10 Whole-PC DNS Switch")
    r.p(
        '"Protect my whole PC" (Settings tab and tray menu) sets Windows DNS on every '
        "connected, non-VPN, non-virtual network connection to Cloudflare's malware-blocking "
        "servers 1.1.1.2 and 1.0.0.2 (and the IPv6 pair 2606:4700:4700::1112 and ::1002). "
        "Changing DNS needs administrator rights, so the app starts a small helper, "
        "`engine/dns_helper_elevated.py`, through the Windows UAC prompt. The helper is the "
        "only code that runs as administrator. It uses only the standard library and fixed "
        "PowerShell commands; the two values a command needs (a connection number and the "
        "server list) are passed in environment variables only after Python has checked them "
        "(a whole number, and valid IP addresses)."
    )
    r.p(
        "Before changing anything the helper backs up what the user had typed in for each "
        'connection, so "automatic (DHCP)" is restored as automatic. Turning the switch off '
        "restores that backup; if any connection fails the backup is kept. After switching "
        "on, the app looks up Cloudflare's test name `malware.testcategory.com` through "
        "Windows: the answer `0.0.0.0` confirms that the filter is working, while a real "
        "address means a VPN or other software is answering DNS, and the user is warned. "
        '"Pause 10 minutes" (for hotel or airport log-in pages) uses a one-shot timer, a '
        "new network connection is detected through a Windows callback rather than polling, "
        "and Windows DNS-over-HTTPS is never enabled, because Windows could then switch to "
        "Cloudflare's unfiltered service."
    )

    algorithms(r, data)


def algorithms(r, data) -> None:
    m = data["metrics"]
    r.h2("4.4 Algorithms / Logic Used")
    r.h3("4.4.1 Scoring Algorithm")
    r.p(
        "The scoring algorithm below is a simplified version of `assess_url()` and "
        "`_intel_layers()` in `engine/scanner.py` (the real code is in Appendix C). Each "
        "check returns reasons; a reason holds the layer, the points and the English and "
        "Hindi text."
    )
    r.code(
        "function SCAN_URL(url):\n"
        "    if url in verdict_cache and younger than 1 hour: return cached result\n"
        "    reasons = ATTACK_CODE(url) + OFFICIAL(url)            # L2b, L1\n"
        "    if not official: reasons += LOOKALIKE(url)            # L2\n"
        "    for inner in HIDDEN_URLS(url): reasons += 10 + score(inner)   # L2b\n"
        "    if TOTAL(reasons) >= 70: goto FINISH                  # stop early, no network\n"
        "    if DNS_1112(host) == 0.0.0.0: reasons += 60           # L4a\n"
        "    if TOTAL(reasons) >= 70: goto FINISH\n"
        "    if not official: reasons += ML_POINTS(url)            # L3, 0..30\n"
        "    if TOTAL(reasons) >= 70: goto FINISH\n"
        "    if OPENPHISH(url) or SAFE_BROWSING(host): reasons += 100; goto FINISH  # L4b\n"
        "    if 30 <= RAW_SUM(reasons) < 70:                        # L4c, only if undecided\n"
        "        if domain_age < 30 days: reasons += 25\n"
        "        if certificate_age < 7 days: reasons += 10\n"
        "FINISH:\n"
        "    if ML is the ONLY reason with points: cap ML points at 29\n"
        "    score   = min(100, sum of points)\n"
        "    verdict = safe if score < 30, suspicious if score < 70, else dangerous\n"
        "    explanation = GEMINI(domain, verdict, reasons) or TEMPLATE(verdict, reasons)\n"
        "    save to cache; if not safe: add to History\n"
        "    return score, verdict, reasons, explanation"
    )
    r.h3("4.4.2 Lookalike and Homoglyph Skeleton Matching")
    r.p(
        'A homoglyph is a character that looks like another one, such as the Cyrillic "а" '
        'and the Latin "a". Following the idea of a skeleton in Unicode\'s security standard '
        "[14], Layer 2 reduces every word of the site name to how it looks: it lower-cases "
        "the text, removes accents, replaces Cyrillic and Greek lookalikes and the digits 0 "
        "and 1 with the Latin letters they resemble, and replaces letter pairs that look like "
        'one letter ("rn" becomes "m", "vv" becomes "w", "cl" becomes "d"). If the '
        "skeleton of a word equals the skeleton of a brand (or, for brands of five letters or "
        f"more, contains it), but the word is not the brand itself, it adds "
        f'+{P["skeleton_match"]}. So `pаytrn.com` written with a Cyrillic "а" and "rn" '
        'becomes "paytm".'
    )
    r.p(
        "If there is no skeleton match, the layer checks spelling: a word exactly one edit "
        "away from a brand (one letter added, removed, changed, or two neighbouring letters "
        f"swapped, measured with the optimal string alignment distance) adds +{P['one_edit']}. "
        f"This is only done for brands of {scoring.ONE_EDIT_MIN_BRAND_LENGTH} letters or more, "
        "because very short brand names would match too many ordinary words. "
        "Example: `icicbank` is one edit from `icicibank`."
    )
    r.h3("4.4.3 Hidden-URL Unpacking")
    r.p(
        "Attackers often hide the real destination inside a trusted site's redirect link, "
        "for example `https://example.com/redirect?url=http://free-gift.top/claim`. Layer 2b "
        "decodes the query string up to three times (attackers double-encode), and for "
        "parameters with redirect names (`url`, `next`, `redirect`, `goto`, `continue` and "
        "others) or any value that starts with `http`, it extracts the inner address. If the "
        f"inner address is on a different site, it adds +{P['hidden_url']} plus the inner "
        "address's own rule score. Only one level is unpacked and at most three hidden "
        "addresses are checked. The same layer removes spaces and decodes the whole URL to "
        f"look for attack code such as `<script`, `javascript:` or `onerror=` "
        f"(+{P['attack_payload']})."
    )
    r.h3("4.4.4 File-Type and Double-Extension Checks")
    r.p(
        "The name of a file is easy to fake, so the guard never trusts it alone. Table 4.6 "
        "lists the file points. A double extension is a document or picture ending followed "
        "by a program ending (`invoice.pdf.exe`). A right-to-left override character "
        "(U+202E) reverses the rest of the name on screen, so a program saved as `photo`, "
        "then U+202E, then `gpj.exe` is shown as `photoexe.jpg`. The real type is read from the first bytes of the file (magic "
        "bytes): a name that says document or picture on a file that starts like a Windows "
        "program is a type mismatch. Programs are also checked with Windows' "
        "`Get-AuthenticodeSignature`, run as a fixed PowerShell command with the path passed "
        "in an environment variable, never pasted into the command."
    )
    r.table(
        "4.6",
        "Download guard points (from engine/scoring.py)",
        ["Check", "Points"],
        [
            ["Hidden right-to-left character in the name", f"+{P['rtlo_name']}"],
            ["Double extension (e.g. invoice.pdf.exe)", f"+{P['double_extension']}"],
            ["Name says document/picture, magic bytes say program", f"+{P['type_mismatch']}"],
            ["Program without a signature", f"+{P['unsigned_program']}"],
            ["Signature present but bad or not trusted", f"+{P['bad_signature']}"],
            ["Program larger than 5 GB (possible binary padding)", f"+{P['large_program']}"],
            [
                f"VirusTotal: {scoring.VT_MALICIOUS_AT} or more engines say malicious",
                f"+{P['vt_malicious']}",
            ],  # fmt: skip
            [
                f"VirusTotal: 1 to {scoring.VT_MALICIOUS_AT - 1} engines say malicious",
                f"+{P['vt_few_detections']}",
            ],  # fmt: skip
            ["Download page (Mark-of-the-Web)", "that page's own URL score"],
        ],
        [4.3, 1.4],
    )
    r.h3("4.4.5 The 5 GB Hashing Policy")
    r.p(
        "Every file up to 5 GB is hashed with SHA-256, read in 1 MB pieces so that memory use "
        "stays the same for any file size. Above 5 GB the policy depends on the real type. "
        "Programs and scripts are still hashed in full **and** flagged "
        f"(+{P['large_program']}), because a huge program is unusual and padding a program "
        "is a known trick to get past scanners that skip large files (MITRE ATT&CK "
        "T1027.001 [8]). For archives and disk images, the programs inside are hashed. Only "
        "plain media files (such as a large video) skip the full hash. There is no battery "
        "or power-saving exception: hashing is never postponed."
    )
    r.h3("4.4.6 Email Points")
    r.p(
        "The email checker reads only the **top** `Authentication-Results` header, because "
        "that one is added by the user's own mail provider; a scammer can add fake ones "
        "lower down. One passing DKIM signature is enough, comments in brackets are "
        "ignored, and `Received-SPF` is used if SPF is missing. Table 4.7 lists the points; "
        'the reason texts use plain words instead of "SPF" or "DKIM".'
    )
    r.table(
        "4.7",
        "Email points (from engine/scoring.py)",
        ["Check", "Points"],
        [
            [
                "SPF fail: sent from a server the domain has not approved",
                f"+{P['email_spf_fail']}",
            ],  # fmt: skip
            [
                "SPF softfail: the domain does not fully vouch for the server",
                f"+{P['email_spf_softfail']}",
            ],  # fmt: skip
            ["DKIM fail: the digital seal is broken", f"+{P['email_dkim_fail']}"],
            [
                "DMARC fail: failed the domain's own anti-forgery policy",
                f"+{P['email_dmarc_fail']}",
            ],  # fmt: skip
            ["Reply-To on a different domain than From", f"+{P['email_reply_to_mismatch']}"],
            [
                "Return-Path on a different domain than From",
                f"+{P['email_return_path_mismatch']}",
            ],  # fmt: skip
            [
                'Brand in the sender name ("SBI Alerts") on a non-official domain',
                f"+{P['email_brand_name']}",
            ],  # fmt: skip
            ["Sender domain itself (Layers 1 + 2)", "its own score"],
            [
                f"Links in the body (max {scoring.MAX_EMAIL_LINKS}, Layers 1-4)",
                "riskiest link's score",
            ],  # fmt: skip
            ["Received hops (count and first server)", "information only"],
        ],
        [4.3, 1.4],
    )

    r.h3("4.4.7 Machine-Learning Model (Layer 3)")
    d = m["dataset"]
    b = m["bias_check"]
    base = m["baseline_without_bias_fix"]
    hgb = m["models"]["HistGradientBoosting"]
    r.p(
        "**Dataset.** We used the PhiUSIIL Phishing URL dataset from the UCI Machine "
        f"Learning Repository [1], [2]. We read only two columns, the URL and the label. "
        f"After removing duplicate URLs, {d['urls_after_dedup']:,} URLs remained: "
        f"{d['phishing']:,} phishing and {d['legitimate']:,} legitimate. PhiUSIIL labels "
        "legitimate URLs as 1, so we flipped the label to make phishing the positive class. "
        "The data was split 80/20, stratified by label, with `random_state=42`. Table 4.8 "
        "summarises the dataset and Figure 4.7 shows the class balance."
    )
    train_n = round(d["urls_after_dedup"] * 0.8)
    r.table(
        "4.8",
        "PhiUSIIL dataset as used in this project (ml/results/metrics.json)",
        ["Item", "Value"],
        [
            ["Source file", d["file"]],
            ["Columns used", "URL and label only (pre-computed columns not used)"],
            ["URLs after removing duplicates", f"{d['urls_after_dedup']:,}"],
            ["Phishing / legitimate", f"{d['phishing']:,} / {d['legitimate']:,}"],
            [
                "Split",
                f"{d['split']} (about {train_n:,} training / {d['urls_after_dedup'] - train_n:,} test URLs)",
            ],  # fmt: skip
            ["Label", d["label_note"]],
        ],
        [2.0, 3.7],
    )
    r.figure("4.7", ML / "class_distribution.png",
             "Class distribution of the PhiUSIIL URLs after removing duplicates", width=4.2)  # fmt: skip
    r.p(
        "**Features.** `ml/features.py` turns a URL into the 25 numbers in Table 4.9. They "
        "are computed from the URL string only, so the engine can compute exactly the same "
        "numbers live and offline. The same file is used for training and inside the app, "
        "so the two can never drift apart; the saved model also stores the feature list and "
        "the engine refuses a model whose list does not match."
    )
    descriptions = {
        "host_length": 'Characters in the host, without "www."',
        "subdomain_levels": "Parts before the site name",
        "site_name_length": 'Length of the site name ("example")',
        "suffix_length": 'Length of the ending ("co.in" = 5)',
        "host_digits": "Digits in the host",
        "host_hyphens": "Hyphens in the host",
        "host_entropy": "Randomness of the host's letters",
        "site_name_vowel_ratio": "Share of vowels in the site name",
        "site_name_longest_consonant_run": "Longest run of consonants",
        "is_ip": "Host is an IP address",
        "has_port": "A port number after the host",
        "has_at_sign": '"@" before the host',
        "suffix_is_com": "Ending is .com",
        "suffix_is_country": "Two-letter country ending",
        "host_suspicious_words": "Words like secure, verify, wallet in the host",
        "free_hosting": "On a free hosting platform",
        "path_length": "Length of path + query",
        "path_depth": 'Number of "/" sections',
        "query_params": "Number of key=value pairs",
        "path_digit_ratio": "Share of digits in the path",
        "path_special_chars": "Characters like = & % _ ~ in the path",
        "path_longest_token": "Longest run of letters/digits in the path",
        "path_entropy": "Randomness of the path",
        "percent_encoded": "Number of %-encoded characters",
        "has_double_slash": '"//" inside the path',
    }
    rows = [[str(i), name, descriptions.get(name, "")] for i, name in enumerate(m["features"], 1)]
    r.table("4.9", "The 25 lexical URL features (ml/features.py)", ["#", "Feature", "Meaning"],
            rows, [0.35, 2.35, 3.0], font_size=9)  # fmt: skip
    r.p(
        "**The path-bias problem and its fix.** Our first model looked excellent on the test "
        f"split: accuracy {pct(base['test_original']['accuracy'])} and ROC-AUC "
        f"{base['test_original']['roc_auc']}. But when we tried five real legitimate "
        "addresses with a path, such as `https://sbi.bank.in/login` and "
        "`https://github.com/settings/profile`, every one of them scored 100 (certain "
        "phishing). Checking the data showed why: "
        f"{pct(b['share_with_path_original']['legitimate'])} of legitimate URLs had a path, "
        f"against {pct(b['share_with_path_original']['phishing'])} of phishing URLs, and "
        f"{pct(b['share_https_legitimate'])} of legitimate URLs started with `https` and "
        f"{pct(b['share_www_legitimate'])} contained `www.`. The model had learned the shape "
        "of the dataset, not the shape of phishing. This also explains why accuracy figures "
        "around 99% are common for this dataset: they use these leaky properties, and "
        "page-content columns that cannot be computed from a link before it is opened."
    )
    r.p(
        "We fixed it in two ways. First, the features ignore the scheme (`http`/`https`) and "
        "a leading `www.`. Second, in the training data only, 50% of legitimate URLs were "
        "given a realistic path made from common path words, slugs and IDs, and 25% had "
        "`www.` replaced by a common sub-domain such as `accounts` or `m`. After the fix "
        f"{pct(b['share_with_path_after_fix_train']['legitimate'])} of legitimate training "
        f"URLs had a path (phishing: {pct(b['share_with_path_after_fix_train']['phishing'])}), "
        "and the five check URLs scored between "
        f"{min(hgb['bias_check_scores'].values())} and {max(hgb['bias_check_scores'].values())}, "
        "all below the 50 needed for any ML points. Figure 4.8 shows both effects. The cost "
        "is lower accuracy on the original test split "
        f"({pct(hgb['test_original']['accuracy'])} instead of "
        f"{pct(base['test_original']['accuracy'])}), because the test split still has the "
        "old bias. On a copy of the test split in which legitimate URLs were also given paths, "
        f"the fixed model scores F1 {hgb['test_with_paths']['f1']} while the unfixed model "
        f"drops to {base['test_with_paths']['f1']} (comparison.csv). We report the lower, "
        "honest numbers."
    )
    r.figure("4.8", ML / "bias_check.png",
             "Bias check: share of URLs with a path, and the ML score of 5 real URLs before "
             "and after the fix")  # fmt: skip
    cap = scoring.ML_ALONE_MAX_POINTS
    r.p(
        "**The ML model alone can never make a site suspicious.** After the app had been in "
        "use, History showed `https://claude.ai/chat/<id>` marked Suspicious with 30 points, "
        "all from Layer 3, with no other warning sign. The model judges only the shape of a "
        "link, and a long random ID on a normal site looks like phishing to it. We added a "
        f"rule in `engine/scoring.py`: if no other layer added points, the ML points are "
        f"capped at {cap} (one below the suspicious threshold), so the verdict stays safe; "
        "the reason text is still shown. If any other layer found something, the model keeps "
        f"its full points (up to {scoring.ML_MAX_POINTS}). The domain-age check still uses the "
        "uncapped sum, so a brand-new domain is still examined, and the model is never used "
        "on an official domain."
    )
    rf = m["models"]["RandomForest"]
    lr = m["models"]["LogisticRegression"]
    r.p(
        "**Why HistGradientBoosting.** All three models were trained on the same "
        "bias-fixed data (Section 5.4.1 has the full comparison). Random Forest was "
        f"marginally more accurate ({pct(rf['test_original']['accuracy'])} against "
        f"{pct(hgb['test_original']['accuracy'])}), but its saved file was "
        f"{rf['model_size_kb']:,.1f} KB against {hgb['model_size_kb']} KB and it took "
        f"{rf['latency_ms_per_url']} ms per URL against {hgb['latency_ms_per_url']} ms. "
        "Logistic Regression was the smallest and fastest but clearly less accurate "
        f"({pct(lr['test_original']['accuracy'])}, F1 {lr['test_original']['f1']}). "
        "HistGradientBoosting gives nearly the accuracy of Random Forest at about one "
        "hundredth of the size and a fraction of the prediction time, which matters for a "
        "check that runs on every page the user opens. The model is loaded only when the "
        "first URL reaches Layer 3, so the app starts quickly."
    )


# =====================================================================================
# CHAPTER 5
# =====================================================================================
def chapter5(r, data) -> None:
    from test_cases import run as run_cases

    t = data["pytest"]
    r.h1("CHAPTER 5: TESTING & RESULTS", "5")
    r.p(
        "This chapter describes how PhishSecure was tested, lists the test cases and their "
        "results, shows the system working in screenshots, and reports the measured "
        "performance of the model and the app."
    )
    r.h2("5.1 Test Plan")
    r.h3("5.1.1 Unit Tests with pytest")
    passed = t["passed"]
    r.p(
        "Every module has automated tests in the `tests/` folder, run with "
        "`python -m pytest -q`. A shared setup file (`tests/conftest.py`) makes the tests safe "
        "and repeatable: each test gets a fresh temporary data folder, no real API keys are "
        'loaded, every network lookup answers "unknown", no notifications are shown, and the '
        "functions that would show a UAC prompt or change DNS raise an error if any test "
        "tries to call them. Tests that need the ML model use a fake or the real one "
        "explicitly. Table 5.1 lists the test files. "
        + (
            f"When this report was built, **all {passed} tests passed**"
            if passed and not t["failed"]
            else f"[MISSING: a passing test run; pytest said: {t['summary']}]"
        )
        + (f" in {t['seconds']} seconds (Figure 5.1)." if t["seconds"] else ".")
    )
    describe = {
        "test_api.py": "Host, Origin and token checks; request limits; /health hides secrets",
        "test_app.py": "App start-up and port check",
        "test_dns_switch.py": 'Fixed commands, backup/restore, UAC "No", pause, VPN warning',
        "test_email_check.py": "Header parsing, SPF/DKIM/DMARC, mismatches, fixtures, /check-email",
        "test_explain.py": "Gemini answer, template fallback, what is sent",
        "test_extension.py": "Extension ID, permissions, no innerHTML/eval, pairing, Gmail rules",
        "test_filechecks.py": "Double extension, right-to-left name, magic bytes, Mark-of-the-Web",
        "test_guard.py": "Download guard end to end, quarantine decision",
        "test_hasher.py": "SHA-256 in pieces, zip contents, stop on quit",
        "test_lookalike.py": "Skeleton, one edit, IP, '@', pressure words",
        "test_message_check.py": "Phrase groups, Hinglish, OTP safety tips, links",
        "test_ml_model.py": "Features, loading, points, ML-alone cap",
        "test_official.py": "Allow-list, .bank.in, brand on unofficial / in sub-domain",
        "test_page_check.py": "Password + brand, forms to other sites, /check-page",
        "test_quarantine.py": "Move, read-only, restore, delete, trusted hash",
        "test_scanner.py": "Pipeline order, early stop, caching, History",
        "test_url_accuracy.py": "The 40-URL accuracy table (Section 5.2.2)",
        "test_url_payloads.py": "Hidden redirect URLs and attack code",
        "test_virustotal.py": "Hash lookup, rate limit, caching, failures = unknown",
    }
    per_file = t["per_file"]
    rows = [[name, str(per_file[name]), describe.get(name, "")] for name in sorted(per_file)]
    rows.append(["Total", str(sum(per_file.values())), ""])
    r.table("5.1", "Automated test files (counted with pytest --collect-only)",
            ["Test file", "Tests", "What it checks"], rows, [1.6, 0.5, 3.6], font_size=9)  # fmt: skip
    r.h3("5.1.2 API Tests")
    r.p(
        "The API is tested through FastAPI's test client with the Host header set to "
        "`127.0.0.1:8000`, exactly like a real local request. These tests send requests "
        "without a token, with a wrong token, with a foreign Host, from a website's Origin, "
        "from an unpaired extension and with over-long input, and check that each is refused "
        "with the right status code (401, 403 or 422), while a correct request from our "
        "extension succeeds."
    )
    r.h3("5.1.3 Manual End-to-End Tests")
    r.p(
        "Some behaviour can only be checked by hand in the real environment: Chrome with the "
        'extension loaded and paired, a real Gmail "Show original" page, the VirusTotal '
        "lookup of the EICAR test file, toast notifications, and the UAC prompt of the DNS "
        "switch. We ran the demo script from docs/PRD.md on the development laptop and took "
        "the screenshots in Section 5.3 as evidence. Real malware was never used: the only "
        '"malware" is the harmless EICAR test file, and every fake site uses a fictional '
        "name on an ending reserved for testing (`.example`, `.test`, `.invalid` [15]) or a "
        "documentation IP address [16]."
    )

    r.h2("5.2 Test Cases")
    r.h3("5.2.1 Functional Test Cases")
    r.p(
        "Table 5.2 lists the functional test cases. Cases marked **auto** were run against "
        "the real engine while this report was being built, by `report/test_cases.py`: the "
        "real rules and the real ML model, but with a temporary data folder and with every "
        'network lookup answering "unknown", so the results do not depend on the internet. '
        "Cases marked **pytest** are covered by a named automated test, and cases marked "
        "**manual** were checked by hand, with the figure that shows the result."
    )
    c = run_cases()

    def act(key):
        score, verdict, _ = c[key]
        return f"{verdict.capitalize()}, {score}"

    def res(key, expected):
        return "Pass" if c[key][1] == expected else "Fail"

    rows = [
        [
            "TC-01",
            "https://sbi.bank.in/ (real SBI, .bank.in)",
            "Safe",
            act("url_official"),
            res("url_official", "safe"),
        ],  # fmt: skip
        [
            "TC-02",
            "http://sbi-kyc-update.in/login",
            "Dangerous",
            act("url_fake_sbi"),
            res("url_fake_sbi", "dangerous"),
        ],  # fmt: skip
        [
            "TC-03",
            "example.com/redirect?url=http://free-gift.top/claim",
            "Suspicious",
            act("url_redirect"),
            res("url_redirect", "suspicious"),
        ],  # fmt: skip
        [
            "TC-04",
            'https://pаytm.com/login (Cyrillic "а")',
            "Dangerous",
            act("url_homoglyph"),
            res("url_homoglyph", "dangerous"),
        ],  # fmt: skip
        [
            "TC-05",
            "https://icicbank.com/ (one letter missing)",
            "Suspicious",
            act("url_one_edit"),
            res("url_one_edit", "suspicious"),
        ],  # fmt: skip
        [
            "TC-06",
            "Real bank URL with <script> in the query",
            "Suspicious",
            act("url_attack"),
            res("url_attack", "suspicious"),
        ],  # fmt: skip
        [
            "TC-07",
            "http://203.0.113.7/verify-account",
            "Dangerous (with model)",
            act("url_ip"),
            res("url_ip", "dangerous"),
        ],  # fmt: skip
        [
            "TC-08",
            "claude.ai/chat/<random id> (ML-only signal)",
            "Safe",
            act("url_random_id"),
            res("url_random_id", "safe"),
        ],  # fmt: skip
        [
            "TC-09",
            "Bharat Demo Bank on its official demo domain",
            "Safe",
            act("url_demo_official"),
            res("url_demo_official", "safe"),
        ],  # fmt: skip
        [
            "TC-10",
            "Fake Bharat Demo Bank URL (before page load)",
            "Suspicious",
            act("url_demo_fake"),
            res("url_demo_fake", "suspicious"),
        ],  # fmt: skip
        [
            "TC-11",
            "Same page after load: password box, form to other site",
            "Dangerous",
            act("page_demo_fake"),
            res("page_demo_fake", "dangerous"),
        ],  # fmt: skip
        [
            "TC-12",
            '"Digital arrest" scam message',
            "Scam",
            act("msg_arrest"),
            res("msg_arrest", "scam"),
        ],  # fmt: skip
        [
            "TC-13",
            'OTP message with "Do not share your OTP"',
            "Safe",
            act("msg_otp_tip"),
            res("msg_otp_tip", "safe"),
        ],  # fmt: skip
        [
            "TC-14",
            "KYC SMS with link sbi-kyc-update.in/login",
            "Scam",
            act("msg_kyc"),
            res("msg_kyc", "scam"),
        ],  # fmt: skip
        [
            "TC-15",
            "invoice.pdf.exe (fake invoice, program inside)",
            "Dangerous, quarantined",
            act("file_double_ext"),
            res("file_double_ext", "dangerous"),
        ],  # fmt: skip
        [
            "TC-16",
            "Program named with a right-to-left character",
            "Suspicious",
            act("file_rtlo"),
            res("file_rtlo", "suspicious"),
        ],  # fmt: skip
        [
            "TC-17",
            "Genuine PDF file",
            "Safe",
            act("file_plain_pdf"),
            res("file_plain_pdf", "safe"),
        ],  # fmt: skip
        [
            "TC-18",
            "EICAR test file (manual, VirusTotal)",
            "Dangerous, quarantined",
            "Dangerous, 100 (65 engines), quarantined (Fig. 5.7)",
            "Pass",
        ],  # fmt: skip
        [
            "TC-19",
            "tests/fixtures/spoofed_sbi_alerts.eml",
            "Dangerous",
            act("eml_spoofed"),
            res("eml_spoofed", "dangerous"),
        ],  # fmt: skip
        [
            "TC-20",
            "tests/fixtures/clean_email.eml",
            "Safe",
            act("eml_clean"),
            res("eml_clean", "safe"),
        ],  # fmt: skip
        [
            "TC-21",
            "Plain text pasted as an email",
            "Not an email",
            c["eml_not_email"][1].capitalize(),
            res("eml_not_email", "not an email"),
        ],  # fmt: skip
        [
            "TC-22",
            'Gmail "Show original" of a test scam email (manual)',
            "Banner with verdict",
            "Banner shown (Fig. 5.9)",
            "Pass",
        ],  # fmt: skip
        [
            "TC-23",
            "Pair-check with right / wrong token (pytest)",
            "200 / 401",
            "200 / 401 (test_pair_check_accepts_only_the_right_token)",
            "Pass",
        ],  # fmt: skip
        [
            "TC-24",
            "API call with a foreign Host header (pytest)",
            "403",
            "403 (test_foreign_host_is_rejected)",
            "Pass",
        ],  # fmt: skip
        [
            "TC-25",
            "Whole-PC switch on, look up malware.testcategory.com (manual)",
            "0.0.0.0",
            "104.18.4.35 before, 0.0.0.0 after (Fig. 5.11)",
            "Pass",
        ],  # fmt: skip
    ]
    rows = [[*row[:4], row[4]] for row in rows]
    r.table("5.2", "Functional test cases (auto = run by report/test_cases.py while building "
            "this report)", ["ID", "Input", "Expected", "Actual (score)", "Result"], rows,
            [0.5, 2.15, 1.0, 1.55, 0.5], font_size=8)  # fmt: skip
    r.p(
        "Two results are worth explaining. TC-07 is dangerous only because the ML model adds "
        "its points on top of the rule points (IP address and pressure words); without the "
        "model it would be suspicious. TC-08 shows the ML-alone cap from Section 4.4.7 "
        "working: the model alone gives 29, which stays safe. Figure 5.1 shows the full "
        "automated test run."
    )
    r.figure("5.1", SHOT / "pytest_result.png",
             "python -m pytest -q: all automated tests pass")  # fmt: skip

    r.h3("5.2.2 Accuracy on the Labelled URL Set")
    rows_acc = data["test_urls"]
    n_legit = sum(1 for row in data["test_urls_input"] if row["label"] == "legitimate")
    n_phish = sum(1 for row in data["test_urls_input"] if row["label"] == "phishing")
    rules, ml = rows_acc[0], rows_acc[1]
    r.p(
        f"`data/test_urls.csv` contains {n_legit + n_phish} labelled URLs: {n_legit} real "
        f"legitimate pages on official domains (banks, UPI apps, government sites, large "
        f"stores) and {n_phish} phishing-style URLs. **The phishing URLs are synthetic.** We "
        "wrote them ourselves to copy real scam patterns (brand plus KYC words, lookalike "
        "letters, IP addresses, hidden redirects), but on endings reserved for testing "
        "(`.example`, `.test`, `.invalid`) and documentation IP addresses, so that they can "
        "never be real websites. `tests/test_url_accuracy.py` runs the layers on this set and "
        "saves `ml/results/test_urls_results.csv`. Table 5.3 shows the result."
    )
    r.table(
        "5.3",
        "Accuracy on data/test_urls.csv (ml/results/test_urls_results.csv)",
        ["Layers", "URLs", "Accuracy", "Precision", "Recall", "F1", "TP", "FP", "TN", "FN"],
        [
            [
                row["layers"],
                row["urls"],
                row["accuracy"],
                row["precision"],
                row["recall"],
                row["f1"],
                row["tp"],
                row["fp"],
                row["tn"],
                row["fn"],
            ]
            for row in rows_acc
        ],  # fmt: skip
        [1.25, 0.45, 0.65, 0.65, 0.55, 0.5, 0.42, 0.42, 0.42, 0.42],
        font_size=8.5,
    )
    r.p(
        f"**The main result is the rules-only row:** accuracy {rules['accuracy']}, precision "
        f"{rules['precision']}, recall {rules['recall']} and F1 {rules['f1']}. The rules "
        f"flagged {rules['tp']} of the {n_phish} phishing URLs and raised {rules['fp']} false "
        f"alarms on the {n_legit} real sites. The {rules['fn']} missed URLs are "
        "`secure-payments-portal.example/pay` and `account-help-center.test/support`, which "
        "contain no brand and only one pressure word each (15 points). This is expected: such "
        "pages are the job of the other layers (DNS, feeds, page check)."
    )
    r.p(
        f"The rules + ML row scores {ml['accuracy']} on every measure, but **this number is not "
        "meaningful on this set**. The ML model has never seen reserved endings such as "
        "`.example` or `.test` in its training data, and it gives a high phishing probability "
        "to almost any URL that uses them. Because every synthetic phishing URL uses such an "
        'ending (which is the only safe choice), the model "finds" them for the wrong reason. '
        "For the model's real quality we use the PhiUSIIL test split in Section 5.4.1."
    )

    r.h2("5.3 Output Screenshots")
    r.p(
        "The screenshots in this section were taken on the development laptop while running "
        "the demo script, in the same order. They are shown unedited, only scaled to fit the "
        "page."
    )
    shots = [
        (
            "5.2",
            "chrome_popup_safe.png",
            "Popup on a real bank site: SAFE, official domain (Layer 1)",
            "Figure 5.2 shows the popup on a real bank website. The badge is green and the "
            "popup shows the verdict and reasons; the site is on an official domain, so no other "
            "layer adds points.",
        ),
        (
            "5.3",
            "chrome_warning.png",
            'Fake "SBI KYC" site blocked before loading, with the reasons in English and Hindi',
            "Figure 5.3 is the most important result: `http://sbi-kyc-update.in/` was replaced "
            "by the warning page before the fake site could load. The dial shows 80/100, and "
            "the three reasons (State Bank of India's name on an unofficial site, many hyphens, "
            "pressure words) are listed with their points in English and Hindi.",
        ),
        (
            "5.4",
            "chrome_demo_bank.png",
            "Fictional Bharat Demo Bank login page caught by the page check (Layer 5)",
            "Figure 5.4 shows the fictional Bharat Demo Bank page on the look-alike address. The "
            "address alone was only suspicious; once the page loaded, the page check found a "
            "password box under the bank's name on a site that is not the bank's, and a form "
            "posting to another site, and the page was blocked.",
        ),
        (
            "5.5",
            "app_message_scam.png",
            '"Digital arrest" scam message detected in the Message check tab',
            'Figure 5.5 shows the Message check tab with a "digital arrest" message. The '
            "matched phrase groups are listed with the words that matched.",
        ),
        (
            "5.6",
            "toast_notification.png",
            "Windows notification when a dangerous download is quarantined",
            "Figure 5.6 shows the notification that appears when the download guard "
            "quarantines a file, and Figure 5.7 shows the Quarantine tab: two copies of a fake "
            "invoice named `.pdf.exe` (90/100, from the name and the real file type) and the "
            "EICAR test file (100/100, flagged by 65 engines on VirusTotal).",
        ),
        (
            "5.7",
            "app_quarantine.png",
            "Quarantine tab: fake invoice (.pdf.exe) and the EICAR test file, with Restore / Delete",
            None,
        ),
        (
            "5.8",
            "gmail_email.png",
            'Test scam email in Gmail, before opening "Show original"',
            "Figures 5.8 and 5.9 show the Gmail flow. Figure 5.8 is a test scam email in the "
            'inbox; Figure 5.9 is its "Show original" page, where the extension has added the '
            "PhishSecure banner with the verdict and the top reasons.",
        ),
        ("5.9", "gmail_banner.png", 'PhishSecure banner on Gmail\'s "Show original" page', None),
        (
            "5.10",
            "app_email_spoofed.png",
            "Spoofed .eml file checked in the Email check tab: failed sender checks and mismatches",  # fmt: skip
            "Figure 5.10 shows the Email check tab with the spoofed test email "
            "(`tests/fixtures/spoofed_sbi_alerts.eml`) opened from a file. The reasons explain "
            "the failed sender checks, the different reply and bounce addresses and the brand "
            "name on a non-official domain.",
        ),
        (
            "5.11",
            "dns_switch_proof.png",
            "Whole-PC switch: Cloudflare's test name resolves to a real address before and 0.0.0.0 after",  # fmt: skip
            "Figures 5.11 and 5.12 prove the whole-PC switch. Before it is turned on, the Wi-Fi "
            "connection uses the router (192.168.0.1) and Cloudflare's malware test name "
            "`malware.testcategory.com` resolves to real addresses. After it is turned on, the "
            "connection uses 1.1.1.2 and 1.0.0.2 (and the IPv6 pair), and the same name resolves "
            "to 0.0.0.0, which means it is blocked for every app on the PC.",
        ),
        (
            "5.12",
            "app_dns_switch_on.png",
            "Settings tab: whole-PC protection on and the filter verified",
            None,
        ),
    ]
    for number, name, caption, text in shots:
        if text:
            r.p(text)
        r.figure(number, SHOT / name, caption)

    performance(r, data)


def performance(r, data) -> None:
    m = data["metrics"]
    r.h2("5.4 Performance Analysis")
    r.h3("5.4.1 Machine-Learning Model")
    r.p(
        "Table 5.4 compares the three models on the untouched 20% PhiUSIIL test split "
        "(`ml/results/comparison.csv`). The first row is HistGradientBoosting before the "
        'bias fix, kept for comparison. "F1 with paths" and "false alarms with paths" are '
        "measured on the same split after legitimate URLs were given realistic paths, which "
        'is closer to real browsing. "Bias URL score" is the mean ML score of the five real '
        "URLs from Figure 4.8 (lower is better)."
    )
    short = {"HistGradientBoosting (no bias fix)": "HGB (no bias fix)",
             "HistGradientBoosting": "HGB", "RandomForest": "RF", "LogisticRegression": "LR"}  # fmt: skip
    rows = []
    for row in data["comparison"]:
        rows.append([short.get(row["model"], row["model"]), row["accuracy"], row["precision"], row["recall"], row["f1"],
                     row["roc_auc"], row["f1_test_with_paths"],
                     row["false_alarm_rate_test_with_paths"], row["mean_bias_url_score"],
                     row["size_kb"], row["ms_per_url"]])  # fmt: skip
    r.table(
        "5.4",
        "Model comparison on the PhiUSIIL test split (ml/results/comparison.csv; HGB = "
        "HistGradientBoosting, RF = RandomForest, LR = LogisticRegression)",
        [
            "Model",
            "Acc.",
            "Prec.",
            "Recall",
            "F1",
            "ROC-AUC",
            "F1 with paths",
            "False alarms with paths",
            "Bias URL score",
            "Size KB",
            "ms / URL",
        ],  # fmt: skip
        rows,
        [0.8, 0.48, 0.48, 0.48, 0.48, 0.52, 0.48, 0.55, 0.45, 0.52, 0.52],
        font_size=8,
    )
    hgb = m["models"]["HistGradientBoosting"]["test_original"]
    cm = hgb["confusion_matrix"]
    r.p(
        f"The chosen model reaches accuracy {pct(hgb['accuracy'])}, precision "
        f"{hgb['precision']}, recall {hgb['recall']}, F1 {hgb['f1']} and ROC-AUC "
        f"{hgb['roc_auc']}. Figure 5.13 shows the ROC curves and Figure 5.14 the "
        "precision-recall curves of the three models. HistGradientBoosting and Random Forest "
        "are almost on top of each other, and Logistic Regression is clearly below both. "
        f"Figure 5.15 shows the confusion matrices: of the {cm['tn'] + cm['fp']:,} legitimate "
        f"test URLs, HistGradientBoosting wrongly flags {cm['fp']:,}, and of the "
        f"{cm['tp'] + cm['fn']:,} phishing URLs it misses {cm['fn']:,}. A recall of "
        f"{hgb['recall']} means that about a quarter of phishing URLs look normal from their "
        "text alone, which is exactly why the model is only one layer among several and is "
        "limited to 30 points."
    )
    r.figure("5.13", ML / "roc_all.png", "ROC curves of the three models (PhiUSIIL test split)",
             width=4.4)  # fmt: skip
    r.figure("5.14", ML / "pr_all.png",
             "Precision-recall curves of the three models (PhiUSIIL test split)", width=4.4)  # fmt: skip
    r.figure("5.15", ML / "confusion_all.png",
             "Confusion matrices of the three models (threshold 0.5)")  # fmt: skip
    r.p(
        "Figure 5.16 shows which features the model relies on most, measured by permutation "
        "importance: how much the accuracy drops when one feature's values are shuffled. "
        "The length of the host, the number of digits in it, the length of the site name and "
        "of the ending, and free-hosting platforms matter most. These are reasonable signals "
        "of throw-away phishing domains. Figure 5.17 is the learning curve: training on 10% "
        "of the data already gives almost the same test accuracy as training on all of it, "
        "and training and test accuracy are close, so the model is not over-fitting and more "
        "data of the same kind would not help much; better features would. (The 100% point "
        "differs very slightly from Table 5.4 because the training rows are fed in a shuffled "
        "order.) Figure 5.18 puts accuracy, F1, file size and prediction time side by side, "
        "which is the trade-off behind choosing HistGradientBoosting."
    )
    r.figure("5.16", ML / "permutation_importance.png",
             "Top 15 features of HistGradientBoosting by permutation importance", width=4.9)  # fmt: skip
    r.figure("5.17", ML / "learning_curve.png",
             "Learning curve of HistGradientBoosting (10% to 100% of the training data)",
             width=4.6)  # fmt: skip
    r.figure("5.18", ML / "model_comparison.png",
             "Model comparison: accuracy, F1, file size and prediction time")  # fmt: skip

    r.h3("5.4.2 System Benchmarks")
    r.p(
        "Table 5.5 lists the performance of the running app, measured on the development "
        "laptop (Table 4.3) and recorded in `docs/benchmarks.md`."
    )
    r.table(
        "5.5",
        "Benchmarks on the development laptop (docs/benchmarks.md)",
        ["What", "Result", "How it was measured"],
        [
            [
                "POST /scan, uncached",
                "222 ms median (min 183, p90 318, max 593)",
                "20 real legitimate URLs with a fresh tag, over HTTP to the running app; real network",
            ],  # fmt: skip
            [
                "POST /scan, cached",
                "12 ms median (min 4, p90 25, max 28)",
                "Same 20 URLs again, answered from SQLite; engine-side median 1.9 ms",
            ],  # fmt: skip
            ["ML model file size", "155 KB", "ml/model.joblib"],
            [
                "ML model load time",
                "136-162 ms, plus 1.2-1.5 s to import scikit-learn once",
                "Fresh Python process, 2 runs; happens on the first URL that reaches Layer 3",
            ],  # fmt: skip
            [
                "ML prediction time",
                "0.9-1.2 ms per URL",
                "Median of 200 runs of feature extraction + prediction",
            ],  # fmt: skip
            [
                "SHA-256 of a 1 GB file",
                "1.10 s (about 930 MB/s)",
                "1 GB of random bytes, 1 MB pieces; file deleted afterwards",
            ],  # fmt: skip
            [
                "App RAM when idle",
                "124 MB working set",
                "Get-Process on the running app with the model loaded",
            ],  # fmt: skip
            ["App CPU when idle", "0.16 s of CPU in 10 s", "About 1.6% of one CPU thread"],
        ],
        [1.4, 1.9, 2.4],
        font_size=9,
    )
    r.p(
        "The uncached time is mostly the network (one DNS query and one Safe Browsing call); "
        "official sites skip the model, and domain-age checks run only for undecided scores. "
        "Table 5.6 compares the measurements with the targets set in docs/PRD.md. All "
        "measured targets are met."
    )
    r.table(
        "5.6",
        "Targets from the PRD compared with measured values",
        ["Target (docs/PRD.md)", "Measured", "Met?"],
        [
            ["Idle CPU about 0% (event-driven, no polling)", "0.16 s CPU in 10 s idle", "Yes"],
            ["RAM under about 200 MB with the model loaded", "124 MB working set", "Yes"],
            ["Cached /scan p95 under 50 ms", "Max 28 ms over 20 requests", "Yes"],
            ["ML prediction fast enough for every page", "0.9-1.2 ms per URL", "Yes"],
            ["SHA-256 in 1 MB pieces, same RAM for any size", "1 GB in 1.10 s", "Yes"],
            [
                "Every verdict has a reason and an EN + HI explanation",
                "Template fallback when Gemini is unavailable",
                "Yes",
            ],  # fmt: skip
        ],
        [2.6, 2.4, 0.7],
    )


# =====================================================================================
# CHAPTER 6
# =====================================================================================
def chapter6(r, data) -> None:
    m = data["metrics"]
    hgb = m["models"]["HistGradientBoosting"]["test_original"]
    rules = data["test_urls"][0]
    r.h1("CHAPTER 6: CONCLUSION & FUTURE WORK", "6")
    r.h2("6.1 Summary of Project")
    r.p(
        "We built PhishSecure, a free Windows desktop app with a Chrome extension that "
        "protects Indian users from fake bank websites, scam messages, spoofed emails and "
        "dangerous downloads. Instead of depending on one blocklist, it adds up points from "
        "seven independent layers, and every point carries a plain reason in English and "
        "Hindi. The checks run on the user's own PC; outside services receive only a domain, "
        "a file hash or our own reason sentences."
    )
    r.h2("6.2 Achievements")
    r.bullets(
        [
            "A working seven-layer engine with all points in one configuration file, early "
            "stopping and caching; dangerous sites are replaced by a bilingual warning page "
            "(Figure 5.3).",
            "India-specific detection that trusts RBI's `.bank.in` and flags a bank's name on any "
            f"other domain; on our labelled set the rules alone reached precision "
            f"{rules['precision']} and recall {rules['recall']} with {rules['fp']} false alarms.",
            f"An honestly evaluated URL model ({pct(hgb['accuracy'])} accuracy, ROC-AUC "
            f"{hgb['roc_auc']}) after finding and fixing a serious path bias in a public "
            "dataset, plus a rule that keeps the model from raising alarms on its own.",
            "A download guard that quarantines disguised programs and the EICAR test file, with "
            "restore and delete.",
            "Message and email checkers that understand Hinglish scam phrases and email sender "
            'checks, including a one-click check inside Gmail\'s "Show original" page.',
            "A whole-PC DNS switch that safely backs up and restores the user's settings.",
            (
                f"{data['pytest']['passed']} automated tests, all passing, and measured performance "
                "within every target (124 MB RAM, about 0% idle CPU, 12 ms cached scans)."
            )
            if data["pytest"]["passed"]
            else "[MISSING: test count]",
        ]
    )
    r.h2("6.3 Limitations")
    r.bullets(
        [
            "**First-check delay in Chrome.** Manifest V3 does not let the extension pause a "
            "page load. A cached verdict wins easily, but a first-time check (DNS, RDAP) can take "
            "1-3 seconds, so a dangerous page may appear briefly before the warning page "
            "replaces it.",
            "**The ML model sees only the URL text.** It cannot see the page, the domain's age or "
            "its hosting. It gives high scores to long random IDs on normal sites (the claude.ai "
            "case in Section 4.4.7) and to endings it never saw, such as `.example`. The ML-alone "
            "cap prevents false alarms from the model alone, but it also means the model cannot "
            "catch a phishing link by itself.",
            "**Genuine bank alerts can be flagged.** Real banks sometimes send alerts from a "
            "domain that is different from their website. If that domain is not in "
            "`data/official_domains.json`, a real alert with the bank's name in the sender gets "
            f"+{P['email_brand_name']} and is shown as suspicious. Verified alert domains must be "
            "added to the list by hand.",
            "**Brand words in third-party sub-domains.** A real support portal such as "
            "`<brand>.helpdesk-vendor.com` now scores 60 (suspicious) because of the brand in its "
            "sub-domain.",
            "**The page check runs once.** A password box added later by a single-page app's "
            "scripts is not seen, and pages that Chrome does not let extensions script (Chrome "
            "Web Store, error pages) are skipped.",
            "**Some things are simpler than designed.** `.eml` files are opened with a button "
            "(Tk has no drag-and-drop without an extra library); the engine still asks 1.1.1.2 "
            "directly even when the whole-PC switch is on, instead of reusing the Windows "
            "answer; the DNS helper lives in the project folder, which a normal user can write "
            "to (a real installer would place it in Program Files); and over-the-shoulder UAC "
            "(a standard account typing an administrator password) is not supported.",
            "**Chrome's own secure DNS** can bypass Windows DNS, so the whole-PC switch protects "
            "other apps; Chrome itself is protected by the extension.",
            '**Gmail\'s "Show original" page is not a documented interface.** If Google changes '
            "it, the banner will say that it cannot find the email text.",
            "**Our phishing test set is synthetic,** for safety. The rule accuracy in Table 5.3 "
            "is measured on URLs we wrote, not on a sample of live phishing sites.",
        ]
    )
    r.h2("6.4 Future Scope")
    r.bullets(
        [
            '**Scareware lock detector.** Detect fake "your PC is infected" pages that trap the '
            "user (full screen with keyboard lock, repeated alert dialogs, Back-button "
            'hijacking, leave-page traps, "call support" text with a phone number) and close '
            "the tab when two or more signals fire. This was designed but deliberately not built "
            "in this version.",
            "**VirusTotal upload with consent.** Today only file hashes are looked up. Unknown "
            "risky files could be uploaded for scanning, but only after the user agrees each "
            "time, because uploading shares the file.",
            "**A /scan-file API and drag-and-drop** of files and `.eml` files into the app.",
            "**Start with Windows** through a proper installer that also puts the elevated DNS "
            "helper in a folder only administrators can change.",
            "**Late password boxes:** watch the page for changes (MutationObserver) so login "
            "forms added after loading are checked too.",
            "**Reuse the Windows DNS answer** when whole-PC protection is on, instead of a second "
            "query to 1.1.1.2, once a lookup with a timeout is available.",
            "**Better ML:** train on real paths and on more varied legitimate URLs, and add "
            "features beyond the URL string (domain age, hosting, certificate) so the model can "
            "be trusted with more weight.",
            "**Community-verified alert domains** for banks, to remove false alarms on genuine "
            "bank emails.",
            "**More platforms** (Edge, Firefox, Android) and **checking where a page sends its "
            "data**, which are out of scope for this version.",
        ]
    )


# =====================================================================================
# REFERENCES AND APPENDICES
# =====================================================================================
REFERENCES = [
    'A. Prasad and S. Chandra, "PhiUSIIL: A diverse security profile empowered phishing URL '
    'detection framework based on similarity index and incremental learning," *Computers & '
    "Security*, vol. 136, Art. no. 103545, 2024, doi: 10.1016/j.cose.2023.103545.",
    'A. Prasad and S. Chandra, "PhiUSIIL Phishing URL (Website)," UCI Machine Learning '
    "Repository, 2024. [Online]. Available: "
    "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset [VERIFY: dataset number 967 and access date]",  # fmt: skip
    'Reserve Bank of India, Circular RBI/2025-26/28 on the exclusive ".bank.in" domain for '
    "banks in India, 2025. [Online]. Available: https://www.rbi.org.in [VERIFY: exact title, "
    "reference number of the department and date]",
    'VirusTotal, "VirusTotal API v3 Overview," VirusTotal Developer Hub. [Online]. '
    "Available: https://docs.virustotal.com/reference/overview",
    'Google, "Safe Browsing APIs (v4)," Google for Developers. [Online]. Available: '
    "https://developers.google.com/safe-browsing/v4",
    'OpenPhish, "OpenPhish: Phishing Intelligence" (community feed). [Online]. Available: '
    "https://openphish.com/",
    'Cloudflare, "1.1.1.1 for Families," Cloudflare Docs. [Online]. Available: '
    "https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families",
    'The MITRE Corporation, "Obfuscated Files or Information: Binary Padding, Sub-technique '
    'T1027.001," MITRE ATT&CK. [Online]. Available: https://attack.mitre.org/techniques/T1027/001/',
    'Google, "Extensions / Manifest V3," Chrome for Developers. [Online]. Available: '
    "https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3",
    'F. Pedregosa et al., "Scikit-learn: Machine learning in Python," *Journal of Machine '
    "Learning Research*, vol. 12, pp. 2825-2830, 2011.",
    'S. Kitterman, "Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, '
    'Version 1," RFC 7208, IETF, Apr. 2014.',
    'D. Crocker, T. Hansen, and M. Kucherawy, "DomainKeys Identified Mail (DKIM) '
    'Signatures," RFC 6376, IETF, Sep. 2011.',
    'M. Kucherawy and E. Zwicky, "Domain-based Message Authentication, Reporting, and '
    'Conformance (DMARC)," RFC 7489, IETF, Mar. 2015.',
    'Unicode Consortium, "Unicode Technical Standard #39: Unicode Security Mechanisms." '
    "[Online]. Available: https://www.unicode.org/reports/tr39/",
    'D. Eastlake and A. Panitz, "Reserved Top Level DNS Names," RFC 2606, IETF, Jun. 1999.',
    'J. Arkko, M. Cotton, and L. Vegoda, "IPv4 Address Blocks Reserved for Documentation," '
    "RFC 5737, IETF, Jan. 2010.",
    'G. Ke et al., "LightGBM: A highly efficient gradient boosting decision tree," in '
    "*Advances in Neural Information Processing Systems 30 (NIPS 2017)*, 2017, pp. 3146-3154.",
    'M. Kucherawy, "Message Header Field for Indicating Message Authentication Status," '
    "RFC 8601, IETF, May 2019.",
]


def references(r) -> None:
    r.h1("BIBLIOGRAPHY / REFERENCES", None)
    r.p("References are listed in IEEE style in the order in which they are first cited.")
    for i, ref in enumerate(REFERENCES, 1):
        paragraph = r.p(f"[{i}]\t{ref}")
        pf = paragraph.paragraph_format
        from docx.shared import Inches, Pt

        pf.left_indent = Inches(0.45)
        pf.first_line_indent = Inches(-0.45)
        pf.tab_stops.add_tab_stop(Inches(0.45))
        pf.space_after = Pt(4)
        pf.line_spacing = 1.15
        paragraph.alignment = 0  # left


def appendices(r) -> None:
    r.h1("APPENDICES", None)
    r.p(
        "Appendix A is a short user manual, Appendix B has the screenshots not used in "
        "Chapter 5, and Appendix C has short excerpts of the most important code."
    )
    r.h2("Appendix A: User Manual")
    r.chapter, r.counts = "A", {"figure": 0, "table": 0}
    r.h3("A.1 Install")
    r.numbered(
        [
            "Install Python 3.11 or newer, Google Chrome and Git on Windows 11.",
            "Open PowerShell in the project folder and create the environment: "
            "`python -m venv .venv`, then `.venv\\Scripts\\activate`, then "
            "`python -m pip install -r requirements.txt`.",
            "Optional: create a `.env` file with your own `GEMINI_API_KEY`, `GEMINI_MODEL`, "
            "`SAFE_BROWSING_KEY` and `VT_API_KEY`. Without them, those checks are skipped.",
            "Train the URL model once (about 2 minutes, needs the PhiUSIIL CSV in `ml/data/`): "
            "`python ml/train.py`.",
        ]
    )
    r.h3("A.2 Start the App")
    r.p(
        "Run `python -m engine`. The window opens and a shield icon appears in the tray. "
        "Closing the window keeps PhishSecure running in the tray; use the tray menu's Quit "
        "to stop it. If another program is using port 8000, the app says so and exits."
    )
    r.h3("A.3 Load and Pair the Extension")
    r.numbered(
        [
            "In Chrome, open `chrome://extensions`, turn on Developer mode, click Load unpacked "
            "and choose the `extension` folder.",
            'In the app, open Settings and click Copy token under "Browser extension (pairing)".',
            "Click the PhishSecure icon in Chrome, paste the token and click Pair. The badge "
            "turns green on safe sites.",
        ]
    )
    r.h3("A.4 Check a Message")
    r.p(
        "Paste the SMS or WhatsApp text into the Message check tab (or the extension popup) "
        "and click Check. The result shows Safe, Suspicious or Scam, the reasons and the "
        "English and Hindi explanation. The text is not saved."
    )
    r.h3("A.5 Check an Email")
    r.p(
        'In Gmail, open the email, click the three-dot menu and choose "Show original"; the '
        "PhishSecure banner appears at the top. Or, in the app's Email check tab, paste the "
        'headers or click "Open .eml file..." and choose a saved email.'
    )
    r.h3("A.6 Restore a File from Quarantine")
    r.p(
        "Open the Quarantine tab, find the file and click Restore, then confirm. The file "
        "goes back to its original folder (with a new name if that name is taken) and will "
        "not be caught again. Click Delete to remove it for good. Restore only files you are "
        "sure about."
    )
    r.h3("A.7 Whole-PC Protection")
    r.p(
        'In Settings (or the tray menu), turn on "Protect my whole PC" and click Yes on the '
        'Windows prompt. Use "Pause 10 minutes" for hotel or airport Wi-Fi log-in pages. '
        "Quitting PhishSecure puts your own DNS settings back (one more Windows prompt)."
    )

    r.h2("Appendix B: Screenshots")
    r.chapter, r.counts = "B", {"figure": 0, "table": 0}
    r.p(
        "Figure B.1 shows the SAFE badge on the extension icon, Figure B.2 the History tab, "
        "Figure B.3 the Settings tab and Figure B.4 the tray menu."
    )
    r.figure("B.1", SHOT / "chrome_badge_safe.png",
             "Green SAFE badge on the extension icon for a safe website")  # fmt: skip
    r.figure("B.2", SHOT / "app_history.png",
             "History tab: not-safe websites, messages and emails, and checked files")  # fmt: skip
    r.figure("B.3", SHOT / "app_settings.png",
             "Settings tab: watched folders, service status, pairing token and the whole-PC switch")  # fmt: skip
    r.figure("B.4", SHOT / "tray_menu.png",
             "Tray menu: open the app, whole-PC protection, pause and quit", width=4.0)  # fmt: skip

    r.h2("Appendix C: Code")
    r.chapter, r.counts = "C", {"figure": 0, "table": 0}
    r.p(
        "These excerpts are read from the source files when the report is built, so they "
        "always match the code. C.1 is the scoring configuration (thresholds and points) from "
        "`engine/scoring.py`; C.2 is the part of the scan pipeline from `engine/scanner.py` "
        "that runs the layers in order and stops early."
    )
    scoring_src = (PROJECT_ROOT / "engine" / "scoring.py").read_text(encoding="utf-8")
    start = scoring_src.index("# --- Verdict thresholds")
    end = scoring_src.index("PRESSURE_KEYWORD_CAP = 20") + len("PRESSURE_KEYWORD_CAP = 20")
    funcs = scoring_src.index("def apply_ml_alone_cap")
    r.h3("C.1 Scoring Configuration (engine/scoring.py)")
    r.code(scoring_src[start:end] + "\n\n# ... reason texts omitted ...\n\n" + scoring_src[funcs:])
    scanner_src = (PROJECT_ROOT / "engine" / "scanner.py").read_text(encoding="utf-8")
    start = scanner_src.index("def _intel_layers")
    end = scanner_src.index("def scan_url")
    r.h3("C.2 Scan Pipeline (engine/scanner.py)")
    r.code(scanner_src[start:end].rstrip())
