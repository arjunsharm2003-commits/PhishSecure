"""Run the report's functional test cases (Table 5.2) against the real engine, offline.

Used by report/build_report.py so the "Actual" column is measured every time the report
is built, never typed by hand.

Like tests/conftest.py: a temporary data folder (the user's History and caches are not
touched), no API keys, and every network lookup (DNS, Safe Browsing, OpenPhish, RDAP,
certificate, VirusTotal) answers "unknown". The real ML model (ml/model.joblib) IS used
if it exists, as in the running app.
"""

import os
import tempfile
from pathlib import Path

# Must be set BEFORE any engine module is imported.
os.environ["PHISHSECURE_SKIP_DOTENV"] = "1"
os.environ["PHISHSECURE_DATA_DIR"] = tempfile.mkdtemp(prefix="phishsecure-report-")
for _key in ("GEMINI_API_KEY", "GEMINI_MODEL", "SAFE_BROWSING_KEY", "VT_API_KEY"):
    os.environ[_key] = ""

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = PROJECT_ROOT / "tests" / "fixtures"

DIGITAL_ARREST = (
    "This is a CBI officer. A parcel in your name contains drugs. You are under digital "
    "arrest. Do not tell anyone and pay the fine immediately."
)
OTP_TIP = "Your OTP for login is 482913. Do not share your OTP with anyone. - SBI"
KYC_SMS = (
    "Dear customer your SBI account will be blocked today. Update KYC now: sbi-kyc-update.in/login"
)
CYRILLIC_PAYTM = "https://pаytm.com/login"  # the "а" is Cyrillic, not Latin
RANDOM_ID_URL = "https://claude.ai/chat/7f3c9a2e-4b1d-4e8f-9a6b-2c5d8e1f0a3b"
DEMO_FAKE = "http://bdb-netbanking-kyc.test/verify-account/login"


def _summary(result: dict) -> tuple[int, str, list[tuple[str, int]]]:
    return result["score"], result["verdict"], [(r["code"], r["points"]) for r in result["reasons"]]


def run() -> dict:
    """Return {case id: (score, verdict, [(reason code, points), ...])}."""
    import sys

    sys.path.insert(0, str(PROJECT_ROOT))
    from engine import email_check, message_check, scanner, scoring
    from engine.download_guard import filechecks, guard
    from engine.layers import intel

    # Offline: every network answer is "unknown" (never "dangerous").
    intel.dns_check = lambda host: "unknown"
    intel.openphish_lookup = lambda parsed: False
    intel.refresh_openphish_async = lambda: None
    intel.safe_browsing_check = lambda host: "unknown"
    intel.domain_age_days = lambda domain: None
    intel.cert_age_days = lambda host: None
    filechecks.signature_status = lambda path: "unknown"

    out = {}
    urls = {
        "url_official": "https://sbi.bank.in/",
        "url_fake_sbi": "http://sbi-kyc-update.in/login",
        "url_redirect": "https://example.com/redirect?url=http://free-gift.top/claim",
        "url_homoglyph": CYRILLIC_PAYTM,
        "url_one_edit": "https://icicbank.com/",
        "url_attack": "https://www.hdfcbank.com/?q=<script>alert(1)</script>",
        "url_ip": "http://203.0.113.7/verify-account",
        "url_random_id": RANDOM_ID_URL,
        "url_demo_official": "http://netbanking.bharatdemobank.example/",
        "url_demo_fake": DEMO_FAKE,
    }
    for key, url in urls.items():
        out[key] = _summary(scanner.scan_url(url))
    out["page_demo_fake"] = _summary(
        scanner.scan_page(
            DEMO_FAKE,
            "Bharat Demo Bank - Net Banking Login",
            True,
            ["https://bdb-secure-verify.example/collect"],
        )
    )
    out["msg_arrest"] = _summary(message_check.check_message(DIGITAL_ARREST))
    out["msg_otp_tip"] = _summary(message_check.check_message(OTP_TIP))
    out["msg_kyc"] = _summary(message_check.check_message(KYC_SMS))
    for key, name in (("eml_spoofed", "spoofed_sbi_alerts.eml"), ("eml_clean", "clean_email.eml")):
        raw = (FIXTURES / name).read_text(encoding="utf-8")
        out[key] = _summary(email_check.check_email(raw))
    try:
        email_check.check_email("Hello, this is just a line of text.")
        out["eml_not_email"] = (0, "accepted", [])
    except email_check.NotAnEmail:
        out["eml_not_email"] = (0, "not an email", [])

    folder = Path(tempfile.mkdtemp(prefix="phishsecure-report-files-"))
    program = b"MZ\x90\x00" + b"\x00" * 2000  # starts like a Windows program
    files = {
        "file_double_ext": ("invoice.pdf.exe", program),
        "file_rtlo": ("photo‮gpj.exe", program),  # shows as "photoexe.jpg"
        "file_plain_pdf": ("report.pdf", b"%PDF-1.7\n" + b"0" * 2000),
    }
    for key, (name, content) in files.items():
        path = folder / name
        path.write_bytes(content)
        report = guard.inspect(path)
        score = scoring.total_score(report.reasons)
        out[key] = (score, scoring.verdict_for(score), [(r.code, r.points) for r in report.reasons])
    return out


if __name__ == "__main__":
    for case, value in run().items():
        print(case, value)
