from engine.layers import lookalike
from engine.url_utils import parse_url


def codes(url):
    return {r.code for r in lookalike.check(parse_url(url), brand_already_found=False)}


def test_skeleton_rn_looks_like_m():
    assert "skeleton_match" in codes("http://paytrn.com")


def test_cyrillic_letter_lookalike_and_punycode():
    found = codes("http://аxis.com")  # first letter is Cyrillic "а"
    assert {"skeleton_match", "punycode"} <= found


def test_one_letter_edit_from_brand():
    assert "one_edit" in codes("http://icicbank.com")


def test_ip_host_and_at_sign():
    assert "ip_host" in codes("http://192.168.1.1/x")
    assert "at_sign" in codes("http://sbi.bank.in@evil.com/")


def test_pressure_keywords_are_capped_at_20():
    reasons = lookalike.check(
        parse_url("http://example.com/kyc/update/verify/login/otp/refund"),
        brand_already_found=False,
    )
    keyword = next(r for r in reasons if r.code == "pressure_keyword")
    assert keyword.points == 20


def test_risky_tld_and_many_hyphens():
    assert {"risky_tld", "many_hyphens"} <= codes("http://free-gift-claim.xyz")


def test_normal_site_has_no_lookalike_findings():
    assert codes("https://www.wikipedia.org/") == set()
