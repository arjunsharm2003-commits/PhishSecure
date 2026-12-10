from engine.layers import official
from engine.url_utils import parse_url


def codes(reasons):
    return {r.code for r in reasons}


def test_bank_in_is_official():
    is_official, reasons, _ = official.check(parse_url("https://sbi.bank.in"))
    assert is_official
    assert codes(reasons) == {"official_suffix"}


def test_allow_listed_domain_and_subdomain_are_official():
    assert official.check(parse_url("https://onlinesbi.sbi"))[0]
    assert official.check(parse_url("https://retail.onlinesbi.sbi/login"))[0]


def test_brand_on_unofficial_domain_scores_60():
    is_official, reasons, brand = official.check(parse_url("http://sbi-kyc-update.in/login"))
    assert not is_official
    assert brand == "sbi"
    assert [r.points for r in reasons] == [60]


def test_trusted_suffix_inside_another_domain_is_not_official():
    assert not official.check(parse_url("https://sbi.bank.in.evil-site.com"))[0]


def test_short_brand_does_not_match_inside_a_word():
    assert official.find_brand("praxis") is None
    assert official.find_brand("axis-kyc") == "axis"


# --- Brand used as a whole part of the subdomain (Phase 7a fix) ----------------
def test_brand_as_a_subdomain_label_scores_60():
    for url, brand in [
        ("http://sbi.secure-login.example/", "State Bank of India"),
        ("http://hdfcbank.verify-kyc.example/login", "HDFC Bank"),
        ("http://login.axisbank.verify-account.example/", "Axis Bank"),
        ("http://kotak.netbanking.example/", "Kotak Mahindra Bank"),
    ]:
        is_official, reasons, brand_in_site_name = official.check(parse_url(url))
        assert not is_official, url
        assert [(r.code, r.points) for r in reasons] == [("brand_unofficial", 60)], url
        assert brand in reasons[0].text_en
        assert brand_in_site_name is None  # Layer 2 must still check the site name


def test_brand_as_a_hyphen_word_in_the_subdomain_scores_60():
    reasons = official.check(parse_url("http://sbi-kyc.secure-portal.example/"))[1]
    assert codes(reasons) == {"brand_unofficial"}
    reasons = official.check(parse_url("http://update-paytm.wallet-help.example/"))[1]
    assert codes(reasons) == {"brand_unofficial"}


def test_word_that_only_contains_a_brand_in_the_subdomain_is_not_matched():
    for url in [
        "http://sbin.example.com/",  # starts with "sbi"
        "http://kotakmahindra.example.com/",  # contains "kotak"
        "http://praxis.example.com/",  # contains "axis"
        "http://mysbi-portal.example.com/",
    ]:
        assert official.find_subdomain_brand(parse_url(url)) is None, url
        assert official.check(parse_url(url))[1] == [], url


def test_official_domains_and_their_subdomains_stay_official():
    for url in [
        "https://retail.onlinesbi.sbi/retail/login.htm",
        "https://sbi.co.in/",
        "https://sbi.sbi.co.in/",  # brand label under the real domain
        "https://netbanking.hdfcbank.com/netbanking/",
        "https://hdfcbank.bank.in/",
        "https://pay.google.com/",
    ]:
        is_official, reasons, _ = official.check(parse_url(url))
        assert is_official, url
        assert "brand_unofficial" not in codes(reasons), url


def test_subdomain_brand_is_counted_once_with_layer_2():
    from engine import scanner

    reasons, _, _ = scanner.rule_layers(parse_url("http://sbi.secure-login.example/"))
    assert "brand_unofficial" in codes(reasons)
    assert "brand_in_subdomain" not in codes(reasons)  # the +10 rule does not add to it


def test_lookalike_of_the_site_name_still_found_with_a_subdomain_brand():
    from engine import scanner

    reasons, _, _ = scanner.rule_layers(parse_url("http://sbi.icicbank.example/"))
    assert {"brand_unofficial", "one_edit"} <= codes(reasons)
