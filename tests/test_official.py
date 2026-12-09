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
