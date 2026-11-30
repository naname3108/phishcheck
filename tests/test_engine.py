import pytest
from sklearn.feature_extraction.text import TfidfVectorizer

from phishcheck.engine import InvalidURL, char_ngrams, check_url, parse, registrable_domain


@pytest.mark.parametrize("host,expected", [
    ("login.paypal.com", "paypal.com"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("paypal.com", "paypal.com"),
    ("secure-update-appleid.com.verify-user.info", "verify-user.info"),
    ("192.168.1.1", "192.168.1.1"),
])
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


@pytest.mark.parametrize("text", ["paypal.com", "a.io", "xn--pple-43d.com", "q"])
def test_ngrams_match_scikit_learn(text):
    analyzer = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4)).build_analyzer()
    assert char_ngrams(text, 2, 4) == analyzer(text)


@pytest.mark.parametrize("bad", ["", "   ", "ftp://files.example.com", "javascript:alert(1)",
                                 "not a link", "https://a..b.com", "x" * 3000])
def test_rejects_bad_input(bad):
    with pytest.raises(InvalidURL):
        check_url(bad)


def test_parse_reads_userinfo_and_port():
    p = parse("HTTP://user:pw@Example.COM:8080/a?b#c")
    assert (p["scheme"], p["host"], p["has_userinfo"], p["rest"]) == ("http", "example.com", True, "/a?b#c")


def test_unicode_lookalike_becomes_punycode():
    assert parse("https://аpple.com")["host"] == "xn--pple-43d.com"   # Cyrillic 'а'


def titles(url):
    return [f["title"] for f in check_url(url)["flags"]]


@pytest.mark.parametrize("url", [
    "https://www.google.com", "https://github.com/naname3108", "https://en.wikipedia.org/wiki/Phishing",
    "https://login.microsoftonline.com", "https://missouristate.edu",
])
def test_known_sites_are_safe(url):
    assert check_url(url)["verdict"] == "safe"


@pytest.mark.parametrize("url", [
    "http://paypal-login-verify-account.xyz/secure",
    "https://secure-update-appleid.com.verify-user.info/",
    "http://192.168.4.20/login.php",
    "https://xn--pple-43d.com",
    "http://free-gift-card-2024.top/claim",
])
def test_obvious_phishing_is_caught(url):
    assert check_url(url)["verdict"] == "phishing"


def test_brand_impersonation_is_explained():
    assert "Mentions Paypal but isn't Paypal's site" in titles("https://paypal.account-check.net")


def test_real_brand_subdomain_is_not_impersonation():
    assert not any("Mentions" in t for t in titles("https://www.paypal.com/signin"))


def test_brand_word_inside_another_word_is_ignored():
    assert not any("Mentions" in t for t in titles("https://www.startups.com"))   # contains "ups"


def test_free_hosting_is_flagged():
    assert "Hosted on a free website platform" in titles("https://my-shop.web.app")


def test_at_sign_is_flagged():
    assert "Has an @ in the address" in titles("https://www.paypal.com@evil.example/login")
