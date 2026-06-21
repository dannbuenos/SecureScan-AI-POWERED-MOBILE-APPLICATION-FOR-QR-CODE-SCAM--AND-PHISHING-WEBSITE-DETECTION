"""Unit tests for the lexical URL feature extractor."""

from src.feature_extractor import (
    FEATURE_NAMES,
    extract_features,
    feature_vector,
)


def test_feature_names_order_is_stable():
    f = extract_features("https://example.com/")
    assert list(f.keys()) == FEATURE_NAMES


def test_vector_length_matches_feature_names():
    v = feature_vector("https://example.com/")
    assert len(v) == len(FEATURE_NAMES)
    assert all(isinstance(x, float) for x in v)


def test_clean_https_url():
    f = extract_features("https://www.google.com/search?q=hello")
    assert f["uses_https"] == 1
    assert f["has_ip"] == 0
    assert f["has_port"] == 0
    assert f["suspicious_tld"] == 0
    assert f["suspicious_keyword_count"] == 0


def test_phishing_style_url():
    url = "http://paypa1-login.verify-account.tk/signin?user=1"
    f = extract_features(url)
    assert f["uses_https"] == 0
    assert f["suspicious_tld"] == 1  # .tk
    # login, verify, account, signin all present
    assert f["suspicious_keyword_count"] >= 4
    assert f["num_hyphens"] >= 2


def test_ip_host_detected():
    f = extract_features("http://192.168.1.1/admin")
    assert f["has_ip"] == 1
    assert f["num_dots"] >= 3


def test_url_without_scheme_still_parses():
    # Should not raise; hostname-derived features should be populated.
    f = extract_features("example.com/path")
    assert f["num_subdomains"] == 0
    assert f["num_dots"] == 1


def test_has_port_detected():
    f = extract_features("http://example.com:8080/admin")
    assert f["has_port"] == 1


def test_entropy_nonzero_for_real_url():
    f = extract_features("https://www.google.com/")
    assert f["url_entropy"] > 0.0


def test_pct_encoded_ratio():
    f = extract_features("https://example.com/path%20with%20spaces")
    assert f["pct_encoded_chars"] > 0.0


def test_subdomain_count():
    f = extract_features("https://a.b.c.example.com/")
    # a, b, c are subdomains above example.com
    assert f["num_subdomains"] >= 3
