"""Tests for the rule-based phishing signals and confidence calibrator.

These cover the logic that corrects the PhiUSIIL-trained model's blind spots
around free-hosting platforms and brand impersonation, so URLs like
``bt-broadband-109688.weeblysite.com`` aren't classified as safe.
"""

from src.feature_extractor import extract_features
from src.main import (
    _brand_hits,
    _brand_substring_hits,
    _calibrate_confidence,
    _free_hosting_parent,
    _rule_signals,
    _subdomain_portion,
)


def _sig(url: str) -> dict:
    return _rule_signals(url, extract_features(url))


def test_free_hosting_parent_detects_weeblysite():
    assert _free_hosting_parent("bt-broadband-109688.weeblysite.com") == "weeblysite.com"
    assert _free_hosting_parent("mystore.weebly.com") == "weebly.com"
    assert _free_hosting_parent("site.netlify.app") == "netlify.app"
    assert _free_hosting_parent("user.github.io") == "github.io"


def test_free_hosting_parent_ignores_bare_platform_landing():
    # Bare Weebly landing page isn't a user-controlled subdomain.
    assert _free_hosting_parent("weeblysite.com") is None
    assert _free_hosting_parent("www.google.com") is None
    assert _free_hosting_parent("") is None


def test_subdomain_portion_strips_free_hosting_parent():
    assert (
        _subdomain_portion("bt-broadband-109688.weeblysite.com", "weeblysite.com")
        == "bt-broadband-109688"
    )
    assert _subdomain_portion("my.site.netlify.app", "netlify.app") == "my.site"
    # Regular domain — strip last two labels
    assert _subdomain_portion("a.b.example.com", None) == "a.b"
    assert _subdomain_portion("example.com", None) == ""


def test_brand_hits_respect_word_boundaries():
    # "bt" hits as a bounded token.
    assert "bt" in _brand_hits("bt-broadband-109688")
    assert "paypal" in _brand_hits("paypal-signin")
    # "bt" inside "robot" has no leading boundary — should NOT match.
    assert "bt" not in _brand_hits("robot")
    # "bt" at end preceded by alphanumeric — should NOT match.
    assert "bt" not in _brand_hits("abcbt")


def test_bt_broadband_weeblysite_is_near_certain_phishing():
    """The regression case: this URL was returning confidence=0.15 (safe)."""
    url = "https://bt-broadband-109688.weeblysite.com"
    signals = _sig(url)

    assert signals["free_hosting_parent"] == "weeblysite.com"
    assert "bt" in signals["subdomain_brand_hits"]
    assert signals["phishing_combo"] is True
    assert "free_hosting_platform" in signals["extra_flags"]
    assert "brand_impersonation_subdomain" in signals["extra_flags"]

    # Even if the ML model scores it low, calibrator forces >= 0.92.
    assert _calibrate_confidence(0.10, signals) >= 0.92
    assert _calibrate_confidence(0.50, signals) >= 0.92
    # And doesn't drop a higher ML confidence.
    assert _calibrate_confidence(0.99, signals) == 0.99


def test_paypal_signin_on_weebly_flagged_high():
    signals = _sig("https://paypal-signin.weeblysite.com")
    assert signals["phishing_combo"] is True
    assert _calibrate_confidence(0.05, signals) >= 0.92


def test_microsoft_login_on_netlify_flagged_high():
    signals = _sig("https://microsoft-login-verify.netlify.app")
    assert signals["phishing_combo"] is True
    assert _calibrate_confidence(0.20, signals) >= 0.92


def test_generic_weeblysite_without_brand_not_combo():
    """A legit-looking free-hosting URL with no brand impersonation should not
    trigger the combo rule — just a mild red flag for being on a free host."""
    signals = _sig("https://my-portfolio-site.weeblysite.com")
    assert signals["phishing_combo"] is False
    assert signals["free_hosting_parent"] == "weeblysite.com"
    assert signals["subdomain_brand_hits"] == []
    # No forced boost — stays at whatever ML said.
    assert _calibrate_confidence(0.20, signals) == 0.20


def test_legitimate_https_url_still_clamped_safe():
    """Clean legit URLs should still be clamped to safe — we didn't regress
    the false-positive-control behaviour."""
    signals = _sig("https://www.example.com/about")
    assert signals["phishing_combo"] is False
    assert signals["red_flags"] == 0
    # Safe clamp caps a potentially-jittery ML output.
    assert _calibrate_confidence(0.40, signals) <= 0.15


def test_registered_domain_brand_impersonation():
    """paypal-secure.com — brand in hyphenated registered SLD."""
    signals = _sig("https://paypal-secure.com/login")
    assert "paypal" in signals["registered_brand_hits"]
    assert "brand_impersonation_domain" in signals["extra_flags"]
    # No free-hosting parent so not a full "combo", but red flags accumulate.
    assert signals["red_flags"] >= 3


def test_legit_google_not_flagged():
    signals = _sig("https://www.google.com/search?q=hello")
    assert signals["free_hosting_parent"] is None
    assert signals["subdomain_brand_hits"] == []
    assert signals["registered_brand_hits"] == []
    assert signals["phishing_combo"] is False


# -- Embedded-brand (substring) attacks --------------------------------------


def test_brand_substring_hits_catches_embedded_bradesco():
    """bradesco glued into a longer label ('bradesconetempresas') must hit."""
    assert "bradesco" in _brand_substring_hits("bradesconetempresas")
    assert "bradesco" in _brand_substring_hits("portalatualizacaobradesco")
    assert "bradesco" in _brand_substring_hits("n12bradesconetempresas")


def test_brand_substring_skips_exact_label_same_length():
    """An exact equal-length label is not 'decorated' — no substring hit.
    (The bounded brand check handles the equal-length case elsewhere.)"""
    assert _brand_substring_hits("bradesco") == []
    assert _brand_substring_hits("paypal") == []


def test_brand_substring_skips_short_brands():
    """Brands under the min-length threshold don't participate to avoid FPs.
    'bt' is a bounded keyword, but must not be a substring match."""
    assert "bt" not in _brand_substring_hits("subtletext")
    assert "att" not in _brand_substring_hits("attendant")


def test_n12bradesconetempresas_flagged_high():
    """Live regression: this URL was returning confidence=0.15 (safe)."""
    url = "http://n12bradesconetempresas.com"
    signals = _sig(url)
    assert "bradesco" in signals["registered_brand_substring_hits"]
    assert "brand_impersonation_domain" in signals["extra_flags"]
    assert signals["red_flags"] >= 3


def test_portalatualizacaobradesco_digital_flagged_combo():
    """Brand substring + suspicious TLD (.digital) = near-certain phishing."""
    url = "https://portalatualizacaobradesco.digital/sites/modulo-seguranca"
    signals = _sig(url)
    assert "bradesco" in signals["registered_brand_substring_hits"]
    assert signals["suspicious_tld_brand_combo"] is True
    assert signals["phishing_combo"] is True
    assert _calibrate_confidence(0.10, signals) >= 0.92


def test_2bradesconetmepresas_flagged_high():
    """Another Bradesco typo variant with digit prefix and suspicious path."""
    url = "https://2bradesconetmepresas.com/login.php?hash=x"
    signals = _sig(url)
    assert "bradesco" in signals["registered_brand_substring_hits"]
    assert signals["red_flags"] >= 3


# -- Suspicious-TLD brand combo ----------------------------------------------


def test_santandr_sbs_typo_on_abuse_tld_flagged():
    """santander typo ('santandr') on .sbs abuse TLD. Bounded hit on
    registered label is enabled when the TLD is suspicious."""
    url = "https://santandr.sbs/"
    signals = _sig(url)
    assert "santandr" in signals["registered_brand_hits"]
    assert signals["suspicious_tld_brand_combo"] is True
    assert signals["phishing_combo"] is True
    assert _calibrate_confidence(0.10, signals) >= 0.92


def test_allegro_on_lol_tld_flagged():
    """allegro.psois81293.lol — brand in user-subdomain + .lol abuse TLD."""
    url = "https://allegro.psois81293.lol/"
    signals = _sig(url)
    assert "allegro" in signals["subdomain_brand_hits"]
    assert signals["suspicious_tld_brand_combo"] is True
    assert signals["phishing_combo"] is True
    assert _calibrate_confidence(0.05, signals) >= 0.92


def test_allegro_lokalnie_on_cfd_tld_flagged():
    """allegro-lokalnie.sma2179120.cfd — hyphenated brand sub + .cfd."""
    url = "https://allegro-lokalnie.sma2179120.cfd/"
    signals = _sig(url)
    assert "allegro" in signals["subdomain_brand_hits"]
    assert signals["suspicious_tld_brand_combo"] is True
    assert _calibrate_confidence(0.10, signals) >= 0.92


def test_allegrolokalnie_click_combo_flagged():
    """Brand substring in subdomain + .click TLD."""
    url = "https://allegrolokalnie.pl-oferta763729.click"
    signals = _sig(url)
    # allegrolokalnie is a whole brand keyword, or at minimum the substring
    # 'allegro' should match within 'allegrolokalnie'.
    has_brand = (
        "allegrolokalnie" in signals["subdomain_brand_hits"]
        or "allegro" in signals["subdomain_brand_hits"]
        or "allegro" in signals["subdomain_brand_substring_hits"]
        or "allegrolokalnie" in signals["subdomain_brand_substring_hits"]
    )
    assert has_brand
    assert signals["suspicious_tld_brand_combo"] is True


# -- Free hosting additions --------------------------------------------------


def test_mybluehost_subdomain_detected():
    """mybluehost.me gives out user-chosen subdomains like Weebly does."""
    assert _free_hosting_parent("sfr.eiu.mybluehost.me") == "mybluehost.me"


# -- False-positive regression tests -----------------------------------------


def test_paypal_objects_cdn_not_flagged_as_impersonation():
    """paypalobjects.com is PayPal's CDN. Substring 'paypal' must NOT flag it."""
    signals = _sig("https://www.paypalobjects.com/webstatic/foo.png")
    assert signals["registered_brand_substring_hits"] == []
    assert "brand_impersonation_domain" not in signals["extra_flags"]


def test_amazonaws_not_flagged_as_impersonation():
    """amazonaws.com is Amazon's cloud. Must not flag."""
    signals = _sig("https://s3-us-east-1.amazonaws.com/mybucket/file")
    assert signals["registered_brand_substring_hits"] == []
    assert signals["subdomain_brand_substring_hits"] == []


def test_legit_santander_uk_not_flagged():
    """santander.co.uk is the real UK bank — must not be flagged."""
    signals = _sig("https://www.santander.co.uk/personal")
    assert "brand_impersonation_domain" not in signals["extra_flags"]
    assert "suspicious_tld_brand_combo" not in signals["extra_flags"]


def test_legit_itau_not_flagged():
    """itau.com.br is the real Itaú bank."""
    signals = _sig("https://www.itau.com.br/")
    assert signals["registered_brand_substring_hits"] == []
    assert "brand_impersonation_domain" not in signals["extra_flags"]


# -- Suspicious-TLD list additions -------------------------------------------


def test_cfd_tld_now_suspicious():
    f = extract_features("https://zan3ri.cfd/ph2bsfvy/ihJuOh/zAlQEW")
    assert f["suspicious_tld"] == 1


def test_sbs_tld_now_suspicious():
    f = extract_features("https://allegro-lokalnie.9as8a779.sbs")
    assert f["suspicious_tld"] == 1


def test_lol_tld_now_suspicious():
    f = extract_features("https://allegro.psois81293.lol/")
    assert f["suspicious_tld"] == 1


def test_digital_tld_now_suspicious():
    f = extract_features("https://portalatualizacaobradesco.digital/")
    assert f["suspicious_tld"] == 1
