"""Pure-lexical URL feature extraction.

Used both at training time and at inference time so the feature vector
is identical in both paths. No network calls — keeps training offline
and keeps the API fast.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

FEATURE_NAMES: list[str] = [
    # Structural / phishing-signal features only.
    # Pure length-based counts (url_length, path_length, hostname_length,
    # num_slash, num_digits, digit_letter_ratio) were removed because
    # they leak PhiUSIIL's URL-shape distribution into the model and
    # cause real-world URLs like https://www.google.com/ to be flagged.
    "num_dots",
    "num_hyphens",
    "num_at",
    "num_question",
    "num_equal",
    "has_ip",
    "uses_https",
    "has_port",
    "num_subdomains",
    "suspicious_tld",
    "suspicious_keyword_count",
    "url_entropy",
    "pct_encoded_chars",
    "hostname_digit_ratio",
]

_SUSPICIOUS_TLDS = {
    # Legacy free ccTLDs heavily abused
    "tk", "ml", "ga", "cf", "gq",
    # Cheap new gTLDs abused for phishing
    "top", "xyz", "click", "loan", "work",
    "country", "stream", "download", "review",
    # Modern high-abuse new gTLDs (OpenPhish / PhishTank 2024-2026)
    "cfd", "sbs", "lol", "online", "site", "digital",
    "pro", "icu", "rest", "shop", "fit", "zip", "mov",
    "bid", "trade", "party", "racing", "date", "faith",
    "men", "win", "monster", "quest", "buzz", "cyou",
    "best", "live", "space", "world",
}

_SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure", "bank",
    "paypal", "signin", "update", "confirm", "webscr",
    "password", "ebay", "wallet",
]

_IP_REGEX = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-fA-F:]+\]?$"
)

_PCT_REGEX = re.compile(r"%[0-9a-fA-F]{2}")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _safe_parse(url: str):
    """Parse a URL robustly — prepend `http://` if no scheme so urlparse
    still populates the hostname."""
    if "://" not in url:
        url = "http://" + url
    return urlparse(url)


def extract_features(url: str) -> dict[str, float]:
    """Return an ordered dict of the 20 lexical features defined in
    FEATURE_NAMES. Keys are always present, values are numeric."""

    url = url.strip()
    parsed = _safe_parse(url)
    hostname = parsed.hostname or ""

    hostname_digits = sum(c.isdigit() for c in hostname)
    hostname_digit_ratio = (
        hostname_digits / len(hostname) if hostname else 0.0
    )

    tld = hostname.rsplit(".", 1)[-1].lower() if "." in hostname else ""
    suspicious_tld = 1 if tld in _SUSPICIOUS_TLDS else 0

    lowered = url.lower()
    suspicious_keyword_count = sum(
        lowered.count(kw) for kw in _SUSPICIOUS_KEYWORDS
    )

    subdomains = hostname.split(".")
    num_subdomains = max(0, len(subdomains) - 2) if hostname else 0

    has_ip = 1 if hostname and _IP_REGEX.match(hostname) else 0
    has_port = 1 if parsed.port is not None else 0
    uses_https = 1 if parsed.scheme == "https" else 0

    pct_encoded_count = len(_PCT_REGEX.findall(url))
    pct_encoded_chars = (pct_encoded_count * 3) / len(url) if url else 0.0

    features: dict[str, float] = {
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_equal": url.count("="),
        "has_ip": has_ip,
        "uses_https": uses_https,
        "has_port": has_port,
        "num_subdomains": num_subdomains,
        "suspicious_tld": suspicious_tld,
        "suspicious_keyword_count": suspicious_keyword_count,
        "url_entropy": _shannon_entropy(url),
        "pct_encoded_chars": pct_encoded_chars,
        "hostname_digit_ratio": hostname_digit_ratio,
    }

    assert list(features.keys()) == FEATURE_NAMES, (
        "Feature order must match FEATURE_NAMES"
    )
    return features


def feature_vector(url: str) -> list[float]:
    """Return the feature values in FEATURE_NAMES order — ready for
    model.predict()."""
    f = extract_features(url)
    return [float(f[name]) for name in FEATURE_NAMES]
