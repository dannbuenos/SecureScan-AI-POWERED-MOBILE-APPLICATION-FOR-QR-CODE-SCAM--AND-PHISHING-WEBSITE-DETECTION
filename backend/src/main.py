"""FastAPI server for the Random Forest phishing URL detector.

Run:
    uvicorn src.main:app --host 0.0.0.0 --port 8080 --reload
"""

from __future__ import annotations

import logging
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from src.feature_extractor import FEATURE_NAMES, extract_features
from src.schemas import (
    HealthResponse,
    PredictRequest,
    PredictResponse,
    RiskLevel,
)

# Site builders and free hosting platforms whose subdomains are user-chosen
# and routinely abused for phishing. A URL like
# bt-broadband-109688.weeblysite.com is structurally indistinguishable from a
# generic .com at the lexical-feature level, so the RF model happily rates it
# safe — we need to treat these platforms as a phishing-risk context.
_FREE_HOSTING_DOMAINS: set[str] = {
    # Site builders
    "weebly.com", "weeblysite.com",
    "wixsite.com",
    "yolasite.com",
    "jimdosite.com", "jimdofree.com",
    "godaddysites.com",
    "square.site",
    "strikingly.com", "mystrikingly.com",
    "webador.com",
    "tilda.ws",
    # Shared hosting panels (Bluehost/Endurance) — user-chosen subdomains
    "mybluehost.me",
    "ipage.com",
    "hostgator.com",
    # Free web hosting
    "000webhostapp.com",
    "infinityfreeapp.com", "epizy.com",
    "42web.io",
    # Dev / cloud hosting with free per-project subdomains
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "firebaseapp.com", "web.app",
    "github.io", "gitlab.io",
    "glitch.me",
    "repl.co", "replit.app", "replit.com",
    "surge.sh",
    "herokuapp.com",
    "onrender.com",
    "r2.dev",
    "fly.dev",
    "bubbleapps.io",
    "azurewebsites.net",
    # Blogging platforms
    "blogspot.com", "wordpress.com",
}

# Brand names commonly impersonated in phishing. Matched with a non-alphanumeric
# boundary on both sides (so "bt" matches "bt-broadband" but not "robot").
_BRAND_KEYWORDS: tuple[str, ...] = (
    # UK telcos / ISPs
    "bt", "btinternet", "btbroadband", "sky", "virgin", "virginmedia",
    "talktalk", "plusnet", "vodafone",
    # US telcos
    "att", "verizon", "xfinity", "comcast", "tmobile", "spectrum",
    # Big tech
    "paypal", "paypa1",
    "amazon", "amzn", "aws",
    "microsoft", "office", "office365", "outlook", "hotmail", "live",
    "google", "gmail", "youtube", "googledrive",
    "apple", "icloud", "itunes", "appstore",
    "facebook", "meta", "instagram", "whatsapp", "messenger",
    "netflix",
    "twitter",
    "linkedin",
    "dropbox", "onedrive",
    "steam", "discord",
    "ebay",
    # Payment / crypto
    "stripe", "venmo", "cashapp",
    "binance", "coinbase", "metamask", "trustwallet", "blockchain",
    # Banks (global)
    "chase", "wellsfargo", "bankofamerica", "citibank", "capitalone",
    "hsbc", "barclays", "santander", "natwest", "lloyds", "halifax",
    "maybank", "cimb", "publicbank", "rhb",
    # Brazilian banks (frequent PhishTank targets 2024-2026)
    "bradesco", "bradesconet", "itau", "nubank", "caixa",
    "bancodobrasil", "bancointer", "santanderbr",
    # LATAM e-commerce / payments
    "mercadolivre", "mercadopago", "mercadolibre",
    # EU e-commerce
    "allegro", "allegrolokalnie", "olx",
    # Shipping
    "dhl", "fedex", "ups", "usps", "royalmail", "dpd", "hermes",
    "correios",
    # Streaming / gaming
    "spotify", "hulu", "disney", "disneyplus",
    # Misc frequent targets
    "adobe", "zoom", "docusign",
    # Common typo / homoglyph variants seen in PhishTank feeds
    "santandr", "bradescone", "bradeskone", "paypai", "amazom",
    "netfllix", "micr0soft", "g00gle",
)

_BRAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kw, re.compile(rf"(?:^|[^a-z0-9]){re.escape(kw)}(?:$|[^a-z0-9])"))
    for kw in _BRAND_KEYWORDS
)

# Brands long enough that an unbounded substring match is reliable. A 3-letter
# "bt" substring would hit half the English language; "bradesco" embedded in a
# longer label is almost certainly impersonation.
_SUBSTRING_BRAND_MIN_LEN = 6
_SUBSTRING_BRANDS: tuple[str, ...] = tuple(
    b for b in _BRAND_KEYWORDS if len(b) >= _SUBSTRING_BRAND_MIN_LEN
)

# Registered domains known to legitimately contain brand substrings — these
# are brand-owned CDNs, auth providers, or subsidiaries that must not be
# flagged as impersonation.
_BRAND_SUBSTRING_ALLOWLIST: set[str] = {
    "paypalobjects.com",
    "paypal-corp.com",
    "amazonaws.com", "amazontrust.com", "amazoncognito.com",
    "amazonpay.in", "amazonpay.com",
    "googleusercontent.com", "googleapis.com", "googlesyndication.com",
    "googletagmanager.com", "googleadservices.com",
    "microsoftonline.com", "microsoft.com", "microsoftstream.com",
    "office365.com", "officeapps.live.com",
    "appleid.apple.com", "applecharge.com",
    "facebookmail.com", "fbcdn.net",
    "zoomgov.com", "zoom.us",
    "netflixinvestor.com",
    "adobesign.com", "adobe-sign.com",
    "bradescoseguros.com.br", "bradescoseguranca.com.br",
    "itaucard.com.br", "itau.com.br",
    "santander.co.uk", "santander.com", "santander.com.br",
    "allegrogroup.com",
}

logger = logging.getLogger("phishing_api")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

MODEL_PATH = Path(os.environ.get(
    "MODEL_PATH",
    str(Path(__file__).resolve().parent.parent / "models" / "rf_phishing_model.joblib"),
))

# Populated at startup.
_state: dict[str, Any] = {"model": None, "model_version": "unknown"}


def _risk_bucket(confidence: float) -> RiskLevel:
    if confidence >= 0.8:
        return "high"
    if confidence >= 0.5:
        return "medium"
    if confidence >= 0.3:
        return "low"
    return "safe"


def _rule_score(features: dict[str, float]) -> tuple[float, int]:
    """Count independent phishing red flags and safety markers from the lexical
    feature vector. The RF model trained on PhiUSIIL over-fits to that dataset's
    URL-shape distribution, so it flags well-known legitimate sites like
    github.com and stackoverflow.com as phishing. These rule-based signals let
    us clamp clear cases and fall back to the model only when the URL is
    genuinely ambiguous.
    """
    red_flags = 0.0
    if features["has_ip"]:
        red_flags += 2
    if features["suspicious_tld"]:
        red_flags += 2
    if features["num_at"] > 0:
        red_flags += 2
    red_flags += min(features["suspicious_keyword_count"], 3.0)
    if features["has_port"]:
        red_flags += 1
    if features["pct_encoded_chars"] > 0.1:
        red_flags += 1
    if features["num_hyphens"] >= 4:
        red_flags += 1
    if features["num_subdomains"] >= 4:
        red_flags += 1
    if features["hostname_digit_ratio"] > 0.3:
        red_flags += 1

    safety = 0
    if features["uses_https"]:
        safety += 1
    if features["num_subdomains"] <= 1:
        safety += 1
    if features["num_hyphens"] == 0:
        safety += 1
    if features["num_at"] == 0:
        safety += 1
    if not features["has_ip"] and not features["suspicious_tld"]:
        safety += 1
    if features["suspicious_keyword_count"] == 0:
        safety += 1
    return red_flags, safety


def _hostname_of(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    return (parsed.hostname or "").lower()


def _free_hosting_parent(hostname: str) -> str | None:
    """Return the free-hosting parent domain if ``hostname`` is a subdomain of
    one. Bare visits to the platform landing page (e.g. ``weebly.com``) are not
    treated as free hosting since the URL has no user-controlled subdomain.
    """
    if not hostname:
        return None
    for fh in _FREE_HOSTING_DOMAINS:
        if hostname.endswith("." + fh):
            return fh
    return None


# Common multi-label public suffixes where the registered domain spans 3 labels
# instead of 2 (e.g. santander.co.uk, itau.com.br). Not exhaustive — this is
# a best-effort list covering the ccTLDs most frequently impersonated. A full
# solution would load the Mozilla Public Suffix List.
_MULTI_LABEL_SUFFIXES: tuple[str, ...] = (
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr",
    "com.sg", "com.my", "com.ph", "com.hk", "com.tw",
    "co.za", "co.nz", "co.in", "co.il",
    "com.cn", "com.tr", "com.tw",
)


def _registered_label_count(hostname: str) -> int:
    """Number of trailing labels that make up the registered domain.
    2 for example.com, 3 for example.co.uk."""
    parts = hostname.split(".")
    if len(parts) >= 3:
        last_two = ".".join(parts[-2:])
        if last_two in _MULTI_LABEL_SUFFIXES:
            return 3
    return 2


def _subdomain_portion(hostname: str, free_hosting_parent: str | None) -> str:
    """Return the user-controlled portion of the hostname.

    With a free-hosting parent, that's everything to the left of the parent.
    Otherwise it's everything left of the registered domain. ccTLDs like
    ``.co.uk`` and ``.com.br`` take 3 trailing labels instead of 2.
    """
    if not hostname:
        return ""
    if free_hosting_parent:
        return hostname[: -(len(free_hosting_parent) + 1)]
    parts = hostname.split(".")
    reg_labels = _registered_label_count(hostname)
    if len(parts) <= reg_labels:
        return ""
    return ".".join(parts[:-reg_labels])


def _brand_hits(text: str) -> list[str]:
    """Brand keywords appearing in ``text`` with non-alphanumeric boundaries."""
    if not text:
        return []
    return [kw for kw, pat in _BRAND_PATTERNS if pat.search(text)]


def _brand_substring_hits(text: str) -> list[str]:
    """Brand keywords appearing as a bare substring (no boundary required) when
    the surrounding label is clearly decorated — longer than the brand itself.

    Catches attacks like ``bradesconetempresas.com`` or
    ``portalatualizacaobradesco.digital`` where the brand is glued into a
    longer token to evade word-boundary matching. Only brands with len >=
    ``_SUBSTRING_BRAND_MIN_LEN`` participate, to keep false positives down.
    """
    if not text:
        return []
    hits: list[str] = []
    for brand in _SUBSTRING_BRANDS:
        if brand in text and len(text) > len(brand):
            hits.append(brand)
    return hits


def _registered_domain(hostname: str) -> str:
    """Best-effort registered domain (last 2 labels). Not ETLD-aware — good
    enough for the allowlist check."""
    parts = hostname.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def _rule_signals(url: str, features: dict[str, float]) -> dict[str, Any]:
    """Full rule evaluation — combines the lexical-feature rule score with
    context signals (free hosting, brand impersonation) that the feature
    vector can't express.
    """
    red_flags, safety = _rule_score(features)
    hostname = _hostname_of(url)
    fh_parent = _free_hosting_parent(hostname)
    subdomain = _subdomain_portion(hostname, fh_parent)
    sub_brand_hits = _brand_hits(subdomain)

    # If the hostname is on a known legitimate brand-adjacent domain, skip the
    # unbounded substring checks to avoid flagging sites like paypalobjects.com.
    is_allowlisted_brand_domain = any(
        hostname == allow or hostname.endswith("." + allow)
        for allow in _BRAND_SUBSTRING_ALLOWLIST
    )

    # Brand impersonation in the registered second-level label: first look for
    # bounded token hits (catches "paypal-secure.com"), then fall back to
    # unbounded substring hits for longer brands (catches embedded-brand
    # attacks like "bradesconetempresas.com" or "n12bradesconetempresas.com").
    reg_brand_hits: list[str] = []
    reg_substring_hits: list[str] = []
    registered_label = ""
    if not fh_parent:
        parts = hostname.split(".")
        reg_labels = _registered_label_count(hostname)
        if len(parts) >= reg_labels:
            # The "registered label" is the first label of the registered
            # domain — e.g. "santander" in santander.co.uk or "paypal" in
            # paypal.com.
            registered_label = parts[-reg_labels]
            # Bounded brand hits on the registered label:
            # - Always check when the label has a hyphen ("paypal-secure.com").
            # - Also check on any suspicious TLD — a brand token on a .cfd/.sbs
            #   TLD is phishing regardless of whether the label is hyphenated
            #   ("santandr.sbs"). The suspicious_tld gate means we won't flag
            #   legit "paypal.com" since .com isn't in _SUSPICIOUS_TLDS.
            if "-" in registered_label or features.get("suspicious_tld"):
                reg_brand_hits = _brand_hits(registered_label)
            # Always check substring hits — these catch glue-style attacks even
            # when the label has no hyphen. Suppressed for allowlisted domains.
            if not is_allowlisted_brand_domain:
                reg_substring_hits = [
                    b for b in _brand_substring_hits(registered_label)
                    if b not in reg_brand_hits
                ]

    # Substring brand hit anywhere in the user-controlled subdomain too — for
    # free-hosting URLs where the brand is glued into the label.
    sub_substring_hits: list[str] = []
    if not is_allowlisted_brand_domain:
        sub_substring_hits = [
            b for b in _brand_substring_hits(subdomain)
            if b not in sub_brand_hits
        ]

    extra_flags: list[str] = []
    if fh_parent:
        red_flags += 2
        safety = max(0, safety - 2)
        extra_flags.append("free_hosting_platform")
    if sub_brand_hits:
        red_flags += 3
        safety = 0
        extra_flags.append("brand_impersonation_subdomain")
    if sub_substring_hits and not sub_brand_hits:
        red_flags += 3
        safety = 0
        extra_flags.append("brand_impersonation_subdomain")
    if reg_brand_hits:
        red_flags += 3
        safety = max(0, safety - 2)
        extra_flags.append("brand_impersonation_domain")
    if reg_substring_hits and not reg_brand_hits:
        # Substring brand in a registered label (e.g. "bradesco" inside
        # "n12bradesconetempresas") is a near-certain impersonation signal —
        # the attacker glued the brand into a longer token specifically to
        # evade boundary matching. Weight it higher than a bounded hit so a
        # clean .com URL still trips the red_flags >= 4 clamp on its own.
        red_flags += 4
        safety = 0
        extra_flags.append("brand_impersonation_domain")

    # Any brand impersonation anywhere in the hostname.
    any_brand_impersonation = bool(
        sub_brand_hits or sub_substring_hits
        or reg_brand_hits or reg_substring_hits
    )

    # Suspicious TLD + brand impersonation anywhere = near-certain phishing.
    # ex: santandr.sbs, allegro.psois81293.lol, portalatualizacaobradesco.digital
    suspicious_tld_brand_combo = bool(
        features.get("suspicious_tld") and any_brand_impersonation
    )
    if suspicious_tld_brand_combo:
        extra_flags.append("suspicious_tld_brand_combo")

    phishing_combo = bool(
        (fh_parent and (sub_brand_hits or sub_substring_hits))
        or suspicious_tld_brand_combo
    )

    return {
        "red_flags": red_flags,
        "safety": safety,
        "free_hosting_parent": fh_parent,
        "subdomain_brand_hits": sub_brand_hits,
        "subdomain_brand_substring_hits": sub_substring_hits,
        "registered_brand_hits": reg_brand_hits,
        "registered_brand_substring_hits": reg_substring_hits,
        "suspicious_tld_brand_combo": suspicious_tld_brand_combo,
        "phishing_combo": phishing_combo,
        "extra_flags": extra_flags,
    }


def _calibrate_confidence(
    ml_confidence: float, signals: dict[str, Any]
) -> float:
    """Blend ML output with rule signals to correct PhiUSIIL's biases."""
    # Hard rule: brand impersonation on a free-hosting platform is near-certain
    # phishing regardless of what the ML model says.
    if signals["phishing_combo"]:
        return max(ml_confidence, 0.92)
    red_flags, safety = signals["red_flags"], signals["safety"]
    if red_flags == 0 and safety >= 5:
        return min(ml_confidence, 0.15)
    if red_flags >= 4:
        return max(ml_confidence, 0.80)
    if red_flags == 0 and safety >= 3:
        return min(ml_confidence, 0.30)
    return ml_confidence


def _flagged_features(
    feature_values: dict[str, float],
    importances: np.ndarray,
    top_k: int = 3,
) -> list[str]:
    """Return the names of the top-K features that contributed most to this
    prediction. We rank by ``importance * normalised_value`` so that a high
    per-URL value of an important feature surfaces first.
    Binary features (suspicious_tld, has_ip, has_port, uses_https flipped)
    count only when the risky state is active.
    """
    risky_binary = {"suspicious_tld", "has_ip", "has_port"}
    contributions: list[tuple[str, float]] = []
    max_vals = {
        "num_dots": 10.0,
        "num_hyphens": 10.0,
        "num_at": 3.0,
        "num_question": 3.0,
        "num_equal": 5.0,
        "num_subdomains": 5.0,
        "suspicious_keyword_count": 5.0,
        "url_entropy": 5.0,
        "pct_encoded_chars": 1.0,
        "hostname_digit_ratio": 1.0,
    }

    for i, name in enumerate(FEATURE_NAMES):
        val = feature_values[name]
        if name == "uses_https":
            # uses_https=0 is the risky state; flip for scoring.
            active = 0.0 if val else 1.0
        elif name in risky_binary:
            active = 1.0 if val else 0.0
        else:
            cap = max_vals.get(name, 1.0)
            active = min(val / cap, 1.0) if cap else 0.0
        contributions.append((name, float(importances[i]) * active))

    contributions.sort(key=lambda kv: kv[1], reverse=True)
    return [n for n, score in contributions[:top_k] if score > 0]


@asynccontextmanager
async def lifespan(app: FastAPI):
    if MODEL_PATH.exists():
        logger.info("Loading model from %s", MODEL_PATH)
        payload = joblib.load(MODEL_PATH)
        if isinstance(payload, dict) and "model" in payload:
            _state["model"] = payload["model"]
            _state["model_version"] = payload.get("model_version", "unknown")
            stored_names = payload.get("feature_names", FEATURE_NAMES)
            if stored_names != FEATURE_NAMES:
                logger.warning(
                    "Feature name mismatch between model artefact and runtime!"
                )
        else:
            # Older artefact: raw estimator.
            _state["model"] = payload
            _state["model_version"] = "unknown"
        logger.info("Model loaded (version=%s)", _state["model_version"])
    else:
        logger.warning(
            "Model file %s not found. /predict will return 503 until you run "
            "`python -m src.train` to produce it.",
            MODEL_PATH,
        )
    yield
    _state.clear()


app = FastAPI(
    title="Phishing URL Detector",
    version="1.0.0",
    description="Random Forest classifier that flags phishing URLs extracted "
                "from scanned QR codes.",
    lifespan=lifespan,
)

# CORS permissive for development. Tighten for production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    loaded = _state.get("model") is not None
    return HealthResponse(
        status="ok" if loaded else "degraded",
        model_loaded=loaded,
        model_version=str(_state.get("model_version", "unknown")),
    )


@app.post("/predict", response_model=PredictResponse)
async def predict(req: PredictRequest) -> PredictResponse:
    model = _state.get("model")
    if model is None:
        raise HTTPException(
            status_code=503,
            detail="Model not loaded. Train the model first "
                   "(`python -m src.train ...`) and restart the server.",
        )

    # Technical Security Check: Ensure we only process absolute web URLs
    parsed = urlparse(req.url if "://" in req.url else "http://" + req.url)
    if parsed.scheme not in ["http", "https"]:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported URL scheme: {parsed.scheme}. Only http and https are allowed."
        )
    if not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Invalid URL: missing hostname. SecureScan only supports absolute HTTP/HTTPS URLs (e.g. https://example.com)."
        )


    feature_values = extract_features(req.url)
    vector = np.asarray(
        [[feature_values[name] for name in FEATURE_NAMES]],
        dtype=np.float64,
    )

    proba = model.predict_proba(vector)[0]
    # class 1 = phishing per train.py convention
    phishing_idx = list(model.classes_).index(1) if 1 in model.classes_ else 1
    ml_confidence = float(proba[phishing_idx])

    signals = _rule_signals(req.url, feature_values)
    confidence = _calibrate_confidence(ml_confidence, signals)

    risk = _risk_bucket(confidence)

    flagged = list(signals["extra_flags"])
    remaining = max(0, 3 - len(flagged))
    flagged.extend(
        _flagged_features(feature_values, model.feature_importances_, top_k=remaining)
    )

    return PredictResponse(
        url=req.url,
        is_phishing=confidence >= 0.5,
        confidence=round(confidence, 4),
        risk_level=risk,
        flagged_features=flagged,
    )
