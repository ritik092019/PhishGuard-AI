"""
URL lexical, structural, and brand-impersonation feature extraction for OminiShield.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "password", "passwd", "banking", "wallet",
    "kyc", "otp", "suspended", "urgent", "validate", "unlock", "billing",
    "support", "webscr", "cmd", "recover", "credential", "auth",
)

SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".download",
    ".bid", ".win", ".racing", ".review", ".xyz", ".buzz", ".work",
    ".rest", ".cam", ".icu", ".monster", ".shop", ".club", ".online",
)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "tiny.cc", "rb.gy", "shorturl.at", "cutt.ly", "rebrand.ly",
}

OFFICIAL_BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypalobjects.com"),
    "google": ("google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "azure.com"),
    "apple": ("apple.com", "icloud.com", "mzstatic.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "messenger.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "bank.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "github": ("github.com", "githubusercontent.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "adobe": ("adobe.com",),
    "stripe": ("stripe.com",),
    "cloudflare": ("cloudflare.com",),
    "airbnb": ("airbnb.com",),
    "scotia": ("scotiabank.com",),
}

TYPOSQUAT_PATTERNS = (
    r"paypa[1l]", r"g[0o]{2}gle", r"micr[0o]s[0o]ft", r"amaz[0o]n",
    r"app[1l]e", r"netf[1l]ix", r"faceb[0o]{2}k", r"instagr[a@]m",
    r"bank[0o]f", r"wellsfarg[0o]", r"linked[1i]n", r"airb[n]b",
)

REDIRECT_PARAM_KEYS = {"redirect", "redirect_uri", "next", "url", "return", "returnurl", "continue", "dest", "goto"}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def _normalize_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"http://{url}"
    return url


def _is_official_domain(host: str, brand: str) -> bool:
    allowed = OFFICIAL_BRAND_DOMAINS.get(brand, (f"{brand}.com",))
    return any(host == d or host.endswith(f".{d}") for d in allowed)


def extract_url_signals(raw_url: str) -> Dict[str, Any]:
    """Extract structured lexical, structural, and brand-impersonation signals."""
    url = _normalize_url(raw_url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    dot_count = host.count(".")
    subdomain_count = 0 if is_ip else max(0, dot_count - 1)
    hyphens_host = host.count("-")
    digits_host = sum(c.isdigit() for c in host)
    digit_ratio_host = round(digits_host / max(1, len(host)), 4)

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    matched_host_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in host]
    has_suspicious_tld = any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)
    is_shortener = any(host == s or host.endswith(f".{s}") for s in URL_SHORTENERS)
    has_punycode = "xn--" in host

    impersonated_brands: List[str] = []
    for brand in OFFICIAL_BRAND_DOMAINS:
        if brand in url_lower and not _is_official_domain(host, brand):
            impersonated_brands.append(brand)

    has_typosquat = any(re.search(pat, host) for pat in TYPOSQUAT_PATTERNS)

    # Check open-redirect parameters pointing to external http(s) URLs
    has_external_redirect_param = False
    try:
        qs = parse_qs(query, keep_blank_values=True)
        for key, values in qs.items():
            if key.lower() in REDIRECT_PARAM_KEYS:
                for val in values:
                    if re.match(r"^https?://", val.strip(), re.I):
                        redir_host = (urlparse(val.strip()).hostname or "").lower()
                        if redir_host and redir_host != host and not redir_host.endswith(f".{host}"):
                            has_external_redirect_param = True
                            break
    except Exception:
        pass

    path_segments = [seg for seg in path.split("/") if seg]
    has_extra_double_slash = "//" in url.split("//", 1)[-1]
    has_port = parsed.port is not None and parsed.port not in (80, 443)

    # Suspicious hosting patterns often abused for phishing (e.g. brand lure on free app/pages hosting)
    is_free_hosting = any(
        host.endswith(suffix)
        for suffix in (".vercel.app", ".netlify.app", ".web.app", ".firebaseapp.com", ".pages.dev", ".herokuapp.com", ".blogspot.com", ".weebly.com", ".wixsite.com")
    )

    return {
        "normalized_url": url,
        "scheme": parsed.scheme.lower(),
        "hostname": host,
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots_url": url.count("."),
        "num_dots_host": dot_count,
        "subdomain_count": subdomain_count,
        "hyphens_host": hyphens_host,
        "hyphens_total": url.count("-"),
        "underscores_total": url.count("_"),
        "at_count": url.count("@"),
        "digits_host": digits_host,
        "digit_ratio_host": digit_ratio_host,
        "is_https": parsed.scheme.lower() == "https",
        "has_ip_host": is_ip,
        "has_extra_double_slash": has_extra_double_slash,
        "has_port": has_port,
        "url_entropy": _shannon_entropy(url),
        "host_entropy": _shannon_entropy(host),
        "path_depth": len(path_segments),
        "query_param_count": len(parse_qs(query)) if query else 0,
        "has_punycode": has_punycode,
        "has_suspicious_tld": has_suspicious_tld,
        "is_url_shortener": is_shortener,
        "keyword_count": len(matched_keywords),
        "host_keyword_count": len(matched_host_keywords),
        "matched_keywords": matched_keywords,
        "impersonated_brands": impersonated_brands,
        "brand_impersonation": bool(impersonated_brands or has_typosquat),
        "has_typosquat": has_typosquat,
        "has_external_redirect_param": has_external_redirect_param,
        "is_free_hosting": is_free_hosting,
    }


FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots_url",
    "subdomain_count",
    "hyphens_host",
    "hyphens_total",
    "underscores_total",
    "at_count",
    "digits_host",
    "digit_ratio_host",
    "not_https",
    "has_ip_host",
    "has_extra_double_slash",
    "has_port",
    "url_entropy",
    "host_entropy",
    "path_depth",
    "query_param_count",
    "has_punycode",
    "has_suspicious_tld",
    "is_url_shortener",
    "keyword_count",
    "host_keyword_count",
    "brand_impersonation",
    "has_external_redirect_param",
    "is_free_hosting",
]


def extract_url_features(url: str) -> List[float]:
    """Convert a URL into the fixed-order 28-feature numeric vector for ML training & inference."""
    sig = extract_url_signals(url)
    return [
        float(sig["url_length"]),
        float(sig["hostname_length"]),
        float(sig["path_length"]),
        float(sig["query_length"]),
        float(sig["num_dots_url"]),
        float(sig["subdomain_count"]),
        float(sig["hyphens_host"]),
        float(sig["hyphens_total"]),
        float(sig["underscores_total"]),
        float(sig["at_count"]),
        float(sig["digits_host"]),
        float(sig["digit_ratio_host"]),
        float(int(not sig["is_https"])),
        float(int(sig["has_ip_host"])),
        float(int(sig["has_extra_double_slash"])),
        float(int(sig["has_port"])),
        float(sig["url_entropy"]),
        float(sig["host_entropy"]),
        float(sig["path_depth"]),
        float(sig["query_param_count"]),
        float(int(sig["has_punycode"])),
        float(int(sig["has_suspicious_tld"])),
        float(int(sig["is_url_shortener"])),
        float(sig["keyword_count"]),
        float(sig["host_keyword_count"]),
        float(int(sig["brand_impersonation"])),
        float(int(sig["has_external_redirect_param"])),
        float(int(sig["is_free_hosting"])),
    ]
