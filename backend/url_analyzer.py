"""
URL Feature Extractor & Risk Scorer for SPECTRA-GUARD
Extracts 20+ features from a URL for RandomForest classification.
"""
import re
import math
import json
from urllib.parse import urlparse
from pathlib import Path
from typing import Dict, Any

DATA_DIR = Path(__file__).parent

with open(DATA_DIR / "phishing_data.json") as f:
    PHISHING_DATA = json.load(f)

SUSPICIOUS_KEYWORDS = PHISHING_DATA["suspicious_url_patterns"]
SUSPICIOUS_TLDS = PHISHING_DATA["suspicious_tlds"]
HOMOGLYPHS = PHISHING_DATA["homoglyph_chars"]


def get_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    entropy = -sum((v / length) * math.log2(v / length) for v in freq.values())
    return round(entropy, 4)


def has_homoglyphs(domain: str) -> bool:
    """Check if domain contains homoglyph characters."""
    for original, substitutes in HOMOGLYPHS.items():
        for sub in substitutes:
            if sub in domain:
                return True
    return False


def count_special_chars(url: str) -> int:
    """Count suspicious special characters in URL."""
    specials = ["@", "//", "!", "$", "%", "^", "&", "*", "="]
    return sum(url.count(ch) for ch in specials)


def extract_url_features(url: str) -> Dict[str, Any]:
    """
    Extract 22 features from a URL for ML classification.
    Returns dict of feature_name -> value.
    """
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
    except Exception:
        return {}

    domain = parsed.netloc.lower().replace("www.", "")
    path = parsed.path.lower()
    full_url = url.lower()
    query = parsed.query.lower()
    tld = "." + domain.split(".")[-1] if "." in domain else ""
    subdomain_parts = domain.split(".")
    subdomain_count = max(0, len(subdomain_parts) - 2)

    # Extract path keywords
    path_and_query = path + "?" + query if query else path
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in path_and_query or kw in domain)

    features = {
        # Length features
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(path),

        # Structure features
        "subdomain_count": subdomain_count,
        "hyphen_count": domain.count("-"),
        "dot_count": full_url.count("."),
        "digit_count": sum(c.isdigit() for c in domain),
        "special_char_count": count_special_chars(url),

        # Entropy
        "domain_entropy": get_entropy(domain),
        "url_entropy": get_entropy(url),

        # Protocol
        "uses_https": 1 if parsed.scheme == "https" else 0,
        "has_port": 1 if parsed.port else 0,
        "has_ip_address": 1 if re.match(r"\d{1,3}(\.\d{1,3}){3}", domain) else 0,

        # Suspicious patterns
        "keyword_count": keyword_hits,
        "has_suspicious_tld": 1 if tld in SUSPICIOUS_TLDS else 0,
        "has_homoglyphs": 1 if has_homoglyphs(domain) else 0,
        "has_at_symbol": 1 if "@" in url else 0,
        "has_double_slash": 1 if "//" in path else 0,

        # Domain patterns
        "domain_has_brand_keyword": 1 if any(
            kw in domain for kw in ["secure", "login", "verify", "account", "update", "bank", "payment"]
        ) else 0,
        "is_long_subdomain": 1 if subdomain_count >= 3 else 0,
        "path_depth": path.count("/"),
    }
    return features


def score_url_heuristic(features: Dict[str, Any]) -> float:
    """
    Compute a 0–1 heuristic risk score from URL features.
    Used as fallback when ML model is not yet trained.
    """
    score = 0.0
    reasons = []

    if features.get("url_length", 0) > 75:
        score += 0.08
        reasons.append("Excessively long URL")

    if features.get("has_ip_address"):
        score += 0.25
        reasons.append("IP address used instead of domain")

    if features.get("has_at_symbol"):
        score += 0.20
        reasons.append("@ symbol in URL (credential redirect)")

    if features.get("has_suspicious_tld"):
        score += 0.15
        reasons.append("Suspicious top-level domain")

    if features.get("has_homoglyphs"):
        score += 0.20
        reasons.append("Homoglyph/lookalike characters detected")

    if features.get("hyphen_count", 0) >= 3:
        score += 0.10
        reasons.append("Excessive hyphens in domain")

    if features.get("subdomain_count", 0) >= 3:
        score += 0.12
        reasons.append("Deeply nested subdomains")

    if features.get("keyword_count", 0) >= 2:
        score += 0.12
        reasons.append("Multiple suspicious keywords in URL")

    if features.get("domain_entropy", 0) > 4.0:
        score += 0.08
        reasons.append("High domain entropy (randomized domain)")

    if features.get("domain_has_brand_keyword") and not features.get("uses_https"):
        score += 0.10
        reasons.append("Brand-related domain without HTTPS")

    if features.get("has_double_slash"):
        score += 0.08
        reasons.append("Double slash in path (redirect attempt)")

    if features.get("digit_count", 0) >= 4:
        score += 0.06
        reasons.append("Many digits in domain name")

    return min(round(score, 4), 1.0), reasons
