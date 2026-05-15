"""
Brand Impersonation Detection Engine — SPECTRA-GUARD Core Innovation
Detects when a webpage claims to represent a known brand
but is hosted on a non-official domain.
"""
import json
import re
from pathlib import Path
from urllib.parse import urlparse
from typing import Dict, List, Tuple

DATA_DIR = Path(__file__).parent

with open(DATA_DIR / "brand_registry.json") as f:
    BRAND_REGISTRY = json.load(f)["brands"]


def extract_domain(url: str) -> str:
    """
    Extract the full hostname from a URL, stripping only 'www.' prefix.
    Preserves subdomains (e.g. retail.sbi.bank.in stays intact)
    so subdomain matching works correctly downstream.
    """
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        netloc = parsed.netloc.lower().split(":")[0]  # strip port
        if netloc.startswith("www."):
            netloc = netloc[4:]
        return netloc
    except Exception:
        return url.lower()


def extract_root_domain(hostname: str) -> str:
    """
    Extract root+TLD from a full hostname, handling multi-part TLDs.
      retail.sbi.bank.in  -> sbi.bank.in
      corp.onlinesbi.sbi  -> onlinesbi.sbi
      secure-sbi.xyz      -> secure-sbi.xyz
    """
    parts = hostname.split(".")
    # Known second-level TLD segments
    multi_tlds = {"co", "com", "gov", "net", "org", "ac", "edu", "bank", "mil"}
    if len(parts) >= 3 and parts[-2] in multi_tlds:
        return ".".join(parts[-3:])
    elif len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def normalize_text(text: str) -> str:
    """Lowercase and clean up text for matching."""
    return re.sub(r"\s+", " ", text.lower().strip())


def find_brand_in_content(page_text: str, page_title: str = "") -> List[Dict]:
    """
    Scan page content and title for brand keyword matches.
    Returns list of matched brands with confidence scores.
    """
    combined_text = normalize_text(page_title + " " + page_text)
    matches = []

    for brand in BRAND_REGISTRY:
        hit_keywords = []
        for keyword in brand["keywords"]:
            pattern = r"\b" + re.escape(keyword) + r"\b"
            if re.search(pattern, combined_text):
                hit_keywords.append(keyword)

        if hit_keywords:
            name_matched = brand["name"].lower() in combined_text
            keyword_score = min(len(hit_keywords) / max(len(brand["keywords"]), 1), 1.0)
            confidence = round(0.4 * keyword_score + (0.6 if name_matched else 0.0), 3)
            confidence = max(confidence, 0.3 if hit_keywords else 0.0)

            matches.append({
                "brand_name": brand["name"],
                "category": brand["category"],
                "official_domains": brand["official_domains"],
                "matched_keywords": hit_keywords,
                "confidence": confidence,
            })

    return sorted(matches, key=lambda x: x["confidence"], reverse=True)


def check_domain_legitimacy(url: str, brand: Dict) -> Tuple[bool, str]:
    """
    Check if the URL's hostname is legitimate for the given brand.

    Legitimacy logic (in order):
    1. Full hostname matches an official domain exactly.
    2. Full hostname is a subdomain of an official domain
       e.g. retail.sbi.bank.in  -> valid subdomain of sbi.bank.in  ✓
            corp.onlinesbi.sbi   -> valid subdomain of onlinesbi.sbi ✓
    3. Root domain of the hostname matches an official domain's root domain
       e.g. retail.sbi.bank.in root = sbi.bank.in -> matches official sbi.bank.in ✓
    4. Otherwise -> impersonation flagged.

    Only flag impersonation when a brand keyword is actually embedded in
    the non-official hostname (avoids false positives on unrelated sites
    that mention a brand in their content).
    """
    full_hostname = extract_domain(url)          # e.g. retail.sbi.bank.in
    root_hostname = extract_root_domain(full_hostname)  # e.g. sbi.bank.in
    official_domains = brand["official_domains"]

    for official in official_domains:
        official_root = extract_root_domain(official)

        # Exact match
        if full_hostname == official:
            return True, f"Domain '{full_hostname}' matches official domain"

        # Full hostname is subdomain of official domain
        if full_hostname.endswith("." + official):
            return True, f"Domain '{full_hostname}' is a valid subdomain of '{official}'"

        # Root domain match (handles cases like retail.sbi.bank.in vs sbi.bank.in)
        if root_hostname == official or root_hostname == official_root:
            return True, f"Domain '{full_hostname}' belongs to official root '{official}'"

    # Not legitimate — only flag if a brand keyword is actually IN the hostname
    # (prevents false positives where a legit unrelated site mentions a brand in content)
    # Use length > 2 to catch short brand codes like 'sbi', 'ubi', 'pnb'
    # Normalise homoglyphs (0->o, 1->l, 3->e) to catch typosquatting like amaz0n
    def _norm(s):
        return s.replace("0","o").replace("1","l").replace("3","e").replace("@","a").replace("5","s")
    domain_norm = _norm(full_hostname.replace(".","").replace("-",""))
    brand_keywords_in_domain = [
        kw for kw in brand["matched_keywords"]
        if len(kw) > 2 and _norm(kw.replace(" ","").replace("-","")) in domain_norm
    ]

    if brand_keywords_in_domain:
        return False, (
            f"Domain '{full_hostname}' contains brand keywords "
            f"but is NOT an official domain for {brand['brand_name']}. "
            f"Official domains: {', '.join(official_domains)}"
        )

    # Brand mentioned in content but no brand keyword in domain.
    # This is a legit reference page (news, aggregator, etc.) — not impersonation.
    return True, (
        f"Domain '{full_hostname}' does not embed brand keywords — "
        f"likely a reference/aggregator page, not impersonation"
    )


def detect_brand_impersonation(url: str, page_text: str, page_title: str = "") -> Dict:
    """
    Main brand impersonation detection function.
    """
    result = {
        "impersonation_detected": False,
        "risk_score": 0.0,
        "impersonated_brand": None,
        "actual_domain": extract_domain(url),
        "official_domains": [],
        "matched_keywords": [],
        "confidence": 0.0,
        "reason": "No brand impersonation detected",
        "category": None,
    }

    if not page_text and not page_title:
        result["reason"] = "No page content provided for analysis"
        return result

    brand_matches = find_brand_in_content(page_text, page_title)

    if not brand_matches:
        result["reason"] = "No known brand references found in page content"
        return result

    top_match = brand_matches[0]
    is_legit, legit_reason = check_domain_legitimacy(url, top_match)

    if is_legit:
        result["reason"] = f"Legitimate site: {legit_reason}"
        result["matched_keywords"] = top_match["matched_keywords"]
        result["impersonated_brand"] = top_match["brand_name"]
        return result

    brand_confidence = top_match["confidence"]
    risk_score = min(0.45 + (brand_confidence * 0.55), 1.0)

    result.update({
        "impersonation_detected": True,
        "risk_score": round(risk_score, 4),
        "impersonated_brand": top_match["brand_name"],
        "official_domains": top_match["official_domains"],
        "matched_keywords": top_match["matched_keywords"],
        "confidence": brand_confidence,
        "reason": legit_reason,
        "category": top_match["category"],
    })

    return result
