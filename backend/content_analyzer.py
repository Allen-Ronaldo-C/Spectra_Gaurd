"""
NLP-Based Phishing Content Detector — SPECTRA-GUARD
Detects phishing language patterns in webpage content.
Uses keyword/regex heuristics now; swappable with a real BERT model.
"""
import re
import json
from pathlib import Path
from typing import Dict, List, Tuple

DATA_DIR = Path(__file__).parent

with open(DATA_DIR / "phishing_data.json") as f:
    PHISHING_DATA = json.load(f)

PHISHING_KEYWORDS = PHISHING_DATA["phishing_keywords"]
URGENCY_PATTERNS = PHISHING_DATA["urgency_patterns"]

# Weighted categories
CATEGORY_WEIGHTS = {
    "credential_request": 0.30,
    "urgency": 0.20,
    "threat": 0.20,
    "reward_lure": 0.15,
    "govt_impersonation": 0.15,
}

CREDENTIAL_PATTERNS = [
    r"enter\s+your\s+(password|pin|otp|cvv|card\s+number|account\s+number)",
    r"(verify|confirm|update)\s+your\s+(details|information|credentials|identity)",
    r"provide\s+your\s+(bank|card|payment|account)",
    r"login\s+to\s+(secure|verify|confirm|update)",
    r"(username|password|pin|otp)\s*[:=\*]?\s*\[?\s*_+",
    r"<input[^>]+type=[\"']password[\"']",
    r"forgot\s+(password|pin)",
]

THREAT_PATTERNS = [
    r"(your\s+account\s+(will\s+be|has\s+been)\s+(suspended|blocked|closed|locked))",
    r"(unauthorized|suspicious)\s+(access|activity|login)\s+detected",
    r"(legal|court|government)\s+(action|notice|proceeding)",
    r"failure\s+to\s+(comply|respond|verify)",
    r"(arrest|fine|penalty)\s+(warrant|notice)",
]

REWARD_PATTERNS = [
    r"(you\s+have\s+(won|been\s+selected)|congratulations.*won)",
    r"(free|exclusive)\s+(gift|reward|prize|offer)",
    r"(claim|collect)\s+your\s+(reward|prize|cashback|refund)",
    r"(lucky|selected)\s+(winner|customer|user)",
    r"(₹|rs\.?|inr)\s*[\d,]+\s*(cashback|reward|refund|prize|won)",
]

GOVT_IMPERSONATION_PATTERNS = [
    r"(government|ministry|department)\s+of\s+\w+",
    r"(income\s+tax|gst|customs)\s+(department|authority|notice)",
    r"(uidai|irctc|epfo|esi|pan\s+card)\s+(notice|verification|update)",
    r"official\s+(government|govt)\s+(portal|website|page)",
]


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower())


def scan_patterns(text: str, patterns: List[str]) -> List[str]:
    """Find all matching patterns in text, return matched snippets."""
    hits = []
    for pattern in patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if matches:
            hits.append(pattern.split(r"\s")[0].replace("(", "").replace(r"\b", ""))
    return hits


def detect_phishing_content(page_text: str, page_title: str = "") -> Dict:
    """
    Analyze page text for phishing content signals.

    Returns:
        {
            risk_score: float,
            phishing_detected: bool,
            signals: dict of category -> list of triggers,
            total_triggers: int,
            reasons: list[str]
        }
    """
    combined = normalize(page_title + " " + page_text)
    reasons = []
    signals = {}
    weighted_score = 0.0

    # 1. Credential request patterns
    cred_hits = scan_patterns(combined, CREDENTIAL_PATTERNS)
    if cred_hits:
        signals["credential_request"] = cred_hits
        w = CATEGORY_WEIGHTS["credential_request"] * min(len(cred_hits) / 2, 1.5)
        weighted_score += w
        reasons.append(f"Credential harvesting patterns detected ({len(cred_hits)} match{'es' if len(cred_hits)>1 else ''})")

    # 2. Urgency language
    urgency_hits = [p for p in URGENCY_PATTERNS if p in combined]
    # Also check phishing keywords for urgency
    keyword_urgency = [kw for kw in PHISHING_KEYWORDS if kw in combined and any(
        u in kw for u in ["urgent", "immediately", "suspend", "locked", "blocked", "action required"]
    )]
    all_urgency = urgency_hits + keyword_urgency
    if all_urgency:
        signals["urgency"] = all_urgency[:5]
        w = CATEGORY_WEIGHTS["urgency"] * min(len(all_urgency) / 3, 1.2)
        weighted_score += w
        reasons.append(f"Urgency/pressure language detected ({len(all_urgency)} instance{'s' if len(all_urgency)>1 else ''})")

    # 3. Threat-based language
    threat_hits = scan_patterns(combined, THREAT_PATTERNS)
    if threat_hits:
        signals["threat"] = threat_hits
        w = CATEGORY_WEIGHTS["threat"] * min(len(threat_hits) / 2, 1.3)
        weighted_score += w
        reasons.append(f"Threat-based language detected")

    # 4. Reward/lure patterns
    reward_hits = scan_patterns(combined, REWARD_PATTERNS)
    if reward_hits:
        signals["reward_lure"] = reward_hits
        w = CATEGORY_WEIGHTS["reward_lure"] * min(len(reward_hits) / 2, 1.2)
        weighted_score += w
        reasons.append("Reward/lure language detected (possible scam bait)")

    # 5. Government impersonation language
    govt_hits = scan_patterns(combined, GOVT_IMPERSONATION_PATTERNS)
    if govt_hits:
        signals["govt_impersonation"] = govt_hits
        w = CATEGORY_WEIGHTS["govt_impersonation"] * min(len(govt_hits) / 2, 1.2)
        weighted_score += w
        reasons.append("Government/authority impersonation language detected")

    # 6. General phishing keyword scan
    general_hits = [kw for kw in PHISHING_KEYWORDS if kw in combined]
    if len(general_hits) >= 3:
        bonus = min((len(general_hits) - 2) * 0.03, 0.15)
        weighted_score += bonus
        reasons.append(f"{len(general_hits)} general phishing keywords found")

    total_triggers = sum(len(v) for v in signals.values())
    risk_score = min(round(weighted_score, 4), 1.0)
    phishing_detected = risk_score >= 0.25 or total_triggers >= 2

    return {
        "risk_score": risk_score,
        "phishing_detected": phishing_detected,
        "signals": signals,
        "total_triggers": total_triggers,
        "reasons": reasons,
        "keyword_hits": general_hits[:10],
    }
