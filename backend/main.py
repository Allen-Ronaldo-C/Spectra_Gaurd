"""
SPECTRA-GUARD — FastAPI Backend v3.0
RF model trained on 235,795 real phishing/legit URLs with correct feature extraction.
Features: URLLength, DomainLength, IsDomainIP, IsHTTPS, NoOfSubDomain,
          NoOfDegitsInURL, NoOfOtherSpecialCharsInURL, TLDLegitimateProb
"""
import re
import time
import math
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("spectra_guard")

MODEL_PATH = Path(__file__).parent / "url_phishing_model.pkl"
rf_model = None

# ─── TLD legitimacy probability table (from dataset analysis) ────────────────
TLD_PROB = {
    'com':0.5229,'org':0.3723,'net':0.2801,'edu':0.8500,'gov':0.9500,
    'co':0.4200,'uk':0.4100,'in':0.3800,'de':0.0327,'au':0.4000,
    'io':0.2200,'info':0.1200,'biz':0.0800,'fr':0.0700,'nl':0.0600,
    'it':0.0500,'es':0.0500,'pl':0.0400,'br':0.0400,'jp':0.0600,
    'ca':0.0600,'mx':0.0400,'sg':0.0500,'nz':0.0400,'za':0.0300,
    'ie':0.0300,'hu':0.0200,'ind':0.0200,'eu':0.0400,
    # Suspicious
    'xyz':0.0200,'top':0.0200,'club':0.0400,'online':0.0500,'site':0.0400,
    'tk':0.0001,'ml':0.0001,'ga':0.0001,'cf':0.0001,'gq':0.0001,
    'pw':0.0100,'ru':0.0180,'cn':0.0900,'su':0.0300,'vip':0.0200,
    'live':0.0300,'click':0.0200,'link':0.0300,'win':0.0100,'loan':0.0050,
    'download':0.0050,'stream':0.0050,'accountants':0.0100,
}

BRAND_DATABASE = {
    'sbi':      {'name': 'State Bank of India',  'domains': ['sbi.co.in', 'onlinesbi.sbi']},
    'hdfc':     {'name': 'HDFC Bank',            'domains': ['hdfcbank.com']},
    'icici':    {'name': 'ICICI Bank',           'domains': ['icicibank.com']},
    'axis':     {'name': 'Axis Bank',            'domains': ['axisbank.com']},
    'kotak':    {'name': 'Kotak Bank',           'domains': ['kotak.com', 'kotakbank.com']},
    'paypal':   {'name': 'PayPal',               'domains': ['paypal.com']},
    'amazon':   {'name': 'Amazon',               'domains': ['amazon.com', 'amazon.in', 'amazon.co.uk']},
    'google':   {'name': 'Google',               'domains': ['google.com', 'google.co.in']},
    'facebook': {'name': 'Facebook/Meta',        'domains': ['facebook.com', 'meta.com']},
    'netflix':  {'name': 'Netflix',              'domains': ['netflix.com']},
    'apple':    {'name': 'Apple',                'domains': ['apple.com', 'icloud.com']},
    'microsoft':{'name': 'Microsoft',            'domains': ['microsoft.com', 'live.com', 'outlook.com', 'microsoftonline.com']},
    'instagram':{'name': 'Instagram',            'domains': ['instagram.com']},
    'whatsapp': {'name': 'WhatsApp',             'domains': ['whatsapp.com']},
    'twitter':  {'name': 'Twitter/X',            'domains': ['twitter.com', 'x.com']},
    'linkedin': {'name': 'LinkedIn',             'domains': ['linkedin.com']},
    'flipkart': {'name': 'Flipkart',             'domains': ['flipkart.com']},
    'paytm':    {'name': 'Paytm',                'domains': ['paytm.com']},
    'uber':     {'name': 'Uber',                 'domains': ['uber.com']},
}

SUSPICIOUS_TLDS = {'xyz','top','club','online','site','tk','ml','ga','cf','gq','pw',
                   'vip','win','loan','download','stream','click','link'}

NLP_PHISHING_KWS = [
    'verify your account', 'account suspended', 'urgent action required',
    'update your information', 'confirm your identity', 'login to secure',
    'unusual activity detected', 'suspicious activity', 'account compromised',
    'immediate action required', 'limited time offer', 'you have won',
    'enter your password', 'enter your otp', 'enter your pin',
    'bank account verification', 'kyc verification', 'aadhar verification',
    'your account will be blocked', 'validate your account',
]


# ─── Feature extraction matching training data ────────────────────────────────

def normalize_url_for_model(url: str) -> str:
    """
    Normalize URL to match training data distribution.
    Training data uses 'https://www.domain.tld' format.
    Add www. subdomain if domain has no subdomain, so features match.
    """
    url = url.strip()
    if '://' not in url:
        return url
    scheme, rest = url.split('://', 1)
    domain = rest.split('/')[0].split('?')[0].split('#')[0].split(':')[0]
    parts = domain.split('.')
    # Add www. only if bare domain (no subdomain) - matches training format
    if len(parts) == 2:
        domain = 'www.' + domain
    return f"{scheme}://{domain}"


def extract_features_for_model(url: str) -> list:
    """
    Extract 8 features matching the training dataset exactly:
    [URLLength, DomainLength, IsDomainIP, IsHTTPS, NoOfSubDomain,
     NoOfDegitsInURL, NoOfOtherSpecialCharsInURL, TLDLegitimateProb]
    """
    norm_url = normalize_url_for_model(url)

    is_https = 1 if norm_url.lower().startswith('https') else 0
    url_length = len(norm_url) - 1  # dataset uses len-1 (strips trailing \r)

    u = norm_url
    if '://' in u:
        u = u.split('://', 1)[1]
    domain_full = u.split('/')[0].split(':')[0]
    domain_length = len(domain_full)

    is_ip = 1 if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain_full) else 0

    parts = domain_full.split('.')
    n_subdomain = max(0, len(parts) - 2)
    tld = parts[-1].lower() if parts else ''
    tld_prob = TLD_PROB.get(tld, 0.10)

    # NoOfDegitsInURL: digit count in normalized URL
    digits = sum(c.isdigit() for c in norm_url)

    # NoOfOtherSpecialCharsInURL: dots + hyphens - 1 (matches dataset formula)
    special = max(0, norm_url.count('.') + norm_url.count('-') - 1)

    return [url_length, domain_length, is_ip, is_https, n_subdomain, digits, special, tld_prob]


def extract_domain(url: str) -> str:
    url = url.strip()
    if '://' in url:
        url = url.split('://', 1)[1]
    return url.split('/')[0].split(':')[0].split('?')[0].lower()


def analyze_url_heuristics(url: str, domain: str):
    reasons, score = [], 0.0
    tld = domain.split('.')[-1].lower()

    if tld in SUSPICIOUS_TLDS:
        score += 0.35
        reasons.append(f"Suspicious TLD '.{tld}' — commonly used by phishing sites")

    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
        score += 0.50
        reasons.append("IP address used instead of domain — classic phishing indicator")

    hyphens = domain.count('-')
    if hyphens >= 3:
        score += 0.20
        reasons.append(f"Excessive hyphens ({hyphens}) in domain name")

    if len(domain) > 35:
        score += 0.15
        reasons.append(f"Unusually long domain name ({len(domain)} chars)")

    digit_count = sum(c.isdigit() for c in domain)
    if digit_count >= 5:
        score += 0.20
        reasons.append(f"Many digits ({digit_count}) in domain — typical of auto-generated phishing domains")

    kws = ['login','verify','bank','secure','account','update','confirm','signin']
    hits = [k for k in kws if k in url.lower()]
    if len(hits) >= 2:
        score += 0.15 * min(len(hits), 3)
        reasons.append(f"Multiple phishing keywords in URL: {', '.join(hits[:4])}")

    if '@' in url:
        score += 0.40
        reasons.append("'@' symbol in URL — browser ignores everything before it (deception trick)")

    if not url.lower().startswith('https'):
        score += 0.10
        reasons.append("No HTTPS — connection is unencrypted")

    return min(score, 1.0), reasons


def analyze_brand(domain: str):
    reasons, brand_score = [], 0.0
    impersonated_brand, official_domains = None, []

    for key, info in BRAND_DATABASE.items():
        if key in domain:
            is_official = any(domain == o or domain.endswith('.' + o) for o in info['domains'])
            if not is_official:
                brand_score = 0.80
                impersonated_brand = info['name']
                official_domains = info['domains']
                reasons.append(f"Brand impersonation: domain mimics {info['name']}")
                for off in info['domains']:
                    ob, db = off.split('.')[0], domain.split('.')[0]
                    lng = max(len(ob), len(db))
                    if lng:
                        sim = sum(a == b for a, b in zip(ob, db)) / lng
                        if 0.55 < sim < 1.0:
                            reasons.append(f"Typosquatting: {sim:.0%} similar to official '{off}'")
                            brand_score = 0.90
                break

    return brand_score, impersonated_brand, official_domains, reasons


def analyze_nlp(page_text: str, page_title: str):
    if not page_text and not page_title:
        return 0.0, []
    reasons, score = [], 0.0
    text = (page_text + ' ' + page_title).lower()
    for kw in NLP_PHISHING_KWS:
        if kw in text:
            score += 0.30
            reasons.append(f"Phishing phrase detected: '{kw}'")
            break
    if any(w in text for w in ['password', 'otp', 'pin', 'cvv']):
        score += 0.25
        reasons.append("Page requests sensitive credentials (password/OTP/PIN/CVV)")
    for word in ['urgent', 'immediately', 'suspended', 'locked', 'blocked', 'warning', 'alert']:
        if word in text:
            score += 0.15
            reasons.append(f"Urgency manipulation detected: '{word}'")
            break
    return min(score, 1.0), reasons


# ─── App lifecycle ────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    global rf_model
    logger.info("🚀 Starting SPECTRA-GUARD API v3.0...")
    try:
        import joblib
        rf_model = joblib.load(MODEL_PATH)
        logger.info(f"✅ Loaded model: {type(rf_model).__name__} trained on 235,795 URLs")
    except Exception as e:
        logger.warning(f"⚠️ Could not load model: {e}")
    yield
    logger.info("👋 Shutting down")


app = FastAPI(title="SPECTRA-GUARD API", version="3.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])


class ScanRequest(BaseModel):
    url: str
    page_text: Optional[str] = ""
    page_title: Optional[str] = ""


@app.get("/")
async def root():
    return {"service": "SPECTRA-GUARD", "version": "3.0.0",
            "status": "running", "model_loaded": rf_model is not None}


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "model_loaded": rf_model is not None, "timestamp": time.time()}


@app.post("/api/v1/scan")
async def scan_url(request: ScanRequest):
    start = time.time()
    url = request.url.strip()
    if not url or len(url) < 4:
        raise HTTPException(status_code=422, detail="Invalid URL")

    logger.info(f"Scanning: {url[:80]}")

    try:
        domain = extract_domain(url)

        # ── 1. RF Model (trained on 235k real URLs) ───────────────────────
        ml_score, ml_confidence = 0.5, 0.5
        if rf_model is not None:
            try:
                features = extract_features_for_model(url)
                proba = rf_model.predict_proba([features])[0]
                ml_score = float(proba[1])
                ml_confidence = float(max(proba))
                logger.info(f"RF: {ml_score:.3f} (conf {ml_confidence:.3f}) feats={features}")
            except Exception as e:
                logger.warning(f"RF prediction failed: {e}")

        # ── 2. URL heuristics ─────────────────────────────────────────────
        url_score, url_reasons = analyze_url_heuristics(url, domain)

        # ── 3. Brand impersonation ────────────────────────────────────────
        brand_score, imp_brand, off_doms, brand_reasons = analyze_brand(domain)

        # ── 4. NLP content analysis ───────────────────────────────────────
        nlp_score, nlp_reasons = analyze_nlp(request.page_text or "", request.page_title or "")

        # ── 5. Graph trust (structural signals) ──────────────────────────
        threat_signals = int(url_score > 0.25) + int(brand_score > 0.5) + int(nlp_score > 0.2)
        graph_score = min(0.15 * threat_signals, 0.45)

        # ── 6. URL entropy / anomaly ──────────────────────────────────────
        entropy = (-sum((url.count(c)/len(url))*math.log2(url.count(c)/len(url))
                        for c in set(url)) if url else 0)
        anomaly_score = min(max(0.0, (entropy - 4.0) / 2.5), 1.0)
        anomaly_reasons = []
        if anomaly_score > 0.55:
            anomaly_reasons.append(f"High URL entropy ({entropy:.1f} bits) — obfuscated or auto-generated URL")

        # ── 7. Weighted ensemble ──────────────────────────────────────────
        # Weights calibrated: RF model gets 40% weight, it's highly accurate on real data.
        # Heuristics provide complementary signal for cases the RF may miss.
        w = {'ml': 0.40, 'url': 0.20, 'brand': 0.20, 'nlp': 0.12, 'graph': 0.05, 'anomaly': 0.03}
        final_score = min(
            ml_score    * w['ml'] +
            url_score   * w['url'] +
            brand_score * w['brand'] +
            nlp_score   * w['nlp'] +
            graph_score * w['graph'] +
            anomaly_score * w['anomaly'],
            1.0
        )

        # Brand impersonation is a hard floor — always blocks
        if brand_score >= 0.80:
            final_score = max(final_score, 0.80)

        final_score = round(final_score, 3)

        # ── 8. Risk classification ────────────────────────────────────────
        if final_score >= 0.65:   risk_level, should_block = "CRITICAL", True
        elif final_score >= 0.45: risk_level, should_block = "HIGH",     True
        elif final_score >= 0.28: risk_level, should_block = "MEDIUM",   False
        elif final_score >= 0.12: risk_level, should_block = "LOW",      False
        else:                     risk_level, should_block = "SAFE",      False

        all_reasons = url_reasons + brand_reasons + nlp_reasons + anomaly_reasons
        if not all_reasons:
            all_reasons = ["No threats detected — site appears clean"]

        confidence = round(ml_confidence if rf_model else
                           min(0.55 + abs(final_score - 0.5) * 0.9, 0.99), 3)

        votes = [ml_score, url_score, brand_score, nlp_score, graph_score, anomaly_score]
        thr = 0.4
        agreement = round(sum(1 for v in votes if (v >= thr) == (final_score >= thr)) / len(votes), 2)

        elapsed_ms = round((time.time() - start) * 1000, 1)

        resp = {
            "url": url,
            "final_score": final_score,
            "risk_level": risk_level,
            "should_block": should_block,
            "confidence": confidence,
            "confidence_pct": int(confidence * 100),
            "agreement": agreement,
            "reasons": all_reasons[:6],
            "module_scores": {
                "url":     round(url_score,     3),
                "nlp":     round(nlp_score,     3),
                "brand":   round(brand_score,   3),
                "graph":   round(graph_score,   3),
                "anomaly": round(anomaly_score, 3),
            },
            "model_contributions": {
                "rf_classifier": {"score": round(ml_score, 3),     "weight": w['ml']},
                "url_analysis":  {"score": round(url_score, 3),    "weight": w['url']},
                "nlp_content":   {"score": round(nlp_score, 3),    "weight": w['nlp']},
                "brand_intel":   {"score": round(brand_score, 3),  "weight": w['brand']},
                "graph_trust":   {"score": round(graph_score, 3),  "weight": w['graph']},
                "anomaly_ai":    {"score": round(anomaly_score, 3),"weight": w['anomaly']},
            },
            "details": {
                "brand_impersonation": brand_score >= 0.80,
                "impersonated_brand":  imp_brand,
                "actual_domain":       domain,
                "official_domains":    off_doms,
                "typosquatting_score": brand_score if brand_score >= 0.80 else 0.0,
                "is_anomaly":          anomaly_score > 0.55,
                "ti_flagged":          False,
                "ml_model_score":      round(ml_score, 3),
                "normalized_url":      normalize_url_for_model(url),
            },
            "scan_time_ms": elapsed_ms,
        }

        logger.info(f"Result: {risk_level} | final={final_score:.3f} | rf={ml_score:.3f} | "
                    f"url={url_score:.3f} | brand={brand_score:.3f} | {elapsed_ms}ms")
        return resp

    except Exception as e:
        logger.error(f"Scan failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))
