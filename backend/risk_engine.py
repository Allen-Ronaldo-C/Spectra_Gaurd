"""
SPECTRA-GUARD — 5-Module Risk Fusion Engine v2

Modules & weights:
  1. URL Analysis     (RF + heuristics)   — 20%
  2. NLP Content                          — 20%
  3. Brand Impersonation (rule-based)     — 25%
  4. Graph Trust Scoring                  — 25%
  5. Anomaly Detection (autoencoder)      — 10%
  + Threat Intelligence overlay           — hard override
"""
from typing import Dict, Any, Optional

WEIGHTS = {
    "url":     0.20,
    "nlp":     0.20,
    "brand":   0.25,
    "graph":   0.25,
    "anomaly": 0.10,
}

RISK_LEVELS = [
    (0.80, "CRITICAL", "#FF3B3B"),
    (0.60, "HIGH",     "#FF6B35"),
    (0.40, "MEDIUM",   "#FFC107"),
    (0.20, "LOW",      "#4CAF50"),
    (0.00, "SAFE",     "#00E676"),
]
BLOCK_THRESHOLD = 0.45


def _level(score: float) -> Dict:
    for t, label, color in RISK_LEVELS:
        if score >= t:
            return {"label": label, "color": color}
    return {"label": "SAFE", "color": "#00E676"}


def fuse_scores(
    url_r:    Dict[str, Any],
    nlp_r:    Dict[str, Any],
    brand_r:  Dict[str, Any],
    graph_r:  Optional[Dict[str, Any]] = None,
    anomaly_r:Optional[Dict[str, Any]] = None,
    ti_r:     Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:

    url_s    = url_r.get("risk_score",   0.0)
    nlp_s    = nlp_r.get("risk_score",   0.0)
    brand_s  = brand_r.get("risk_score", 0.0)

    # Graph trust → graph risk
    g_trust   = (graph_r or {}).get("trust_score", 0.5)
    g_trusted = (graph_r or {}).get("is_trusted",  True)
    if brand_r.get("impersonation_detected") and not g_trusted:
        graph_s = 1.0 - g_trust                   # confirmed impersonation
    elif not g_trusted and g_trust < 0.5:
        graph_s = 0.45 * (1.0 - g_trust)
    else:
        graph_s = max(0.0, 0.25 - g_trust * 0.25)

    anomaly_s = (anomaly_r or {}).get("anomaly_score", 0.0)

    fused = (
        WEIGHTS["url"]     * url_s    +
        WEIGHTS["nlp"]     * nlp_s    +
        WEIGHTS["brand"]   * brand_s  +
        WEIGHTS["graph"]   * graph_s  +
        WEIGHTS["anomaly"] * anomaly_s
    )

    reasons = []
    reasons.extend(url_r.get("reasons", []))
    reasons.extend(nlp_r.get("reasons", []))
    if brand_r.get("impersonation_detected"):
        reasons.append(
            f"Brand impersonation: page claims '{brand_r.get('impersonated_brand')}' "
            f"but domain is '{brand_r.get('actual_domain')}'"
        )
    if graph_r and not g_trusted:
        reasons.append(f"Graph trust: {graph_r.get('reason','low trust score')}")
    if anomaly_r and anomaly_r.get("is_anomaly"):
        reasons.append(f"Anomaly: {anomaly_r.get('reason','unusual URL pattern')}")

    boost = None

    # ── Hard floors ────────────────────────────────────────────────────
    if brand_r.get("impersonation_detected") and not g_trusted:
        fused = max(fused, 0.84);  boost = "graph_confirmed_impersonation"
    elif brand_r.get("impersonation_detected"):
        fused = max(fused, 0.72);  boost = "brand_impersonation_floor"
    if url_r.get("has_ip"):
        fused = max(fused, 0.70);  boost = boost or "ip_address_floor"
    if (anomaly_r or {}).get("confidence") == "high":
        fused = max(fused, 0.55);  boost = boost or "autoencoder_high_anomaly"

    # Multi-module consensus boost
    flagged = sum([
        url_s    >= 0.30,
        nlp_s    >= 0.25,
        brand_s  >= 0.45,
        graph_s  >= 0.40,
        anomaly_s >= 0.35,
    ])
    if flagged >= 4:
        fused = min(fused * 1.08, 1.0)
        boost = boost or "multi_module_consensus"

    # ── Threat Intelligence override ───────────────────────────────────
    ti_info = {}
    if ti_r:
        ti_sc = ti_r.get("ti_score", 0.0)
        if ti_sc >= 0.90:
            fused = max(fused, 0.95);  boost = "threat_intel_verified"
        elif ti_sc > 0:
            fused = max(fused, fused * 0.55 + ti_sc * 0.45)
            if ti_sc >= 0.45:
                boost = boost or "threat_intel_flagged"
        reasons.extend(ti_r.get("ti_reasons", []))
        ti_info = {"ti_score": ti_sc, "ti_flagged": ti_r.get("ti_flagged"), "resolved_ip": ti_r.get("resolved_ip")}

    fused = round(min(fused, 1.0), 4)
    lv    = _level(fused)

    return {
        "final_score":    fused,
        "risk_level":     lv["label"],
        "risk_color":     lv["color"],
        "should_block":   fused >= BLOCK_THRESHOLD,
        "confidence_pct": int(fused * 100),
        "reasons":        reasons,
        "boost_applied":  boost,
        "module_scores": {
            "url":     round(url_s,    4),
            "nlp":     round(nlp_s,    4),
            "brand":   round(brand_s,  4),
            "graph":   round(graph_s,  4),
            "anomaly": round(anomaly_s,4),
        },
        "details": {
            # Brand
            "brand_impersonation": brand_r.get("impersonation_detected",False),
            "impersonated_brand":  brand_r.get("impersonated_brand"),
            "actual_domain":       brand_r.get("actual_domain"),
            "official_domains":    brand_r.get("official_domains",[]),
            "matched_keywords":    brand_r.get("matched_keywords",[]),
            # Graph
            "graph_trust_score":   (graph_r or {}).get("trust_score"),
            "graph_trusted":       (graph_r or {}).get("is_trusted"),
            "graph_path":          (graph_r or {}).get("graph_path",[]),
            "graph_node_type":     (graph_r or {}).get("node_type"),
            # Anomaly
            "anomaly_score":       (anomaly_r or {}).get("anomaly_score"),
            "is_anomaly":          (anomaly_r or {}).get("is_anomaly",False),
            "anomaly_confidence":  (anomaly_r or {}).get("confidence"),
            # NLP
            "nlp_signals":         nlp_r.get("signals",{}),
            "keyword_hits":        nlp_r.get("keyword_hits",[]),
            **ti_info,
        },
    }
