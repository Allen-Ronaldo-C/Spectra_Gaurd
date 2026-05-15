/**
 * SPECTRA-GUARD — Elite Content Script v4.0
 * Hackathon Edition: Merlin-style side panel with full threat analysis,
 * educational explainers, live pulse animation, and behavioral scanning.
 */
(function () {
  "use strict";
  if (window.__spectraGuardInjected) return;
  window.__spectraGuardInjected = true;

  const MAX_TEXT = 8000;
  let currentResult = null;
  let panelOpen = false;
  let scanComplete = false;

  // ── Education database ────────────────────────────────────────────────────
  const EDUCATION = {
    brand_impersonation: {
      title: "What is Brand Impersonation?",
      icon: "🎭",
      body: "Attackers clone the look of trusted brands like banks, PayPal, or Google to steal your credentials. The site looks identical but the domain is fake — any data you enter goes straight to criminals.",
      tip: "Always check the address bar. Official sites never ask you to 'verify' via an unknown link."
    },
    phishing: {
      title: "What is Phishing?",
      icon: "🎣",
      body: "Phishing tricks you into revealing passwords, OTPs, or card numbers by pretending to be someone you trust — your bank, employer, or even government agencies.",
      tip: "Legitimate organisations NEVER ask for your OTP, PIN, or password via email or a link."
    },
    typosquatting: {
      title: "What is Typosquatting?",
      icon: "⌨️",
      body: "Criminals register domains that look almost identical to real ones — swapping letters, adding hyphens, or using look-alike characters (e.g. 'paypa1.com' instead of 'paypal.com').",
      tip: "Bookmark important sites. Never reach them through links in messages."
    },
    urgency: {
      title: "Urgency Manipulation",
      icon: "⏰",
      body: "Phrases like 'Your account will be suspended in 24 hours!' or 'Act NOW!' are designed to panic you into acting without thinking — the hallmark of social engineering.",
      tip: "Pause. Real organisations give you time. If you feel rushed, it's a red flag."
    },
    credential_harvesting: {
      title: "Credential Harvesting",
      icon: "🔑",
      body: "This page has a login or form designed to capture your username, password, OTP or card details. Even if the page looks real, your data is sent to attackers.",
      tip: "Enable 2FA everywhere. Use a password manager — it won't autofill on fake sites."
    },
    ip_address: {
      title: "IP Address Instead of Domain",
      icon: "🌐",
      body: "Legitimate websites use domain names (e.g. google.com). Using a raw IP address (e.g. 192.168.1.1) is a classic sign of a malicious or temporary phishing server.",
      tip: "Never trust websites that only show an IP address in the address bar."
    },
    anomaly: {
      title: "Anomalous URL Pattern",
      icon: "🤖",
      body: "Our AI autoencoder detected that this URL's structure is statistically abnormal compared to millions of legitimate URLs — a strong indicator of machine-generated phishing infrastructure.",
      tip: "Overly long, complex URLs with random-looking strings are almost never legitimate."
    },
    default: {
      title: "Why Block This Site?",
      icon: "🛡️",
      body: "Multiple AI models flagged this website as potentially dangerous. Phishing sites steal your personal data, banking credentials, or install malware on your device.",
      tip: "When in doubt, close the tab. No legitimate site is worth the risk of identity theft."
    }
  };

  function getEducationKey(result) {
    const d = result.details || {};
    if (d.brand_impersonation) return "brand_impersonation";
    if (d.typosquatting_score > 0.7) return "typosquatting";
    const reasons = (result.reasons || []).join(" ").toLowerCase();
    if (reasons.includes("ip address")) return "ip_address";
    if (reasons.includes("credential") || reasons.includes("password") || reasons.includes("otp")) return "credential_harvesting";
    if (reasons.includes("urgency") || reasons.includes("suspend") || reasons.includes("act now")) return "urgency";
    if (d.is_anomaly) return "anomaly";
    if (result.risk_level === "CRITICAL" || result.risk_level === "HIGH") return "phishing";
    return "default";
  }

  // ── Styles ────────────────────────────────────────────────────────────────
  function injectStyles() {
    if (document.getElementById("sg-elite-styles")) return;
    const s = document.createElement("style");
    s.id = "sg-elite-styles";
    s.textContent = `
      @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

      :root {
        --sg-bg: #060B14;
        --sg-surface: #0C1526;
        --sg-surface2: #112240;
        --sg-border: #1B3A6A;
        --sg-accent: #00D4FF;
        --sg-accent2: #7B61FF;
        --sg-text: #E8F0FE;
        --sg-muted: #4A6FA5;
        --sg-safe: #00E676;
        --sg-low: #4CAF50;
        --sg-medium: #FFC107;
        --sg-high: #FF6B35;
        --sg-critical: #FF3B3B;
        --sg-font: 'Space Grotesk', system-ui, sans-serif;
        --sg-mono: 'JetBrains Mono', monospace;
        --sg-panel-w: 360px;
        --sg-radius: 12px;
        --sg-shadow: 0 0 40px rgba(0,212,255,0.08), 0 20px 60px rgba(0,0,0,0.7);
      }

      /* ── Tab trigger ─────────────────────────────────────────────── */
      #sg-trigger {
        position: fixed;
        right: 0;
        top: 50%;
        transform: translateY(-50%);
        z-index: 2147483646;
        cursor: pointer;
        user-select: none;
      }

      #sg-tab-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 6px;
        background: var(--sg-surface);
        border: 1px solid var(--sg-border);
        border-right: none;
        border-radius: 10px 0 0 10px;
        padding: 12px 8px;
        box-shadow: -4px 0 20px rgba(0,0,0,0.5);
        transition: all 0.25s ease;
        position: relative;
        overflow: hidden;
      }

      #sg-tab-btn::before {
        content: '';
        position: absolute;
        inset: 0;
        background: linear-gradient(180deg, rgba(0,212,255,0.05) 0%, transparent 100%);
        pointer-events: none;
      }

      #sg-trigger:hover #sg-tab-btn {
        background: var(--sg-surface2);
        box-shadow: -6px 0 28px rgba(0,212,255,0.15);
        border-color: var(--sg-accent);
        padding-right: 12px;
      }

      #sg-tab-logo {
        font-size: 18px;
        filter: drop-shadow(0 0 6px rgba(0,212,255,0.4));
      }

      #sg-tab-label {
        writing-mode: vertical-rl;
        text-orientation: mixed;
        font-family: var(--sg-mono);
        font-size: 9px;
        font-weight: 600;
        color: var(--sg-accent);
        letter-spacing: 0.15em;
        text-transform: uppercase;
      }

      #sg-tab-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: var(--sg-muted);
        flex-shrink: 0;
        transition: background 0.4s ease, box-shadow 0.4s ease;
      }

      #sg-tab-dot.scanning {
        background: var(--sg-accent);
        animation: sg-ping 1.2s ease-in-out infinite;
      }
      #sg-tab-dot.safe     { background: var(--sg-safe);     box-shadow: 0 0 8px var(--sg-safe); }
      #sg-tab-dot.low      { background: var(--sg-low);      box-shadow: 0 0 8px var(--sg-low); }
      #sg-tab-dot.medium   { background: var(--sg-medium);   box-shadow: 0 0 8px var(--sg-medium); animation: sg-pulse-med 2s ease-in-out infinite; }
      #sg-tab-dot.high     { background: var(--sg-high);     box-shadow: 0 0 10px var(--sg-high); animation: sg-pulse-high 1.5s ease-in-out infinite; }
      #sg-tab-dot.critical { background: var(--sg-critical); box-shadow: 0 0 12px var(--sg-critical); animation: sg-pulse-crit 1s ease-in-out infinite; }

      @keyframes sg-ping {
        0%, 100% { transform: scale(1); opacity: 1; }
        50%       { transform: scale(1.4); opacity: 0.7; }
      }
      @keyframes sg-pulse-med {
        0%, 100% { box-shadow: 0 0 8px var(--sg-medium); }
        50%       { box-shadow: 0 0 16px var(--sg-medium); }
      }
      @keyframes sg-pulse-high {
        0%, 100% { box-shadow: 0 0 8px var(--sg-high); }
        50%       { box-shadow: 0 0 20px var(--sg-high); transform: scale(1.2); }
      }
      @keyframes sg-pulse-crit {
        0%, 100% { box-shadow: 0 0 8px var(--sg-critical); }
        50%       { box-shadow: 0 0 24px var(--sg-critical); transform: scale(1.3); }
      }

      /* ── Side panel ──────────────────────────────────────────────── */
      #sg-panel {
        position: fixed;
        top: 0;
        right: -380px;
        width: var(--sg-panel-w);
        height: 100vh;
        background: var(--sg-bg);
        border-left: 1px solid var(--sg-border);
        z-index: 2147483647;
        display: flex;
        flex-direction: column;
        box-shadow: var(--sg-shadow);
        transition: right 0.35s cubic-bezier(0.4, 0, 0.2, 1);
        font-family: var(--sg-font);
        overflow: hidden;
      }
      #sg-panel.sg-open { right: 0; }

      /* scan-line animation on header */
      #sg-panel::before {
        content: '';
        position: absolute;
        top: 0; left: 0; right: 0;
        height: 2px;
        background: linear-gradient(90deg, transparent, var(--sg-accent), var(--sg-accent2), transparent);
        z-index: 1;
      }

      /* ── Panel header ────────────────────────────────────────────── */
      .sg-header {
        background: var(--sg-surface);
        border-bottom: 1px solid var(--sg-border);
        padding: 14px 16px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-shrink: 0;
        position: relative;
      }

      .sg-header-left {
        display: flex;
        align-items: center;
        gap: 10px;
      }

      .sg-header-icon { font-size: 22px; filter: drop-shadow(0 0 8px rgba(0,212,255,0.5)); }

      .sg-header-title {
        font-size: 13px;
        font-weight: 700;
        color: var(--sg-accent);
        letter-spacing: 0.08em;
        text-transform: uppercase;
      }

      .sg-header-sub {
        font-size: 9px;
        color: var(--sg-muted);
        letter-spacing: 0.12em;
        text-transform: uppercase;
        margin-top: 1px;
      }

      .sg-close {
        cursor: pointer;
        color: var(--sg-muted);
        font-size: 18px;
        width: 28px;
        height: 28px;
        display: flex;
        align-items: center;
        justify-content: center;
        border-radius: 6px;
        transition: all 0.2s;
      }
      .sg-close:hover { color: var(--sg-critical); background: rgba(255,59,59,0.1); }

      /* ── Scrollable body ─────────────────────────────────────────── */
      .sg-body {
        flex: 1;
        overflow-y: auto;
        overflow-x: hidden;
        padding: 14px;
        display: flex;
        flex-direction: column;
        gap: 10px;
        scrollbar-width: thin;
        scrollbar-color: var(--sg-border) transparent;
      }
      .sg-body::-webkit-scrollbar { width: 3px; }
      .sg-body::-webkit-scrollbar-thumb { background: var(--sg-border); border-radius: 2px; }

      /* ── Scanning state ──────────────────────────────────────────── */
      #sg-scanning {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 16px;
        padding: 48px 20px;
        text-align: center;
      }

      .sg-scan-ring {
        position: relative;
        width: 64px;
        height: 64px;
      }

      .sg-scan-ring::before, .sg-scan-ring::after {
        content: '';
        position: absolute;
        border-radius: 50%;
        border: 2px solid transparent;
      }

      .sg-scan-ring::before {
        inset: 0;
        border-top-color: var(--sg-accent);
        border-right-color: var(--sg-accent);
        animation: sg-spin 1s linear infinite;
      }

      .sg-scan-ring::after {
        inset: 8px;
        border-bottom-color: var(--sg-accent2);
        border-left-color: var(--sg-accent2);
        animation: sg-spin 1.5s linear infinite reverse;
      }

      .sg-scan-core {
        position: absolute;
        inset: 20px;
        background: radial-gradient(circle, var(--sg-accent) 0%, transparent 70%);
        border-radius: 50%;
        animation: sg-ping 1.5s ease-in-out infinite;
      }

      @keyframes sg-spin { to { transform: rotate(360deg); } }

      .sg-scan-label {
        font-size: 12px;
        color: var(--sg-muted);
        font-family: var(--sg-mono);
      }

      .sg-scan-steps {
        display: flex;
        flex-direction: column;
        gap: 4px;
        width: 100%;
      }

      .sg-scan-step {
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 10px;
        color: var(--sg-muted);
        font-family: var(--sg-mono);
        padding: 3px 8px;
        border-radius: 4px;
        opacity: 0.5;
        transition: all 0.4s;
      }

      .sg-scan-step.active {
        color: var(--sg-accent);
        opacity: 1;
        background: rgba(0,212,255,0.06);
      }

      .sg-scan-step.done {
        color: var(--sg-safe);
        opacity: 0.9;
      }

      .sg-step-dot {
        width: 6px; height: 6px;
        border-radius: 50%;
        background: currentColor;
        flex-shrink: 0;
      }

      /* ── Risk hero card ──────────────────────────────────────────── */
      .sg-risk-hero {
        border-radius: var(--sg-radius);
        overflow: hidden;
        border: 1px solid var(--sg-border);
        position: relative;
      }

      .sg-risk-glow {
        position: absolute;
        inset: 0;
        pointer-events: none;
        opacity: 0.07;
      }

      .sg-risk-topbar { height: 3px; width: 100%; }

      .sg-risk-body {
        background: var(--sg-surface);
        padding: 16px;
        display: flex;
        align-items: center;
        gap: 14px;
      }

      .sg-risk-emoji {
        font-size: 36px;
        filter: drop-shadow(0 0 10px rgba(255,255,255,0.2));
        animation: sg-enter 0.5s ease;
      }

      @keyframes sg-enter {
        from { transform: scale(0.6); opacity: 0; }
        to   { transform: scale(1); opacity: 1; }
      }

      .sg-risk-info { flex: 1; }

      .sg-risk-level-text {
        font-size: 20px;
        font-weight: 800;
        letter-spacing: 0.04em;
        line-height: 1;
      }

      .sg-risk-desc {
        font-size: 11px;
        color: var(--sg-muted);
        margin-top: 4px;
        line-height: 1.4;
      }

      .sg-risk-score-wrap { text-align: right; }

      .sg-risk-score-num {
        font-family: var(--sg-mono);
        font-size: 28px;
        font-weight: 700;
        line-height: 1;
      }

      .sg-risk-score-sub {
        font-size: 9px;
        color: var(--sg-muted);
        text-transform: uppercase;
        letter-spacing: 0.1em;
        margin-top: 2px;
      }

      /* confidence bar */
      .sg-conf-bar-wrap {
        padding: 0 16px 14px;
        background: var(--sg-surface);
      }

      .sg-conf-row {
        display: flex;
        justify-content: space-between;
        font-size: 9px;
        color: var(--sg-muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin-bottom: 5px;
      }

      .sg-conf-track {
        height: 4px;
        background: var(--sg-surface2);
        border-radius: 2px;
        overflow: hidden;
      }

      .sg-conf-fill {
        height: 100%;
        border-radius: 2px;
        background: linear-gradient(90deg, var(--sg-accent2), var(--sg-accent));
        transition: width 1s ease;
      }

      /* ── URL pill ────────────────────────────────────────────────── */
      .sg-url-pill {
        background: var(--sg-surface);
        border: 1px solid var(--sg-border);
        border-radius: 8px;
        padding: 8px 12px;
        font-family: var(--sg-mono);
        font-size: 10px;
        color: var(--sg-muted);
        word-break: break-all;
        line-height: 1.5;
        display: flex;
        align-items: flex-start;
        gap: 6px;
      }

      .sg-url-icon { flex-shrink: 0; margin-top: 1px; }

      /* ── Section heading ─────────────────────────────────────────── */
      .sg-section-head {
        font-size: 9px;
        font-weight: 700;
        color: var(--sg-muted);
        text-transform: uppercase;
        letter-spacing: 0.14em;
        display: flex;
        align-items: center;
        gap: 6px;
      }

      .sg-section-head::after {
        content: '';
        flex: 1;
        height: 1px;
        background: var(--sg-border);
      }

      /* ── Module bars ─────────────────────────────────────────────── */
      .sg-modules {
        background: var(--sg-surface);
        border: 1px solid var(--sg-border);
        border-radius: var(--sg-radius);
        padding: 12px 14px;
        display: flex;
        flex-direction: column;
        gap: 9px;
      }

      .sg-mod-row {
        display: flex;
        align-items: center;
        gap: 8px;
      }

      .sg-mod-name {
        width: 80px;
        font-size: 10px;
        color: #8BACD4;
        flex-shrink: 0;
      }

      .sg-mod-track {
        flex: 1;
        height: 5px;
        background: var(--sg-surface2);
        border-radius: 3px;
        overflow: hidden;
      }

      .sg-mod-fill {
        height: 100%;
        border-radius: 3px;
        width: 0;
        transition: width 0.8s cubic-bezier(0.4, 0, 0.2, 1);
      }

      .sg-mod-pct {
        width: 32px;
        font-family: var(--sg-mono);
        font-size: 10px;
        color: var(--sg-muted);
        text-align: right;
        flex-shrink: 0;
      }

      /* ── Reasons ─────────────────────────────────────────────────── */
      .sg-reasons {
        background: var(--sg-surface);
        border: 1px solid var(--sg-border);
        border-radius: var(--sg-radius);
        overflow: hidden;
      }

      .sg-reason-item {
        display: flex;
        gap: 10px;
        align-items: flex-start;
        padding: 8px 12px;
        border-bottom: 1px solid rgba(27,58,106,0.5);
        font-size: 11px;
        color: #9BB8D8;
        line-height: 1.45;
        transition: background 0.2s;
      }
      .sg-reason-item:last-child { border-bottom: none; }
      .sg-reason-item:hover { background: rgba(0,212,255,0.04); }

      .sg-reason-icon { flex-shrink: 0; margin-top: 1px; font-size: 12px; }

      /* ── Badges ──────────────────────────────────────────────────── */
      .sg-badges {
        display: flex;
        flex-wrap: wrap;
        gap: 5px;
      }

      .sg-badge {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        padding: 3px 9px;
        border-radius: 20px;
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 0.05em;
        text-transform: uppercase;
      }

      .sg-badge.critical { background: rgba(255,59,59,0.12);  color: #FF6B6B; border: 1px solid rgba(255,59,59,0.3); }
      .sg-badge.high     { background: rgba(255,107,53,0.12); color: #FF9066; border: 1px solid rgba(255,107,53,0.3); }
      .sg-badge.medium   { background: rgba(255,193,7,0.12);  color: #FFD54F; border: 1px solid rgba(255,193,7,0.3); }
      .sg-badge.safe     { background: rgba(0,230,118,0.12);  color: #69F0AE; border: 1px solid rgba(0,230,118,0.3); }
      .sg-badge.info     { background: rgba(0,212,255,0.12);  color: #80DEEA; border: 1px solid rgba(0,212,255,0.3); }
      .sg-badge.purple   { background: rgba(123,97,255,0.12); color: #B39DDB; border: 1px solid rgba(123,97,255,0.3); }

      /* ── Education card ──────────────────────────────────────────── */
      .sg-edu-card {
        background: linear-gradient(135deg, rgba(123,97,255,0.08) 0%, rgba(0,212,255,0.05) 100%);
        border: 1px solid rgba(123,97,255,0.25);
        border-radius: var(--sg-radius);
        overflow: hidden;
      }

      .sg-edu-header {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 10px 12px;
        background: rgba(123,97,255,0.08);
        border-bottom: 1px solid rgba(123,97,255,0.15);
        cursor: pointer;
        user-select: none;
      }

      .sg-edu-emoji { font-size: 16px; }

      .sg-edu-title {
        flex: 1;
        font-size: 11px;
        font-weight: 700;
        color: #B39DDB;
        letter-spacing: 0.03em;
      }

      .sg-edu-toggle {
        font-size: 10px;
        color: var(--sg-muted);
        transition: transform 0.3s;
      }
      .sg-edu-toggle.open { transform: rotate(180deg); }

      .sg-edu-body {
        padding: 10px 12px 12px;
        display: none;
      }
      .sg-edu-body.visible { display: block; }

      .sg-edu-text {
        font-size: 11px;
        color: #9BB8D8;
        line-height: 1.6;
        margin-bottom: 10px;
      }

      .sg-edu-tip {
        display: flex;
        gap: 8px;
        align-items: flex-start;
        background: rgba(0,212,255,0.06);
        border-left: 2px solid var(--sg-accent);
        border-radius: 0 6px 6px 0;
        padding: 7px 10px;
        font-size: 10px;
        color: #80DEEA;
        line-height: 1.5;
      }

      /* ── Brand alert ─────────────────────────────────────────────── */
      .sg-brand-alert {
        background: rgba(255,59,59,0.07);
        border: 1px solid rgba(255,59,59,0.25);
        border-radius: var(--sg-radius);
        padding: 10px 12px;
      }

      .sg-brand-title {
        font-size: 11px;
        font-weight: 700;
        color: #FF6B6B;
        margin-bottom: 7px;
        display: flex;
        align-items: center;
        gap: 5px;
      }

      .sg-brand-row {
        display: flex;
        align-items: baseline;
        gap: 6px;
        font-size: 10px;
        color: #9BB8D8;
        margin-bottom: 3px;
      }

      .sg-brand-label { color: var(--sg-muted); flex-shrink: 0; }
      .sg-brand-val-bad  { color: #FF6B6B; font-family: var(--sg-mono); font-size: 9px; }
      .sg-brand-val-good { color: #69F0AE; font-family: var(--sg-mono); font-size: 9px; }

      /* ── Meta row ────────────────────────────────────────────────── */
      .sg-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
      }

      .sg-meta-chip {
        display: flex;
        align-items: center;
        gap: 4px;
        background: var(--sg-surface);
        border: 1px solid var(--sg-border);
        border-radius: 20px;
        padding: 3px 9px;
        font-size: 10px;
        color: var(--sg-muted);
        font-family: var(--sg-mono);
      }

      /* ── Footer ──────────────────────────────────────────────────── */
      .sg-footer {
        flex-shrink: 0;
        padding: 10px 14px;
        border-top: 1px solid var(--sg-border);
        background: var(--sg-surface);
        display: flex;
        gap: 8px;
      }

      .sg-btn {
        flex: 1;
        padding: 8px 12px;
        border: none;
        border-radius: 8px;
        font-size: 11px;
        font-weight: 600;
        font-family: var(--sg-font);
        cursor: pointer;
        transition: all 0.2s;
        letter-spacing: 0.02em;
      }
      .sg-btn:hover { transform: translateY(-1px); }
      .sg-btn:active { transform: translateY(0); }

      .sg-btn-primary {
        background: linear-gradient(135deg, rgba(0,212,255,0.15), rgba(123,97,255,0.15));
        color: var(--sg-accent);
        border: 1px solid rgba(0,212,255,0.3);
      }
      .sg-btn-primary:hover { background: linear-gradient(135deg, rgba(0,212,255,0.25), rgba(123,97,255,0.25)); }

      .sg-btn-ghost {
        background: transparent;
        color: var(--sg-muted);
        border: 1px solid var(--sg-border);
      }
      .sg-btn-ghost:hover { color: var(--sg-text); border-color: var(--sg-muted); }

      /* ── Banner (HIGH/CRITICAL) ───────────────────────────────────── */
      #sg-banner {
        position: fixed;
        top: 0; left: 0; right: 0;
        z-index: 2147483645;
        padding: 0;
        transform: translateY(-100%);
        transition: transform 0.4s cubic-bezier(0.4, 0, 0.2, 1);
      }
      #sg-banner.visible { transform: translateY(0); }

      .sg-banner-inner {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 9px 16px;
        font-family: var(--sg-font);
        font-size: 12px;
        border-bottom: 1px solid transparent;
      }

      .sg-banner-icon { font-size: 16px; flex-shrink: 0; }

      .sg-banner-text { flex: 1; line-height: 1.4; }
      .sg-banner-text strong { font-weight: 700; }

      .sg-banner-close {
        cursor: pointer;
        opacity: 0.7;
        font-size: 16px;
        flex-shrink: 0;
        padding: 2px 4px;
        border-radius: 4px;
        transition: opacity 0.2s;
      }
      .sg-banner-close:hover { opacity: 1; }

      .sg-banner-view {
        cursor: pointer;
        font-size: 10px;
        font-weight: 700;
        padding: 3px 8px;
        border-radius: 4px;
        border: 1px solid currentColor;
        opacity: 0.85;
        flex-shrink: 0;
        transition: opacity 0.2s;
        background: transparent;
        font-family: var(--sg-font);
      }
      .sg-banner-view:hover { opacity: 1; }

      .sg-hidden { display: none !important; }
    `;
    document.head.appendChild(s);
  }

  // ── Build DOM ─────────────────────────────────────────────────────────────
  function buildUI() {
    // Trigger tab
    const trigger = document.createElement("div");
    trigger.id = "sg-trigger";
    trigger.innerHTML = `
      <div id="sg-tab-btn" title="SPECTRA-GUARD — Click to open threat panel">
        <span id="sg-tab-logo">🛡️</span>
        <span id="sg-tab-label">SG</span>
        <span id="sg-tab-dot" class="scanning"></span>
      </div>
    `;

    // Side panel
    const panel = document.createElement("div");
    panel.id = "sg-panel";
    panel.innerHTML = `
      <div class="sg-header">
        <div class="sg-header-left">
          <span class="sg-header-icon">🛡️</span>
          <div>
            <div class="sg-header-title">SPECTRA-GUARD</div>
            <div class="sg-header-sub">AI Threat Analysis · 6 Models</div>
          </div>
        </div>
        <span class="sg-close" id="sg-close-btn" title="Close panel">✕</span>
      </div>
      <div class="sg-body" id="sg-body">
        <div id="sg-scanning">
          <div class="sg-scan-ring"><div class="sg-scan-core"></div></div>
          <div class="sg-scan-label">Analyzing site with AI...</div>
          <div class="sg-scan-steps">
            <div class="sg-scan-step active" id="sg-step-1"><span class="sg-step-dot"></span>URL feature extraction</div>
            <div class="sg-scan-step" id="sg-step-2"><span class="sg-step-dot"></span>Brand registry check</div>
            <div class="sg-scan-step" id="sg-step-3"><span class="sg-step-dot"></span>Graph trust analysis</div>
            <div class="sg-scan-step" id="sg-step-4"><span class="sg-step-dot"></span>Transformer NLP scan</div>
            <div class="sg-scan-step" id="sg-step-5"><span class="sg-step-dot"></span>Autoencoder anomaly detection</div>
            <div class="sg-scan-step" id="sg-step-6"><span class="sg-step-dot"></span>Ensemble fusion</div>
          </div>
        </div>
        <div id="sg-result" class="sg-hidden"></div>
      </div>
      <div class="sg-footer" id="sg-footer" style="display:none">
        <button class="sg-btn sg-btn-primary" id="sg-btn-report">Full Report</button>
        <button class="sg-btn sg-btn-ghost" id="sg-btn-rescan">↺ Rescan</button>
        <button class="sg-btn sg-btn-ghost" id="sg-btn-dismiss">Dismiss</button>
      </div>
    `;

    // Banner
    const banner = document.createElement("div");
    banner.id = "sg-banner";

    document.body.appendChild(trigger);
    document.body.appendChild(panel);
    document.body.appendChild(banner);

    // Wire events
    trigger.addEventListener("click", () => togglePanel());
    document.getElementById("sg-close-btn").addEventListener("click", () => togglePanel(false));
    document.getElementById("sg-btn-dismiss").addEventListener("click", () => {
      trigger.remove(); panel.remove(); banner.remove();
    });
    document.getElementById("sg-btn-rescan").addEventListener("click", () => {
      document.getElementById("sg-result").classList.add("sg-hidden");
      document.getElementById("sg-scanning").classList.remove("sg-hidden");
      document.getElementById("sg-footer").style.display = "none";
      resetScanSteps();
      sendPageContent();
    });
    document.getElementById("sg-btn-report").addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "OPEN_POPUP" });
    });

    // Animate scan steps
    animateScanSteps();
  }

  function togglePanel(force) {
    const panel = document.getElementById("sg-panel");
    if (!panel) return;
    panelOpen = force !== undefined ? force : !panelOpen;
    panel.classList.toggle("sg-open", panelOpen);
  }

  function resetScanSteps() {
    for (let i = 1; i <= 6; i++) {
      const el = document.getElementById(`sg-step-${i}`);
      if (el) { el.className = "sg-scan-step"; }
    }
    const step1 = document.getElementById("sg-step-1");
    if (step1) step1.classList.add("active");
  }

  function animateScanSteps() {
    const delays = [0, 400, 800, 1200, 1700, 2200];
    delays.forEach((delay, i) => {
      setTimeout(() => {
        const prev = document.getElementById(`sg-step-${i}`);
        const cur  = document.getElementById(`sg-step-${i + 1}`);
        if (prev) { prev.classList.remove("active"); prev.classList.add("done"); prev.querySelector(".sg-step-dot").textContent = ""; prev.innerHTML = '<span class="sg-step-dot"></span>' + prev.textContent.trim(); }
        if (cur)  cur.classList.add("active");
      }, delay + 300);
    });
  }

  // ── Risk colour helpers ───────────────────────────────────────────────────
  const RISK = {
    CRITICAL: { color: "var(--sg-critical)", icon: "🚨", cls: "critical", desc: "Critical threat — Do NOT proceed" },
    HIGH:     { color: "var(--sg-high)",     icon: "⚠️",  cls: "high",     desc: "High risk — Likely phishing or fraud" },
    MEDIUM:   { color: "var(--sg-medium)",   icon: "⚡",  cls: "medium",   desc: "Medium risk — Verify before proceeding" },
    LOW:      { color: "var(--sg-low)",      icon: "ℹ️",  cls: "low",      desc: "Low risk — Minor concerns detected" },
    SAFE:     { color: "var(--sg-safe)",     icon: "✅",  cls: "safe",     desc: "Safe — No threats detected" },
  };

  function barColor(pct) {
    if (pct >= 65) return "var(--sg-critical)";
    if (pct >= 45) return "var(--sg-high)";
    if (pct >= 25) return "var(--sg-medium)";
    return "var(--sg-safe)";
  }

  function reasonIcon(reason) {
    const r = reason.toLowerCase();
    if (r.includes("brand") || r.includes("impersonat")) return "🎭";
    if (r.includes("ip address") || r.includes("ip-address")) return "🌐";
    if (r.includes("typosquat") || r.includes("lookalike")) return "⌨️";
    if (r.includes("credential") || r.includes("password") || r.includes("otp")) return "🔑";
    if (r.includes("urgency") || r.includes("suspend") || r.includes("act now")) return "⏰";
    if (r.includes("entropy") || r.includes("random")) return "🤖";
    if (r.includes("anomaly") || r.includes("unusual")) return "🔬";
    if (r.includes("keyword") || r.includes("phrase")) return "📝";
    if (r.includes("domain") || r.includes("tld")) return "🌍";
    if (r.includes("threat") || r.includes("phishtank") || r.includes("virus")) return "☠️";
    return "▸";
  }

  // ── Render full result ────────────────────────────────────────────────────
  function renderResult(result) {
    const scanEl   = document.getElementById("sg-scanning");
    const resultEl = document.getElementById("sg-result");
    const footerEl = document.getElementById("sg-footer");
    if (!resultEl) return;

    if (scanEl) scanEl.classList.add("sg-hidden");
    resultEl.classList.remove("sg-hidden");
    resultEl.textContent = "";
    if (footerEl) footerEl.style.display = "flex";

    const level   = result.risk_level || "SAFE";
    const cfg     = RISK[level] || RISK.SAFE;
    const score   = Math.round((result.final_score || 0) * 100);
    const conf    = Math.round((result.confidence || 0) * 100);
    const modules = result.module_scores || {};
    const details = result.details || {};

    // ── 1. Risk hero ──────────────────────────────────────────────────────
    const hero = document.createElement("div");
    hero.className = "sg-risk-hero";
    hero.innerHTML = `
      <div class="sg-risk-topbar" style="background:${cfg.color}"></div>
      <div class="sg-risk-glow" style="background:radial-gradient(ellipse at 50% 0%, ${cfg.color} 0%, transparent 70%)"></div>
      <div class="sg-risk-body">
        <div class="sg-risk-emoji">${cfg.icon}</div>
        <div class="sg-risk-info">
          <div class="sg-risk-level-text" style="color:${cfg.color}">${level}</div>
          <div class="sg-risk-desc">${cfg.desc}</div>
        </div>
        <div class="sg-risk-score-wrap">
          <div class="sg-risk-score-num" style="color:${cfg.color}">${score}%</div>
          <div class="sg-risk-score-sub">Risk Score</div>
        </div>
      </div>
      <div class="sg-conf-bar-wrap">
        <div class="sg-conf-row">
          <span>AI Confidence</span>
          <span style="color:${cfg.color}">${conf}%</span>
        </div>
        <div class="sg-conf-track">
          <div class="sg-conf-fill" id="sg-conf-fill" style="width:0%"></div>
        </div>
      </div>
    `;
    resultEl.appendChild(hero);
    setTimeout(() => {
      const fill = document.getElementById("sg-conf-fill");
      if (fill) fill.style.width = conf + "%";
    }, 100);

    // ── 2. URL ────────────────────────────────────────────────────────────
    const urlEl = document.createElement("div");
    urlEl.className = "sg-url-pill";
    const displayUrl = (result.url || window.location.href).replace(/^https?:\/\//, "");
    const isHTTPS = (result.url || window.location.href).startsWith("https");
    urlEl.innerHTML = `<span class="sg-url-icon">${isHTTPS ? "🔒" : "🔓"}</span><span style="color:${isHTTPS ? "var(--sg-muted)" : "var(--sg-high)"}">${displayUrl}</span>`;
    resultEl.appendChild(urlEl);

    // ── 3. Threat badges ──────────────────────────────────────────────────
    const badgeData = [];
    if (details.brand_impersonation) badgeData.push({ text: "Brand Impersonation", cls: "critical", icon: "🎭" });
    if (details.typosquatting_score > 0.6) badgeData.push({ text: "Typosquatting", cls: "high", icon: "⌨️" });
    if (details.is_anomaly) badgeData.push({ text: "Anomalous URL", cls: "high", icon: "🤖" });
    if (details.domain_age && details.domain_age < 30) badgeData.push({ text: `New Domain (${details.domain_age}d)`, cls: "medium", icon: "📅" });
    if (!isHTTPS) badgeData.push({ text: "No HTTPS", cls: "medium", icon: "🔓" });
    if (result.offline_mode) badgeData.push({ text: "Offline Mode", cls: "info", icon: "📡" });
    if (details.ti_flagged) badgeData.push({ text: "Threat Intel Hit", cls: "critical", icon: "☠️" });
    if (level === "SAFE") badgeData.push({ text: "Clean Site", cls: "safe", icon: "✅" });
    if (result.agreement > 0.8 && level !== "SAFE") badgeData.push({ text: "High Consensus", cls: "purple", icon: "🤝" });

    if (badgeData.length) {
      const badgeWrap = document.createElement("div");
      badgeWrap.className = "sg-badges";
      badgeData.forEach(({ text, cls, icon }) => {
        const b = document.createElement("span");
        b.className = `sg-badge ${cls}`;
        b.textContent = `${icon} ${text}`;
        badgeWrap.appendChild(b);
      });
      resultEl.appendChild(badgeWrap);
    }

    // ── 4. Brand alert ────────────────────────────────────────────────────
    if (details.brand_impersonation && details.impersonated_brand) {
      const ba = document.createElement("div");
      ba.className = "sg-brand-alert";
      ba.innerHTML = `<div class="sg-brand-title">🎭 Brand Impersonation Detected</div>`;
      const rows = [
        ["Impersonating", details.impersonated_brand, "bad"],
        ["Actual domain", details.actual_domain, "bad"],
        ["Official domains", (details.official_domains || []).join(", "), "good"],
      ];
      rows.forEach(([label, val, type]) => {
        const r = document.createElement("div");
        r.className = "sg-brand-row";
        const lbl = document.createElement("span");
        lbl.className = "sg-brand-label";
        lbl.textContent = label + ":";
        const v = document.createElement("span");
        v.className = type === "bad" ? "sg-brand-val-bad" : "sg-brand-val-good";
        v.textContent = val || "—";
        r.appendChild(lbl);
        r.appendChild(v);
        ba.appendChild(r);
      });
      if (details.typosquatting_score > 0.6) {
        const ts = document.createElement("div");
        ts.className = "sg-brand-row";
        ts.innerHTML = `<span class="sg-brand-label">Similarity:</span><span class="sg-brand-val-bad">${Math.round(details.typosquatting_score * 100)}% similar to real domain</span>`;
        ba.appendChild(ts);
      }
      resultEl.appendChild(ba);
    }

    // ── 5. Analysis breakdown ─────────────────────────────────────────────
    const modHead = document.createElement("div");
    modHead.className = "sg-section-head";
    modHead.textContent = "Analysis Breakdown";
    resultEl.appendChild(modHead);

    const modBox = document.createElement("div");
    modBox.className = "sg-modules";
    const modList = [
      { name: "URL Analysis",   key: "url",    icon: "🔗" },
      { name: "Content NLP",    key: "nlp",    icon: "📝" },
      { name: "Brand Intel",    key: "brand",  icon: "🎭" },
      { name: "Graph Trust",    key: "graph",  icon: "🕸️" },
      { name: "Anomaly AI",     key: "anomaly",icon: "🤖" },
    ];
    modList.forEach(({ name, key, icon }) => {
      const pct = Math.round((modules[key] || 0) * 100);
      const row = document.createElement("div");
      row.className = "sg-mod-row";
      row.innerHTML = `
        <div class="sg-mod-name">${icon} ${name}</div>
        <div class="sg-mod-track">
          <div class="sg-mod-fill" data-pct="${pct}" style="width:0%;background:${barColor(pct)}"></div>
        </div>
        <div class="sg-mod-pct">${pct}%</div>
      `;
      modBox.appendChild(row);
    });
    resultEl.appendChild(modBox);

    // Animate bars after render
    setTimeout(() => {
      modBox.querySelectorAll(".sg-mod-fill").forEach(el => {
        el.style.width = el.dataset.pct + "%";
      });
    }, 150);

    // ── 6. Detection signals ──────────────────────────────────────────────
    const reasons = (result.reasons || []).filter(r => r && !r.includes("No ") && r.length > 5);
    if (reasons.length) {
      const rHead = document.createElement("div");
      rHead.className = "sg-section-head";
      rHead.textContent = "Detection Signals";
      resultEl.appendChild(rHead);

      const rBox = document.createElement("div");
      rBox.className = "sg-reasons";
      reasons.slice(0, 8).forEach(r => {
        const item = document.createElement("div");
        item.className = "sg-reason-item";
        const icon = document.createElement("span");
        icon.className = "sg-reason-icon";
        icon.textContent = reasonIcon(r);
        const txt = document.createElement("span");
        txt.textContent = r;
        item.appendChild(icon);
        item.appendChild(txt);
        rBox.appendChild(item);
      });
      resultEl.appendChild(rBox);
    }

    // ── 7. Education card ─────────────────────────────────────────────────
    const eduKey = getEducationKey(result);
    const edu = EDUCATION[eduKey];
    const eduCard = document.createElement("div");
    eduCard.className = "sg-edu-card";
    const eduBody = document.createElement("div");
    eduBody.className = "sg-edu-body";
    eduBody.innerHTML = `
      <p class="sg-edu-text">${edu.body}</p>
      <div class="sg-edu-tip">💡 <span>${edu.tip}</span></div>
    `;
    const eduToggle = document.createElement("span");
    eduToggle.className = "sg-edu-toggle";
    eduToggle.textContent = "▾";
    const eduHeader = document.createElement("div");
    eduHeader.className = "sg-edu-header";
    eduHeader.innerHTML = `<span class="sg-edu-emoji">${edu.icon}</span><span class="sg-edu-title">${edu.title}</span>`;
    eduHeader.appendChild(eduToggle);
    eduHeader.addEventListener("click", () => {
      const isOpen = eduBody.classList.toggle("visible");
      eduToggle.classList.toggle("open", isOpen);
    });
    // Auto-open for threats
    if (level === "CRITICAL" || level === "HIGH") {
      eduBody.classList.add("visible");
      eduToggle.classList.add("open");
    }
    eduCard.appendChild(eduHeader);
    eduCard.appendChild(eduBody);
    resultEl.appendChild(eduCard);

    // ── 8. Scan meta ──────────────────────────────────────────────────────
    const meta = document.createElement("div");
    meta.className = "sg-meta";
    const chips = [];
    if (result.scan_time_ms) chips.push(`⏱ ${result.scan_time_ms}ms`);
    if (result.agreement != null) chips.push(`🤝 ${Math.round(result.agreement * 100)}% consensus`);
    if (result.model_contributions) chips.push(`🧠 6 AI Models`);
    chips.push(level === "SAFE" ? "✅ No threats" : `🚨 ${reasons.length} signal${reasons.length !== 1 ? "s" : ""}`);
    chips.forEach(c => {
      const chip = document.createElement("div");
      chip.className = "sg-meta-chip";
      chip.textContent = c;
      meta.appendChild(chip);
    });
    resultEl.appendChild(meta);
  }

  // ── Update tab dot ────────────────────────────────────────────────────────
  function updateTabDot(level) {
    const dot = document.getElementById("sg-tab-dot");
    if (!dot) return;
    dot.className = "sg-tab-dot " + (level || "scanning").toLowerCase();
  }

  // ── Show top banner ───────────────────────────────────────────────────────
  function showBanner(result) {
    const banner = document.getElementById("sg-banner");
    if (!banner || document.getElementById("sg-banner-inner")) return;

    const level = result.risk_level;
    const isHigh = level === "CRITICAL" || level === "HIGH";
    if (!isHigh) return; // Only banner for serious threats

    const cfg = RISK[level] || RISK.HIGH;
    const mainReason = (result.reasons || [])[0] || "Suspicious activity detected";

    banner.innerHTML = `
      <div class="sg-banner-inner" style="background:${level === "CRITICAL" ? "rgba(255,59,59,0.92)" : "rgba(255,107,53,0.9)"};color:#fff;border-color:rgba(255,255,255,0.15);">
        <span class="sg-banner-icon">${cfg.icon}</span>
        <span class="sg-banner-text"><strong>${level} RISK:</strong> ${mainReason}</span>
        <button class="sg-banner-view" style="color:#fff" id="sg-banner-view-btn">Details ▸</button>
        <span class="sg-banner-close" id="sg-banner-close-btn">✕</span>
      </div>
    `;

    requestAnimationFrame(() => banner.classList.add("visible"));

    document.getElementById("sg-banner-close-btn").addEventListener("click", () => {
      banner.classList.remove("visible");
    });
    document.getElementById("sg-banner-view-btn").addEventListener("click", () => {
      togglePanel(true);
      banner.classList.remove("visible");
    });

    // Auto-dismiss after 8s for HIGH (not CRITICAL)
    if (level !== "CRITICAL") {
      setTimeout(() => banner.classList.remove("visible"), 8000);
    }
  }

  // ── Text extraction ───────────────────────────────────────────────────────
  function extractPageText() {
    const skip = new Set(["SCRIPT","STYLE","NOSCRIPT","SVG","IFRAME","HEAD"]);
    const walker = document.createTreeWalker(
      document.body || document.documentElement, NodeFilter.SHOW_TEXT,
      { acceptNode(n) {
        if (!n.parentElement) return NodeFilter.FILTER_REJECT;
        if (skip.has(n.parentElement.tagName)) return NodeFilter.FILTER_REJECT;
        const s = window.getComputedStyle(n.parentElement);
        if (s.display === "none" || s.visibility === "hidden") return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }}
    );
    const chunks = []; let total = 0;
    while (walker.nextNode()) {
      const t = walker.currentNode.nodeValue?.trim();
      if (t && t.length > 2) { chunks.push(t); total += t.length; if (total >= MAX_TEXT) break; }
    }
    return chunks.join(" ").slice(0, MAX_TEXT);
  }

  function extractHighSignal() {
    const sels = ["h1","h2","h3","title",'meta[name="description"]','meta[property="og:title"]',"label","button","a",".login-title",".page-title"];
    const parts = [];
    sels.forEach(sel => document.querySelectorAll(sel).forEach(el => {
      const t = el.textContent?.trim() || el.getAttribute("content") || "";
      if (t) parts.push(t);
    }));
    return parts.join(" ").slice(0, 3000);
  }

  function detectBehavioralSignals() {
    const sig = { hasPasswordField:false, hasOtpField:false, hasCreditCardField:false,
                  formActionExternal:false, formCount:0,
                  iframeCount: document.querySelectorAll("iframe").length, externalLinks:0 };
    document.querySelectorAll("form").forEach(f => {
      sig.formCount++;
      if (f.querySelector('input[type="password"]')) sig.hasPasswordField = true;
      if (f.querySelector('input[name*="otp" i],input[placeholder*="otp" i]')) sig.hasOtpField = true;
      if (f.querySelector('input[name*="card" i],input[name*="cvv" i]')) sig.hasCreditCardField = true;
      const a = f.getAttribute("action");
      if (a && !a.startsWith("/") && !a.startsWith(window.location.origin)) sig.formActionExternal = true;
    });
    document.querySelectorAll('a[href^="http"]').forEach(l => {
      try { if (new URL(l.href).hostname !== location.hostname) sig.externalLinks++; } catch {}
    });
    return sig;
  }

  // ── Send & receive ────────────────────────────────────────────────────────
  function sendPageContent() {
    chrome.runtime.sendMessage({
      type: "PAGE_CONTENT",
      url: location.href,
      pageText: (extractHighSignal() + " " + extractPageText()).trim(),
      pageTitle: document.title || "",
      behavioralSignals: detectBehavioralSignals(),
    }, (res) => {
      if (chrome.runtime.lastError) return;
      if (res?.result) handleResult(res.result);
    });
  }

  function handleResult(result) {
    if (result.should_block) return; // background handles redirect
    currentResult = result;
    scanComplete = true;

    updateTabDot(result.risk_level);
    renderResult(result);
    showBanner(result);

    // Auto-open panel for critical threats
    if (result.risk_level === "CRITICAL") {
      setTimeout(() => togglePanel(true), 500);
    }
  }

  // Listen for pushed results
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === "SCAN_RESULT") handleResult(msg.result);
  });

  // ── Boot ──────────────────────────────────────────────────────────────────
  function init() {
    injectStyles();
    buildUI();
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", () => setTimeout(sendPageContent, 600));
    } else {
      setTimeout(sendPageContent, 600);
    }
  }

  init();
})();
