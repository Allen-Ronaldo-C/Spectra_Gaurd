/**
 * SPECTRA-GUARD — Elite Popup v4.0
 */

const RISK_CFG = {
  CRITICAL: { icon:"🚨", color:"#FF3B3B", desc:"Critical threat — Do NOT proceed",      bg:"rgba(255,59,59,0.08)"  },
  HIGH:     { icon:"⚠️",  color:"#FF6B35", desc:"High risk — Likely phishing or fraud",  bg:"rgba(255,107,53,0.08)" },
  MEDIUM:   { icon:"⚡",  color:"#FFC107", desc:"Medium risk — Verify before proceeding",bg:"rgba(255,193,7,0.08)"  },
  LOW:      { icon:"ℹ️",  color:"#4CAF50", desc:"Low risk — Minor concerns detected",    bg:"rgba(76,175,80,0.08)"  },
  SAFE:     { icon:"✅",  color:"#00E676", desc:"Safe — No threats detected",            bg:"rgba(0,230,118,0.08)"  },
};

const EDUCATION = {
  brand_impersonation: {
    icon:"🎭", title:"What is Brand Impersonation?",
    body:"Attackers clone the look of trusted brands to steal your credentials. The page looks real but the domain is fake — any data you enter goes straight to criminals.",
    tip:"Always check the address bar. Official sites never ask you to verify via unknown links."
  },
  phishing: {
    icon:"🎣", title:"What is Phishing?",
    body:"Phishing tricks you into revealing passwords, OTPs, or card numbers by pretending to be someone you trust — your bank, employer, or government agency.",
    tip:"Legitimate organisations NEVER ask for your OTP, PIN, or full password via a link."
  },
  typosquatting: {
    icon:"⌨️", title:"What is Typosquatting?",
    body:"Criminals register domains that look almost identical — swapping letters, adding hyphens, or using look-alike characters to fool you at a glance.",
    tip:"Bookmark important sites. Never reach them through links in messages or emails."
  },
  urgency: {
    icon:"⏰", title:"Urgency Manipulation",
    body:"Phrases like 'Your account will be suspended in 24 hours!' are designed to panic you into acting without thinking — the hallmark of social engineering.",
    tip:"Pause and verify. Real organisations give you time. Feeling rushed is a red flag."
  },
  credential_harvesting: {
    icon:"🔑", title:"Credential Harvesting",
    body:"This page has a form designed to capture your username, password, OTP or card details and send them to attackers, even if it looks completely real.",
    tip:"Enable 2FA everywhere. A password manager won't autofill on fake sites."
  },
  ip_address: {
    icon:"🌐", title:"IP Address Trick",
    body:"Legitimate websites use domain names. Using a raw IP address is a classic sign of a temporary phishing server that hasn't bothered to register a domain.",
    tip:"Never trust sites showing only a raw IP address in the address bar."
  },
  anomaly: {
    icon:"🤖", title:"AI-Detected Anomaly",
    body:"Our autoencoder AI flagged this URL as statistically abnormal — its structure doesn't match any legitimate site patterns from millions of training examples.",
    tip:"Overly complex URLs with random-looking strings are almost never legitimate."
  },
  default: {
    icon:"🛡️", title:"Why Block This Site?",
    body:"Multiple AI models flagged this website. Phishing sites steal banking credentials, personal data, or install malware that can compromise your entire device.",
    tip:"When in doubt, close the tab. No legitimate site is worth the risk of identity theft."
  }
};

function getEduKey(result) {
  const d = result.details || {};
  if (d.brand_impersonation) return "brand_impersonation";
  if (d.typosquatting_score > 0.6) return "typosquatting";
  const r = (result.reasons || []).join(" ").toLowerCase();
  if (r.includes("ip address")) return "ip_address";
  if (r.includes("credential") || r.includes("password") || r.includes("otp")) return "credential_harvesting";
  if (r.includes("urgency") || r.includes("suspend")) return "urgency";
  if (d.is_anomaly) return "anomaly";
  if (result.risk_level === "CRITICAL" || result.risk_level === "HIGH") return "phishing";
  return "default";
}

function barColor(pct) {
  if (pct >= 65) return "#FF3B3B";
  if (pct >= 45) return "#FF6B35";
  if (pct >= 25) return "#FFC107";
  return "#00E676";
}

function reasonIcon(r) {
  r = r.toLowerCase();
  if (r.includes("brand")||r.includes("impersonat")) return "🎭";
  if (r.includes("ip address")) return "🌐";
  if (r.includes("typosquat")) return "⌨️";
  if (r.includes("credential")||r.includes("password")||r.includes("otp")) return "🔑";
  if (r.includes("urgency")||r.includes("suspend")) return "⏰";
  if (r.includes("entropy")||r.includes("anomaly")) return "🤖";
  if (r.includes("keyword")) return "📝";
  if (r.includes("domain")||r.includes("tld")) return "🌍";
  if (r.includes("threat")||r.includes("phishtank")) return "☠️";
  return "▸";
}

let modelChart = null;
let currentTabId = null;
let currentUrl   = null;

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active:true, currentWindow:true });
  return tab;
}

async function loadStats() {
  return new Promise(resolve => {
    chrome.runtime.sendMessage({ type:"GET_STATS" }, res =>
      resolve(res?.stats || { scanned:0, blocked:0, threats:0 }));
  });
}

async function getScanResult(tabId) {
  return new Promise(resolve => {
    chrome.runtime.sendMessage({ type:"GET_SCAN_RESULT", tabId }, res =>
      resolve(res?.result || null));
  });
}

function renderResult(result, url) {
  document.getElementById("loading-state").classList.add("hidden");
  document.getElementById("result-state").classList.remove("hidden");

  const level = result.risk_level || "SAFE";
  const cfg   = RISK_CFG[level] || RISK_CFG.SAFE;
  const score = Math.round((result.final_score || 0) * 100);
  const conf  = Math.round((result.confidence || 0) * 100);
  const mods  = result.module_scores || {};
  const det   = result.details || {};

  // Risk hero
  document.getElementById("risk-bar").style.background = cfg.color;
  document.getElementById("risk-glow").style.background =
    `radial-gradient(ellipse at 50% 0%, ${cfg.color} 0%, transparent 70%)`;
  document.getElementById("risk-icon").textContent  = cfg.icon;
  document.getElementById("risk-level").textContent = level;
  document.getElementById("risk-level").style.color = cfg.color;
  document.getElementById("risk-desc").textContent  = cfg.desc;
  document.getElementById("risk-url").textContent   =
    (url || result.url || "").replace(/^https?:\/\//, "");
  document.getElementById("risk-score").textContent = score + "%";
  document.getElementById("risk-score").style.color = cfg.color;

  // Confidence
  document.getElementById("conf-pct").textContent = conf + "%";
  document.getElementById("conf-pct").style.color = cfg.color;
  setTimeout(() => {
    document.getElementById("conf-fill").style.width = conf + "%";
  }, 100);

  // Badges
  const badgeWrap = document.getElementById("badges-wrap");
  badgeWrap.textContent = "";
  const badges = [];
  if (det.brand_impersonation) badges.push({ t:"🎭 Brand Impersonation", cls:"critical" });
  if (det.typosquatting_score > 0.6) badges.push({ t:"⌨️ Typosquatting", cls:"high" });
  if (det.is_anomaly) badges.push({ t:"🤖 Anomalous URL", cls:"high" });
  if (det.domain_age && det.domain_age < 30) badges.push({ t:`📅 New Domain`, cls:"medium" });
  if (det.ti_flagged) badges.push({ t:"☠️ Threat Intel", cls:"critical" });
  if (result.agreement > 0.8 && level !== "SAFE") badges.push({ t:"🤝 High Consensus", cls:"purple" });
  if (level === "SAFE") badges.push({ t:"✅ Clean Site", cls:"safe" });
  badges.forEach(({ t, cls }) => {
    const b = document.createElement("span");
    b.className = `badge ${cls}`;
    b.textContent = t;
    badgeWrap.appendChild(b);
  });

  // Brand alert
  if (det.brand_impersonation && det.impersonated_brand) {
    document.getElementById("brand-section").classList.remove("hidden");
    const body = document.getElementById("brand-body");
    body.textContent = "";
    [
      ["Impersonating", det.impersonated_brand, "brand-bad"],
      ["Actual domain", det.actual_domain, "brand-bad"],
      ["Official",      (det.official_domains||[]).join(", "), "brand-good"],
    ].forEach(([lbl, val, cls]) => {
      const row = document.createElement("div");
      row.className = "brand-row";
      row.innerHTML = `<span class="brand-lbl">${lbl}:</span><span class="${cls}">${val||"—"}</span>`;
      body.appendChild(row);
    });
  }

  // Module bars
  const modMap = {
    url:["bar-url","pct-url"], nlp:["bar-nlp","pct-nlp"],
    brand:["bar-brand","pct-brand"], graph:["bar-graph","pct-graph"],
    anomaly:["bar-anomaly","pct-anomaly"]
  };
  setTimeout(() => {
    Object.entries(modMap).forEach(([key, [barId, pctId]]) => {
      const pct = Math.round((mods[key]||0)*100);
      const bar = document.getElementById(barId);
      if (bar) { bar.style.width = pct+"%"; bar.style.background = barColor(pct); }
      const lbl = document.getElementById(pctId);
      if (lbl) lbl.textContent = pct+"%";
    });
  }, 150);

  // Model ensemble chart
  if (result.model_contributions) {
    const canvas = document.getElementById("model-graph");
    if (canvas && modelChart) { modelChart.destroy(); modelChart = null; }
    const contrib = result.model_contributions;
    const labels  = Object.keys(contrib).map(k => k.replace(/_/g," "));
    const scores  = Object.values(contrib).map(v => Math.round(v.score * 100));
    const weights = Object.values(contrib).map(v => Math.round(v.weight * 100));
    if (canvas) {
      modelChart = new Chart(canvas.getContext("2d"), {
        type:"bar",
        data: {
          labels,
          datasets: [
            { label:"Risk Score", data:scores,  borderColor:"#FF3B3B", backgroundColor:"rgba(255,59,59,0.2)" },
            { label:"Weight %",   data:weights, borderColor:"#00D4FF", backgroundColor:"rgba(0,212,255,0.2)" }
          ]
        },
        options: { scales:{ y:{ beginAtZero:true, max:100, grid:{color:"#1B3A6A"}, ticks:{color:"#B0C4DE"} }, x:{ ticks:{color:"#B0C4DE"}, grid:{display:false} } }, plugins:{ legend:{ labels:{color:"#FFFFFF"} } }, responsive:true, maintainAspectRatio:false }
      });
    }
  }

  // Detection signals
  const reasons = (result.reasons||[]).filter(r => r && !r.includes("No ") && r.length > 5);
  const rList = document.getElementById("reasons-list");
  rList.textContent = "";
  if (reasons.length) {
    document.getElementById("reasons-section").classList.remove("hidden");
    reasons.slice(0,7).forEach(r => {
      const item = document.createElement("div");
      item.className = "reason-item";
      item.innerHTML = `<span class="reason-icon">${reasonIcon(r)}</span><span>${r}</span>`;
      rList.appendChild(item);
    });
  } else {
    document.getElementById("reasons-section").classList.add("hidden");
  }

  // Education
  const edu = EDUCATION[getEduKey(result)];
  document.getElementById("edu-emoji").textContent = edu.icon;
  document.getElementById("edu-title").textContent = edu.title;
  document.getElementById("edu-text").textContent  = edu.body;
  document.getElementById("edu-tip").textContent   = edu.tip;
  if (level === "CRITICAL" || level === "HIGH") {
    document.getElementById("edu-body").classList.add("show");
    document.getElementById("edu-arrow").classList.add("open");
  }
  document.getElementById("edu-header").addEventListener("click", () => {
    const b = document.getElementById("edu-body");
    const a = document.getElementById("edu-arrow");
    b.classList.toggle("show");
    a.classList.toggle("open", b.classList.contains("show"));
  });

  // Meta chips
  const metaRow = document.getElementById("meta-row");
  metaRow.textContent = "";
  const chips = [];
  if (result.scan_time_ms) chips.push(`⏱ ${result.scan_time_ms}ms`);
  if (result.agreement != null) chips.push(`🤝 ${Math.round(result.agreement*100)}% consensus`);
  chips.push("🧠 6 AI Models");
  const timeAgo = result.scannedAt ? Math.round((Date.now()-result.scannedAt)/1000) : 0;
  chips.push(`🕐 ${timeAgo < 5 ? "just now" : timeAgo+"s ago"}`);
  chips.forEach(c => {
    const chip = document.createElement("div");
    chip.className = "meta-chip";
    chip.textContent = c;
    metaRow.appendChild(chip);
  });
}

async function init() {
  const tab = await getCurrentTab();
  currentTabId = tab?.id;
  currentUrl   = tab?.url;

  const stats = await loadStats();
  document.getElementById("stat-scanned").textContent = stats.scanned;
  document.getElementById("stat-blocked").textContent = stats.blocked;
  document.getElementById("stat-threats").textContent = stats.threats;

  chrome.storage.local.get(["enabled"], async ({ enabled = true }) => {
    const on = enabled !== false;
    document.getElementById("enabled-toggle").checked = on;
    document.getElementById("toggle-label").textContent = on ? "ON" : "OFF";

    if (!on) {
      document.getElementById("loading-state").classList.add("hidden");
      document.getElementById("disabled-state").classList.remove("hidden");
      return;
    }

    const result = await getScanResult(currentTabId);
    if (result) {
      renderResult(result, currentUrl);
    } else {
      // Auto-trigger scan
      chrome.runtime.sendMessage({ type:"RESCAN", tabId:currentTabId, url:currentUrl }, () => {
        let tries = 0;
        const poll = setInterval(async () => {
          tries++;
          const r = await getScanResult(currentTabId);
          if (r) { clearInterval(poll); renderResult(r, currentUrl); }
          else if (tries >= 12) {
            clearInterval(poll);
            document.getElementById("loading-state").classList.add("hidden");
            document.getElementById("no-result-state").classList.remove("hidden");
          }
        }, 800);
      });
    }
  });

  // Toggle
  document.getElementById("enabled-toggle").addEventListener("change", e => {
    const on = e.target.checked;
    document.getElementById("toggle-label").textContent = on ? "ON" : "OFF";
    chrome.storage.local.set({ enabled: on });
    if (on) setTimeout(init, 500);
  });

  // Buttons
  document.getElementById("btn-rescan").addEventListener("click", () => {
    if (!currentTabId || !currentUrl) return;
    document.getElementById("result-state").classList.add("hidden");
    document.getElementById("loading-state").classList.remove("hidden");
    chrome.runtime.sendMessage({ type:"RESCAN", tabId:currentTabId, url:currentUrl }, () => {
      setTimeout(init, 2500);
    });
  });

  document.getElementById("btn-report").addEventListener("click", () => {
    chrome.tabs.create({ url:`https://safebrowsing.google.com/safebrowsing/report_phish/?url=${encodeURIComponent(currentUrl)}` });
  });

  document.getElementById("btn-settings").addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("settings.html") });
  });

  const manualBtn = document.getElementById("btn-manual-scan");
  if (manualBtn) {
    manualBtn.addEventListener("click", () => {
      document.getElementById("no-result-state").classList.add("hidden");
      document.getElementById("loading-state").classList.remove("hidden");
      chrome.runtime.sendMessage({ type:"RESCAN", tabId:currentTabId, url:currentUrl }, () => {
        setTimeout(init, 2500);
      });
    });
  }
}

document.addEventListener("DOMContentLoaded", init);
