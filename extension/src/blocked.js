/**
 * SPECTRA-GUARD — Elite Blocked Page Script v4.0
 */
(function () {
  let result = null;
  try {
    const data = new URLSearchParams(window.location.search).get("data");
    if (data) result = JSON.parse(decodeURIComponent(data));
  } catch (e) {}
  if (!result) return;

  const RISK_COLORS = { CRITICAL:"#FF3B3B", HIGH:"#FF6B35", MEDIUM:"#FFC107", LOW:"#4CAF50", SAFE:"#00E676" };
  const REASON_ICONS = {
    brand:"🎭", ip:"🌐", typo:"⌨️", cred:"🔑", urgency:"⏰",
    anomaly:"🤖", keyword:"📝", domain:"🌍", threat:"☠️", default:"▸"
  };

  function rIcon(r) {
    r = r.toLowerCase();
    if (r.includes("brand")||r.includes("impersonat")) return REASON_ICONS.brand;
    if (r.includes("ip address")) return REASON_ICONS.ip;
    if (r.includes("typosquat")) return REASON_ICONS.typo;
    if (r.includes("credential")||r.includes("password")||r.includes("otp")) return REASON_ICONS.cred;
    if (r.includes("urgency")||r.includes("suspend")) return REASON_ICONS.urgency;
    if (r.includes("anomaly")||r.includes("entropy")) return REASON_ICONS.anomaly;
    if (r.includes("keyword")) return REASON_ICONS.keyword;
    if (r.includes("domain")||r.includes("tld")) return REASON_ICONS.domain;
    if (r.includes("threat")||r.includes("phishtank")) return REASON_ICONS.threat;
    return REASON_ICONS.default;
  }

  function barColor(pct) {
    if (pct >= 65) return "#FF3B3B";
    if (pct >= 45) return "#FF6B35";
    if (pct >= 25) return "#FFC107";
    return "#00E676";
  }

  function setText(id, val) { const el = document.getElementById(id); if (el) el.textContent = val; }
  function mkEl(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; }

  const level  = result.risk_level || "CRITICAL";
  const color  = RISK_COLORS[level] || "#FF3B3B";
  const score  = result.final_score || 0;
  const pct    = result.confidence_pct || Math.round(score * 100);
  const mods   = result.module_scores || {};
  const det    = result.details || {};

  // URL
  const displayUrl = (result.url || "").replace(/^https?:\/\//, "");
  setText("blocked-url", displayUrl);
  const urlEl = document.getElementById("blocked-url");
  if (urlEl) urlEl.title = result.url || "";

  // Risk pill
  const pill = document.getElementById("risk-pill");
  if (pill) {
    pill.style.color = color;
    pill.style.borderColor = color + "55";
    pill.style.background  = color + "15";
    pill.querySelector(".risk-dot").style.background = color;
  }
  setText("risk-level-text", level);
  setText("risk-score-text", Math.round(score * 100) + "%");
  const rst = document.getElementById("risk-score-text");
  if (rst) rst.style.color = color;
  setText("confidence-text", pct + "%");
  const ct = document.getElementById("confidence-text");
  if (ct) ct.style.color = color;

  // Brand banner
  if (det.brand_impersonation && det.impersonated_brand) {
    const bb = document.getElementById("brand-banner");
    if (bb) bb.classList.remove("hidden");
    const bd = document.getElementById("brand-banner-detail");
    if (bd) {
      bd.textContent = "";
      [
        ["Impersonating", det.impersonated_brand, "bbb"],
        ["Actual domain", det.actual_domain, "bbb"],
        ["Official domains", (det.official_domains||[]).join(", "), "bbg"],
      ].forEach(([lbl, val, cls]) => {
        const r = mkEl("div","brand-banner-row");
        const l = mkEl("span","bbl", lbl + ": ");
        const v = mkEl("span", cls, val || "—");
        r.appendChild(l); r.appendChild(v);
        bd.appendChild(r);
      });
      if (det.typosquatting_score > 0.6) {
        const r = mkEl("div","brand-banner-row");
        r.innerHTML = `<span class="bbl">Similarity:</span><span class="bbb">${Math.round(det.typosquatting_score*100)}% similar to real domain</span>`;
        bd.appendChild(r);
      }
    }
  }

  // Module bars
  const modMap = {
    url:"url", nlp:"nlp", brand:"brand", graph:"graph", anomaly:"anomaly"
  };
  setTimeout(() => {
    Object.entries(modMap).forEach(([key, id]) => {
      const val = mods[key] || 0;
      const p = Math.round(val * 100);
      const bar = document.getElementById("mbar-" + id);
      const lbl = document.getElementById("mval-" + id);
      if (bar) { bar.style.width = p + "%"; bar.style.background = barColor(p); }
      if (lbl) lbl.textContent = p + "%";
    });
  }, 200);

  // Reasons
  const reasons = (result.reasons || []).filter(r => r && r.length > 3);
  const rList = document.getElementById("reasons-list");
  if (rList) {
    rList.textContent = "";
    if (reasons.length) {
      reasons.slice(0, 8).forEach(r => {
        const item = mkEl("div","reason-item");
        const icon = mkEl("span","r-icon", rIcon(r));
        const txt  = mkEl("span", null, r);
        item.appendChild(icon); item.appendChild(txt);
        rList.appendChild(item);
      });
    } else {
      const item = mkEl("div","reason-item");
      item.innerHTML = `<span class="r-icon">▸</span><span>Multiple AI models detected suspicious patterns on this page.</span>`;
      rList.appendChild(item);
    }
  }

  // Education grid
  const EDU_TILES = [
    {
      icon: "🔑",
      title: "Never Share Credentials",
      body: "Never enter passwords, PINs, OTPs or card numbers on any page you reached through a link in an email, SMS or chat — even if it looks exactly like your bank."
    },
    {
      icon: "🔒",
      title: "Check the Address Bar",
      body: "Always verify the domain name carefully. Phishers use subtle tricks: paypa1.com, paypal-secure.xyz, or lookalike characters you might miss at a glance."
    },
    {
      icon: "⏰",
      title: "Ignore Urgency Tactics",
      body: "Phrases like 'Your account will be closed in 24 hours' are manipulation tactics. Real organisations never create panic to force immediate action through unknown links."
    },
    {
      icon: "🛡️",
      title: "Use Official Apps & Bookmarks",
      body: "Always access your bank, email, or services through their official app or a bookmark you saved yourself — never through links sent in messages."
    }
  ];

  const eduGrid = document.getElementById("edu-grid");
  if (eduGrid) {
    EDU_TILES.forEach(({ icon, title, body }) => {
      const tile = mkEl("div","edu-tile");
      const iEl = mkEl("div","edu-tile-icon", icon);
      const tEl = mkEl("div","edu-tile-title", title);
      const bEl = mkEl("div","edu-tile-body", body);
      tile.appendChild(iEl); tile.appendChild(tEl); tile.appendChild(bEl);
      eduGrid.appendChild(tile);
    });
  }

  // Scan time
  if (result.scan_time_ms) {
    setText("scan-time-display", `SPECTRA-GUARD v4.0 · Scanned in ${result.scan_time_ms}ms · AI-Powered Protection`);
  }

  // Button: Back
  document.getElementById("btn-back").addEventListener("click", () => history.back());

  // Button: Home
  document.getElementById("btn-home").addEventListener("click", () => {
    window.location.href = "https://www.google.com";
  });

  // Override flow
  const btnOverride = document.getElementById("btn-override");
  const overrideWarn = document.getElementById("override-warning");
  const btnCancel  = document.getElementById("btn-cancel-override");
  const btnConfirm = document.getElementById("btn-confirm-override");

  btnOverride.addEventListener("click", () => {
    overrideWarn.classList.remove("hidden");
    btnOverride.classList.add("hidden");
  });

  btnCancel.addEventListener("click", () => {
    overrideWarn.classList.add("hidden");
    btnOverride.classList.remove("hidden");
  });

  btnConfirm.addEventListener("click", () => {
    if (result.url) {
      chrome.storage.local.get(["overrides"], ({ overrides = [] }) => {
        overrides.push({ url: result.url, timestamp: Date.now() });
        chrome.storage.local.set({ overrides });
      });
      window.location.href = result.url;
    }
  });

})();
