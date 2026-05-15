/**
 * SPECTRA-GUARD Background Service Worker
 * FIXED - Use correct API endpoint
 */

const API_BASE = "http://127.0.0.1:8000/api/v1"; // Make sure this matches
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

console.log("[SPECTRA-GUARD] Background worker starting with API:", API_BASE);

// ... rest of your background.js remains the same ...

// In-memory scan cache: url -> { result, timestamp }
const scanCache = new Map();

// Tabs currently being scanned (to prevent duplicate scans)
const scanning = new Set();

// ── Stats tracking ─────────────────────────────────────────────────────────
async function incrementStat(key) {
  const data = await chrome.storage.local.get(["stats"]);
  const stats = data.stats || { scanned: 0, blocked: 0, threats: 0 };
  stats[key] = (stats[key] || 0) + 1;
  await chrome.storage.local.set({ stats });
}

// ── Cache helpers ──────────────────────────────────────────────────────────
function getCached(url) {
  const entry = scanCache.get(url);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    scanCache.delete(url);
    return null;
  }
  return entry.result;
}

function setCache(url, result) {
  scanCache.set(url, { result, timestamp: Date.now() });
  // Limit cache size
  if (scanCache.size > 500) {
    const firstKey = scanCache.keys().next().value;
    scanCache.delete(firstKey);
  }
}

// ── Check if URL should be skipped ────────────────────────────────────────
function shouldSkipUrl(url) {
  if (!url) return true;
  const skipPrefixes = [
    "chrome://", "chrome-extension://", "about:", "data:", "blob:",
    "file://", "devtools://", "moz-extension://",
  ];
  const skipDomains = [
    "localhost", "127.0.0.1", "0.0.0.0", "::1",
  ];
  if (skipPrefixes.some(p => url.startsWith(p))) return true;
  try {
    const host = new URL(url).hostname;
    if (skipDomains.includes(host)) return true;
  } catch { return true; }
  return false;
}

// ── Main scan function ─────────────────────────────────────────────────────
async function scanPage(tabId, url, pageText = "", pageTitle = "") {
  if (shouldSkipUrl(url)) return null;

  // Check cache
  const cached = getCached(url);
  if (cached) {
    if (cached.should_block) {
      injectBlockPage(tabId, cached);
    } else {
      notifyTab(tabId, cached);
    }
    return cached;
  }

  if (scanning.has(tabId)) return null;
  scanning.add(tabId);

  // Set badge to scanning state
  chrome.action.setBadgeText({ text: "...", tabId });
  chrome.action.setBadgeBackgroundColor({ color: "#607B96", tabId });

  try {
    const response = await fetch(`${API_BASE}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, page_text: pageText, page_title: pageTitle }),
    });

    if (!response.ok) throw new Error(`API error: ${response.status}`);
    const result = await response.json();

    setCache(url, result);
    await incrementStat("scanned");

    // Update badge
    updateBadge(tabId, result);

    if (result.should_block) {
      await incrementStat("blocked");
      if (result.final_score >= 0.6) await incrementStat("threats");
      injectBlockPage(tabId, result);
    } else {
      notifyTab(tabId, result);
    }

    // Store last scan result for popup
    await chrome.storage.session.set({
      [`scan_${tabId}`]: { ...result, url, scannedAt: Date.now() },
    });

    return result;
  } catch (err) {
    console.warn("[SPECTRA-GUARD] Scan failed:", err.message);
    chrome.action.setBadgeText({ text: "ERR", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#607B96", tabId });
    return null;
  } finally {
    scanning.delete(tabId);
  }
}

// ── Badge updater ──────────────────────────────────────────────────────────
function updateBadge(tabId, result) {
  const levelColors = {
    CRITICAL: "#FF3B3B",
    HIGH:     "#FF6B35",
    MEDIUM:   "#FFC107",
    LOW:      "#4CAF50",
    SAFE:     "#00E676",
  };
  const levelText = {
    CRITICAL: "!!!",
    HIGH:     "!!",
    MEDIUM:   "!",
    LOW:      "ok",
    SAFE:     "✓",
  };
  const level = result.risk_level || "SAFE";
  chrome.action.setBadgeText({ text: levelText[level] || "?", tabId });
  chrome.action.setBadgeBackgroundColor({ color: levelColors[level] || "#607B96", tabId });
}

// ── Inject block page ──────────────────────────────────────────────────────
function injectBlockPage(tabId, result) {
  const encoded = encodeURIComponent(JSON.stringify(result));
  const blockUrl = chrome.runtime.getURL(`blocked.html?data=${encoded}`);
  chrome.tabs.update(tabId, { url: blockUrl });
}

// ── Notify tab (send result to content script for optional overlay) ─────────
function notifyTab(tabId, result) {
  chrome.tabs.sendMessage(tabId, {
    type: "SCAN_RESULT",
    result,
  }).catch(() => {}); // tab may not have content script active
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  if (message.type === "PAGE_CONTENT") {
    // FIX: actually trigger a scan with page content from the content script
    const tabId = sender.tab?.id;
    if (tabId) {
      scanPage(tabId, message.url, message.pageText, message.pageTitle).then(result => {
        sendResponse({ result: result || null });
      });
    }
    return true; // keep channel open for async response
  }

  if (message.type === "GET_SCAN_RESULT") {
    // FIX: removed empty duplicate handler; single correct handler here
    chrome.storage.session.get([`scan_${message.tabId}`], data => {
      sendResponse({ result: data[`scan_${message.tabId}`] || null });
    });
    return true;
  }

  if (message.type === "OPEN_POPUP") {
    chrome.action.openPopup();
    sendResponse({ success: true });
    return true;
  }

  if (message.type === "GET_STATS") {
    chrome.storage.local.get(["stats"], data => {
      sendResponse({ stats: data.stats || { scanned: 0, blocked: 0, threats: 0 } });
    });
    return true;
  }

  if (message.type === "RESCAN") {
    scanCache.delete(message.url);
    chrome.tabs.get(message.tabId, tab => {
      if (tab) scanPage(message.tabId, message.url);
    });
    sendResponse({ success: true });
    return true;
  }

  if (message.type === "CHECK_ENABLED") {
    chrome.storage.local.get(["enabled"], data => {
      sendResponse({ enabled: data.enabled !== false });
    });
    return true;
  }
});

// ── Web navigation listener ────────────────────────────────────────────────
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;

  const tabId = details.tabId;
  const url = details.url;

  if (!url) return;

  // FIX: check enabled BEFORE scanning; removed the duplicate scanPage call above the check
  const enabledData = await chrome.storage.local.get(["enabled"]);
  if (enabledData.enabled === false) return;

  // Clear old scan result for this tab
  await chrome.storage.session.remove([`scan_${tabId}`]);

  // Do a quick URL-only pre-scan immediately
  scanPage(tabId, url, "", "");
}, { url: [{ schemes: ["http", "https"] }] });

// ── Tab removal cleanup ────────────────────────────────────────────────────
chrome.tabs.onRemoved.addListener(tabId => {
  chrome.storage.session.remove([`scan_${tabId}`]);
  scanning.delete(tabId);
});

console.log("[SPECTRA-GUARD] Background worker started.");
