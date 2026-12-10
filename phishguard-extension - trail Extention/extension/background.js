const EXT_BACKEND_URL = "http://127.0.0.1:8000";
const DASHBOARD_HEARTBEAT_URL = "http://127.0.0.1:5000/api/dashboard/extension-heartbeat";
const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_CACHE_ENTRIES = 300;
const REQUEST_TIMEOUT_MS = 2500;

const LOCAL_TRUSTED_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

// In-memory LRU/TTL cache + in-flight deduplication
const urlCache = new Map();
const inflightRequests = new Map();

let localAllowlist = [];
let localBlocklist = [];
let stats = {
  scanned: 0,
  blocked: 0,
  warned: 0,
  cacheHits: 0,
  backendOnline: false,
};

function extractHost(rawUrl) {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isTrustedLocalUrl(rawUrl) {
  return LOCAL_TRUSTED_HOSTS.has(extractHost(rawUrl));
}

function normalizeEntry(entry) {
  const trimmed = (entry || "").trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.includes("://")) {
    return extractHost(trimmed) || trimmed;
  }
  return trimmed.split("/")[0].split(":")[0];
}

function hostMatchesList(host, list) {
  if (!host) return null;
  for (const entry of list) {
    if (host === entry || host.endsWith(`.${entry}`)) {
      return entry;
    }
  }
  return null;
}

function getCachedVerdict(url) {
  const entry = urlCache.get(url);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    urlCache.delete(url);
    return null;
  }
  return entry.data;
}

function setCachedVerdict(url, data) {
  if (urlCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = urlCache.keys().next().value;
    if (oldestKey) urlCache.delete(oldestKey);
  }
  urlCache.set(url, { data, expiresAt: Date.now() + CACHE_TTL_MS });
}

function dnrRuleIdForHost(host) {
  let hash = 0;
  for (let i = 0; i < host.length; i += 1) {
    hash = (hash * 31 + host.charCodeAt(i)) % 8000;
  }
  return 1000 + hash;
}

async function syncDnrBlockRule(host, shouldBlock, meta = {}) {
  if (!host || LOCAL_TRUSTED_HOSTS.has(host) || !chrome.declarativeNetRequest) return;
  const ruleId = dnrRuleIdForHost(host);

  try {
    if (!shouldBlock || hostMatchesList(host, localAllowlist)) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [ruleId],
      });
      return;
    }

    const qs = new URLSearchParams({
      site: `https://${host}`,
      verdict: meta.verdict || "Malicious",
      score: meta.risk_score != null ? String(Math.round(meta.risk_score)) : "90",
      summary: (meta.summary || "Blocked by OminiShield protection rule.").slice(0, 220),
    });

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [ruleId],
      addRules: [
        {
          id: ruleId,
          priority: 1,
          action: {
            type: "redirect",
            redirect: {
              extensionPath: `/blocked.html?${qs.toString()}`,
            },
          },
          condition: {
            urlFilter: `||${host}^`,
            resourceTypes: ["main_frame"],
          },
        },
      ],
    });
  } catch (err) {
    console.warn("DNR rule update failed:", err);
  }
}

async function rebuildAllBlocklistDnrRules() {
  if (!chrome.declarativeNetRequest) return;
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);
    const addRules = localBlocklist
      .filter((h) => h && !LOCAL_TRUSTED_HOSTS.has(h) && !hostMatchesList(h, localAllowlist))
      .slice(0, 200)
      .map((host) => ({
        id: dnrRuleIdForHost(host),
        priority: 1,
        action: {
          type: "redirect",
          redirect: {
            extensionPath: `/blocked.html?site=${encodeURIComponent(`https://${host}`)}&verdict=Malicious&score=96&summary=${encodeURIComponent("Blocked by custom user blocklist.")}`,
          },
        },
        condition: {
          urlFilter: `||${host}^`,
          resourceTypes: ["main_frame"],
        },
      }));

    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
  } catch (err) {
    console.warn("Failed rebuilding DNR rules:", err);
  }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function sendExtensionHeartbeat() {
  fetch(DASHBOARD_HEARTBEAT_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      extension_version: chrome.runtime.getManifest().version,
      browser: "Chrome",
    }),
  }).catch(() => {});
}

async function loadStateFromStorage() {
  try {
    const stored = await chrome.storage.local.get(["allowlist", "blocklist", "stats"]);
    if (Array.isArray(stored.allowlist)) localAllowlist = stored.allowlist;
    if (Array.isArray(stored.blocklist)) localBlocklist = stored.blocklist;
    if (stored.stats && typeof stored.stats === "object") {
      stats = { ...stats, ...stored.stats };
    }
  } catch {
    // Ignore storage read issues
  }
}

async function saveStateToStorage() {
  try {
    await chrome.storage.local.set({
      allowlist: localAllowlist,
      blocklist: localBlocklist,
      stats,
    });
  } catch {
    // Ignore storage write issues
  }
}

async function syncPoliciesWithBackend() {
  try {
    const res = await fetchWithTimeout(`${EXT_BACKEND_URL}/policy`, {}, 2000);
    if (!res.ok) return;
    const data = await res.json();
    localAllowlist = (data.allowlist || []).map((r) => r.entry).filter(Boolean);
    localBlocklist = (data.blocklist || []).map((r) => r.entry).filter(Boolean);
    stats.backendOnline = true;
    await saveStateToStorage();
    await rebuildAllBlocklistDnrRules();
  } catch {
    stats.backendOnline = false;
  }
}

async function scanUrl(rawUrl, source = "browser_extension") {
  const host = extractHost(rawUrl);
  if (!host || !/^https?:\/\//i.test(rawUrl)) {
    return {
      verdict: "Unknown",
      is_phishing: false,
      risk_score: null,
      action: "allow",
      reasoning: ["Unsupported or non-HTTP URL."],
    };
  }

  if (LOCAL_TRUSTED_HOSTS.has(host)) {
    return {
      verdict: "Safe",
      is_phishing: false,
      risk_score: 0,
      confidence: 1,
      action: "allow",
      reasoning: ["Trusted local development host."],
      xai: { short_description: "Trusted local development host." },
    };
  }

  const allowMatch = hostMatchesList(host, localAllowlist);
  if (allowMatch) {
    return {
      verdict: "Safe",
      is_phishing: false,
      risk_score: 0,
      confidence: 1,
      action: "allow",
      reasoning: [`Allowed by allowlist (${allowMatch}).`],
      xai: { short_description: `Allowed by custom allowlist rule (${allowMatch}).` },
    };
  }

  const blockMatch = hostMatchesList(host, localBlocklist);
  if (blockMatch) {
    return {
      verdict: "Malicious",
      is_phishing: true,
      risk_score: 96,
      confidence: 1,
      action: "block",
      reasoning: [`Blocked by custom blocklist (${blockMatch}).`],
      xai: { short_description: `Blocked by custom blocklist rule (${blockMatch}).` },
    };
  }

  const cached = getCachedVerdict(rawUrl);
  if (cached) {
    stats.cacheHits += 1;
    return { ...cached, cached: true };
  }

  if (inflightRequests.has(rawUrl)) {
    return inflightRequests.get(rawUrl);
  }

  const promise = (async () => {
    try {
      const res = await fetchWithTimeout(`${EXT_BACKEND_URL}/analyze/url`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Scan-Source": source,
        },
        body: JSON.stringify({ url: rawUrl }),
      });

      if (!res.ok) throw new Error(`Scan failed (${res.status})`);
      const data = await res.json();
      stats.backendOnline = true;
      stats.scanned += 1;

      if (data.action === "block" || data.verdict === "Malicious") {
        stats.blocked += 1;
        await syncDnrBlockRule(host, true, {
          verdict: data.verdict,
          risk_score: data.risk_score,
          summary: data.xai?.short_description || data.reasoning?.[0],
        });
      } else if (data.action === "warn" || data.verdict === "Suspicious") {
        stats.warned += 1;
      }

      setCachedVerdict(rawUrl, data);
      await saveStateToStorage();
      return data;
    } catch (err) {
      stats.backendOnline = false;
      await saveStateToStorage();
      return {
        error: true,
        offline: true,
        verdict: "Unknown",
        is_phishing: false,
        risk_score: null,
        confidence: null,
        action: "allow",
        reasoning: ["Extension protection backend is offline; local policies still active."],
        xai: {
          short_description: "Protection backend offline — unable to perform ML/threat-intel scan.",
        },
      };
    } finally {
      inflightRequests.delete(rawUrl);
    }
  })();

  inflightRequests.set(rawUrl, promise);
  return promise;
}

chrome.runtime.onInstalled.addListener(async () => {
  await loadStateFromStorage();
  sendExtensionHeartbeat();
  await syncPoliciesWithBackend();
  chrome.alarms.create("ominishield-policy-sync", { periodInMinutes: 10 });
});

chrome.runtime.onStartup.addListener(async () => {
  await loadStateFromStorage();
  sendExtensionHeartbeat();
  await syncPoliciesWithBackend();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "ominishield-policy-sync") {
    void syncPoliciesWithBackend();
  }
});

// Intercept top-level HTTP(S) navigations
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  const url = details.url;
  if (details.frameId !== 0 || !/^https?:\/\//.test(url)) return;
  sendExtensionHeartbeat();
  if (isTrustedLocalUrl(url)) return;

  const data = await scanUrl(url, "browser_extension");

  if (data.action === "block") {
    const qs = new URLSearchParams({
      site: url,
      verdict: data.verdict || "Malicious",
      score: data.risk_score != null ? String(Math.round(data.risk_score)) : "85",
      summary: data.xai?.short_description || (data.reasoning || [])[0] || "Malicious website blocked.",
    });
    chrome.tabs.update(details.tabId, {
      url: `${chrome.runtime.getURL("blocked.html")}?${qs.toString()}`,
    });
  } else if (data.action === "warn") {
    setTimeout(() => {
      chrome.tabs
        .sendMessage(details.tabId, {
          type: "OMINISHIELD_URL_WARNING",
          data,
        })
        .catch(() => {});
    }, 600);
  } else if (data.action === "blur") {
    chrome.scripting
      .executeScript({
        target: { tabId: details.tabId },
        func: () => {
          const blurDiv = document.createElement("div");
          blurDiv.style.cssText =
            "position:fixed;inset:0;background:rgba(11,13,12,0.9);backdrop-filter:blur(18px);z-index:2147483647;display:grid;place-items:center;color:#f1f5f1;font-family:system-ui,sans-serif;";
          blurDiv.innerHTML = "<h1>This site is restricted by OminiShield policy</h1>";
          document.body.appendChild(blurDiv);
        },
      })
      .catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      await loadStateFromStorage();

    if (message.type === "SCAN_URL") {
      const result = await scanUrl(message.url, message.source || "browser_extension_popup");
      sendResponse(result);
      return;
    }

    if (message.type === "CHECK_PAGE_LOGIN") {
      const pageUrl = message.payload?.url || "";
      const host = extractHost(pageUrl);
      if (LOCAL_TRUSTED_HOSTS.has(host) || hostMatchesList(host, localAllowlist)) {
        sendResponse({ is_fake_login: false, verdict: "Safe", warnings: [] });
        return;
      }
      try {
        const res = await fetchWithTimeout(`${EXT_BACKEND_URL}/analyze/page-signals`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(message.payload),
        });
        if (!res.ok) throw new Error("Page check failed");
        const data = await res.json();
        sendResponse(data);
      } catch {
        // Offline local fallback for obvious insecure or cross-origin password forms
        const p = message.payload || {};
        const warnings = [];
        if (p.has_password_field && !p.is_https) {
          warnings.push("Password form served over unencrypted HTTP.");
        }
        if (p.has_password_field && p.cross_origin_form_action) {
          warnings.push("Login form submits credentials to a third-party domain.");
        }
        if (p.has_password_field && p.title_brand_mismatch) {
          warnings.push(`Page claims '${p.claimed_brand || "brand"}' login on an unofficial domain.`);
        }
        sendResponse({
          is_fake_login: warnings.length > 0,
          verdict: warnings.length >= 2 ? "Malicious" : warnings.length === 1 ? "Suspicious" : "Safe",
          warnings,
        });
      }
      return;
    }

    if (message.type === "ADD_ALLOWLIST") {
      const entry = normalizeEntry(message.entry);
      if (entry && !localAllowlist.includes(entry)) localAllowlist.unshift(entry);
      localBlocklist = localBlocklist.filter((e) => e !== entry);
      urlCache.clear();
      await saveStateToStorage();
      await syncDnrBlockRule(entry, false);
      fetchWithTimeout(`${EXT_BACKEND_URL}/policy/allowlist`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ entry, note: message.note || "Added via extension" }),
      }).catch(() => {});
      sendResponse({ ok: true, allowlist: localAllowlist, blocklist: localBlocklist });
      return;
    }

    if (message.type === "REMOVE_ALLOWLIST") {
      const entry = normalizeEntry(message.entry);
      localAllowlist = localAllowlist.filter((e) => e !== entry);
      urlCache.clear();
      await saveStateToStorage();
      fetchWithTimeout(`${EXT_BACKEND_URL}/policy/allowlist?entry=${encodeURIComponent(entry)}`, {
        method: "DELETE",
      }).catch(() => {});
      sendResponse({ ok: true, allowlist: localAllowlist });
      return;
    }

    if (message.type === "ADD_BLOCKLIST") {
      const entry = normalizeEntry(message.entry);
      if (entry && !LOCAL_TRUSTED_HOSTS.has(entry) && !localBlocklist.includes(entry)) {
        localBlocklist.unshift(entry);
      }
      localAllowlist = localAllowlist.filter((e) => e !== entry);
      urlCache.clear();
      await saveStateToStorage();
      await syncDnrBlockRule(entry, true, { verdict: "Malicious", risk_score: 96, summary: "Blocked by user blocklist." });
      fetchWithTimeout(`${EXT_BACKEND_URL}/policy/blocklist`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ entry, note: message.note || "Added via extension" }),
      }).catch(() => {});
      sendResponse({ ok: true, allowlist: localAllowlist, blocklist: localBlocklist });
      return;
    }

    if (message.type === "REMOVE_BLOCKLIST") {
      const entry = normalizeEntry(message.entry);
      localBlocklist = localBlocklist.filter((e) => e !== entry);
      urlCache.clear();
      await saveStateToStorage();
      await syncDnrBlockRule(entry, false);
      fetchWithTimeout(`${EXT_BACKEND_URL}/policy/blocklist?entry=${encodeURIComponent(entry)}`, {
        method: "DELETE",
      }).catch(() => {});
      sendResponse({ ok: true, blocklist: localBlocklist });
      return;
    }

    if (message.type === "REPORT_FALSE_POSITIVE") {
      const host = normalizeEntry(message.url);
      if (message.addToAllowlist !== false && host && !localAllowlist.includes(host)) {
        localAllowlist.unshift(host);
        localBlocklist = localBlocklist.filter((e) => e !== host);
        urlCache.clear();
        await saveStateToStorage();
        await syncDnrBlockRule(host, false);
      }
      fetchWithTimeout(`${EXT_BACKEND_URL}/feedback/false-positive`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: message.url,
          reported_verdict: message.verdict || "Malicious",
          user_note: message.note || "",
          add_to_allowlist: message.addToAllowlist !== false,
        }),
      }).catch(() => {});
      sendResponse({ ok: true, allowlistedHost: host });
      return;
    }

    if (message.type === "GET_STATS_AND_POLICY") {
      await syncPoliciesWithBackend();
      const dnrRules = chrome.declarativeNetRequest
        ? await chrome.declarativeNetRequest.getDynamicRules()
        : [];
      sendResponse({
        stats,
        allowlist: localAllowlist,
        blocklist: localBlocklist,
        dnrRuleCount: dnrRules.length,
      });
    }
    } catch (err) {
      console.error("OminiShield worker message error:", err);
      sendResponse({ error: true, message: err?.message || "Worker error" });
    }
  })();

  return true; // keep async message channel open
});
