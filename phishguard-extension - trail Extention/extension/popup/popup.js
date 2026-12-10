let currentTabUrl = "";
let currentVerdict = "Unknown";

const tabScan = document.getElementById("tab-scan");
const tabRules = document.getElementById("tab-rules");
const panelScan = document.getElementById("panel-scan");
const panelRules = document.getElementById("panel-rules");
const actionMsg = document.getElementById("action-msg");

tabScan.addEventListener("click", () => {
  tabScan.classList.add("active");
  tabRules.classList.remove("active");
  panelScan.classList.remove("hidden");
  panelRules.classList.add("hidden");
});

tabRules.addEventListener("click", () => {
  tabRules.classList.add("active");
  tabScan.classList.remove("active");
  panelRules.classList.remove("hidden");
  panelScan.classList.add("hidden");
  refreshStatsAndPolicies();
});

function renderVerdict(data) {
  const badge = document.getElementById("verdict-badge");
  const scoreEl = document.getElementById("risk-score");
  const descEl = document.getElementById("short-desc");
  const evidenceList = document.getElementById("evidence-list");

  const verdict = data.verdict || (data.is_phishing ? "Malicious" : "Safe");
  currentVerdict = verdict;

  badge.textContent = verdict;
  badge.className = "badge";
  if (verdict === "Safe") badge.classList.add("safe");
  else if (verdict === "Suspicious") badge.classList.add("suspicious");
  else if (verdict === "Malicious") badge.classList.add("malicious");

  scoreEl.textContent = data.risk_score != null ? `${Math.round(data.risk_score)}/100` : "N/A";
  descEl.textContent = data.xai?.short_description || (data.reasoning || []).join(" ");

  evidenceList.innerHTML = "";
  const items = [];
  if (data.evidence?.ml_probability != null) items.push(`ML phishing probability: ${data.evidence.ml_probability}%`);
  if (data.evidence?.openphish_matched) items.push("Matched OpenPhish threat feed");
  if (data.evidence?.ssl?.checked) {
    items.push(`SSL: ${data.evidence.ssl.ssl_valid ? "Valid" : "Invalid/Untrusted"} (${data.evidence.ssl.issuer || "Unknown CA"})`);
  }
  if (data.evidence?.whois?.domain_age_days != null) {
    items.push(`Domain age: ${data.evidence.whois.domain_age_days} days`);
  }
  if (data.cached) items.push("Served from local TTL cache");
  if (data.latency_ms != null) items.push(`Latency: ${data.latency_ms} ms`);
  (data.reasoning || []).forEach((r) => items.push(r));

  items.forEach((txt) => {
    const li = document.createElement("li");
    li.textContent = txt;
    evidenceList.appendChild(li);
  });
}

function renderPolicyList(elementId, entries, removeMsgType) {
  const ul = document.getElementById(elementId);
  ul.innerHTML = "";
  if (!entries.length) {
    const li = document.createElement("li");
    li.innerHTML = "<span style='color:#77837a'>Empty</span>";
    ul.appendChild(li);
    return;
  }
  entries.forEach((entry) => {
    const li = document.createElement("li");
    const span = document.createElement("span");
    span.textContent = entry;
    span.title = entry;
    const btn = document.createElement("button");
    btn.textContent = "×";
    btn.title = "Remove rule";
    btn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: removeMsgType, entry }, refreshStatsAndPolicies);
    });
    li.append(span, btn);
    ul.appendChild(li);
  });
}

function refreshStatsAndPolicies() {
  chrome.runtime.sendMessage({ type: "GET_STATS_AND_POLICY" }, (res) => {
    if (chrome.runtime.lastError || !res || res.error) {
      // Fallback: probe backend health directly in case extension worker needs reload
      fetch("http://127.0.0.1:8000/health")
        .then((r) => (r.ok ? r.json() : null))
        .then((health) => {
          document.getElementById("backend-pill").textContent = health
            ? "Reload extension in chrome://extensions/"
            : "Engine offline";
        })
        .catch(() => {
          document.getElementById("backend-pill").textContent = "Engine offline";
        });
      return;
    }
    document.getElementById("backend-pill").textContent = res.stats?.backendOnline
      ? "Engine online"
      : "Engine offline (local rules active)";
    document.getElementById("stat-scanned").textContent = res.stats?.scanned ?? 0;
    document.getElementById("stat-blocked").textContent = res.stats?.blocked ?? 0;
    document.getElementById("stat-cache").textContent = res.stats?.cacheHits ?? 0;
    document.getElementById("stat-dnr").textContent = res.dnrRuleCount ?? 0;

    renderPolicyList("allowlist-items", res.allowlist || [], "REMOVE_ALLOWLIST");
    renderPolicyList("blocklist-items", res.blocklist || [], "REMOVE_BLOCKLIST");
  });
}

document.addEventListener("DOMContentLoaded", () => {
  refreshStatsAndPolicies();

  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    currentTabUrl = tabs[0]?.url || "";
    const urlBox = document.getElementById("current-url");
    if (!currentTabUrl || !/^https?:\/\//.test(currentTabUrl)) {
      urlBox.textContent = currentTabUrl || "No active web page";
      document.getElementById("verdict-badge").textContent = "Unknown";
      document.getElementById("short-desc").textContent = "Open an HTTP or HTTPS website to scan it.";
      return;
    }

    urlBox.textContent = currentTabUrl;
    chrome.runtime.sendMessage(
      { type: "SCAN_URL", url: currentTabUrl, source: "browser_extension_popup" },
      (res) => {
        if (chrome.runtime.lastError || !res) {
          // Fallback: query backend directly if service worker hasn't been reloaded yet
          fetch("http://127.0.0.1:8000/analyze/url", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Scan-Source": "browser_extension_popup" },
            body: JSON.stringify({ url: currentTabUrl }),
          })
            .then((r) => {
              if (!r.ok) throw new Error(`HTTP ${r.status}`);
              return r.json();
            })
            .then((data) => renderVerdict(data))
            .catch(() => {
              document.getElementById("verdict-badge").textContent = "Unknown";
              document.getElementById("short-desc").textContent =
                "Reload the extension in chrome://extensions/ and ensure port 8000 is running.";
            });
          return;
        }
        renderVerdict(res);
      },
    );
  });

  document.getElementById("btn-allow").addEventListener("click", () => {
    if (!currentTabUrl) return;
    chrome.runtime.sendMessage({ type: "ADD_ALLOWLIST", entry: currentTabUrl }, () => {
      actionMsg.textContent = "Site added to allowlist.";
      refreshStatsAndPolicies();
    });
  });

  document.getElementById("btn-block").addEventListener("click", () => {
    if (!currentTabUrl) return;
    chrome.runtime.sendMessage({ type: "ADD_BLOCKLIST", entry: currentTabUrl }, () => {
      actionMsg.textContent = "Site added to blocklist (MV3 rule active).";
      refreshStatsAndPolicies();
    });
  });

  document.getElementById("btn-fp").addEventListener("click", () => {
    if (!currentTabUrl) return;
    chrome.runtime.sendMessage(
      {
        type: "REPORT_FALSE_POSITIVE",
        url: currentTabUrl,
        verdict: currentVerdict,
        addToAllowlist: true,
      },
      () => {
        actionMsg.textContent = "False positive reported and domain allowlisted.";
        refreshStatsAndPolicies();
      },
    );
  });

  document.getElementById("add-allow-btn").addEventListener("click", () => {
    const val = document.getElementById("policy-input").value.trim();
    if (!val) return;
    chrome.runtime.sendMessage({ type: "ADD_ALLOWLIST", entry: val }, () => {
      document.getElementById("policy-input").value = "";
      refreshStatsAndPolicies();
    });
  });

  document.getElementById("add-block-btn").addEventListener("click", () => {
    const val = document.getElementById("policy-input").value.trim();
    if (!val) return;
    chrome.runtime.sendMessage({ type: "ADD_BLOCKLIST", entry: val }, () => {
      document.getElementById("policy-input").value = "";
      refreshStatsAndPolicies();
    });
  });
});
