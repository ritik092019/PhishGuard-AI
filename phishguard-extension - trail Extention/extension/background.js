function sendExtensionHeartbeat() {
  fetch("http://127.0.0.1:5000/api/dashboard/extension-heartbeat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ extension_version: chrome.runtime.getManifest().version, browser: "Chrome" })
  }).catch(() => {});
}

chrome.runtime.onInstalled.addListener(sendExtensionHeartbeat);
chrome.runtime.onStartup.addListener(sendExtensionHeartbeat);

function isTrustedLocalUrl(rawUrl) {
  try {
    const hostname = new URL(rawUrl).hostname.toLowerCase();
    return (
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "::1" ||
      hostname === "[::1]"
    );
  } catch {
    return false;
  }
}

// Intercept all navigations
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  const url = details.url;

  if (details.frameId !== 0 || !/^https?:\/\//.test(url)) return;
  sendExtensionHeartbeat();

  // Never block local development hosts (e.g. OminiShield on localhost:5173)
  if (isTrustedLocalUrl(url)) return;

  try {
    const res = await fetch("http://127.0.0.1:8000/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Scan-Source": "browser_extension" },
      body: JSON.stringify({ url })
    });

    if (!res.ok) throw new Error(`Scan failed (${res.status})`);
    const data = await res.json();

    if (data.action === "block") {
      // 🚫 Block site by redirecting to blocked.html
      chrome.tabs.update(details.tabId, {
        url: chrome.runtime.getURL("blocked.html") + `?site=${encodeURIComponent(url)}`
      });

    } else if (data.action === "blur") {
      // 🛡 Ask content.js to blur page
      chrome.scripting.executeScript({
        target: { tabId: details.tabId },
        func: () => {
          let blurDiv = document.createElement("div");
          blurDiv.style.position = "fixed";
          blurDiv.style.top = "0";
          blurDiv.style.left = "0";
          blurDiv.style.width = "100vw";
          blurDiv.style.height = "100vh";
          blurDiv.style.background = "rgba(255,255,255,0.85)";
          blurDiv.style.backdropFilter = "blur(20px)";
          blurDiv.style.zIndex = "999999";
          blurDiv.innerHTML = "<h1 style='text-align:center;margin-top:40vh;'>🔒 This site is restricted</h1>";
          document.body.appendChild(blurDiv);
        }
      });
    }

  } catch (err) {
    console.error("Error checking site:", err);
  }
});
