// Intercept all navigations
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  const url = details.url;

  // Ignore browser and extension pages
  if (url.startsWith("chrome://") || url.startsWith("chrome-extension://")) return;

  try {
    const res = await fetch("http://localhost:8000/analyze/url", { // ✅ Fixed endpoint
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });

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
