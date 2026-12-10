document.addEventListener("DOMContentLoaded", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const currentUrl = tabs[0]?.url;
    if (!currentUrl || !/^https?:\/\//.test(currentUrl)) {
      document.getElementById("status").textContent = "Open a website to scan it.";
      return;
    }

    fetch("http://127.0.0.1:8000/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Scan-Source": "browser_extension_popup" },
      body: JSON.stringify({ url: currentUrl })
    })
    .then(res => {
      if (!res.ok) throw new Error(`Scan failed (${res.status})`);
      return res.json();
    })
    .then(data => {
      const statusDiv = document.getElementById("status");
      const confDiv = document.getElementById("confidence");
      const detailsDiv = document.getElementById("details");

      if (typeof data.is_phishing !== "boolean") {
        throw new Error("No verdict returned.");
      }
      if (data.is_phishing) {
        statusDiv.textContent = "⚠️ Phishing Site Detected!";
        statusDiv.classList.add("phishing");
        confDiv.textContent = `Confidence: ${(data.confidence * 100).toFixed(1)}%`;
        detailsDiv.textContent = data.reasoning.join(" ");
      } else {
        statusDiv.textContent = "✅ This site looks safe.";
        statusDiv.classList.add("safe");
        confDiv.textContent = `Confidence: ${(data.confidence * 100).toFixed(1)}%`;
        detailsDiv.textContent = data.reasoning.join(" ");
      }
    })
    .catch(err => {
      document.getElementById("status").textContent = "Error checking site.";
      console.error(err);
    });
  });
});
