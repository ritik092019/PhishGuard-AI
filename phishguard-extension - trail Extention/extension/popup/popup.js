document.addEventListener("DOMContentLoaded", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const currentUrl = tabs[0].url;

    // Simulate backend API call
    fetch("http://localhost:8000/analyze-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: currentUrl })
    })
    .then(res => res.json())
    .then(data => {
      const statusDiv = document.getElementById("status");
      const confDiv = document.getElementById("confidence");
      const detailsDiv = document.getElementById("details");

      if (data.verdict === "phishing") {
        statusDiv.textContent = "⚠️ Phishing Site Detected!";
        statusDiv.classList.add("phishing");
        confDiv.textContent = `Confidence: ${(data.confidence * 100).toFixed(1)}%`;
        detailsDiv.textContent = data.details || "Suspicious content detected in layout or domain.";
      } else {
        statusDiv.textContent = "✅ This site looks safe.";
        statusDiv.classList.add("safe");
        confDiv.textContent = `Confidence: ${(data.confidence * 100).toFixed(1)}%`;
        detailsDiv.textContent = data.details || "No known phishing patterns found.";
      }
    })
    .catch(err => {
      document.getElementById("status").textContent = "Error checking site.";
      console.error(err);
    });
  });
});
