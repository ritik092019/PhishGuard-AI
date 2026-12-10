const params = new URLSearchParams(window.location.search);
const site = params.get("site") || "Unknown site";
const verdict = params.get("verdict") || "Malicious";
const score = params.get("score");
const summary = params.get("summary") || "This page triggered phishing or malicious threat indicators.";

document.getElementById("site-name").textContent = site;
document.getElementById("verdict-badge").textContent = score
  ? `${verdict} · Risk ${score}/100`
  : `${verdict} · Blocked`;
document.getElementById("summary-text").textContent = summary;

document.getElementById("go-back-btn").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.href = "about:blank";
  }
});

document.getElementById("false-positive-btn").addEventListener("click", () => {
  const statusEl = document.getElementById("fp-status");
  statusEl.textContent = "Submitting false-positive report and adding allowlist override…";
  chrome.runtime.sendMessage(
    {
      type: "REPORT_FALSE_POSITIVE",
      url: site,
      verdict,
      note: "Reported from blocked interstitial page.",
      addToAllowlist: true,
    },
    () => {
      statusEl.textContent = "Site allowlisted. Redirecting…";
      setTimeout(() => {
        if (/^https?:\/\//i.test(site)) {
          window.location.href = site;
        }
      }, 600);
    },
  );
});
