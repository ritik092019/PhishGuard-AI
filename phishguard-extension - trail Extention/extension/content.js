
chrome.runtime.sendMessage({ type: "CHECK_PHISHING", url: window.location.href }, (response) => {
  if (response.result === "Phishing") {
    alert("⚠️ Warning: This site may be a phishing attempt!");
  }
});
