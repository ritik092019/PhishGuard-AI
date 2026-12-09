const params = new URLSearchParams(window.location.search);
document.getElementById("site-name").textContent = params.get("site") || "Unknown Site";
