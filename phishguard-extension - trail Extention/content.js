chrome.runtime.onMessage.addListener((message) => {
  if (message.blur) {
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
