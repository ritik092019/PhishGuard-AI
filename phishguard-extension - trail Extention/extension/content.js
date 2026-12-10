/**
 * OminiShield Privacy-Preserving Fake Login & Credential Guard.
 * Inspects structural form and brand-impersonation signals ONLY when password
 * inputs exist — never reads or transmits typed passwords or form values.
 */

(() => {
  const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
  if (LOCAL_HOSTS.has(window.location.hostname.toLowerCase())) return;

  const BRAND_DOMAINS = {
    paypal: ["paypal.com"],
    google: ["google.com", "accounts.google.com"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "outlook.com"],
    apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.in", "amazon.co.uk"],
    netflix: ["netflix.com"],
    facebook: ["facebook.com", "fb.com"],
    instagram: ["instagram.com"],
    chase: ["chase.com"],
    hdfc: ["hdfcbank.com"],
    icici: ["icicibank.com"],
    sbi: ["sbi.co.in", "onlinesbi.sbi"],
  };

  let bannerInjected = false;
  let riskyLoginState = null;
  let evaluatedOnce = false;

  function isOfficialBrandHost(host, brand) {
    const allowed = BRAND_DOMAINS[brand] || [];
    return allowed.some((d) => host === d || host.endsWith(`.${d}`));
  }

  function collectStructuralLoginSignals() {
    const passwordInputs = document.querySelectorAll('input[type="password"]');
    if (!passwordInputs.length) return null;

    const pageHost = window.location.hostname.toLowerCase();
    const isHttps = window.location.protocol === "https:";
    const formActionDomains = new Set();
    let crossOriginAction = false;
    let hiddenInputsCount = 0;

    passwordInputs.forEach((input) => {
      const form = input.closest("form");
      if (!form) return;
      hiddenInputsCount += form.querySelectorAll('input[type="hidden"]').length;
      const actionAttr = (form.getAttribute("action") || "").trim();
      if (actionAttr && /^https?:\/\//i.test(actionAttr)) {
        try {
          const actionHost = new URL(actionAttr).hostname.toLowerCase();
          formActionDomains.add(actionHost);
          if (actionHost !== pageHost && !actionHost.endsWith(`.${pageHost}`) && !pageHost.endsWith(`.${actionHost}`)) {
            crossOriginAction = true;
          }
        } catch {
          // Ignore malformed action URL
        }
      }
    });

    const headingText = `${document.title || ""} ${
      Array.from(document.querySelectorAll("h1, h2"))
        .slice(0, 3)
        .map((el) => el.textContent || "")
        .join(" ")
    }`.toLowerCase();

    let claimedBrand = null;
    let titleBrandMismatch = false;
    for (const brand of Object.keys(BRAND_DOMAINS)) {
      if (headingText.includes(brand) && !isOfficialBrandHost(pageHost, brand)) {
        claimedBrand = brand;
        titleBrandMismatch = true;
        break;
      }
    }

    const bodySnippet = (document.body?.innerText || "").slice(0, 1500).toLowerCase();
    const suspiciousPhrases = ["verify your account", "account suspended", "urgent action", "confirm password", "kyc update"]
      .filter((phrase) => bodySnippet.includes(phrase));

    return {
      url: window.location.href,
      has_password_field: true,
      is_https: isHttps,
      cross_origin_form_action: crossOriginAction,
      form_action_domains: Array.from(formActionDomains),
      claimed_brand: claimedBrand,
      page_hostname: pageHost,
      title_brand_mismatch: titleBrandMismatch,
      hidden_inputs_count: hiddenInputsCount,
      suspicious_login_phrases: suspiciousPhrases,
    };
  }

  function injectWarningBanner(title, details, isMalicious) {
    if (bannerInjected || !document.body) return;
    bannerInjected = true;

    const host = document.createElement("div");
    host.id = "ominishield-guard-banner";
    const shadow = host.attachShadow({ mode: "open" });

    const bg = isMalicious ? "#2c1112" : "#2b200d";
    const border = isMalicious ? "#ef4444" : "#f59e0b";
    const badge = isMalicious ? "#f87171" : "#fbbf24";

    shadow.innerHTML = `
      <style>
        .bar {
          position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
          background: ${bg}; color: #f8fafc; border-bottom: 2px solid ${border};
          padding: 10px 16px; font-family: system-ui, -apple-system, sans-serif;
          display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
          gap: 10px; box-shadow: 0 8px 24px rgba(0,0,0,0.45); font-size: 13px;
        }
        .msg { display: flex; align-items: center; gap: 10px; max-width: 780px; }
        .pill { background: rgba(255,255,255,0.08); color: ${badge}; border: 1px solid ${border}; padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; white-space: nowrap; }
        .actions { display: flex; gap: 8px; }
        button { cursor: pointer; border-radius: 6px; padding: 6px 10px; font-size: 12px; font-weight: 600; border: 1px solid rgba(255,255,255,0.2); background: rgba(255,255,255,0.08); color: #fff; }
        .leave { background: #ef4444; border-color: #ef4444; }
        .trust { border-color: #22c55e; color: #86efac; }
      </style>
      <div class="bar" role="alert">
        <div class="msg">
          <span class="pill">OminiShield Guard</span>
          <span><strong>${title}</strong> ${details}</span>
        </div>
        <div class="actions">
          <button class="leave" id="os-leave">Leave Safely</button>
          <button class="trust" id="os-trust">Trust Site</button>
          <button id="os-dismiss">Dismiss</button>
        </div>
      </div>
    `;

    shadow.getElementById("os-leave").addEventListener("click", () => {
      window.location.href = "about:blank";
    });
    shadow.getElementById("os-trust").addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "REPORT_FALSE_POSITIVE",
        url: window.location.href,
        verdict: isMalicious ? "Malicious" : "Suspicious",
        note: "User clicked Trust Site on credential guard banner.",
        addToAllowlist: true,
      });
      host.remove();
    });
    shadow.getElementById("os-dismiss").addEventListener("click", () => {
      host.remove();
    });

    document.body.prepend(host);
  }

  function attachSubmitGuard(warnings) {
    document.addEventListener(
      "submit",
      (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement)) return;
        if (!form.querySelector('input[type="password"]')) return;
        if (!riskyLoginState?.is_fake_login) return;

        const proceed = window.confirm(
          `OminiShield Credential Warning:\n\n${warnings.join("\n")}\n\nSubmitting your password here may expose your account. Continue anyway?`,
        );
        if (!proceed) {
          event.preventDefault();
          event.stopPropagation();
        }
      },
      true,
    );
  }

  function evaluateLoginForms() {
    if (evaluatedOnce) return;
    const payload = collectStructuralLoginSignals();
    if (!payload) return;
    evaluatedOnce = true;

    chrome.runtime.sendMessage({ type: "CHECK_PAGE_LOGIN", payload }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      if (res.is_fake_login && Array.isArray(res.warnings) && res.warnings.length > 0) {
        riskyLoginState = res;
        injectWarningBanner(
          "Credential Risk Detected:",
          res.warnings.join(" "),
          res.verdict === "Malicious",
        );
        attachSubmitGuard(res.warnings);
      }
    });
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "OMINISHIELD_URL_WARNING" && message.data) {
      const desc = message.data.xai?.short_description || (message.data.reasoning || [])[0] || "";
      injectWarningBanner("Suspicious Website:", desc, false);
    }
  });

  evaluateLoginForms();

  // Lightweight throttled observer for SPA login forms rendered after load
  if (!evaluatedOnce && document.body) {
    let timer = null;
    const observer = new MutationObserver(() => {
      if (evaluatedOnce) {
        observer.disconnect();
        return;
      }
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        evaluateLoginForms();
        if (evaluatedOnce) observer.disconnect();
      }, 1200);
    });
    observer.observe(document.body, { childList: true, subtree: true });
    setTimeout(() => observer.disconnect(), 15000);
  }
})();
