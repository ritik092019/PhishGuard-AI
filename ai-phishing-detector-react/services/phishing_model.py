# phishing_model.py
"""
Simple local phishing detection service.

- Provides analyze_sms, analyze_url, analyze_email
- Uses rule-based heuristics for immediate demo.
- If you later save a trained sklearn model to `model.pkl`, this loader will try to use it.

Return schema (dict):
{
  "status": "success",
  "label": "phishing" | "suspicious" | "safe",
  "confidence": float (0..1),
  "reasoning": "short explanation",
  "highlights": [{ "text": "...", "reason": "..." }, ...]
}
"""
import re
import os
from typing import Dict, Any

try:
    import joblib
except Exception:
    joblib = None

MODEL_PATH = os.getenv("LOCAL_MODEL_PATH", "model.pkl")


class PhishingDetectionService:
    def __init__(self):
        self.model = None
        if joblib and os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                print(f"[phishing_model] Loaded model from {MODEL_PATH}")
            except Exception:
                self.model = None

    # ---------- helper heuristics ----------
    def _has_suspicious_words(self, text: str):
        suspicious = [
            r"verify (your|account)",
            r"update (your )?(account|details)",
            r"click here",
            r"act now",
            r"limited time",
            r"urgent",
            r"password",
            r"bank",
            r"login",
            r"confirm",
        ]
        matches = []
        for p in suspicious:
            if re.search(p, text, flags=re.I):
                matches.append(p)
        return matches

    def _punycode_check(self, url: str):
        return "xn--" in url.lower()

    def _ip_as_domain(self, url: str):
        return re.search(r"https?://\d+\.\d+\.\d+\.\d+", url) is not None

    # ---------- analysis methods ----------
    def analyze_sms(self, text: str) -> Dict[str, Any]:
        text = (text or "").strip()
        if not text:
            return {"status": "error", "message": "empty input"}

        if self.model:
            # Example: model.predict_proba expects an array-like of features. Placeholder.
            try:
                probs = self.model.predict_proba([text])[0]
                phishing_prob = float(probs[-1])
                label = "phishing" if phishing_prob > 0.6 else ("suspicious" if phishing_prob > 0.35 else "safe")
                return {
                    "status": "success",
                    "label": label,
                    "confidence": round(phishing_prob, 3),
                    "reasoning": "Model-based prediction",
                    "highlights": [],
                }
            except Exception:
                pass

        # Heuristic fallback
        matches = self._has_suspicious_words(text)
        confidence = min(0.95, 0.4 + 0.15 * len(matches))
        label = "phishing" if confidence >= 0.75 else ("suspicious" if confidence >= 0.45 else "safe")
        highlights = [{"text": m, "reason": "suspicious_phrase"} for m in matches]
        return {
            "status": "success",
            "label": label,
            "confidence": round(confidence, 3),
            "reasoning": "Heuristic checks: suspicious phrases",
            "highlights": highlights,
        }

    def analyze_url(self, url: str) -> Dict[str, Any]:
        url = (url or "").strip()
        if not url:
            return {"status": "error", "message": "empty input"}
        url_lower = url.lower()

        if self.model:
            try:
                probs = self.model.predict_proba([url])[0]
                phishing_prob = float(probs[-1])
                label = "phishing" if phishing_prob > 0.6 else ("suspicious" if phishing_prob > 0.35 else "safe")
                return {
                    "status": "success",
                    "label": label,
                    "confidence": round(phishing_prob, 3),
                    "reasoning": "Model-based prediction",
                    "highlights": [],
                }
            except Exception:
                pass

        # Heuristics
        reasons = []
        if self._punycode_check(url):
            reasons.append({"text": "punycode", "reason": "idn_homograph"})
        if self._ip_as_domain(url):
            reasons.append({"text": "ip_in_domain", "reason": "ip_address_as_domain"})
        if re.search(r"(login|account|secure|verify|ebay|paypal|bank)", url_lower):
            reasons.append({"text": "suspicious_path_or_domain", "reason": "brand_or_login_keywords"})
        confidence = min(0.95, 0.35 + 0.2 * len(reasons))
        label = "phishing" if confidence >= 0.75 else ("suspicious" if confidence >= 0.45 else "safe")
        return {
            "status": "success",
            "label": label,
            "confidence": round(confidence, 3),
            "reasoning": "Heuristic checks on URL components",
            "highlights": reasons,
        }

    def analyze_email(self, text: str) -> Dict[str, Any]:
        # Basic combination: SMS heuristics + URL checks inside email
        text = (text or "").strip()
        if not text:
            return {"status": "error", "message": "empty input"}

        # find urls
        urls = re.findall(r"https?://[^\s]+", text)
        url_warnings = []
        for u in urls:
            r = self.analyze_url(u)
            if r.get("label") in ("phishing", "suspicious"):
                url_warnings.append({"url": u, "reason": r.get("reasoning", "")})

        sms_like = self.analyze_sms(text)
        # Aggregate confidence
        conf_components = [sms_like.get("confidence", 0)]
        if url_warnings:
            conf_components.append(0.6)
        avg_conf = min(1.0, sum(conf_components) / max(1, len(conf_components)))
        label = "phishing" if avg_conf >= 0.75 else ("suspicious" if avg_conf >= 0.45 else "safe")
        highlights = sms_like.get("highlights", []) + [{"text": w["url"], "reason": "suspicious_link"} for w in url_warnings]
        return {
            "status": "success",
            "label": label,
            "confidence": round(avg_conf, 3),
            "reasoning": "Combined content + URL analysis",
            "highlights": highlights,
        }
