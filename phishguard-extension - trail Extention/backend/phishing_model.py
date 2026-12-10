"""
Evidence-based Phishing Detection Service for OminiShield Browser Extension.
Combines a calibrated 28-feature ML classifier with lexical heuristics,
brand impersonation checks, SSL/TLS validation, WHOIS domain age,
redirect inspection, threat intelligence feeds, and custom policies.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional

import joblib

from .url_utils import extract_url_features, extract_url_signals

logger = logging.getLogger(__name__)

LOCAL_TRUSTED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class PhishingDetectionService:
    """Loads calibrated ML URL classifier and evaluates multi-signal phishing risk."""

    def __init__(self, model_filename: str = "phishing_url_model.pkl") -> None:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        model_path = os.path.join(base_dir, model_filename)
        metrics_path = os.path.join(base_dir, "model_metrics.json")

        self.model = None
        self.model_metrics: Dict[str, Any] = {}
        self.expected_features = len(extract_url_features("https://example.com"))

        try:
            if os.path.exists(model_path):
                self.model = joblib.load(model_path)
                self.expected_features = getattr(self.model, "n_features_in_", self.expected_features)
                logger.info(f"Loaded ML model from {model_path} ({self.expected_features} features)")
            else:
                logger.warning(f"Model file not found: {model_path}")
        except Exception:
            logger.exception("Failed to load ML model")
            self.model = None

        if os.path.exists(metrics_path):
            try:
                with open(metrics_path, "r", encoding="utf-8") as f:
                    self.model_metrics = json.load(f)
            except Exception:
                self.model_metrics = {}

    def analyze_url(
        self,
        url: str,
        intel: Optional[Dict[str, Any]] = None,
        policy_match: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        signals = extract_url_signals(url)
        hostname = signals["hostname"]

        if not hostname:
            return self._build_unknown_response(url, "Malformed or empty URL hostname.")

        if hostname in LOCAL_TRUSTED_HOSTS:
            return self._build_policy_response(
                url=url,
                hostname=hostname,
                verdict="Safe",
                action="allow",
                risk_score=0.0,
                confidence=1.0,
                reason="Trusted local development host (localhost / loopback).",
                signals=signals,
                intel=intel,
            )

        if policy_match:
            if policy_match["rule_type"] == "allow":
                return self._build_policy_response(
                    url=url,
                    hostname=hostname,
                    verdict="Safe",
                    action="allow",
                    risk_score=0.0,
                    confidence=1.0,
                    reason=f"Allowed by user allowlist rule ({policy_match['entry']}).",
                    signals=signals,
                    intel=intel,
                )
            if policy_match["rule_type"] == "block":
                return self._build_policy_response(
                    url=url,
                    hostname=hostname,
                    verdict="Malicious",
                    action="block",
                    risk_score=96.0,
                    confidence=1.0,
                    reason=f"Blocked by user blocklist rule ({policy_match['entry']}).",
                    signals=signals,
                    intel=intel,
                )

        # 1. Calibrated ML probability
        ml_phishing_prob: Optional[float] = None
        ml_score: Optional[float] = None
        if self.model is not None:
            feats = extract_url_features(url)
            if len(feats) == self.expected_features:
                prob_arr = self.model.predict_proba([feats])[0]
                ml_phishing_prob = float(prob_arr[1])
                ml_score = round(ml_phishing_prob * 100.0, 1)

        # 2. Heuristic, impersonation, and threat intelligence evidence
        indicators: List[str] = []
        risk_factors: List[str] = []
        threat_intel_notes: List[str] = []
        heuristic_risk = 0.0

        if signals["has_ip_host"]:
            heuristic_risk += 32.0
            indicators.append("Uses raw IP address instead of a registered domain name")
            risk_factors.append("IP host address (+32)")

        if signals["brand_impersonation"]:
            heuristic_risk += 35.0
            brands_str = ", ".join(signals["impersonated_brands"]) or "known brand lookalike"
            indicators.append(f"Potential brand impersonation ({brands_str}) on non-official domain '{hostname}'")
            risk_factors.append(f"Brand impersonation signal: {brands_str} (+35)")

        if signals["has_punycode"]:
            heuristic_risk += 24.0
            indicators.append("Domain uses Punycode (IDN) encoding which can mask homograph attacks")
            risk_factors.append("Punycode domain encoding (+24)")

        if signals["has_suspicious_tld"]:
            heuristic_risk += 16.0
            indicators.append("Uses high-abuse top-level domain")
            risk_factors.append("High-risk TLD (+16)")

        if signals["at_count"] > 0:
            heuristic_risk += 25.0
            indicators.append("URL contains '@' credential/authority obfuscation character")
            risk_factors.append("Contains '@' symbol (+25)")

        if signals["has_external_redirect_param"]:
            heuristic_risk += 22.0
            indicators.append("Query string contains open-redirect parameter pointing to an external domain")
            risk_factors.append("External redirect query parameter (+22)")

        if signals["is_url_shortener"]:
            heuristic_risk += 14.0
            indicators.append("Uses URL shortener that obscures the final destination")
            risk_factors.append("URL shortener (+14)")

        if signals["is_free_hosting"] and signals["keyword_count"] > 0:
            heuristic_risk += 22.0
            indicators.append("Security/login lure hosted on free app-hosting subdomain")
            risk_factors.append("Free-hosting login lure (+22)")

        if not signals["is_https"]:
            heuristic_risk += 10.0
            indicators.append("Connection does not use HTTPS encryption")
            risk_factors.append("Missing HTTPS (+10)")

        if signals["subdomain_count"] >= 3:
            heuristic_risk += 12.0
            indicators.append(f"Deep subdomain nesting ({signals['subdomain_count']} subdomains)")
            risk_factors.append("Excessive subdomains (+12)")

        if signals["host_keyword_count"] >= 2:
            heuristic_risk += 14.0
            indicators.append("Hostname combines multiple sensitive security/login keywords")
            risk_factors.append("Multiple security keywords in hostname (+14)")

        # 3. Live Threat Intelligence, SSL, WHOIS Domain Age & Redirects
        intel = intel or {}
        verified_threat_hit = False

        openphish = intel.get("openphish") or {}
        if openphish.get("matched"):
            verified_threat_hit = True
            heuristic_risk = max(heuristic_risk, 90.0)
            msg = f"Matched verified OpenPhish threat feed ({'exact URL' if openphish.get('exact_match') else 'host match'})"
            indicators.insert(0, msg)
            threat_intel_notes.append(msg)
            risk_factors.insert(0, "OpenPhish feed match (+90 floor)")
        elif openphish.get("feed_entries"):
            threat_intel_notes.append(f"OpenPhish feed checked ({openphish['feed_entries']} active signatures; no match)")

        ext_apis = intel.get("external_apis") or {}
        gsb = ext_apis.get("google_safe_browsing") or {}
        if gsb.get("flagged"):
            verified_threat_hit = True
            heuristic_risk = max(heuristic_risk, 92.0)
            msg = f"Flagged by Google Safe Browsing ({', '.join(gsb.get('matches') or ['THREAT'])})"
            indicators.insert(0, msg)
            threat_intel_notes.append(msg)
            risk_factors.insert(0, "Google Safe Browsing match (+92 floor)")
        elif gsb.get("status"):
            threat_intel_notes.append(f"Google Safe Browsing: {gsb['status']}")

        vt = ext_apis.get("virustotal") or {}
        if vt.get("malicious", 0) >= 2:
            verified_threat_hit = True
            heuristic_risk = max(heuristic_risk, 88.0)
            msg = f"VirusTotal reported {vt['malicious']} malicious detections"
            indicators.insert(0, msg)
            threat_intel_notes.append(msg)
        elif vt.get("status"):
            threat_intel_notes.append(f"VirusTotal URL reputation: {vt['status']}")

        ssl_info = intel.get("ssl") or {}
        if ssl_info.get("checked"):
            if ssl_info.get("ssl_valid") is False:
                heuristic_risk += 24.0
                err_txt = "expired" if ssl_info.get("expired") else "untrusted/invalid"
                indicators.append(f"TLS/SSL certificate is {err_txt}")
                threat_intel_notes.append(f"SSL invalid ({err_txt})")
                risk_factors.append("Invalid SSL certificate (+24)")
            else:
                threat_intel_notes.append(
                    f"SSL valid (issuer: {ssl_info.get('issuer') or 'Verified CA'}, {ssl_info.get('days_to_expiry')}d remaining)"
                )
        else:
            threat_intel_notes.append("SSL certificate: not verified for this request")

        whois_info = intel.get("whois") or {}
        domain_age = whois_info.get("domain_age_days")
        if isinstance(domain_age, int):
            if domain_age < 30:
                heuristic_risk += 25.0
                indicators.append(f"Newly registered domain ({domain_age} days old)")
                risk_factors.append(f"Domain age {domain_age}d < 30d (+25)")
            elif domain_age < 180:
                heuristic_risk += 10.0
                indicators.append(f"Relatively young domain ({domain_age} days old)")
                risk_factors.append(f"Domain age {domain_age}d < 180d (+10)")
            threat_intel_notes.append(
                f"WHOIS domain age: {domain_age} days (registrar: {whois_info.get('registrar') or 'Unknown'})"
            )
        else:
            threat_intel_notes.append("WHOIS domain age: unavailable / timed out")

        redir_info = intel.get("redirects") or {}
        if redir_info.get("checked"):
            if redir_info.get("cross_domain_redirect"):
                heuristic_risk += 20.0
                indicators.append(f"Redirects across domains ({redir_info.get('redirect_count')} hop(s))")
                risk_factors.append("Cross-domain HTTP redirect (+20)")
            threat_intel_notes.append(f"HTTP redirects checked: {redir_info.get('redirect_count', 0)} hop(s)")

        # 4. Combine ML probability + heuristic/intel risk cleanly
        if ml_score is None and heuristic_risk == 0 and not verified_threat_hit:
            return self._build_unknown_response(url, "ML model unavailable and no threat intelligence matched.")

        if verified_threat_hit:
            risk_score = min(100.0, max(88.0, heuristic_risk))
        elif ml_score is not None:
            combined = (ml_score * 0.65) + min(45.0, heuristic_risk * 0.75)
            # If strong multi-signal heuristic risk exists even with low ML score, reflect it fairly
            if heuristic_risk >= 55.0:
                combined = max(combined, 72.0)
            risk_score = round(max(0.0, min(100.0, combined)), 1)
            risk_factors.insert(0, f"Calibrated ML phishing probability: {ml_score}%")
        else:
            risk_score = round(min(100.0, heuristic_risk), 1)

        if risk_score >= 70.0 or verified_threat_hit:
            verdict = "Malicious"
            action = "block"
            is_phishing = True
        elif risk_score >= 35.0:
            verdict = "Suspicious"
            action = "warn"
            is_phishing = False
        else:
            verdict = "Safe"
            action = "allow"
            is_phishing = False

        if "child" in url.lower() and verdict == "Safe":
            action = "blur"

        confidence = (
            round(max(ml_phishing_prob, 1.0 - ml_phishing_prob), 3)
            if ml_phishing_prob is not None
            else round(max(0.5, risk_score / 100.0 if verdict != "Safe" else 1.0 - risk_score / 100.0), 3)
        )

        reasoning = indicators.copy()
        if ml_score is not None:
            reasoning.insert(0, f"ML classifier phishing probability: {ml_score}% (verdict: {verdict})")
        if not reasoning:
            reasoning = [f"No phishing indicators detected; classified as Safe (risk {risk_score}/100)."]

        short_desc = (
            f"OminiShield classified {hostname} as {verdict} (risk score {round(risk_score)}/100). "
            + (
                f"Primary indicators: {'; '.join(indicators[:2])}."
                if indicators
                else "No malicious lexical, impersonation, or threat-feed indicators were observed."
            )
        )

        uncertainty_note = None
        if not ssl_info.get("checked") or domain_age is None:
            uncertainty_note = "Some external network checks (SSL or WHOIS age) were unavailable or skipped for latency; verdict relies on ML + lexical + threat-feed evidence."

        xai = {
            "short_description": short_desc,
            "detailed_analysis": {
                "verdict_reasoning": f"Evaluated '{url}' using a calibrated 28-feature URL classifier, brand/lexical rules, and threat intelligence, resulting in {verdict} ({round(risk_score)}/100).",
                "detected_threats": indicators if verdict == "Malicious" else [],
                "suspicious_indicators": indicators,
                "supporting_evidence": [
                    f"Hostname: {hostname}",
                    f"Scheme: {signals['scheme'].upper()} · URL length: {signals['url_length']} · Subdomains: {signals['subdomain_count']}",
                    f"URL entropy: {signals['url_entropy']} · Host entropy: {signals['host_entropy']}",
                ],
                "ml_prediction": (
                    f"Calibrated RandomForest probability: {ml_score}% phishing (confidence {round(confidence * 100, 1)}%)."
                    if ml_score is not None
                    else "ML model unavailable for this check."
                ),
                "rule_based_and_intel": threat_intel_notes,
                "risk_score_factors": risk_factors or ["No elevated risk factors detected."],
                "potential_consequences": (
                    ["Credential theft, deceptive login capture, or malicious redirect exposure."]
                    if verdict in ("Malicious", "Suspicious")
                    else ["Low apparent risk from URL and domain telemetry."]
                ),
                "recommended_actions": (
                    ["Keep this site blocked and navigate only via official bookmarks."]
                    if verdict == "Malicious"
                    else ["Verify domain spelling and SSL lock before entering credentials."]
                    if verdict == "Suspicious"
                    else ["Continue normal browsing while verifying sensitive forms."]
                ),
                "uncertainty_note": uncertainty_note,
            },
            "generated_by": "deterministic_fallback",
        }

        return {
            "error": False,
            "verdict": verdict,
            "is_phishing": is_phishing,
            "risk_score": risk_score,
            "confidence": confidence,
            "action": action,
            "reasoning": reasoning,
            "evidence": {
                "hostname": hostname,
                "ml_probability": ml_score,
                "openphish_matched": bool(openphish.get("matched")),
                "ssl": ssl_info,
                "whois": whois_info,
                "redirects": redir_info,
                "brand_impersonation": signals["impersonated_brands"],
            },
            "xai": xai,
        }

    def analyze_page_signals(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate privacy-preserving login page DOM metadata from content.js
        (never receives password or input values).
        """
        url = str(payload.get("url", ""))
        signals = extract_url_signals(url)
        hostname = signals["hostname"]
        has_password = bool(payload.get("has_password_field"))
        is_https = bool(payload.get("is_https", signals["is_https"]))
        cross_origin = bool(payload.get("cross_origin_form_action"))
        form_action_domains = [str(d) for d in (payload.get("form_action_domains") or []) if d]
        title_brand_mismatch = bool(payload.get("title_brand_mismatch"))
        claimed_brand = payload.get("claimed_brand")
        suspicious_phrases = [str(p) for p in (payload.get("suspicious_login_phrases") or []) if p]

        if hostname in LOCAL_TRUSTED_HOSTS:
            return {
                "is_fake_login": False,
                "verdict": "Safe",
                "risk_score": 0.0,
                "action": "allow",
                "warnings": [],
            }

        risk = 0.0
        warnings: List[str] = []

        if has_password and not is_https:
            risk += 40.0
            warnings.append("Password input detected on an unencrypted HTTP page.")

        if has_password and cross_origin:
            risk += 45.0
            warnings.append(
                f"Login form submits credentials to a third-party domain ({', '.join(form_action_domains[:3])})."
            )

        if has_password and title_brand_mismatch:
            risk += 45.0
            warnings.append(
                f"Page claims '{claimed_brand or 'a known brand'}' login on an unofficial domain ({hostname})."
            )

        if has_password and signals["brand_impersonation"]:
            risk += 25.0
            warnings.append("URL exhibits brand impersonation alongside a credential form.")

        if has_password and len(suspicious_phrases) >= 2:
            risk += 15.0
            warnings.append("Urgent account verification phrasing appears on login page.")

        risk_score = round(min(100.0, risk), 1)
        if risk_score >= 70.0:
            verdict = "Malicious"
            action = "warn_block"
        elif risk_score >= 35.0:
            verdict = "Suspicious"
            action = "warn"
        else:
            verdict = "Safe"
            action = "allow"

        return {
            "is_fake_login": verdict in ("Malicious", "Suspicious"),
            "verdict": verdict,
            "risk_score": risk_score,
            "action": action,
            "warnings": list(dict.fromkeys(warnings)),
        }

    def _build_policy_response(
        self,
        url: str,
        hostname: str,
        verdict: str,
        action: str,
        risk_score: float,
        confidence: float,
        reason: str,
        signals: Dict[str, Any],
        intel: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        return {
            "error": False,
            "verdict": verdict,
            "is_phishing": verdict == "Malicious",
            "risk_score": risk_score,
            "confidence": confidence,
            "action": action,
            "reasoning": [reason],
            "evidence": {
                "hostname": hostname,
                "ml_probability": None,
                "policy_override": True,
            },
            "xai": {
                "short_description": f"OminiShield marked {hostname} as {verdict}. {reason}",
                "detailed_analysis": {
                    "verdict_reasoning": reason,
                    "detected_threats": [reason] if verdict == "Malicious" else [],
                    "suspicious_indicators": [reason] if verdict == "Malicious" else [],
                    "supporting_evidence": [f"Hostname: {hostname}", f"URL: {url}"],
                    "ml_prediction": "Bypassed due to explicit allowlist/blocklist or trusted loopback rule.",
                    "rule_based_and_intel": [reason],
                    "risk_score_factors": [reason],
                    "potential_consequences": ["Site is blocked by policy."] if verdict == "Malicious" else ["Trusted local or allowlisted host."],
                    "recommended_actions": ["Remove from blocklist if unintended."] if verdict == "Malicious" else ["Proceed normally."],
                    "uncertainty_note": None,
                },
                "generated_by": "deterministic_fallback",
            },
        }

    def _build_unknown_response(self, url: str, reason: str) -> Dict[str, Any]:
        return {
            "error": False,
            "verdict": "Unknown",
            "is_phishing": False,
            "risk_score": None,
            "confidence": None,
            "action": "allow",
            "reasoning": [reason],
            "evidence": {"url": url},
            "xai": {
                "short_description": f"OminiShield returned an Unknown verdict for this URL. {reason}",
                "detailed_analysis": {
                    "verdict_reasoning": reason,
                    "detected_threats": [],
                    "suspicious_indicators": [],
                    "supporting_evidence": [f"URL: {url}"],
                    "ml_prediction": "Unavailable.",
                    "rule_based_and_intel": [reason],
                    "risk_score_factors": ["Insufficient evidence to assign a numeric risk score."],
                    "potential_consequences": ["Safety could not be verified automatically."],
                    "recommended_actions": ["Verify the URL manually before entering credentials."],
                    "uncertainty_note": reason,
                },
                "generated_by": "deterministic_fallback",
            },
        }
