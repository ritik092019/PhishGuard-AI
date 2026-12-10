"""
Centralized Explainable AI (XAI) Engine for OminiShield Backends.
Generates strictly evidence-grounded Short Descriptions (2-3 sentences) and
Detailed Technical Analyses from actual detection outputs.

Uses Google Gemini when GEMINI_API_KEY is configured; otherwise synthesizes
structured, transparent explanations strictly from observed evidence without
fabricating scores, findings, or threat intelligence.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

GEMINI_MODEL = os.getenv("GEMINI_XAI_MODEL", "gemini-3.5-flash-lite")


def _get_gemini_api_key() -> str:
    key = (os.getenv("GEMINI_API_KEY") or "").strip()
    if key:
        return key
    # Optionally check sibling frontend .env.local if running locally without exported env var
    env_local = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "ai-phishing-detector-react", ".env.local")
    )
    if os.path.exists(env_local):
        try:
            with open(env_local, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip().startswith("GEMINI_API_KEY="):
                        return line.split("=", 1)[1].strip().strip('"').strip("'")
        except OSError:
            pass
    return ""


def _build_deterministic_xai(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Build a strictly factual XAI structure from actual detection evidence."""
    scan_type = str(evidence.get("scan_type", "unknown")).upper()
    target = str(evidence.get("target", "(unspecified)"))
    verdict = str(evidence.get("verdict", "Unknown"))
    risk_score = evidence.get("risk_score")
    confidence = evidence.get("confidence")
    ml_prediction = evidence.get("ml_prediction") or "Unavailable for this scan."
    detected_threats = [str(x) for x in (evidence.get("detected_threats") or []) if x]
    suspicious_indicators = [str(x) for x in (evidence.get("suspicious_indicators") or []) if x]
    supporting_evidence = [str(x) for x in (evidence.get("supporting_evidence") or []) if x]
    rule_based_and_intel = [str(x) for x in (evidence.get("rule_based_and_intel") or []) if x]
    risk_score_factors = [str(x) for x in (evidence.get("risk_score_factors") or []) if x]
    recommended_actions = [str(x) for x in (evidence.get("recommended_actions") or []) if x]
    uncertainty_note = evidence.get("uncertainty_note")

    primary_reason = (
        detected_threats[0]
        if detected_threats
        else suspicious_indicators[0]
        if suspicious_indicators
        else "no high-risk signatures or structural anomalies were observed in the available telemetry"
    )
    score_clause = f" with a risk score of {round(float(risk_score))}/100" if risk_score is not None else ""
    short_description = (
        f"OminiShield classified this {scan_type} target as {verdict}{score_clause}. "
        f"Primary driver: {primary_reason.rstrip('.')}. "
        f"Review the detailed analysis below to inspect all extracted features, rules, and recommended actions."
    )

    if verdict.lower() in ("phishing", "malicious"):
        consequences = [
            "Credential theft, session hijacking, or unauthorized account access.",
            "Potential malware execution, financial loss, or data exfiltration if interacted with.",
        ]
    elif verdict.lower() == "suspicious":
        consequences = [
            "Potential exposure to social engineering, deceptive links, or unverified payloads.",
            "Secondary compromise risk if sensitive credentials or permissions are granted.",
        ]
    elif verdict.lower() == "unknown":
        consequences = [
            "Unverified file or content behavior cannot be ruled out due to insufficient deterministic signals.",
        ]
    else:
        consequences = [
            "Low immediate risk based on observed static signals, though zero-day or social tricks remain possible.",
        ]

    if not recommended_actions:
        if verdict.lower() in ("phishing", "malicious"):
            recommended_actions = [
                "Do not open, execute, or enter credentials on this target.",
                "Block or quarantine the artifact and verify any urgent request through an official channel.",
            ]
        elif verdict.lower() == "suspicious":
            recommended_actions = [
                "Treat this target with caution and verify its authenticity via an independent official source.",
                "Avoid submitting passwords, OTPs, or payment details.",
            ]
        else:
            recommended_actions = [
                "No immediate threat was detected, but continue verifying sender identity and domain spelling.",
            ]

    if confidence is not None and ml_prediction == "Unavailable for this scan.":
        ml_prediction = f"Predicted {verdict} (confidence {round(float(confidence), 1)}%)."

    return {
        "short_description": short_description,
        "detailed_analysis": {
            "verdict_reasoning": (
                f"The {scan_type} analyzer evaluated '{target[:160]}' and produced a {verdict} verdict"
                f"{score_clause} based on the observed features and rules listed below."
            ),
            "detected_threats": detected_threats,
            "suspicious_indicators": suspicious_indicators,
            "supporting_evidence": supporting_evidence,
            "ml_prediction": ml_prediction,
            "rule_based_and_intel": rule_based_and_intel,
            "risk_score_factors": risk_score_factors,
            "potential_consequences": consequences,
            "recommended_actions": recommended_actions,
            "uncertainty_note": uncertainty_note,
        },
        "generated_by": "deterministic_fallback",
    }


def generate_xai_explanation(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate centralized XAI explanation (short_description + detailed_analysis).
    Uses Gemini when an API key is configured; otherwise returns a strictly factual
    deterministic explanation from the provided evidence.
    """
    fallback = _build_deterministic_xai(evidence)
    api_key = _get_gemini_api_key()
    if not api_key:
        return fallback

    prompt = (
        "You are OminiShield's Explainable AI (XAI) security analyst. "
        "Given ONLY the factual detection evidence JSON below, produce:\n"
        "1. short_description: A clear 2-3 sentence summary explaining the verdict and primary reason.\n"
        "2. detailed_analysis: A thorough technical breakdown strictly grounded in the evidence.\n\n"
        "STRICT RULES:\n"
        "- Do NOT fabricate findings, URLs, YARA rules, VirusTotal counts, ML confidence scores, or metadata.\n"
        "- If ML prediction, threat intelligence, or metadata is missing/unavailable, state that explicitly.\n"
        "- When evidence is sparse or inconclusive, clearly explain uncertainty in uncertainty_note.\n\n"
        f"EVIDENCE JSON:\n{json.dumps(evidence, ensure_ascii=False, default=str)}"
    )

    schema = {
        "type": "OBJECT",
        "properties": {
            "short_description": {"type": "STRING"},
            "detailed_analysis": {
                "type": "OBJECT",
                "properties": {
                    "verdict_reasoning": {"type": "STRING"},
                    "detected_threats": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "suspicious_indicators": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "supporting_evidence": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "ml_prediction": {"type": "STRING"},
                    "rule_based_and_intel": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "risk_score_factors": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "potential_consequences": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "recommended_actions": {"type": "ARRAY", "items": {"type": "STRING"}},
                    "uncertainty_note": {"type": "STRING", "nullable": True},
                },
                "required": [
                    "verdict_reasoning",
                    "detected_threats",
                    "suspicious_indicators",
                    "supporting_evidence",
                    "ml_prediction",
                    "rule_based_and_intel",
                    "risk_score_factors",
                    "potential_consequences",
                    "recommended_actions",
                ],
            },
        },
        "required": ["short_description", "detailed_analysis"],
    }

    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
            "responseSchema": schema,
        },
    }).encode("utf-8")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=12.0) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        text = raw["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
        if parsed.get("short_description") and isinstance(parsed.get("detailed_analysis"), dict):
            parsed["generated_by"] = "gemini"
            return parsed
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError, OSError) as exc:
        logger.info(f"Gemini XAI unavailable, using grounded fallback: {exc}")

    return fallback
