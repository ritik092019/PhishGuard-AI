# backend/main.py
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import json
import logging
import os
import traceback
import urllib.error
import urllib.request
from urllib.parse import urlparse
from .phishing_model import PhishingDetectionService
from .url_utils import extract_url_features

LOCAL_TRUSTED_HOSTS = {"localhost", "127.0.0.1", "::1"}

DASHBOARD_EVENTS_URL = os.getenv("DASHBOARD_EVENTS_URL", "http://127.0.0.1:5000/api/dashboard/events")

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("backend.main")

# App
app = FastAPI(title="PhishGuard AI", version="1.2")

# CORS — In production, replace "*" with your extension's ID-based origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Dev only — tighten for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Detection service
detection_service = PhishingDetectionService()

class URLRequest(BaseModel):
    url: str

def _forward_to_dashboard(payload: dict) -> None:
    """Non-blocking forward of extension scan results to the Security Dashboard API."""
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            DASHBOARD_EVENTS_URL,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=1.5):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        pass


@app.post("/analyze/url")
async def analyze_url(request: URLRequest, raw_request: Request, background_tasks: BackgroundTasks):
    """
    Primary endpoint: POST /analyze/url
    Body: { "url": "https://..." }
    Response includes action: "block", "blur", or "allow"
    """
    logger.info(f"Received URL: {request.url}")

    parsed = urlparse(request.url)
    hostname = (parsed.hostname or "").lower()
    if hostname in LOCAL_TRUSTED_HOSTS:
        return {
            "error": False,
            "is_phishing": False,
            "confidence": 1.0,
            "reasoning": ["Trusted local development host (localhost / loopback)."],
            "action": "allow",
        }

    # Get model + heuristic results
    result = detection_service.analyze_url(request.url)
    if result["error"]:
        raise HTTPException(status_code=503, detail=result["message"])

    # Decide recommended action for frontend
    # - block → confirmed phishing
    # - blur → safe but under child protection policy
    # - allow → normal browsing
    if result["is_phishing"]:
        action = "block"
    elif "child" in request.url.lower():  # Example heuristic for child content filter
        action = "blur"
    else:
        action = "allow"

    conf = result.get("confidence")
    ml_phishing_score = None
    if isinstance(conf, (int, float)):
        ml_phishing_score = round((conf if result["is_phishing"] else (1.0 - conf)) * 100.0, 1)

    features = extract_url_features(request.url)
    verdict_label = "Phishing" if result["is_phishing"] else "Safe"
    conf_pct = round(conf * 100.0, 1) if isinstance(conf, (int, float)) else None
    heuristics = [r for r in result["reasoning"] if not r.startswith("ML model predicted")]
    xai = {
        "short_description": (
            f"The browser extension classified this URL as {verdict_label} (action: {action}). "
            + (
                f"Primary indicators: {', '.join(heuristics[:2])}."
                if heuristics
                else f"Decision driven by the URL RandomForest classifier ({conf_pct}% confidence)."
            )
        ),
        "detailed_analysis": {
            "verdict_reasoning": (
                f"The extension's RandomForest URL model analyzed '{request.url}' and predicted "
                f"{'phishing' if result['is_phishing'] else 'safe'} with action '{action}'."
            ),
            "detected_threats": heuristics if result["is_phishing"] else [],
            "suspicious_indicators": heuristics,
            "supporting_evidence": [
                f"URL length: {features[0]} chars",
                f"Dot count: {features[1]}, Dash count: {features[2]}, '@' count: {features[3]}",
                f"Missing HTTPS: {bool(features[4])}, Contains digits: {bool(features[5])}, Extra '//': {bool(features[6])}",
            ],
            "ml_prediction": (
                f"RandomForest classifier predicted {'Phishing' if result['is_phishing'] else 'Safe'} ({conf_pct}% confidence, phishing probability {ml_phishing_score}%)."
                if conf_pct is not None
                else "ML confidence unavailable."
            ),
            "rule_based_and_intel": heuristics or ["No heuristic red flags triggered."],
            "risk_score_factors": [
                f"7-feature URL vector evaluation + heuristic pattern rules",
                f"Recommended browser action: {action}",
            ],
            "potential_consequences": (
                ["Credential harvesting or malicious redirect if the blocked page is bypassed."]
                if result["is_phishing"]
                else ["No immediate phishing indicators detected in URL structure."]
            ),
            "recommended_actions": (
                ["Keep this navigation blocked and verify the destination domain via an official bookmark."]
                if result["is_phishing"]
                else ["Proceed normally while verifying HTTPS and domain spelling on sensitive forms."]
            ),
            "uncertainty_note": "URL-only static model inspection; page DOM/content is not fetched.",
        },
        "generated_by": "deterministic_fallback",
    }

    response = {
        "error": False,
        "is_phishing": result["is_phishing"],
        "confidence": result.get("confidence", None),
        "reasoning": result["reasoning"],
        "action": action,
        "xai": xai,
    }

    scan_source = raw_request.headers.get("x-scan-source", "browser_extension").strip() or "browser_extension"
    action_map = {"block": "blocked", "blur": "blurred", "allow": "allowed"}
    background_tasks.add_task(
        _forward_to_dashboard,
        {
            "scan_type": "url",
            "source": scan_source,
            "target": request.url,
            "verdict": verdict_label,
            "is_phishing": bool(result["is_phishing"]),
            "action_taken": action_map.get(action, "allowed"),
            "confidence": conf_pct,
            "ml_phishing_score": ml_phishing_score,
            "indicators": result["reasoning"],
            "explanation": xai["short_description"],
            "details": {"extension_action": action, "xai": xai},
        },
    )

    logger.info(f"Detection result: {response}")
    return response
@app.post("/analyze-url", include_in_schema=False)
async def analyze_url_alias(request: URLRequest, raw_request: Request, background_tasks: BackgroundTasks):
    return await analyze_url(request, raw_request, background_tasks)
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "model_loaded": detection_service.model is not None
    }

# Global exception handler
@app.exception_handler(Exception)
async def all_exception_handler(request: Request, exc: Exception):
    logger.error(traceback.format_exc())
    return JSONResponse(status_code=500, content={"detail": str(exc)})
