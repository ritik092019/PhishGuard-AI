"""
FastAPI Protection Backend for OminiShield Browser Extension (v2.0).
Features:
- Calibrated 28-feature ML classification + heuristic & brand impersonation engine
- Cached Threat Intel (OpenPhish feed, SSL verification, WHOIS domain age, redirects)
- URL TTL caching + concurrent in-flight request deduplication
- Fake login page & credential-submission inspection endpoint
- SQLite-backed allowlists, blocklists, and false-positive feedback
- Asynchronous telemetry forwarding to the Security Dashboard API
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import traceback
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .phishing_model import LOCAL_TRUSTED_HOSTS, PhishingDetectionService
from .policy_store import PolicyStore
from .threat_intel import ThreatIntelService
from .url_utils import extract_url_signals

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("backend.main")

DASHBOARD_EVENTS_URL = os.getenv("DASHBOARD_EVENTS_URL", "http://127.0.0.1:5000/api/dashboard/events")

app = FastAPI(title="OminiShield Extension Protection API", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detection_service = PhishingDetectionService()
intel_service = ThreatIntelService()
policy_store = PolicyStore()
_inflight_requests: Dict[str, asyncio.Future] = {}


class URLRequest(BaseModel):
    url: str
    fast_mode: bool = False
    check_redirects: bool = False


class PageSignalsRequest(BaseModel):
    url: str
    has_password_field: bool = False
    is_https: bool = True
    cross_origin_form_action: bool = False
    form_action_domains: List[str] = Field(default_factory=list)
    claimed_brand: Optional[str] = None
    page_hostname: Optional[str] = None
    title_brand_mismatch: bool = False
    hidden_inputs_count: int = 0
    suspicious_login_phrases: List[str] = Field(default_factory=list)


class PolicyRuleRequest(BaseModel):
    entry: str = Field(..., min_length=1)
    note: str = ""


class FalsePositiveRequest(BaseModel):
    url: str = Field(..., min_length=1)
    reported_verdict: str = "Malicious"
    user_note: str = ""
    add_to_allowlist: bool = True


def _forward_to_dashboard(payload: dict) -> None:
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


@app.on_event("startup")
async def on_startup() -> None:
    policy_store.init_db()
    intel_service.refresh_feed_async()


async def _evaluate_url_internal(request: URLRequest) -> Dict[str, Any]:
    signals = extract_url_signals(request.url)
    hostname = signals["hostname"]

    if hostname in LOCAL_TRUSTED_HOSTS:
        return detection_service.analyze_url(request.url)

    policy_match = policy_store.check_url(hostname)
    if policy_match:
        return detection_service.analyze_url(request.url, policy_match=policy_match)

    cache_key = f"{signals['normalized_url']}|fast={request.fast_mode}|redir={request.check_redirects}"
    cached = intel_service.url_cache.get(cache_key)
    if cached is not None:
        return {**cached, "cached": True}

    existing_future = _inflight_requests.get(cache_key)
    if existing_future is not None:
        res = await existing_future
        return {**res, "cached": True}

    loop = asyncio.get_running_loop()
    future = loop.create_future()
    _inflight_requests[cache_key] = future

    try:
        should_redirects = request.check_redirects or signals["is_url_shortener"] or signals["has_external_redirect_param"]
        intel = await intel_service.get_domain_intel(
            url=signals["normalized_url"],
            hostname=hostname,
            is_https=signals["is_https"],
            should_check_redirects=should_redirects,
            fast_mode=request.fast_mode,
        )
        result = detection_service.analyze_url(signals["normalized_url"], intel=intel)
        result["cached"] = False
        intel_service.url_cache.set(cache_key, result)
        future.set_result(result)
        return result
    except Exception as exc:
        if not future.done():
            future.set_exception(exc)
        raise
    finally:
        _inflight_requests.pop(cache_key, None)


@app.post("/analyze/url")
async def analyze_url(request: URLRequest, raw_request: Request, background_tasks: BackgroundTasks):
    t0 = time.perf_counter()
    intel_service.refresh_feed_async()

    result = await _evaluate_url_internal(request)
    if result.get("error"):
        raise HTTPException(status_code=503, detail=result.get("message", "Analysis failed"))

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    response = {**result, "latency_ms": latency_ms}

    hostname = (urlparse(request.url).hostname or "").lower()
    if hostname not in LOCAL_TRUSTED_HOSTS:
        scan_source = raw_request.headers.get("x-scan-source", "browser_extension").strip() or "browser_extension"
        action_map = {"block": "blocked", "blur": "blurred", "warn": "flagged", "allow": "allowed"}
        conf = result.get("confidence")
        ml_prob = result.get("evidence", {}).get("ml_probability")
        background_tasks.add_task(
            _forward_to_dashboard,
            {
                "scan_type": "url",
                "source": scan_source,
                "target": request.url,
                "verdict": result.get("verdict", "Safe"),
                "is_phishing": result.get("verdict") == "Malicious",
                "action_taken": action_map.get(result.get("action", "allow"), "allowed"),
                "risk_score": result.get("risk_score"),
                "confidence": round(conf * 100.0, 1) if isinstance(conf, (int, float)) else None,
                "ml_phishing_score": ml_prob,
                "indicators": result.get("reasoning", []),
                "explanation": result.get("xai", {}).get("short_description", ""),
                "details": {
                    "extension_action": result.get("action"),
                    "cached": result.get("cached", False),
                    "latency_ms": latency_ms,
                    "xai": result.get("xai"),
                },
            },
        )

    return response


@app.post("/analyze-url", include_in_schema=False)
async def analyze_url_alias(request: URLRequest, raw_request: Request, background_tasks: BackgroundTasks):
    return await analyze_url(request, raw_request, background_tasks)


@app.post("/analyze/page-signals")
async def analyze_page_signals(payload: PageSignalsRequest, background_tasks: BackgroundTasks):
    result = detection_service.analyze_page_signals(payload.model_dump())
    if result["is_fake_login"]:
        background_tasks.add_task(
            _forward_to_dashboard,
            {
                "scan_type": "url",
                "source": "browser_extension_login_guard",
                "target": payload.url,
                "verdict": result["verdict"],
                "is_phishing": result["verdict"] == "Malicious",
                "action_taken": "flagged",
                "risk_score": result["risk_score"],
                "indicators": result["warnings"],
                "explanation": " ".join(result["warnings"]),
                "details": {"form_action_domains": payload.form_action_domains},
            },
        )
    return result


@app.get("/policy")
async def get_policies():
    return policy_store.list_policies()


@app.post("/policy/allowlist")
async def add_allowlist_rule(payload: PolicyRuleRequest):
    rule = policy_store.add_rule("allow", payload.entry, payload.note)
    intel_service.url_cache.clear()
    return rule


@app.delete("/policy/allowlist")
async def remove_allowlist_rule(entry: str):
    removed = policy_store.remove_rule("allow", entry)
    intel_service.url_cache.clear()
    return {"removed": removed, "entry": entry}


@app.post("/policy/blocklist")
async def add_blocklist_rule(payload: PolicyRuleRequest):
    rule = policy_store.add_rule("block", payload.entry, payload.note)
    intel_service.url_cache.clear()
    return rule


@app.delete("/policy/blocklist")
async def remove_blocklist_rule(entry: str):
    removed = policy_store.remove_rule("block", entry)
    intel_service.url_cache.clear()
    return {"removed": removed, "entry": entry}


@app.post("/feedback/false-positive")
async def report_false_positive(payload: FalsePositiveRequest, background_tasks: BackgroundTasks):
    record = policy_store.report_false_positive(
        url=payload.url,
        reported_verdict=payload.reported_verdict,
        user_note=payload.user_note,
        add_to_allowlist=payload.add_to_allowlist,
    )
    intel_service.url_cache.clear()
    background_tasks.add_task(
        _forward_to_dashboard,
        {
            "scan_type": "url",
            "source": "browser_extension_feedback",
            "target": payload.url,
            "verdict": "Safe",
            "is_phishing": False,
            "action_taken": "allowed" if payload.add_to_allowlist else "monitored",
            "indicators": [f"False positive reported by user ({payload.reported_verdict})"],
            "explanation": payload.user_note or "User reported false positive via Chrome extension.",
        },
    )
    return record


@app.get("/health")
async def health():
    policies = policy_store.list_policies()
    return {
        "status": "ok",
        "version": "2.0",
        "model_loaded": detection_service.model is not None,
        "model_metrics": detection_service.model_metrics,
        "cache_size": intel_service.url_cache.size(),
        "openphish_entries": len(intel_service._openphish_urls),
        "allowlist_count": len(policies["allowlist"]),
        "blocklist_count": len(policies["blocklist"]),
    }


@app.exception_handler(Exception)
async def all_exception_handler(request: Request, exc: Exception):
    logger.error(traceback.format_exc())
    return JSONResponse(status_code=500, content={"detail": str(exc)})
