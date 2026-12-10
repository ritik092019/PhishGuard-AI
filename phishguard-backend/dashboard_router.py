"""
FastAPI router for the OminiShield Security Dashboard.
Provides persisted overview stats, threat activity series, threat distribution,
recent security events, searchable scan history, risk breakdown, and extension status.
"""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from dashboard_store import DashboardStore

router = APIRouter(prefix="/api/dashboard", tags=["Security Dashboard"])
dashboard_store = DashboardStore()


class ScanEventIngest(BaseModel):
    scan_type: str = Field(..., description="url | email | sms | qr | instagram")
    source: str = Field(default="web_scanner")
    target: str = Field(..., min_length=1)
    verdict: str = Field(..., description="Safe | Suspicious | Phishing | Error")
    is_phishing: Optional[bool] = None
    severity: Optional[str] = None
    action_taken: Optional[str] = None
    risk_score: Optional[float] = None
    confidence: Optional[float] = None
    domain_reputation_risk: Optional[float] = None
    url_structure_risk: Optional[float] = None
    brand_impersonation_risk: Optional[float] = None
    ml_phishing_score: Optional[float] = None
    indicators: Optional[List[str]] = None
    explanation: Optional[str] = ""
    details: Optional[Dict[str, Any]] = None
    created_at: Optional[str] = None


class ExtensionHeartbeatRequest(BaseModel):
    extension_version: Optional[str] = None
    browser: Optional[str] = "Chrome"


@router.get("/summary")
async def get_dashboard_summary(
    period: str = Query("weekly", pattern="^(daily|weekly|monthly)$"),
    event_limit: int = Query(10, ge=1, le=50),
):
    extension_status = dashboard_store.get_extension_status()
    overview = dashboard_store.get_overview(extension_status=extension_status)
    activity = dashboard_store.get_threat_activity(period=period)
    distribution = dashboard_store.get_threat_distribution()
    recent_events = dashboard_store.get_recent_events(limit=event_limit)
    selected_risk = dashboard_store.get_latest_risk_target()

    return {
        "overview": overview,
        "activity": activity,
        "distribution": distribution,
        "recent_events": recent_events,
        "selected_risk": selected_risk,
        "extension_status": extension_status,
    }


@router.get("/overview")
async def get_overview():
    return dashboard_store.get_overview()


@router.get("/activity")
async def get_activity(period: str = Query("weekly", pattern="^(daily|weekly|monthly)$")):
    return dashboard_store.get_threat_activity(period=period)


@router.get("/distribution")
async def get_distribution():
    return dashboard_store.get_threat_distribution()


@router.get("/events")
async def get_recent_events(limit: int = Query(12, ge=1, le=100)):
    return {"items": dashboard_store.get_recent_events(limit=limit)}


@router.post("/events", status_code=201)
async def ingest_scan_event(payload: ScanEventIngest):
    created = dashboard_store.record_scan_event(payload.model_dump())
    return created


@router.get("/history")
async def get_scan_history(
    search: str = Query(""),
    scan_type: str = Query("all"),
    verdict: str = Query("all"),
    source: str = Query("all"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    return dashboard_store.get_scan_history(
        search=search,
        scan_type=scan_type,
        verdict=verdict,
        source=source,
        limit=limit,
        offset=offset,
    )


@router.get("/history/{event_id}")
async def get_scan_event_detail(event_id: int):
    record = dashboard_store.get_event_by_id(event_id)
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return record


@router.get("/extension-status")
async def get_extension_status():
    return dashboard_store.get_extension_status()


@router.post("/extension-heartbeat")
async def record_extension_heartbeat(payload: ExtensionHeartbeatRequest):
    return dashboard_store.record_heartbeat(
        extension_version=payload.extension_version,
        browser=payload.browser,
    )
