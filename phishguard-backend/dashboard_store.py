"""
SQLite persistence and analytics store for the OminiShield Security Dashboard.
Stores real scan events from web scanners, FastAPI endpoints, and the browser extension,
and computes live overview, activity, distribution, risk breakdown, and extension status.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "phishing_detection.db")
DEFAULT_EXTENSION_BACKEND_URL = os.getenv("EXTENSION_BACKEND_URL", "http://127.0.0.1:8000")

KNOWN_BRANDS = (
    "paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "chase", "bankofamerica", "wellsfargo", "citibank",
    "sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "binance",
    "coinbase", "linkedin", "dropbox", "dhl", "fedex", "ups", "usps", "steam",
    "adobe", "icloud", "outlook", "office365",
)

TYPOSQUAT_PATTERNS = (
    r"paypa[1l]", r"g[0o]{2}gle", r"micr[0o]s[0o]ft", r"amaz[0o]n",
    r"app[1l]e", r"netf[1l]ix", r"faceb[0o]{2}k", r"instagr[a@]m",
    r"bank[0o]f", r"wellsfarg[0o]", r"l[0o]gin", r"sec[u]re",
)

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "password", "banking", "wallet", "kyc", "otp", "suspended", "urgent",
    "validate", "unlock", "billing", "support", "alert",
)

SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".download",
    ".bid", ".win", ".racing", ".review", ".xyz", ".info", ".buzz", ".work",
)

URL_SHORTENERS = (
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "tiny.cc", "rb.gy", "shorturl.at",
)

OFFICIAL_BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "accounts.google.com", "mail.google.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "paytm": ("paytm.com",),
    "linkedin": ("linkedin.com",),
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        cleaned = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _clamp_score(value: Optional[float]) -> Optional[float]:
    if value is None:
        return None
    return round(max(0.0, min(100.0, float(value))), 1)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_official_brand_host(host: str, brand: str) -> bool:
    allowed = OFFICIAL_BRAND_DOMAINS.get(brand, (f"{brand}.com",))
    return any(host == domain or host.endswith(f".{domain}") for domain in allowed)


def compute_url_risk_breakdown(
    url: str,
    verdict: str,
    ml_phishing_score: Optional[float] = None,
    features: Optional[Dict[str, Any]] = None,
    indicators: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Compute deterministic 0-100 risk sub-scores from actual URL characteristics
    and optional ML/feature signals. Leaves ml_phishing_score as None when no
    real ML model probability was provided.
    """
    features = features or {}
    detected: List[str] = list(dict.fromkeys(i.strip() for i in (indicators or []) if i and i.strip()))

    normalized = url.strip()
    if normalized and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized):
        normalized = f"http://{normalized}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    url_lower = normalized.lower()
    path_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    # 1. URL structure risk
    structure_points = 0.0
    if len(normalized) > 75:
        structure_points += 20
        if "Unusually long URL" not in detected:
            detected.append("Unusually long URL structure")
    if len(normalized) > 120:
        structure_points += 15
    if normalized.count(".") > 3:
        structure_points += 15
        if "Multiple subdomains or excessive dots" not in detected:
            detected.append("Excessive subdomains / dots in URL")
    if "-" in host:
        structure_points += min(20, host.count("-") * 10)
    if "@" in normalized:
        structure_points += 25
        if "URL contains '@' obfuscation symbol" not in detected:
            detected.append("URL contains '@' symbol")
    if re.search(r"\d", host):
        structure_points += 12
    if "//" in normalized.split("//", 1)[-1]:
        structure_points += 15
    if parsed.scheme != "https":
        structure_points += 15
        if "Missing HTTPS encryption" not in detected:
            detected.append("Connection does not use HTTPS")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        structure_points += 35
        if "Uses raw IP address instead of domain" not in detected:
            detected.append("Uses raw IP address instead of domain name")
    if _shannon_entropy(normalized) > 4.3:
        structure_points += 10

    # 2. Brand impersonation risk
    impersonation_points = 0.0
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    if matched_kw:
        impersonation_points += min(35, len(matched_kw) * 14)
        if not any("keyword" in item.lower() for item in detected):
            detected.append(f"Suspicious security/login keywords ({', '.join(matched_kw[:3])})")

    for brand in KNOWN_BRANDS:
        if brand in url_lower and not _is_official_brand_host(host, brand):
            impersonation_points += 55
            msg = f"Potential brand impersonation ({brand})"
            if msg not in detected:
                detected.append(msg)
            break

    if any(re.search(pat, host) for pat in TYPOSQUAT_PATTERNS):
        impersonation_points += 45
        if "Possible typosquatting pattern in domain" not in detected:
            detected.append("Possible typosquatting pattern in domain")

    if host.count("-") >= 2 and matched_kw:
        impersonation_points += 15

    # 3. Domain reputation risk
    reputation_points = 0.0
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        reputation_points += 35
        if "High-risk top-level domain" not in detected:
            detected.append("High-risk or unusual top-level domain")
    if any(host == s or host.endswith(f".{s}") for s in URL_SHORTENERS):
        reputation_points += 30
        if "Uses URL shortener service" not in detected:
            detected.append("Uses URL shortener that obscures destination")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        reputation_points += 35
    if parsed.scheme != "https":
        reputation_points += 15

    domain_age = features.get("domain_age_days")
    if isinstance(domain_age, (int, float)) and domain_age >= 0:
        if domain_age < 30:
            reputation_points += 40
            if "Recently registered domain" not in detected:
                detected.append(f"Recently registered domain ({int(domain_age)} days old)")
        elif domain_age < 180:
            reputation_points += 20

    ext_rep = features.get("reputation_score")
    if isinstance(ext_rep, (int, float)):
        reputation_points = max(reputation_points, (1.0 - max(0.0, min(1.0, float(ext_rep)))) * 100.0)

    # Incorporate verdict context without inventing missing ML probabilities
    verdict_norm = (verdict or "").strip().lower()
    if verdict_norm == "phishing":
        reputation_points = max(reputation_points, 65.0)
        structure_points = max(structure_points, 45.0)
    elif verdict_norm == "suspicious":
        reputation_points = max(reputation_points, 40.0)
        structure_points = max(structure_points, 30.0)

    if len(path_query) > 60:
        structure_points += 10

    url_structure_risk = _clamp_score(structure_points)
    brand_impersonation_risk = _clamp_score(impersonation_points)
    domain_reputation_risk = _clamp_score(reputation_points)
    ml_score_clamped = _clamp_score(ml_phishing_score)

    available_scores = [
        s for s in (domain_reputation_risk, url_structure_risk, brand_impersonation_risk, ml_score_clamped)
        if s is not None
    ]
    overall = sum(available_scores) / len(available_scores) if available_scores else 0.0
    if verdict_norm == "phishing":
        overall = max(overall, 75.0)
    elif verdict_norm == "suspicious":
        overall = max(overall, 45.0)
    elif verdict_norm == "safe":
        overall = min(overall, 35.0)

    return {
        "risk_score": _clamp_score(overall),
        "domain_reputation_risk": domain_reputation_risk,
        "url_structure_risk": url_structure_risk,
        "brand_impersonation_risk": brand_impersonation_risk,
        "ml_phishing_score": ml_score_clamped,
        "indicators": detected,
    }


def compute_non_url_risk_breakdown(
    scan_type: str,
    target: str,
    verdict: str,
    explanation: str = "",
    ml_phishing_score: Optional[float] = None,
    features: Optional[Dict[str, Any]] = None,
    indicators: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Compute honest risk breakdown for SMS, Email, or Instagram scans.
    If a URL is embedded in the message/bio, analyze that URL for URL-specific sub-scores;
    otherwise leave URL-only sub-scores as None so the UI labels them unavailable.
    """
    urls = re.findall(r"https?://[^\s<>\"']+", f"{target} {explanation}")
    if urls:
        return compute_url_risk_breakdown(
            urls[0],
            verdict=verdict,
            ml_phishing_score=ml_phishing_score,
            features=features,
            indicators=indicators,
        )

    detected: List[str] = list(dict.fromkeys(i.strip() for i in (indicators or []) if i and i.strip()))
    text_lower = f"{target} {explanation}".lower()
    impersonation_points: Optional[float] = None

    for brand in KNOWN_BRANDS:
        if brand in text_lower:
            impersonation_points = 65.0 if verdict.lower() in ("phishing", "suspicious") else 20.0
            msg = f"References brand '{brand}'"
            if msg not in detected:
                detected.append(msg)
            break

    if not detected and verdict.lower() in ("phishing", "suspicious") and explanation:
        detected.append(explanation.split(".")[0][:120])

    verdict_norm = (verdict or "").strip().lower()
    if verdict_norm == "phishing":
        overall = 82.0
    elif verdict_norm == "suspicious":
        overall = 54.0
    elif verdict_norm == "safe":
        overall = 12.0
    else:
        overall = None

    if ml_phishing_score is not None and overall is not None:
        overall = round((overall + ml_phishing_score) / 2.0, 1)

    return {
        "risk_score": _clamp_score(overall),
        "domain_reputation_risk": None,
        "url_structure_risk": None,
        "brand_impersonation_risk": _clamp_score(impersonation_points),
        "ml_phishing_score": _clamp_score(ml_phishing_score),
        "indicators": detected,
    }


class DashboardStore:
    """SQLite-backed storage and analytics engine for Security Dashboard."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH) -> None:
        self.db_path = db_path
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    is_phishing INTEGER NOT NULL DEFAULT 0,
                    severity TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    risk_score REAL,
                    confidence REAL,
                    domain_reputation_risk REAL,
                    url_structure_risk REAL,
                    brand_impersonation_risk REAL,
                    ml_phishing_score REAL,
                    indicators_json TEXT NOT NULL DEFAULT '[]',
                    explanation TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_events_created_at ON scan_events(created_at DESC);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_events_type_verdict ON scan_events(scan_type, verdict);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS extension_heartbeats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_seen_at TEXT NOT NULL,
                    extension_version TEXT,
                    browser TEXT
                );
                """
            )
            conn.commit()

    def record_heartbeat(self, extension_version: Optional[str] = None, browser: Optional[str] = None) -> Dict[str, Any]:
        now_iso = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO extension_heartbeats (id, last_seen_at, extension_version, browser)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    extension_version = COALESCE(excluded.extension_version, extension_heartbeats.extension_version),
                    browser = COALESCE(excluded.browser, extension_heartbeats.browser);
                """,
                (now_iso, extension_version, browser),
            )
            conn.commit()
        return {"status": "ok", "last_seen_at": now_iso}

    def record_scan_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        scan_type = str(payload.get("scan_type", "url")).lower().strip()
        if scan_type not in ("url", "email", "sms", "qr", "instagram", "file"):
            scan_type = "url"

        source = str(payload.get("source", "web_scanner")).strip() or "web_scanner"
        target = str(payload.get("target", "")).strip()[:1000] or "(empty target)"
        verdict = str(payload.get("verdict", "Safe")).strip()
        verdict_lower = verdict.lower()
        if verdict_lower == "phishing":
            verdict = "Phishing"
        elif verdict_lower == "malicious":
            verdict = "Malicious"
        elif verdict_lower == "suspicious":
            verdict = "Suspicious"
        elif verdict_lower == "unknown":
            verdict = "Unknown"
        elif verdict_lower == "error":
            verdict = "Error"
        else:
            verdict = "Safe"

        is_phishing = 1 if payload.get("is_phishing") or verdict in ("Phishing", "Malicious") else 0
        action_taken = str(payload.get("action_taken") or "").strip().lower()
        if not action_taken:
            if verdict in ("Phishing", "Malicious"):
                action_taken = "blocked" if source.startswith("browser_extension") else "flagged"
            elif verdict in ("Suspicious", "Unknown"):
                action_taken = "flagged" if verdict == "Suspicious" else "monitored"
            else:
                action_taken = "allowed"

        severity = str(payload.get("severity") or "").strip().lower()
        if severity not in ("low", "medium", "high", "critical"):
            if verdict in ("Phishing", "Malicious") and action_taken == "blocked":
                severity = "critical"
            elif verdict in ("Phishing", "Malicious"):
                severity = "high"
            elif verdict == "Suspicious":
                severity = "medium"
            else:
                severity = "low"

        explanation = str(payload.get("explanation") or "").strip()
        indicators = payload.get("indicators") if isinstance(payload.get("indicators"), list) else []
        details = payload.get("details") if isinstance(payload.get("details"), dict) else {}

        ml_score = payload.get("ml_phishing_score")
        if ml_score is not None:
            ml_score = float(ml_score)
            if ml_score <= 1.0:
                ml_score *= 100.0

        confidence = payload.get("confidence")
        if confidence is not None:
            confidence = float(confidence)
            if confidence <= 1.0:
                confidence *= 100.0

        if scan_type in ("url", "qr"):
            breakdown = compute_url_risk_breakdown(
                target,
                verdict=verdict,
                ml_phishing_score=ml_score,
                features=details,
                indicators=indicators,
            )
        elif scan_type == "file":
            breakdown = {
                "risk_score": payload.get("risk_score"),
                "domain_reputation_risk": None,
                "url_structure_risk": None,
                "brand_impersonation_risk": None,
                "ml_phishing_score": None,
                "indicators": list(dict.fromkeys(i.strip() for i in indicators if i and i.strip())),
            }
        else:
            breakdown = compute_non_url_risk_breakdown(
                scan_type=scan_type,
                target=target,
                verdict=verdict,
                explanation=explanation,
                ml_phishing_score=ml_score,
                features=details,
                indicators=indicators,
            )

        risk_score = payload.get("risk_score")
        if risk_score is not None:
            risk_score = float(risk_score)
            if risk_score <= 1.0:
                risk_score *= 100.0
            risk_score = _clamp_score(risk_score)
        else:
            risk_score = breakdown["risk_score"]

        domain_rep = _clamp_score(payload.get("domain_reputation_risk"))
        if domain_rep is None:
            domain_rep = breakdown["domain_reputation_risk"]

        url_struct = _clamp_score(payload.get("url_structure_risk"))
        if url_struct is None:
            url_struct = breakdown["url_structure_risk"]

        brand_imp = _clamp_score(payload.get("brand_impersonation_risk"))
        if brand_imp is None:
            brand_imp = breakdown["brand_impersonation_risk"]

        final_ml = _clamp_score(ml_score) if ml_score is not None else breakdown["ml_phishing_score"]
        final_indicators = breakdown["indicators"]
        created_at = payload.get("created_at") or _utc_now_iso()

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_events (
                    created_at, scan_type, source, target, verdict, is_phishing,
                    severity, action_taken, risk_score, confidence,
                    domain_reputation_risk, url_structure_risk,
                    brand_impersonation_risk, ml_phishing_score,
                    indicators_json, explanation, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    created_at,
                    scan_type,
                    source,
                    target,
                    verdict,
                    is_phishing,
                    severity,
                    action_taken,
                    risk_score,
                    _clamp_score(confidence),
                    domain_rep,
                    url_struct,
                    brand_imp,
                    final_ml,
                    json.dumps(final_indicators),
                    explanation,
                    json.dumps(details),
                ),
            )
            event_id = cursor.lastrowid
            if source.startswith("browser_extension"):
                conn.execute(
                    """
                    INSERT INTO extension_heartbeats (id, last_seen_at)
                    VALUES (1, ?)
                    ON CONFLICT(id) DO UPDATE SET last_seen_at = excluded.last_seen_at;
                    """,
                    (created_at,),
                )
            conn.commit()
            row = conn.execute("SELECT * FROM scan_events WHERE id = ?;", (event_id,)).fetchone()
        return self._serialize_row(row)

    def _serialize_row(self, row: sqlite3.Row) -> Dict[str, Any]:
        try:
            indicators = json.loads(row["indicators_json"] or "[]")
        except json.JSONDecodeError:
            indicators = []
        try:
            details = json.loads(row["details_json"] or "{}")
        except json.JSONDecodeError:
            details = {}

        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "scan_type": row["scan_type"],
            "source": row["source"],
            "target": row["target"],
            "verdict": row["verdict"],
            "is_phishing": bool(row["is_phishing"]),
            "severity": row["severity"],
            "action_taken": row["action_taken"],
            "risk_score": row["risk_score"],
            "confidence": row["confidence"],
            "domain_reputation_risk": row["domain_reputation_risk"],
            "url_structure_risk": row["url_structure_risk"],
            "brand_impersonation_risk": row["brand_impersonation_risk"],
            "ml_phishing_score": row["ml_phishing_score"],
            "indicators": indicators,
            "explanation": row["explanation"],
            "details": details,
        }

    def check_extension_backend(self) -> Dict[str, Any]:
        health_url = f"{DEFAULT_EXTENSION_BACKEND_URL.rstrip('/')}/health"
        try:
            req = urllib.request.Request(health_url, method="GET")
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    return {
                        "backend_online": True,
                        "model_loaded": bool(data.get("model_loaded", False)),
                        "endpoint": DEFAULT_EXTENSION_BACKEND_URL,
                    }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            pass
        return {
            "backend_online": False,
            "model_loaded": False,
            "endpoint": DEFAULT_EXTENSION_BACKEND_URL,
        }

    def get_extension_status(self) -> Dict[str, Any]:
        live_probe = self.check_extension_backend()
        with self._connect() as conn:
            hb = conn.execute("SELECT * FROM extension_heartbeats WHERE id = 1;").fetchone()
            stats = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scanned,
                    SUM(CASE WHEN action_taken = 'blocked' THEN 1 ELSE 0 END) AS blocked_count,
                    SUM(CASE WHEN action_taken = 'blurred' THEN 1 ELSE 0 END) AS blurred_count,
                    SUM(CASE WHEN verdict IN ('Phishing', 'Suspicious') THEN 1 ELSE 0 END) AS threats_detected,
                    MAX(created_at) AS last_event_at
                FROM scan_events
                WHERE source LIKE 'browser_extension%';
                """
            ).fetchone()

        last_seen_at = hb["last_seen_at"] if hb else (stats["last_event_at"] if stats else None)
        last_seen_dt = _parse_iso(last_seen_at)
        recently_active = bool(
            last_seen_dt and (_utc_now() - last_seen_dt) <= timedelta(minutes=15)
        )

        if live_probe["backend_online"] and live_probe["model_loaded"] and recently_active:
            connection_state = "connected"
            status_label = "Connected & Protecting"
        elif live_probe["backend_online"] and live_probe["model_loaded"]:
            connection_state = "standby"
            status_label = "Backend Ready (Awaiting Browser Activity)"
        elif live_probe["backend_online"]:
            connection_state = "degraded"
            status_label = "Backend Online (Model Not Loaded)"
        else:
            connection_state = "disconnected"
            status_label = "Disconnected (Extension Backend Offline)"

        return {
            "connection_state": connection_state,
            "status_label": status_label,
            "backend_online": live_probe["backend_online"],
            "model_loaded": live_probe["model_loaded"],
            "endpoint": live_probe["endpoint"],
            "extension_recently_active": recently_active,
            "last_seen_at": last_seen_at,
            "extension_version": hb["extension_version"] if hb else None,
            "total_scanned": int(stats["total_scanned"] or 0),
            "blocked_count": int(stats["blocked_count"] or 0),
            "blurred_count": int(stats["blurred_count"] or 0),
            "threats_detected": int(stats["threats_detected"] or 0),
        }

    def get_overview(self, extension_status: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ext = extension_status or self.get_extension_status()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    SUM(CASE WHEN verdict IN ('Phishing', 'Malicious', 'Suspicious') THEN 1 ELSE 0 END) AS threats_detected,
                    SUM(CASE WHEN verdict IN ('Phishing', 'Malicious') THEN 1 ELSE 0 END) AS confirmed_phishing,
                    SUM(CASE WHEN verdict = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
                    SUM(CASE WHEN action_taken = 'blocked' THEN 1 ELSE 0 END) AS websites_blocked,
                    SUM(CASE WHEN verdict IN ('Phishing', 'Malicious', 'Suspicious') AND action_taken IN ('blocked', 'flagged', 'blurred') THEN 1 ELSE 0 END) AS mitigated_threats,
                    AVG(risk_score) AS avg_risk_score
                FROM scan_events
                WHERE verdict != 'Error';
                """
            ).fetchone()

        total_scans = int(row["total_scans"] or 0)
        threats_detected = int(row["threats_detected"] or 0)
        websites_blocked = int(row["websites_blocked"] or 0)
        mitigated_threats = int(row["mitigated_threats"] or 0)

        # Compute protection score purely from observed scan outcomes (None if no scans yet)
        protection_score: Optional[int] = None
        if total_scans > 0:
            if threats_detected == 0:
                base_score = 100.0
            else:
                mitigation_ratio = mitigated_threats / threats_detected
                threat_pressure = min(25.0, (threats_detected / total_scans) * 25.0)
                base_score = (mitigation_ratio * 90.0) + 10.0 - (threat_pressure * 0.4)
            if not ext["backend_online"]:
                base_score = max(0.0, base_score - 10.0)
            protection_score = int(round(max(0.0, min(100.0, base_score))))

        if ext["backend_online"] and ext["model_loaded"]:
            protection_status = "active"
            protection_label = "Protection active"
        elif total_scans > 0:
            protection_status = "partial"
            protection_label = "API active · Extension offline"
        else:
            protection_status = "standby"
            protection_label = "API active · No extension link"

        return {
            "total_scans": total_scans,
            "threats_detected": threats_detected,
            "confirmed_phishing": int(row["confirmed_phishing"] or 0),
            "suspicious_count": int(row["suspicious_count"] or 0),
            "websites_blocked": websites_blocked,
            "protection_score": protection_score,
            "live_protection_status": protection_status,
            "live_protection_label": protection_label,
            "average_risk_score": round(float(row["avg_risk_score"]), 1) if row["avg_risk_score"] is not None else None,
        }

    def get_threat_activity(self, period: str = "weekly") -> Dict[str, Any]:
        period = (period or "weekly").lower()
        if period not in ("daily", "weekly", "monthly"):
            period = "weekly"

        now = _utc_now()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT created_at, verdict FROM scan_events WHERE verdict != 'Error' ORDER BY created_at ASC;"
            ).fetchall()

        parsed_rows = []
        for r in rows:
            dt = _parse_iso(r["created_at"])
            if dt:
                parsed_rows.append((dt, r["verdict"]))

        buckets: List[Dict[str, Any]] = []

        if period == "daily":
            # Last 24 hours bucketed into 8 three-hour intervals (or hourly for 24 points)
            start = (now - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
            for idx in range(24):
                slot_start = start + timedelta(hours=idx)
                slot_end = slot_start + timedelta(hours=1)
                scans = sum(1 for dt, _ in parsed_rows if slot_start <= dt < slot_end)
                threats = sum(
                    1 for dt, v in parsed_rows
                    if slot_start <= dt < slot_end and v in ("Phishing", "Malicious", "Suspicious")
                )
                buckets.append({
                    "label": slot_start.strftime("%H:%M"),
                    "full_label": slot_start.strftime("%b %d, %H:00 UTC"),
                    "scans": scans,
                    "threats": threats,
                })
        elif period == "weekly":
            # Last 7 days labeled by weekday (Mon..Sun)
            start_day = (now - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0)
            for idx in range(7):
                day_start = start_day + timedelta(days=idx)
                day_end = day_start + timedelta(days=1)
                scans = sum(1 for dt, _ in parsed_rows if day_start <= dt < day_end)
                threats = sum(
                    1 for dt, v in parsed_rows
                    if day_start <= dt < day_end and v in ("Phishing", "Malicious", "Suspicious")
                )
                buckets.append({
                    "label": day_start.strftime("%a"),
                    "full_label": day_start.strftime("%b %d, %Y"),
                    "scans": scans,
                    "threats": threats,
                })
        else:
            # Monthly: last 30 days
            start_day = (now - timedelta(days=29)).replace(hour=0, minute=0, second=0, microsecond=0)
            for idx in range(30):
                day_start = start_day + timedelta(days=idx)
                day_end = day_start + timedelta(days=1)
                scans = sum(1 for dt, _ in parsed_rows if day_start <= dt < day_end)
                threats = sum(
                    1 for dt, v in parsed_rows
                    if day_start <= dt < day_end and v in ("Phishing", "Malicious", "Suspicious")
                )
                buckets.append({
                    "label": day_start.strftime("%d %b"),
                    "full_label": day_start.strftime("%b %d, %Y"),
                    "scans": scans,
                    "threats": threats,
                })

        return {
            "period": period,
            "points": buckets,
            "total_in_period": sum(b["scans"] for b in buckets),
            "threats_in_period": sum(b["threats"] for b in buckets),
        }

    def get_threat_distribution(self) -> Dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_type, COUNT(*) AS cnt
                FROM scan_events
                WHERE verdict IN ('Phishing', 'Malicious', 'Suspicious')
                GROUP BY scan_type;
                """
            ).fetchall()

        counts = {r["scan_type"]: int(r["cnt"]) for r in rows}
        categories = [
            {"key": "url", "label": "URL phishing", "color": "#ef4444", "count": counts.get("url", 0)},
            {"key": "email", "label": "Email phishing", "color": "#f59e0b", "count": counts.get("email", 0)},
            {"key": "sms", "label": "SMS scams", "color": "#3b82f6", "count": counts.get("sms", 0)},
            {"key": "qr", "label": "QR phishing", "color": "#8b5cf6", "count": counts.get("qr", 0)},
        ]
        if counts.get("file", 0) > 0:
            categories.append({
                "key": "file",
                "label": "Malicious files",
                "color": "#06b6d4",
                "count": counts["file"],
            })
        if counts.get("instagram", 0) > 0:
            categories.append({
                "key": "instagram",
                "label": "Social impersonation",
                "color": "#ec4899",
                "count": counts["instagram"],
            })

        total_threats = sum(c["count"] for c in categories)
        for item in categories:
            item["percentage"] = round((item["count"] / total_threats) * 100.0, 1) if total_threats > 0 else 0.0

        return {
            "total_threats": total_threats,
            "items": categories,
        }

    def get_recent_events(self, limit: int = 12) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            # Prefer threats/flagged events first; if none exist yet, return latest scans
            threat_rows = conn.execute(
                """
                SELECT * FROM scan_events
                WHERE verdict IN ('Phishing', 'Malicious', 'Suspicious') OR action_taken IN ('blocked', 'blurred', 'flagged')
                ORDER BY created_at DESC, id DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()

            if threat_rows:
                return [self._serialize_row(r) for r in threat_rows]

            fallback_rows = conn.execute(
                "SELECT * FROM scan_events ORDER BY created_at DESC, id DESC LIMIT ?;",
                (limit,),
            ).fetchall()
        return [self._serialize_row(r) for r in fallback_rows]

    def get_latest_risk_target(self) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM scan_events
                WHERE verdict IN ('Phishing', 'Malicious', 'Suspicious')
                ORDER BY created_at DESC, id DESC
                LIMIT 1;
                """
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT * FROM scan_events ORDER BY created_at DESC, id DESC LIMIT 1;"
                ).fetchone()
        return self._serialize_row(row) if row else None

    def get_scan_history(
        self,
        search: str = "",
        scan_type: str = "all",
        verdict: str = "all",
        source: str = "all",
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        conditions: List[str] = []
        params: List[Any] = []

        if search.strip():
            like = f"%{search.strip()}%"
            conditions.append("(target LIKE ? OR explanation LIKE ? OR source LIKE ?)")
            params.extend([like, like, like])

        if scan_type and scan_type.lower() != "all":
            conditions.append("scan_type = ?")
            params.append(scan_type.lower())

        if verdict and verdict.lower() != "all":
            conditions.append("LOWER(verdict) = ?")
            params.append(verdict.lower())

        if source and source.lower() != "all":
            if source.lower() == "extension":
                conditions.append("source LIKE 'browser_extension%'")
            elif source.lower() == "web":
                conditions.append("source LIKE 'web_%'")
            elif source.lower() == "api":
                conditions.append("source = 'api_backend'")
            else:
                conditions.append("source = ?")
                params.append(source)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM scan_events {where_clause};",
                params,
            ).fetchone()["cnt"]
            rows = conn.execute(
                f"SELECT * FROM scan_events {where_clause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?;",
                [*params, limit, offset],
            ).fetchall()

        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "items": [self._serialize_row(r) for r in rows],
        }

    def get_event_by_id(self, event_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scan_events WHERE id = ?;", (event_id,)).fetchone()
        return self._serialize_row(row) if row else None
