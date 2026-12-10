"""
FastAPI router for the Static File & Malware Scanner.
Enforces upload size limits, runs static-only analysis (never executing files),
deletes temporary files immediately after analysis, and persists events to the
Security Dashboard store.
"""

import logging
import os
import tempfile
from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status

from dashboard_router import dashboard_store
from file_analyzer import MAX_FILE_SIZE_BYTES, SUPPORTED_EXTENSIONS, StaticFileAnalyzer
from xai_engine import generate_xai_explanation

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scan-file", tags=["File & Malware Scanner"])
file_analyzer = StaticFileAnalyzer()


@router.get("/capabilities")
async def get_file_scanner_capabilities():
    return file_analyzer.get_capabilities()


@router.post("")
async def scan_uploaded_file(
    file: UploadFile = File(...),
    virustotal_consent: bool = Form(False),
):
    raw_name = os.path.basename((file.filename or "").strip())
    if not raw_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A file with a valid filename is required.",
        )

    _, ext = os.path.splitext(raw_name.lower())
    if ext not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported file extension '{ext or 'none'}'. Supported formats: "
                f"{', '.join(sorted(SUPPORTED_EXTENSIONS))}"
            ),
        )

    report = None
    with tempfile.TemporaryDirectory(prefix="ominishield_scan_") as tmp_dir:
        tmp_path = os.path.join(tmp_dir, "payload.bin")
        total_written = 0
        try:
            with open(tmp_path, "wb") as out_file:
                while True:
                    chunk = await file.read(65536)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > MAX_FILE_SIZE_BYTES:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.",
                        )
                    out_file.write(chunk)
        finally:
            await file.close()

        if total_written == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty (0 bytes).",
            )

        report = file_analyzer.analyze_file(
            file_path=tmp_path,
            original_filename=raw_name,
            virustotal_consent=virustotal_consent,
        )

    # Temp directory and file are deleted immediately upon exiting `with TemporaryDirectory`.
    vt = report["virustotal"]
    fv = report["file_verification"]
    ent = report["entropy"]
    xai_evidence = {
        "scan_type": "file",
        "target": report["filename"],
        "verdict": report["verdict"],
        "risk_score": report["risk_score"],
        "ml_prediction": "Unavailable — static YARA, entropy, structural metadata, and optional hash intelligence were used instead of an ML classifier.",
        "detected_threats": [
            f"[{t['severity'].upper()}] {t['rule']}: {t['description']} (location: {t['location']})"
            for t in report["detected_threats"]
        ],
        "suspicious_indicators": report["suspicious_indicators"],
        "supporting_evidence": [
            f"SHA-256: {report['sha256']}",
            f"File size: {report['file_size_bytes']} bytes",
            f"Verified type: {fv['detected_label']} (declared extension: {report['declared_extension']}, mismatch: {fv['extension_mismatch']})",
            f"Overall Shannon entropy: {ent['overall_entropy']}/8.0 ({ent['classification']}; max 4KB block: {ent['max_chunk_entropy']})",
        ],
        "rule_based_and_intel": [
            f"YARA engine active ({len(report['yara_matches'])} rule match(es))",
            f"VirusTotal hash lookup: {vt['message']}",
        ],
        "risk_score_factors": [
            f"Overall computed risk score: {report['risk_score']}/100",
            *(
                [f"YARA rule '{m['rule']}' contributed +{m['score']} risk points" for m in report["yara_matches"]]
            ),
            *(
                ["Extension vs magic-byte mismatch contributed +35 risk points"]
                if fv["extension_mismatch"]
                else []
            ),
            *(
                [f"VirusTotal reported {vt['malicious']} malicious and {vt['suspicious']} suspicious verdicts"]
                if vt["status"] == "checked" and (vt["malicious"] > 0 or vt["suspicious"] > 0)
                else []
            ),
        ],
        "recommended_actions": report["recommended_actions"],
        "uncertainty_note": (
            "Static inspection only; file was never executed. "
            + (
                "External VirusTotal reputation was not checked because user consent was not granted."
                if vt["status"] == "skipped_no_consent"
                else vt["message"]
                if vt["status"] in ("unavailable_no_key", "not_found", "error")
                else ""
            )
        ).strip(),
    }
    report["xai"] = generate_xai_explanation(xai_evidence)

    indicators = [
        f"[{t['severity'].upper()}] {t['rule']}: {t['description']}"
        for t in report["detected_threats"]
    ] + report["suspicious_indicators"]

    explanation_parts = [
        f"Static scan of {report['filename']} ({report['file_verification']['detected_label']}) completed with verdict {report['verdict']} (risk {report['risk_score']}/100).",
        f"SHA-256: {report['sha256']}.",
    ]
    if report["yara_matches"]:
        explanation_parts.append(f"Matched {len(report['yara_matches'])} YARA rule(s).")
    if report["virustotal"]["status"] == "checked":
        explanation_parts.append(
            f"VirusTotal: {report['virustotal']['malicious']}/{report['virustotal']['total_engines']} malicious."
        )

    dashboard_event_id = None
    try:
        stored = dashboard_store.record_scan_event({
            "scan_type": "file",
            "source": "web_file_scanner",
            "target": f"{report['filename']} ({report['sha256'][:12]})",
            "verdict": report["verdict"],
            "is_phishing": report["verdict"] == "Malicious",
            "action_taken": (
                "blocked" if report["verdict"] == "Malicious"
                else "flagged" if report["verdict"] == "Suspicious"
                else "monitored" if report["verdict"] == "Unknown"
                else "allowed"
            ),
            "risk_score": float(report["risk_score"]),
            "indicators": indicators,
            "explanation": report["xai"].get("short_description") or " ".join(explanation_parts),
            "details": {
                "filename": report["filename"],
                "sha256": report["sha256"],
                "file_size_bytes": report["file_size_bytes"],
                "detected_type": report["file_verification"]["detected_label"],
                "extension_mismatch": report["file_verification"]["extension_mismatch"],
                "overall_entropy": report["entropy"]["overall_entropy"],
                "yara_match_count": len(report["yara_matches"]),
                "virustotal_status": report["virustotal"]["status"],
                "xai": report["xai"],
            },
        })
        dashboard_event_id = stored["id"]
    except Exception as exc:
        logger.warning(f"Failed to persist file scan event: {exc}")

    report["dashboard_event_id"] = dashboard_event_id
    return report
