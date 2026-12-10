"""
FastAPI Phishing Detection Backend
Main application file with four analysis endpoints for phishing detection.
"""

import logging
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn

from schemas.request_models import URLRequest, SMSRequest, EmailRequest, QRRequest
from schemas.response_models import PhishingResponse
from models.phishing_models import PhishingDetectionService
from utils.url_analyzer import URLAnalyzer
from utils.text_processor import TextProcessor
from utils.feature_extractor import FeatureExtractor
from config.settings import get_settings
from dashboard_router import router as dashboard_router, dashboard_store
from file_scanner_router import router as file_scanner_router
from xai_engine import generate_xai_explanation

from fastapi import Request

from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional
# from models.phishing_model import PhishingDetectionService

app = FastAPI()
model = PhishingDetectionService()

class RawEmailRequest(BaseModel):
    raw_email: str

@app.post("/analyze-email-raw")
def analyze_email_raw(data: RawEmailRequest):
    # Simple parsing logic (could use email.parser for better results)
    lines = data.raw_email.splitlines()
    subject = ""
    sender_email = ""
    headers = {}
    body_lines = []
    header_section = True

    for line in lines:
        if header_section:
            if line.lower().startswith("subject:"):
                subject = line[len("subject:"):].strip()
            elif line.lower().startswith("from:"):
                sender_email = line[len("from:"):].strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
            elif line.strip() == "":
                header_section = False  # blank line = end of headers
        else:
            body_lines.append(line)

    body = "\n".join(body_lines).strip()

    return model.analyze_email(subject=subject, body=body, sender_email=sender_email, headers=headers)




# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="Phishing Detection API",
    description="Advanced phishing detection service with multiple analysis endpoints",
    version="1.0.0"
)

# Configure CORS
settings = get_settings()

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173", 
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173"
    ],
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(dashboard_router)
app.include_router(file_scanner_router)
# Initialize services
phishing_service = PhishingDetectionService()
url_analyzer = URLAnalyzer()
text_processor = TextProcessor()
feature_extractor = FeatureExtractor()

@app.on_event("startup")
async def startup_event():
    """Initialize services on startup"""
    logger.info("Starting Phishing Detection API...")
    try:
        dashboard_store.init_db()
        await phishing_service.initialize()
        logger.info("Phishing detection models loaded successfully")
    except Exception as e:
        logger.error(f"Failed to initialize services: {e}")
        raise


def _build_api_xai(
    scan_type: str,
    target: str,
    prediction: dict,
    features: dict,
    reasoning: list,
) -> dict:
    is_phishing = bool(prediction.get("is_phishing"))
    risk_pct = round(float(prediction.get("risk_score", 0.0)) * 100.0, 1)
    conf_pct = round(float(prediction.get("confidence", 0.0)) * 100.0, 1)
    verdict = "Phishing" if is_phishing else ("Suspicious" if risk_pct >= 40.0 else "Safe")

    evidence = {
        "scan_type": scan_type,
        "target": target,
        "verdict": verdict,
        "risk_score": risk_pct,
        "confidence": conf_pct,
        "ml_prediction": f"Classifier predicted {'Phishing' if is_phishing else 'Legitimate'} ({conf_pct}% confidence, risk {risk_pct}/100).",
        "detected_threats": reasoning if is_phishing else [],
        "suspicious_indicators": reasoning,
        "supporting_evidence": [f"{k}: {v}" for k, v in list(features.items())[:12]],
        "rule_based_and_intel": reasoning,
        "risk_score_factors": [
            f"Classifier probability output: {risk_pct}/100",
            f"Extracted feature count: {len(features)}",
        ],
        "uncertainty_note": (
            "Prototype classifier in phishguard-backend is trained on baseline synthetic vectors; treat heuristic/feature indicators as primary signals."
        ),
    }
    return generate_xai_explanation(evidence)


def _record_api_scan(
    scan_type: str,
    target: str,
    prediction: dict,
    features: dict,
    reasoning: list,
    xai: Optional[dict] = None,
) -> None:
    """Persist API scan results for the Security Dashboard without affecting API responses."""
    try:
        is_phishing = bool(prediction.get("is_phishing"))
        risk = float(prediction.get("risk_score", 0.0))
        if is_phishing:
            verdict = "Phishing"
        elif risk >= 0.4:
            verdict = "Suspicious"
        else:
            verdict = "Safe"
        details_payload = dict(features)
        if xai:
            details_payload["xai"] = xai
        dashboard_store.record_scan_event({
            "scan_type": scan_type,
            "source": "api_backend",
            "target": target,
            "verdict": verdict,
            "is_phishing": is_phishing,
            "risk_score": risk * 100.0,
            "confidence": float(prediction.get("confidence", 0.0)) * 100.0,
            "indicators": reasoning,
            "explanation": xai.get("short_description", "") if xai else (" ".join(reasoning) if reasoning else ""),
            "details": details_payload,
        })
    except Exception as exc:
        logger.warning(f"Failed to persist {scan_type} scan event: {exc}")
import datetime
@app.get("/")
async def root():
    """Health check endpoint"""
    return {"message": "Phishing Detection API is running", "status": "healthy", "version":"1.0.0", "time":datetime.datetime.now().isoformat()}

@app.post("/analyze-url", response_model=PhishingResponse)
async def analyze_url(request: URLRequest):
    """
    Analyze URL for phishing indicators
    
    Args:
        request: URLRequest containing the URL to analyze
        
    Returns:
        PhishingResponse with risk score and detailed analysis
    """
    try:
        # Convert request.url to a plain string (HttpUrl is not a raw str)
        url_str = str(request.url)
        logger.info(f"Analyzing URL: {url_str}")

        # Extract features safely
        url_features = await url_analyzer.extract_features(url_str)

        # Predict using phishing model
        prediction = await phishing_service.predict_url_phishing(url_features)

        # Ensure reasoning is always a list
        reasoning = prediction.get("reasoning") or []

        xai = _build_api_xai("url", url_str, prediction, url_features, reasoning)

        # Construct response
        response = PhishingResponse(
            is_phishing=prediction["is_phishing"],
            risk_score=prediction["risk_score"],
            confidence=prediction["confidence"],
            reasoning=reasoning,
            features=url_features,
            analysis_type="url",
            xai=xai,
        )

        logger.info(f"URL analysis completed. Risk score: {prediction['risk_score']}")
        _record_api_scan("url", url_str, prediction, url_features, reasoning, xai)
        return response

    except Exception as e:
        logger.exception("Error analyzing URL")  # this logs full traceback
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to analyze URL: {str(e)}"
        )


@app.post("/analyze-sms", response_model=PhishingResponse)
async def analyze_sms(request: SMSRequest):
    """
    Analyze SMS text for smishing attempts
    
    Args:
        request: SMSRequest containing SMS text and metadata
        
    Returns:
        PhishingResponse with risk assessment
    """
    try:
        logger.info("Analyzing SMS for smishing indicators")
        
        # Preprocess SMS text
        processed_text = text_processor.preprocess_text(request.text)
        
        # Extract text features
        text_features = feature_extractor.extract_text_features(
            processed_text, 
            request.sender_number
        )
        
        # Get prediction from model
        prediction = await phishing_service.predict_sms_phishing(text_features)
        
        xai = _build_api_xai("sms", request.text, prediction, text_features, prediction["reasoning"])

        # Format response
        response = PhishingResponse(
            is_phishing=prediction["is_phishing"],
            risk_score=prediction["risk_score"],
            confidence=prediction["confidence"],
            reasoning=prediction["reasoning"],
            features=text_features,
            analysis_type="sms",
            xai=xai,
        )
        
        logger.info(f"SMS analysis completed. Risk score: {prediction['risk_score']}")
        _record_api_scan("sms", request.text, prediction, text_features, prediction["reasoning"], xai)
        return response
        
    except Exception as e:
        logger.error(f"Error analyzing SMS: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to analyze SMS: {str(e)}"
        )

@app.post("/analyze-email", response_model=PhishingResponse)
async def analyze_email(request: EmailRequest):
    """
    Analyze email content for phishing indicators
    
    Args:
        request: EmailRequest containing email content and metadata
        
    Returns:
        PhishingResponse with detailed phishing analysis
    """
    try:
        logger.info("Analyzing email for phishing indicators")
        
        # Preprocess email content
        processed_subject = text_processor.preprocess_text(request.subject)
        processed_body = text_processor.preprocess_text(request.body)
        
        # Extract email features
        email_features = feature_extractor.extract_email_features(
            processed_subject,
            processed_body,
            request.sender_email,
            request.headers
        )
        
        # Get prediction from model
        prediction = await phishing_service.predict_email_phishing(email_features)
        
        xai = _build_api_xai(
            "email",
            f"{request.subject} ({request.sender_email})",
            prediction,
            email_features,
            prediction["reasoning"],
        )

        # Format response
        response = PhishingResponse(
            is_phishing=prediction["is_phishing"],
            risk_score=prediction["risk_score"],
            confidence=prediction["confidence"],
            reasoning=prediction["reasoning"],
            features=email_features,
            analysis_type="email",
            xai=xai,
        )
        
        logger.info(f"Email analysis completed. Risk score: {prediction['risk_score']}")
        _record_api_scan("email", f"{request.subject} ({request.sender_email})", prediction, email_features, prediction["reasoning"], xai)
        return response
        
    except Exception as e:
        logger.error(f"Error analyzing email: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to analyze email: {str(e)}"
        )

@app.post("/analyze-qr", response_model=PhishingResponse)
async def analyze_qr(request: QRRequest):
    """
    Analyze QR code decoded URL for phishing
    
    Args:
        request: QRRequest containing decoded QR URL and metadata
        
    Returns:
        PhishingResponse with QR-specific analysis
    """
    try:
        logger.info(f"Analyzing QR decoded URL: {request.decoded_url}")
        
        # Extract URL features (similar to URL analysis)
        url_features = await url_analyzer.extract_features(request.decoded_url)
        
        # Add QR-specific features
        qr_features = feature_extractor.extract_qr_features(
            request.decoded_url,
            request.qr_source,
            request.scan_location
        )
        
        # Combine features
        combined_features = {**url_features, **qr_features}
        
        # Get prediction from model
        prediction = await phishing_service.predict_qr_phishing(combined_features)
        
        xai = _build_api_xai("qr", str(request.decoded_url), prediction, combined_features, prediction["reasoning"])

        # Format response
        response = PhishingResponse(
            is_phishing=prediction["is_phishing"],
            risk_score=prediction["risk_score"],
            confidence=prediction["confidence"],
            reasoning=prediction["reasoning"],
            features=combined_features,
            analysis_type="qr",
            xai=xai,
        )
        
        logger.info(f"QR analysis completed. Risk score: {prediction['risk_score']}")
        _record_api_scan("qr", str(request.decoded_url), prediction, combined_features, prediction["reasoning"], xai)
        return response
        
    except Exception as e:
        logger.error(f"Error analyzing QR: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to analyze QR: {str(e)}"
        )
    # Aliases for frontend compatibility
@app.post("/api/check-email")
async def check_email_alias(request: EmailRequest):
    return await analyze_email(request)

@app.post("/api/url-detection")
async def url_detection_alias(request: URLRequest):
    return await analyze_url(request)

@app.post("/api/sms-detection")
async def sms_detection_alias(request: SMSRequest):
    return await analyze_sms(request)

@app.post("/api/check-qr")
async def check_qr_alias(request: QRRequest):
    return await analyze_qr(request)

@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler for unhandled errors"""
    logger.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error occurred"}
    )

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=5000,
        reload=True,
        log_level="info"
    )
