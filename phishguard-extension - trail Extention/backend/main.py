# backend/main.py
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import logging
import traceback
from .phishing_model import PhishingDetectionService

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

@app.post("/analyze/url")
async def analyze_url(request: URLRequest):
    """
    Primary endpoint: POST /analyze/url
    Body: { "url": "https://..." }
    Response includes action: "block", "blur", or "allow"
    """
    logger.info(f"Received URL: {request.url}")

    # Get model + heuristic results
    result = detection_service.analyze_url(request.url)

    # Standardise reasoning: always ML prediction first
    reasoning = []
    if "confidence" in result:
        reasoning.append(f"ML model predicted {'phishing' if result['is_phishing'] else 'safe'} "
                         f"(confidence {result['confidence']})")
    if "reasoning" in result:
        reasoning.extend(result["reasoning"])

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

    response = {
        "error": False,
        "is_phishing": result["is_phishing"],
        "confidence": result.get("confidence", None),
        "reasoning": reasoning,
        "action": action
    }

    logger.info(f"Detection result: {response}")
    return response
@app.post("/analyze-url", include_in_schema=False)
async def analyze_url_alias(request: URLRequest):
    return await analyze_url(request)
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
