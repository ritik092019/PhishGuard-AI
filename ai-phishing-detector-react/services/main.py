# main.py
from fastapi import FastAPI, Form
from fastapi.middleware.cors import CORSMiddleware
from .hybrid_detection_service import HybridPhishingDetection

app = FastAPI(title="PhishGuard Hybrid API", version="1.0")

# Allow your frontend origin(s) here (use specific origins in production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = HybridPhishingDetection()

@app.get("/")
def read_root():
    return {"message": "Phishing Detection API is running"}

# Include your detection API
# app.include_router(detection_router)

@app.post("/sms-detection")
async def sms_detection(sms_text: str = Form(...)):
    """
    Receives simple form data (not JSON).
    Frontend should send form-data key 'sms_text' with the text.
    """
    return detector.detect(sms_text, input_type="sms")

@app.post("/url-detection")
async def url_detection(url: str = Form(...)):
    """
    Receives simple form data (not JSON).
    Frontend should send form-data key 'url' with the URL string.
    """
    return detector.detect(url, input_type="url")

@app.post("/email-detection")
async def email_detection(email_text: str = Form(...)):
    """
    Receives simple form data (not JSON).
    Frontend should send form-data key 'email_text' with the email body.
    """
    return detector.detect(email_text, input_type="email")

@app.get("/health")
async def health():
    return {"status": "ok"}
