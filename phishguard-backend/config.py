from pydantic import BaseSettings, Field
from typing import Dict, Optional


class Settings(BaseSettings):
    # General API metadata
    API_NAME: str = "PhishGuard AI"
    API_VERSION: str = "1.0.0"
    API_DESCRIPTION: str = "Detect phishing via URL, SMS, Email, and QR"

    # Server configuration
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    RELOAD: bool = True

    # CORS
    ALLOWED_ORIGINS: list[str] = ["*"]

    # Logging
    LOG_LEVEL: str = "info"

    # Thresholds for phishing classification
    PHISHING_THRESHOLDS: Dict[str, float] = {
        "url": 0.5,
        "sms": 0.4,  # Lowered SMS threshold to catch borderline messages
        "email": 0.5,
        "qr": 0.5
    }

    # Optional: Feature weights for SMS detection
    SMS_FEATURE_WEIGHTS: Dict[str, float] = {
        "has_urgent_keywords": 0.25,
        "has_financial_keywords": 0.25,
        "has_suspicious_patterns": 0.2,
        "has_call_to_action": 0.15,
        "has_suspicious_sender": 0.15
    }

    # Feature importance threshold to explain reasoning
    MIN_IMPORTANCE_FOR_REASONING: float = 0.05

    # Model paths
    MODEL_PATHS: Dict[str, str] = {
        "url": "models/url_model.pkl",
        "sms": "models/sms_model.pkl",
        "email": "models/email_model.pkl",
        "qr": "models/qr_model.pkl"
    }

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()
