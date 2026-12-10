"""
Response Models
Pydantic models for API response validation and documentation.
"""

from pydantic import BaseModel, validator
from typing import Dict, Any, List, Optional

class PhishingResponse(BaseModel):
    """Standard response model for all phishing detection endpoints"""
    is_phishing: bool
    risk_score: float
    confidence: float
    reasoning: List[str]
    features: Dict[str, Any]
    analysis_type: str
    timestamp: Optional[str] = None
    xai: Optional[Dict[str, Any]] = None
    
    @validator('risk_score')
    def validate_risk_score(cls, v):
        if not 0.0 <= v <= 1.0:
            raise ValueError('Risk score must be between 0.0 and 1.0')
        return v
    
    @validator('confidence')
    def validate_confidence(cls, v):
        if not 0.0 <= v <= 1.0:
            raise ValueError('Confidence must be between 0.0 and 1.0')
        return v
    
    @validator('analysis_type')
    def validate_analysis_type(cls, v):
        valid_types = ['url', 'sms', 'email', 'qr']
        if v not in valid_types:
            raise ValueError(f'Analysis type must be one of: {valid_types}')
        return v
    
    @validator('reasoning', pre=True, always=True)
    def validate_reasoning(cls, v):
        if not v:
            return ["This appears to be a phishing attempt based on suspicious patterns."]
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "is_phishing": True,
                "risk_score": 0.85,
                "confidence": 0.92,
                "reasoning": [
                    "URL contains suspicious keywords commonly used in phishing",
                    "Domain is very new (less than 30 days old)",
                    "High probability of phishing based on multiple risk factors"
                ],
                "features": {
                    "url_length": 127,
                    "domain_length": 25,
                    "has_suspicious_keywords": True,
                    "domain_age_days": 15,
                    "is_https": False
                },
                "analysis_type": "url",
                "timestamp": "2025-08-07T12:00:00Z"
            }
        }

class ErrorResponse(BaseModel):
    """Error response model"""
    error: str
    detail: str
    status_code: int
    
    class Config:
        json_schema_extra = {
            "example": {
                "error": "Validation Error",
                "detail": "Invalid URL format provided",
                "status_code": 422
            }
        }

class HealthResponse(BaseModel):
    """Health check response model"""
    message: str
    status: str
    timestamp: Optional[str] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "message": "Phishing Detection API is running",
                "status": "healthy",
                "timestamp": "2025-08-07T12:00:00Z"
            }
        }

class FeatureImportance(BaseModel):
    """Feature importance model for detailed analysis"""
    feature_name: str
    importance_score: float
    description: str
    
    @validator('importance_score')
    def validate_importance_score(cls, v):
        if not 0.0 <= v <= 1.0:
            raise ValueError('Importance score must be between 0.0 and 1.0')
        return v

class DetailedAnalysisResponse(PhishingResponse):
    """Extended response model with additional analysis details"""
    feature_importance: List[FeatureImportance]
    model_version: str
    processing_time_ms: float
    
    @validator('processing_time_ms')
    def validate_processing_time(cls, v):
        if v < 0:
            raise ValueError('Processing time cannot be negative')
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "is_phishing": True,
                "risk_score": 0.85,
                "confidence": 0.92,
                "reasoning": [
                    "URL contains suspicious keywords",
                    "Domain is very new",
                    "No HTTPS encryption"
                ],
                "features": {
                    "url_length": 127,
                    "domain_age_days": 15,
                    "has_suspicious_keywords": True
                },
                "analysis_type": "url",
                "feature_importance": [
                    {
                        "feature_name": "domain_age_days",
                        "importance_score": 0.35,
                        "description": "Age of domain in days"
                    },
                    {
                        "feature_name": "has_suspicious_keywords",
                        "importance_score": 0.28,
                        "description": "Presence of suspicious keywords"
                    }
                ],
                "model_version": "1.0.0",
                "processing_time_ms": 245.7
            }
        }
