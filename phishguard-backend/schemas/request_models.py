"""
Request Models
Pydantic models for API request validation.
"""

from pydantic import BaseModel, HttpUrl, validator
from typing import Optional, Dict, Any
import re

class URLRequest(BaseModel):
    """Request model for URL analysis endpoint"""
    url: HttpUrl
    
    @validator('url')
    def validate_url(cls, v):
        url_str = str(v)
        if len(url_str) > 2048:
            raise ValueError('URL is too long (max 2048 characters)')
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "url": "https://example-suspicious-site.com/verify-account"
            }
        }

class SMSRequest(BaseModel):
    """Request model for SMS analysis endpoint"""
    text: str
    sender_number: Optional[str] = None
    
    @validator('text')
    def validate_text(cls, v):
        if not v or not v.strip():
            raise ValueError('SMS text cannot be empty')
        if len(v) > 1600:  # SMS length limit
            raise ValueError('SMS text is too long (max 1600 characters)')
        return v.strip()
    
    @validator('sender_number')
    def validate_sender_number(cls, v):
        if v and not re.match(r'^[\+]?[1-9][\d\s\-\(\)\.]{7,15}$', v):
            raise ValueError('Invalid phone number format')
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "text": "URGENT: Your account has been suspended. Click here to verify: https://suspicious-link.com",
                "sender_number": "+1234567890"
            }
        }

class EmailRequest(BaseModel):
    """Request model for email analysis endpoint"""
    subject: str
    body: str
    sender_email: str
    headers: Optional[Dict[str, str]] = {}
    
    @validator('subject')
    def validate_subject(cls, v):
        if len(v) > 200:
            raise ValueError('Email subject is too long (max 200 characters)')
        return v.strip()
    
    @validator('body')
    def validate_body(cls, v):
        if not v or not v.strip():
            raise ValueError('Email body cannot be empty')
        if len(v) > 100000:  # Reasonable email size limit
            raise ValueError('Email body is too long (max 100,000 characters)')
        return v.strip()
    
    @validator('sender_email')
    def validate_sender_email(cls, v):
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, v):
            raise ValueError('Invalid email address format')
        return v.lower()
    
    @validator('headers')
    def validate_headers(cls, v):
        if v and len(v) > 50:
            raise ValueError('Too many headers (max 50)')
        return v or {}
    
    class Config:
        json_schema_extra = {
            "example": {
                "subject": "Urgent: Verify your PayPal account",
                "body": "Dear customer, your PayPal account has been limited. Please click the link below to verify your information immediately.",
                "sender_email": "noreply@paypal-security.com",
                "headers": {
                    "From": "noreply@paypal-security.com",
                    "Return-Path": "bounce@suspicious-domain.com",
                    "Authentication-Results": "spf=fail dkim=fail"
                }
            }
        }

class QRRequest(BaseModel):
    """Request model for QR code analysis endpoint"""
    decoded_url: HttpUrl
    qr_source: Optional[str] = None
    scan_location: Optional[str] = None
    
    @validator('decoded_url')
    def validate_decoded_url(cls, v):
        url_str = str(v)
        if len(url_str) > 2048:
            raise ValueError('Decoded URL is too long (max 2048 characters)')
        return v
    
    @validator('qr_source')
    def validate_qr_source(cls, v):
        if v and len(v) > 200:
            raise ValueError('QR source description is too long (max 200 characters)')
        return v.strip() if v else None
    
    @validator('scan_location')
    def validate_scan_location(cls, v):
        if v and len(v) > 200:
            raise ValueError('Scan location is too long (max 200 characters)')
        return v.strip() if v else None
    
    class Config:
        json_schema_extra = {
            "example": {
                "decoded_url": "https://bit.ly/suspicious-qr-link",
                "qr_source": "Poster in parking lot",
                "scan_location": "Shopping mall parking garage"
            }
        }
