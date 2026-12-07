"""
Configuration Settings
Application settings and environment variables.
"""

import os
from typing import List
from functools import lru_cache

class Settings:
    """Application settings"""
    
    # API Settings
    API_TITLE: str = "Phishing Detection API"
    API_DESCRIPTION: str = "Advanced phishing detection service with multiple analysis endpoints"
    API_VERSION: str = "1.0.0"
    
    # Server Settings
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"
    
    # CORS Settings
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:5000",
        "http://localhost:8080",
        "https://localhost:3000",
        "https://localhost:5000",
        "https://localhost:8080"
    ]
    
    # Security Settings
    SECRET_KEY: str = os.getenv("SECRET_KEY", "your-secret-key-here")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # External API Settings
    GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    
    # Database Settings (if needed for caching/logging)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./phishing_detection.db")
    
    # Logging Settings
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_FORMAT: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    # Model Settings
    MODEL_PATH: str = os.getenv("MODEL_PATH", "./models/")
    MAX_FEATURES: int = 5000
    MODEL_VERSION: str = "1.0.0"
    
    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
    
    # Request Limits
    MAX_URL_LENGTH: int = 2048
    MAX_SMS_LENGTH: int = 1600
    MAX_EMAIL_BODY_LENGTH: int = 100000
    MAX_EMAIL_SUBJECT_LENGTH: int = 200
    
    # Feature Extraction Settings
    WHOIS_TIMEOUT: int = 10
    HTTP_TIMEOUT: int = 5
    DNS_TIMEOUT: int = 3
    
    # Cache Settings
    CACHE_TTL: int = int(os.getenv("CACHE_TTL", "3600"))  # 1 hour
    ENABLE_CACHING: bool = os.getenv("ENABLE_CACHING", "true").lower() == "true"
    
    # Monitoring and Analytics
    ENABLE_METRICS: bool = os.getenv("ENABLE_METRICS", "true").lower() == "true"
    METRICS_PORT: int = int(os.getenv("METRICS_PORT", "9090"))
    
    # Model Thresholds
    URL_PHISHING_THRESHOLD: float = 0.5
    SMS_PHISHING_THRESHOLD: float = 0.4
    EMAIL_PHISHING_THRESHOLD: float = 0.6
    QR_PHISHING_THRESHOLD: float = 0.5
    
    # Feature Engineering
    ENABLE_ADVANCED_FEATURES: bool = True
    ENABLE_REPUTATION_CHECKS: bool = True
    ENABLE_SENTIMENT_ANALYSIS: bool = True
    
    # Performance Settings
    MAX_CONCURRENT_REQUESTS: int = int(os.getenv("MAX_CONCURRENT_REQUESTS", "100"))
    REQUEST_TIMEOUT: int = int(os.getenv("REQUEST_TIMEOUT", "30"))
    
    def __init__(self):
        """Initialize settings and validate configuration"""
        self._validate_settings()
    
    def _validate_settings(self):
        """Validate critical settings"""
        if not self.SECRET_KEY or self.SECRET_KEY == "your-secret-key-here":
            print("WARNING: Using default secret key. Set SECRET_KEY environment variable for production.")
        
        if self.DEBUG:
            print("WARNING: Debug mode is enabled. Disable for production.")
        
        # Validate thresholds
        thresholds = [
            self.URL_PHISHING_THRESHOLD,
            self.SMS_PHISHING_THRESHOLD,
            self.EMAIL_PHISHING_THRESHOLD,
            self.QR_PHISHING_THRESHOLD
        ]
        
        for threshold in thresholds:
            if not 0.0 <= threshold <= 1.0:
                raise ValueError(f"Invalid threshold value: {threshold}. Must be between 0.0 and 1.0")
    
    def get_allowed_origins(self) -> List[str]:
        """Get allowed origins for CORS"""
        # Add environment-specific origins
        env_origins = os.getenv("ALLOWED_ORIGINS", "").split(",")
        env_origins = [origin.strip() for origin in env_origins if origin.strip()]
        
        return self.ALLOWED_ORIGINS + env_origins
    
    def is_production(self) -> bool:
        """Check if running in production environment"""
        return os.getenv("ENVIRONMENT", "development").lower() == "production"
    
    def get_log_config(self) -> dict:
        """Get logging configuration"""
        return {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "default": {
                    "format": self.LOG_FORMAT,
                },
            },
            "handlers": {
                "default": {
                    "formatter": "default",
                    "class": "logging.StreamHandler",
                    "stream": "ext://sys.stdout",
                },
            },
            "root": {
                "level": self.LOG_LEVEL,
                "handlers": ["default"],
            },
        }

@lru_cache()
def get_settings() -> Settings:
    """Get application settings (cached)"""
    return Settings()

# Environment-specific configurations
class DevelopmentSettings(Settings):
    """Development environment settings"""
    DEBUG: bool = True
    LOG_LEVEL: str = "DEBUG"

class ProductionSettings(Settings):
    """Production environment settings"""
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    ENABLE_CACHING: bool = True
    ENABLE_METRICS: bool = True

class TestSettings(Settings):
    """Test environment settings"""
    DEBUG: bool = True
    LOG_LEVEL: str = "DEBUG"
    DATABASE_URL: str = "sqlite:///./test_phishing_detection.db"
    CACHE_TTL: int = 1  # Short cache for testing

def get_environment_settings() -> Settings:
    """Get environment-specific settings"""
    env = os.getenv("ENVIRONMENT", "development").lower()
    
    if env == "production":
        return ProductionSettings()
    elif env == "test":
        return TestSettings()
    else:
        return DevelopmentSettings()
