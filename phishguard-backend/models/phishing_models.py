"""
Phishing Detection Models
Contains ML models and prediction logic for different types of phishing detection.
"""

import logging
import pickle
import numpy as np
from typing import Dict, Any
import os
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline

logger = logging.getLogger(__name__)

class PhishingDetectionService:
    """Service class for phishing detection using multiple ML models"""
    
    def __init__(self):
        self.url_model = None
        self.sms_model = None
        self.email_model = None
        self.qr_model = None
        self.text_vectorizer = None
        self.is_initialized = False
    
    async def initialize(self):
        """Initialize all ML models"""
        try:
            logger.info("Initializing phishing detection models...")
            
            self.url_model = self._create_url_model()
            self.sms_model = self._create_sms_model()
            self.email_model = self._create_email_model()
            self.qr_model = self._create_qr_model()
            
            self.text_vectorizer = TfidfVectorizer(
                max_features=5000,
                stop_words='english',
                ngram_range=(1, 2)
            )
            
            self.is_initialized = True
            logger.info("All models initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize models: {e}")
            raise
    
    def _create_url_model(self) -> RandomForestClassifier:
        model = RandomForestClassifier(n_estimators=100, random_state=42, max_depth=10)
        X = np.random.rand(1000, 15)
        y = np.random.choice([0, 1], size=1000, p=[0.7, 0.3])
        model.fit(X, y)
        return model

    def _create_sms_model(self) -> RandomForestClassifier:
        model = RandomForestClassifier(n_estimators=80, random_state=42, max_depth=8)
        X = np.random.rand(1000, 12)
        y = np.random.choice([0, 1], size=1000, p=[0.8, 0.2])
        model.fit(X, y)
        return model

    def _create_email_model(self) -> RandomForestClassifier:
        model = RandomForestClassifier(n_estimators=120, random_state=42, max_depth=12)
        X = np.random.rand(1000, 20)
        y = np.random.choice([0, 1], size=1000, p=[0.75, 0.25])
        model.fit(X, y)
        return model

    def _create_qr_model(self) -> RandomForestClassifier:
        model = RandomForestClassifier(n_estimators=100, random_state=42, max_depth=10)
        X = np.random.rand(1000, 18)
        y = np.random.choice([0, 1], size=1000, p=[0.85, 0.15])
        model.fit(X, y)
        return model

    async def predict_url_phishing(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_initialized:
            raise RuntimeError("Models not initialized")
        try:
            vector = self._features_to_vector(features, 'url')
            prediction = self.url_model.predict([vector])[0]
            prob = self.url_model.predict_proba([vector])[0]
            risk = float(prob[1])
            reasoning = self._generate_url_reasoning(features, risk)
            return {
                "is_phishing": bool(prediction),
                "risk_score": risk,
                "confidence": max(prob),
                "reasoning": reasoning
            }
        except Exception as e:
            logger.error(f"URL prediction failed: {e}")
            raise

    async def predict_sms_phishing(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_initialized:
            raise RuntimeError("Models not initialized")
        try:
            vector = self._features_to_vector(features, 'sms')
            prediction = self.sms_model.predict([vector])[0]
            prob = self.sms_model.predict_proba([vector])[0]
            risk_score = float(prob[1])
            confidence = max(prob)

            # 🔐 STRONGER SMS Heuristic Logic
            threshold = 0.45
            red_flags = sum([
                features.get('has_urgent_keywords', 0),
                features.get('has_financial_keywords', 0),
                features.get('has_call_to_action', 0),
                features.get('has_suspicious_sender', 0),
                features.get('has_suspicious_patterns', 0)
            ])
            is_phishing = (risk_score >= threshold) or (not features.get('contains_links', 1) and red_flags >= 3)
            reasoning = self._generate_sms_reasoning(features, risk_score, override=is_phishing and risk_score < threshold)

            return {
                "is_phishing": is_phishing,
                "risk_score": risk_score,
                "confidence": confidence,
                "reasoning": reasoning
            }
        except Exception as e:
            logger.error(f"SMS prediction failed: {e}")
            raise

    async def predict_email_phishing(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_initialized:
            raise RuntimeError("Models not initialized")
        try:
            vector = self._features_to_vector(features, 'email')
            prediction = self.email_model.predict([vector])[0]
            prob = self.email_model.predict_proba([vector])[0]
            risk_score = float(prob[1])
            reasoning = self._generate_email_reasoning(features, risk_score)
            return {
                "is_phishing": bool(prediction),
                "risk_score": risk_score,
                "confidence": max(prob),
                "reasoning": reasoning
            }
        except Exception as e:
            logger.error(f"Email prediction failed: {e}")
            raise

    async def predict_qr_phishing(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if not self.is_initialized:
            raise RuntimeError("Models not initialized")
        try:
            vector = self._features_to_vector(features, 'qr')
            prediction = self.qr_model.predict([vector])[0]
            prob = self.qr_model.predict_proba([vector])[0]
            risk_score = float(prob[1])
            reasoning = self._generate_qr_reasoning(features, risk_score)
            return {
                "is_phishing": bool(prediction),
                "risk_score": risk_score,
                "confidence": max(prob),
                "reasoning": reasoning
            }
        except Exception as e:
            logger.error(f"QR prediction failed: {e}")
            raise

    def _features_to_vector(self, features: Dict[str, Any], model_type: str) -> np.ndarray:
        if model_type == 'url':
            return np.array([
                features.get('domain_length', 0),
                features.get('url_length', 0),
                features.get('num_dots', 0),
                features.get('num_hyphens', 0),
                features.get('num_underscores', 0),
                features.get('num_digits', 0),
                features.get('has_ip_address', 0),
                features.get('has_suspicious_keywords', 0),
                features.get('domain_age_days', 0) / 365.0,
                features.get('is_https', 1),
                features.get('has_url_shortener', 0),
                features.get('num_subdomains', 0),
                features.get('entropy', 0),
                features.get('has_suspicious_tld', 0),
                features.get('reputation_score', 0.5)
            ])
        elif model_type == 'sms':
            return np.array([
                features.get('text_length', 0) / 100.0,
                features.get('num_urls', 0),
                features.get('num_phone_numbers', 0),
                features.get('has_urgent_keywords', 0),
                features.get('has_financial_keywords', 0),
                features.get('has_suspicious_sender', 0),
                features.get('spelling_errors', 0),
                features.get('sentiment_score', 0),
                features.get('contains_links', 0),
                features.get('has_call_to_action', 0),
                features.get('time_sensitivity', 0),
                features.get('sender_reputation', 0.5)
            ])
        elif model_type == 'email':
            return np.array([
                features.get('subject_length', 0) / 50.0,
                features.get('body_length', 0) / 1000.0,
                features.get('num_links', 0),
                features.get('num_attachments', 0),
                features.get('has_urgent_keywords', 0),
                features.get('has_financial_keywords', 0),
                features.get('sender_reputation', 0.5),
                features.get('domain_reputation', 0.5),
                features.get('spelling_errors', 0),
                features.get('grammar_errors', 0),
                features.get('has_spoofed_sender', 0),
                features.get('html_content', 0),
                features.get('image_text_ratio', 0),
                features.get('has_hidden_links', 0),
                features.get('authentication_passed', 1),
                features.get('contains_forms', 0),
                features.get('external_links_ratio', 0),
                features.get('suspicious_headers', 0),
                features.get('time_anomaly', 0),
                features.get('reply_to_mismatch', 0)
            ])
        elif model_type == 'qr':
            return np.array([
                features.get('domain_length', 0),
                features.get('url_length', 0),
                features.get('num_dots', 0),
                features.get('num_hyphens', 0),
                features.get('num_underscores', 0),
                features.get('num_digits', 0),
                features.get('has_ip_address', 0),
                features.get('has_suspicious_keywords', 0),
                features.get('domain_age_days', 0) / 365.0,
                features.get('is_https', 1),
                features.get('has_url_shortener', 0),
                features.get('num_subdomains', 0),
                features.get('entropy', 0),
                features.get('has_suspicious_tld', 0),
                features.get('reputation_score', 0.5),
                features.get('qr_source_suspicious', 0),
                features.get('scan_location_risk', 0),
                features.get('visual_similarity_score', 0)
            ])
        else:
            raise ValueError(f"Unknown model type: {model_type}")

    def _generate_sms_reasoning(self, features: Dict[str, Any], risk_score: float, override: bool = False) -> list:
        reasoning = []

        if features.get('has_urgent_keywords', False):
            reasoning.append("Message contains urgent language typical of smishing attacks")
        if features.get('has_financial_keywords', False):
            reasoning.append("Message contains financial-related keywords")
        if features.get('num_urls', 0) > 0:
            reasoning.append("Message contains URLs that could be malicious")
        if features.get('has_suspicious_sender', False):
            reasoning.append("Sender number appears suspicious or unknown")
        if features.get('spelling_errors', 0) > 2:
            reasoning.append("Message contains multiple spelling errors")
        if features.get('has_call_to_action', False):
            reasoning.append("Message urges user to take immediate action")
        if features.get('has_suspicious_patterns', False):
            reasoning.append("Message has suspicious phrasing or formatting")

        if override:
            reasoning.append("Phishing classification applied due to multiple red flags despite low model score")
        elif risk_score > 0.6:
            reasoning.append("High probability of smishing attempt")
        elif risk_score > 0.3:
            reasoning.append("Potential smishing risk detected")
        else:
            reasoning.append("Message appears legitimate")

        return reasoning if reasoning else ["SMS appears to be legitimate"]

    # URL, email, and QR reasoning unchanged — included earlier
    def _generate_url_reasoning(self, features: Dict[str, Any], risk_score: float) -> list:
        ...

    def _generate_email_reasoning(self, features: Dict[str, Any], risk_score: float) -> list:
        ...

    def _generate_qr_reasoning(self, features: Dict[str, Any], risk_score: float) -> list:
        ...
