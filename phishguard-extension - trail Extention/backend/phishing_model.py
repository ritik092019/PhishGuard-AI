# backend/phishing_model.py
import logging
import joblib
import os
import re
from .url_utils import extract_url_features

logger = logging.getLogger(__name__)

class PhishingDetectionService:
    def __init__(self, model_filename="phishing_url_model.pkl"):
        """
        Loads the trained phishing detection model if available.
        If the model is missing, self.model stays None and the server still starts.
        """
        base_dir = os.path.dirname(os.path.abspath(__file__))
        model_path = os.path.join(base_dir, model_filename)

        self.model = None
        # baseline expected features length (keeps training/prediction in sync)
        self.expected_features = len(extract_url_features("http://example.com"))

        try:
            if not os.path.exists(model_path):
                logger.warning(f"⚠ Model file not found: {model_path}")
                return

            self.model = joblib.load(model_path)
            self.expected_features = getattr(self.model, "n_features_in_", self.expected_features)
            logger.info(f"✅ Model loaded successfully: {model_path}")

        except Exception as e:
            logger.exception("❌ Failed to load model")
            self.model = None

    def analyze_url(self, url: str) -> dict:
        """
        Analyze a URL and return a structured response:
        {
            "error": bool,
            "message": optional str (on error),
            "is_phishing": bool or None,
            "confidence": float or None,
            "reasoning": [str, ...]
        }
        """
        if self.model is None:
            return {
                "error": True,
                "message": "Model not loaded. Please train the model first.",
                "is_phishing": None,
                "confidence": None,
                "reasoning": []
            }

        try:
            features = extract_url_features(url)
            if len(features) != self.expected_features:
                return {
                    "error": True,
                    "message": f"Feature mismatch: Expected {self.expected_features}, got {len(features)}",
                    "is_phishing": None,
                    "confidence": None,
                    "reasoning": []
                }

            raw_pred = self.model.predict([features])[0]
            prediction = bool(raw_pred)

            # Safe confidence calculation
            confidence = 0.0
            if hasattr(self.model, "predict_proba"):
                prob_array = self.model.predict_proba([features])[0]
                if prob_array is not None and len(prob_array) > 0:
                    confidence = float(max(prob_array))
            if confidence is None or confidence != confidence:  # check for NaN
                confidence = 0.0

            # --- Heuristic checks ---
            heuristics = []
            url_lower = url.lower()
            domain_part = url.split('//')[-1].split('/')[0]

            if len(url) > 75:
                heuristics.append("URL is unusually long")
            if '-' in url:
                heuristics.append("URL contains hyphens")
            if '@' in url:
                heuristics.append("URL contains '@' symbol")
            if 'https' not in url_lower:
                heuristics.append("URL does not use HTTPS")
            if re.search(r'\d', url):
                heuristics.append("URL contains digits")
            if '//' in url.split('//', 1)[-1]:
                heuristics.append("URL contains extra '//' after protocol")
            if re.search(r'(login|verify|update|confirm|secure|account|bank|signin|password)', url_lower):
                heuristics.append("URL contains suspicious keywords often used in phishing")
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain_part):
                heuristics.append("URL uses an IP address instead of a domain")

            # --- Build reasoning ---
            reasoning = [f"ML model predicted {'phishing' if prediction else 'safe'} (confidence {round(confidence, 3)})"]
            if heuristics:
                 reasoning.extend(heuristics)

            return {
                "error": False,
                "is_phishing": prediction,
                "confidence": round(confidence, 3),
                "reasoning": reasoning
            }

        except Exception as e:
            logger.exception("Error in analyze_url")
            return {
                "error": True,
                "message": f"Error analyzing URL: {e}",
                "is_phishing": None,
                "confidence": None,
                "reasoning": []
            }
