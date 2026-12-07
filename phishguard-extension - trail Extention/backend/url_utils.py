# backend/url_utils.py
import re

def extract_url_features(url: str) -> list:
    """
    Extracts 7 numeric features from a URL for phishing detection.
    Safe against short or protocol-less URLs.
    """
    url_lower = url.lower()
    return [
        len(url),                                # 1. Length of URL
        url.count('.'),                          # 2. Number of dots
        url.count('-'),                          # 3. Number of dashes
        url.count('@'),                          # 4. Number of '@'
        int('https' not in url_lower),           # 5. HTTPS missing
        int(bool(re.search(r'\d', url))),        # 6. Contains digits
        int('//' in url.split('//', 1)[-1]),     # 7. Extra '//' after protocol
    ]
