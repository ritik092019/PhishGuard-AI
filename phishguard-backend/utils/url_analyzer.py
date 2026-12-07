"""
URL Analysis Utilities
Functions for extracting features from URLs for phishing detection.
"""

import re
import socket
import logging
from urllib.parse import urlparse
from typing import Dict, Any
import whois
import requests
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class URLAnalyzer:
    """Utility class for URL analysis and feature extraction"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'verify', 'account', 'suspended', 'security', 'urgent', 'confirm',
            'login', 'signin', 'update', 'validate', 'secure', 'alert'
        ]
        
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download',
            '.bid', '.win', '.racing', '.review'
        ]
        
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 
            'short.link', 'tiny.cc', 'is.gd', 'buff.ly'
        ]
    
    async def extract_features(self, url: str) -> Dict[str, Any]:
        """
        Extract comprehensive features from a URL for phishing detection
        
        Args:
            url: The URL to analyze
            
        Returns:
            Dictionary containing extracted features
        """
        try:
            logger.info(f"Extracting features from URL: {url}")
            
            # Parse URL
            parsed_url = urlparse(url)
            domain = parsed_url.netloc.lower()
            
            features = {
                # Basic URL metrics
                'url_length': len(url),
                'domain_length': len(domain),
                'path_length': len(parsed_url.path),
                'query_length': len(parsed_url.query),
                
                # Character analysis
                'num_dots': url.count('.'),
                'num_hyphens': url.count('-'),
                'num_underscores': url.count('_'),
                'num_digits': sum(c.isdigit() for c in url),
                'num_special_chars': len([c for c in url if not c.isalnum() and c not in '.-_:/?#[]@!$&\'()*+,;=']),
                
                # Security indicators
                'is_https': parsed_url.scheme.lower() == 'https',
                'has_ip_address': self._has_ip_address(domain),
                'has_suspicious_keywords': self._has_suspicious_keywords(url.lower()),
                'has_suspicious_tld': self._has_suspicious_tld(domain),
                'has_url_shortener': self._is_url_shortener(domain),
                
                # Domain analysis
                'num_subdomains': len(domain.split('.')) - 2 if domain.count('.') >= 1 else 0,
                'domain_age_days': await self._get_domain_age(domain),
                'entropy': self._calculate_entropy(url),
                
                # Reputation and external checks
                'reputation_score': await self._get_reputation_score(domain)
            }
            
            logger.info("Feature extraction completed successfully")
            return features
            
        except Exception as e:
            logger.error(f"Error extracting URL features: {e}")
            # Return default features on error
            return self._get_default_features()
    
    def _has_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain.split(':')[0])  # Remove port if present
            return True
        except socket.error:
            return False
    
    def _has_suspicious_keywords(self, url: str) -> bool:
        """Check for suspicious keywords in URL"""
        return any(keyword in url for keyword in self.suspicious_keywords)
    
    def _has_suspicious_tld(self, domain: str) -> bool:
        """Check for suspicious top-level domains"""
        return any(domain.endswith(tld) for tld in self.suspicious_tlds)
    
    def _is_url_shortener(self, domain: str) -> bool:
        """Check if domain is a URL shortening service"""
        return any(shortener in domain for shortener in self.url_shorteners)
    
    def _calculate_entropy(self, url: str) -> float:
        """Calculate Shannon entropy of URL"""
        import math
        from collections import Counter
        
        if not url:
            return 0.0
        
        # Count character frequencies
        counter = Counter(url)
        length = len(url)
        
        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    async def _get_domain_age(self, domain: str) -> int:
        """Get domain age in days using WHOIS lookup"""
        try:
            # Perform WHOIS lookup
            domain_info = whois.whois(domain)
            
            if domain_info.creation_date:
                # Handle both single date and list of dates
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                # Calculate age in days
                age = (datetime.now() - creation_date).days
                return max(0, age)
            
        except Exception as e:
            logger.warning(f"Could not get domain age for {domain}: {e}")
        
        # Return a default value if lookup fails
        return 365  # Assume 1 year old by default
    
    async def _get_reputation_score(self, domain: str) -> float:
        """
        Get domain reputation score (0.0 = bad, 1.0 = good)
        This would typically integrate with reputation services
        """
        try:
            # This is a simplified reputation check
            # In production, this would integrate with services like:
            # - Google Safe Browsing API
            # - VirusTotal API
            # - Cisco Umbrella
            # - etc.
            
            # For now, implement basic heuristics
            score = 0.5  # Default neutral score
            
            # Boost score for well-known domains
            well_known_domains = [
                'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
                'facebook.com', 'twitter.com', 'linkedin.com', 'github.com'
            ]
            
            if any(known in domain for known in well_known_domains):
                score = 0.9
            
            # Lower score for suspicious patterns
            if self._has_suspicious_keywords(domain) or self._has_suspicious_tld(domain):
                score *= 0.3
            
            return score
            
        except Exception as e:
            logger.warning(f"Could not get reputation score for {domain}: {e}")
            return 0.5
    
    def _get_default_features(self) -> Dict[str, Any]:
        """Return default feature values when extraction fails"""
        return {
            'url_length': 0,
            'domain_length': 0,
            'path_length': 0,
            'query_length': 0,
            'num_dots': 0,
            'num_hyphens': 0,
            'num_underscores': 0,
            'num_digits': 0,
            'num_special_chars': 0,
            'is_https': False,
            'has_ip_address': False,
            'has_suspicious_keywords': False,
            'has_suspicious_tld': False,
            'has_url_shortener': False,
            'num_subdomains': 0,
            'domain_age_days': 0,
            'entropy': 0.0,
            'reputation_score': 0.0
        }
    
    def analyze_url_safety(self, url: str) -> Dict[str, Any]:
        """
        Perform additional safety checks on URL
        
        Args:
            url: URL to check
            
        Returns:
            Dictionary with safety analysis results
        """
        try:
            parsed = urlparse(url)
            
            safety_checks = {
                'has_valid_scheme': parsed.scheme in ['http', 'https'],
                'has_valid_netloc': bool(parsed.netloc),
                'path_traversal_risk': '../' in parsed.path or '..\\' in parsed.path,
                'has_suspicious_params': self._check_suspicious_params(parsed.query),
                'potential_open_redirect': self._check_open_redirect(parsed.query),
                'javascript_scheme': parsed.scheme.lower() == 'javascript',
                'data_scheme': parsed.scheme.lower() == 'data'
            }
            
            return safety_checks
            
        except Exception as e:
            logger.error(f"Error in safety analysis: {e}")
            return {}
    
    def _check_suspicious_params(self, query_string: str) -> bool:
        """Check for suspicious parameters in query string"""
        if not query_string:
            return False
        
        suspicious_params = ['redirect', 'url', 'link', 'goto', 'return', 'next']
        query_lower = query_string.lower()
        
        return any(param in query_lower for param in suspicious_params)
    
    def _check_open_redirect(self, query_string: str) -> bool:
        """Check for potential open redirect vulnerabilities"""
        if not query_string:
            return False
        
        # Look for URL-like patterns in parameters
        url_pattern = r'https?://'
        return bool(re.search(url_pattern, query_string))
