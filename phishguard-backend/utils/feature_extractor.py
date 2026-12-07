"""
Feature Extraction Utilities
Extract features from various input types for phishing detection models.
"""

import re
import logging
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import hashlib
from utils.text_processor import TextProcessor

logger = logging.getLogger(__name__)

class FeatureExtractor:
    """Utility class for extracting features from different input types"""
    
    def __init__(self):
        self.text_processor = TextProcessor()
        
        # Common patterns and keywords
        self.call_to_action_patterns = [
            r'\b(?:click|tap|press|select|choose)\b.*\b(?:here|now|link|button)\b',
            r'\b(?:visit|go to|navigate to)\b',
            r'\b(?:download|install|update)\b.*\b(?:now|today|immediately)\b'
        ]
        
        self.time_sensitive_patterns = [
            r'\b(?:expires?|deadline|limited time|ending soon)\b',
            r'\b(?:today|tonight|tomorrow|within \d+)\b',
            r'\b(?:hurry|quick|fast|immediate|urgent)\b'
        ]
    
    def extract_text_features(self, processed_text: str, sender_info: Optional[str] = None) -> Dict[str, Any]:
        """
        Extract features from processed text (SMS/Email content)
        
        Args:
            processed_text: Preprocessed text content
            sender_info: Information about sender (phone number, email, etc.)
            
        Returns:
            Dictionary of extracted text features
        """
        try:
            logger.info("Extracting text features")
            
            # Basic text metrics
            text_length = len(processed_text)
            word_count = len(processed_text.split())
            
            # Extract URLs and contact info
            urls = self.text_processor.extract_urls(processed_text)
            phone_numbers = self.text_processor.extract_phone_numbers(processed_text)
            emails = self.text_processor.extract_email_addresses(processed_text)
            
            # Sentiment analysis
            sentiment = self.text_processor.analyze_sentiment(processed_text)
            
            # Text structure analysis
            structure = self.text_processor.analyze_text_structure(processed_text)
            
            features = {
                # Basic metrics
                'text_length': text_length,
                'word_count': word_count,
                'sentence_count': structure.get('sentence_count', 0),
                
                # Contact information
                'num_urls': len(urls),
                'num_phone_numbers': len(phone_numbers),
                'num_emails': len(emails),
                'contains_links': len(urls) > 0,
                
                # Content analysis
                'has_urgent_keywords': self.text_processor.has_urgent_keywords(processed_text),
                'has_financial_keywords': self.text_processor.has_financial_keywords(processed_text),
                'has_suspicious_patterns': self.text_processor.has_suspicious_patterns(processed_text),
                'has_call_to_action': self._has_call_to_action(processed_text),
                'time_sensitivity': self._calculate_time_sensitivity(processed_text),
                
                # Language quality
                'spelling_errors': self.text_processor.count_spelling_errors(processed_text),
                'grammar_errors': self._estimate_grammar_errors(processed_text),
                
                # Sentiment
                'sentiment_score': sentiment.get('compound', 0.0),
                'negative_sentiment': sentiment.get('negative', 0.0),
                'positive_sentiment': sentiment.get('positive', 0.0),
                
                # Sender analysis
                'has_suspicious_sender': self._analyze_sender_suspicion(sender_info),
                'sender_reputation': self._calculate_sender_reputation(sender_info),
                
                # Text patterns
                'exclamation_ratio': structure.get('exclamation_count', 0) / max(text_length, 1),
                'uppercase_ratio': structure.get('uppercase_count', 0) / max(text_length, 1),
                'digit_ratio': structure.get('digit_count', 0) / max(text_length, 1)
            }
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting text features: {e}")
            return self._get_default_text_features()
    
    def extract_email_features(self, subject: str, body: str, sender_email: str, 
                             headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """
        Extract features specific to email analysis
        
        Args:
            subject: Email subject line
            body: Email body content
            sender_email: Sender's email address
            headers: Email headers dictionary
            
        Returns:
            Dictionary of email-specific features
        """
        try:
            logger.info("Extracting email features")
            
            # Combine subject and body for text analysis
            full_text = f"{subject} {body}"
            text_features = self.extract_text_features(full_text, sender_email)
            
            # Email-specific features
            email_features = {
                # Subject analysis
                'subject_length': len(subject),
                'subject_urgent': self.text_processor.has_urgent_keywords(subject),
                'subject_suspicious': self.text_processor.has_suspicious_patterns(subject),
                
                # Body analysis
                'body_length': len(body),
                'is_html_email': self._is_html_content(body),
                'html_content': 1 if self._is_html_content(body) else 0,
                
                # Links and attachments
                'num_links': len(self.text_processor.extract_urls(body)),
                'external_links_ratio': self._calculate_external_links_ratio(body, sender_email),
                'has_hidden_links': self._has_hidden_links(body),
                'contains_forms': self._contains_forms(body),
                
                # Sender analysis
                'sender_domain': self._extract_domain(sender_email),
                'has_spoofed_sender': self._detect_sender_spoofing(sender_email, headers),
                'domain_reputation': self._calculate_domain_reputation(sender_email),
                'reply_to_mismatch': self._check_reply_to_mismatch(sender_email, headers),
                
                # Authentication
                'authentication_passed': self._check_authentication(headers),
                'suspicious_headers': self._analyze_suspicious_headers(headers),
                
                # Content analysis
                'image_text_ratio': self._calculate_image_text_ratio(body),
                'num_attachments': self._count_attachments(headers),
                'time_anomaly': self._detect_time_anomaly(headers)
            }
            
            # Combine with text features
            combined_features = {**text_features, **email_features}
            
            return combined_features
            
        except Exception as e:
            logger.error(f"Error extracting email features: {e}")
            return self._get_default_email_features()
    
    def extract_qr_features(self, decoded_url: str, qr_source: Optional[str] = None, 
                           scan_location: Optional[str] = None) -> Dict[str, Any]:
        """
        Extract features specific to QR code analysis
        
        Args:
            decoded_url: URL extracted from QR code
            qr_source: Source/context where QR was found
            scan_location: Location where QR was scanned
            
        Returns:
            Dictionary of QR-specific features
        """
        try:
            logger.info("Extracting QR code features")
            
            features = {
                # QR context analysis
                'qr_source_suspicious': self._analyze_qr_source(qr_source),
                'scan_location_risk': self._calculate_location_risk(scan_location),
                
                # URL analysis (would be combined with URL features)
                'decoded_url_length': len(decoded_url),
                'has_qr_specific_patterns': self._has_qr_specific_patterns(decoded_url),
                
                # Visual analysis (placeholder for future image analysis)
                'visual_similarity_score': 0.0,  # Would require image processing
                'qr_complexity': self._estimate_qr_complexity(decoded_url),
                
                # Context features
                'suspicious_qr_placement': self._analyze_qr_placement(qr_source),
                'qr_masquerading': self._detect_qr_masquerading(decoded_url, qr_source)
            }
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting QR features: {e}")
            return self._get_default_qr_features()
    
    def _has_call_to_action(self, text: str) -> bool:
        """Check if text contains call-to-action patterns"""
        text_lower = text.lower()
        return any(re.search(pattern, text_lower) for pattern in self.call_to_action_patterns)
    
    def _calculate_time_sensitivity(self, text: str) -> float:
        """Calculate time sensitivity score (0.0 to 1.0)"""
        text_lower = text.lower()
        matches = sum(1 for pattern in self.time_sensitive_patterns 
                     if re.search(pattern, text_lower))
        return min(matches / len(self.time_sensitive_patterns), 1.0)
    
    def _estimate_grammar_errors(self, text: str) -> int:
        """Estimate number of grammar errors (simplified implementation)"""
        errors = 0
        
        # Simple grammar checks
        sentences = re.split(r'[.!?]+', text)
        for sentence in sentences:
            sentence = sentence.strip()
            if sentence:
                # Check for basic grammar issues
                if not sentence[0].isupper():  # Should start with capital
                    errors += 1
                
                # Check for repeated words
                words = sentence.lower().split()
                for i in range(len(words) - 1):
                    if words[i] == words[i + 1]:
                        errors += 1
        
        return errors
    
    def _analyze_sender_suspicion(self, sender_info: Optional[str]) -> bool:
        """Analyze if sender information appears suspicious"""
        if not sender_info:
            return True
        
        sender_lower = sender_info.lower()
        
        # Check for suspicious patterns
        suspicious_patterns = [
            r'\+1\d{10}',  # Generic US number format
            r'noreply|no-reply',
            r'\d{5,}',  # Many digits in a row
            r'[a-z]{20,}'  # Very long random strings
        ]
        
        return any(re.search(pattern, sender_lower) for pattern in suspicious_patterns)
    
    def _calculate_sender_reputation(self, sender_info: Optional[str]) -> float:
        """Calculate sender reputation score (0.0 to 1.0)"""
        if not sender_info:
            return 0.0
        
        # This would integrate with reputation services in production
        # For now, use simple heuristics
        score = 0.5  # Default neutral score
        
        # Known legitimate patterns
        if '@' in sender_info:  # Email
            domain = sender_info.split('@')[-1].lower()
            legitimate_domains = [
                'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com',
                'company.com', 'bank.com'  # Would be more specific in production
            ]
            if any(legit in domain for legit in legitimate_domains):
                score = 0.7
        
        return score
    
    def _is_html_content(self, content: str) -> bool:
        """Check if content is HTML"""
        return bool(re.search(r'<[^>]+>', content))
    
    def _calculate_external_links_ratio(self, body: str, sender_email: str) -> float:
        """Calculate ratio of external links to internal links"""
        urls = self.text_processor.extract_urls(body)
        if not urls:
            return 0.0
        
        sender_domain = self._extract_domain(sender_email)
        external_count = 0
        
        for url in urls:
            parsed = urlparse(url)
            if parsed.netloc.lower() != sender_domain.lower():
                external_count += 1
        
        return external_count / len(urls)
    
    def _has_hidden_links(self, body: str) -> bool:
        """Check for hidden or obfuscated links"""
        # Look for common obfuscation techniques
        patterns = [
            r'<a[^>]+href=["\'][^"\']*["\'][^>]*>[^<]*</a>',  # HTML links
            r'display:\s*none',  # Hidden elements
            r'visibility:\s*hidden',  # Hidden elements
            r'font-size:\s*0',  # Zero font size
        ]
        
        return any(re.search(pattern, body, re.IGNORECASE) for pattern in patterns)
    
    def _contains_forms(self, body: str) -> bool:
        """Check if email contains forms"""
        form_patterns = [
            r'<form[^>]*>',
            r'<input[^>]*>',
            r'<select[^>]*>',
            r'<textarea[^>]*>'
        ]
        
        return any(re.search(pattern, body, re.IGNORECASE) for pattern in form_patterns)
    
    def _extract_domain(self, email: str) -> str:
        """Extract domain from email address"""
        if '@' in email:
            return email.split('@')[-1]
        return ""
    
    def _detect_sender_spoofing(self, sender_email: str, headers: Optional[Dict[str, str]]) -> bool:
        """Detect potential sender spoofing"""
        if not headers:
            return False
        
        # Check for mismatches in headers
        from_header = headers.get('From', '').lower()
        return_path = headers.get('Return-Path', '').lower()
        
        if from_header and return_path:
            from_domain = self._extract_domain(from_header)
            return_domain = self._extract_domain(return_path)
            
            return from_domain != return_domain
        
        return False
    
    def _calculate_domain_reputation(self, sender_email: str) -> float:
        """Calculate domain reputation score"""
        domain = self._extract_domain(sender_email)
        
        # This would integrate with reputation services in production
        # For now, use simple heuristics
        score = 0.5
        
        well_known_domains = [
            'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com',
            'apple.com', 'microsoft.com', 'google.com'
        ]
        
        if domain in well_known_domains:
            score = 0.9
        elif len(domain) > 20:  # Very long domains might be suspicious
            score = 0.3
        
        return score
    
    def _check_reply_to_mismatch(self, sender_email: str, headers: Optional[Dict[str, str]]) -> bool:
        """Check for Reply-To header mismatch"""
        if not headers:
            return False
        
        reply_to = headers.get('Reply-To', '').lower()
        if reply_to and reply_to != sender_email.lower():
            return True
        
        return False
    
    def _check_authentication(self, headers: Optional[Dict[str, str]]) -> bool:
        """Check email authentication status"""
        if not headers:
            return False
        
        # Check for SPF, DKIM, DMARC passes
        auth_results = headers.get('Authentication-Results', '').lower()
        
        if 'spf=pass' in auth_results and 'dkim=pass' in auth_results:
            return True
        
        return False
    
    def _analyze_suspicious_headers(self, headers: Optional[Dict[str, str]]) -> int:
        """Count suspicious header patterns"""
        if not headers:
            return 0
        
        suspicious_count = 0
        
        # Check for suspicious header values
        for key, value in headers.items():
            value_lower = value.lower()
            
            # Look for suspicious patterns
            if 'localhost' in value_lower:
                suspicious_count += 1
            if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', value):  # IP addresses
                suspicious_count += 1
            if len(value) > 200:  # Unusually long headers
                suspicious_count += 1
        
        return suspicious_count
    
    def _calculate_image_text_ratio(self, body: str) -> float:
        """Calculate ratio of images to text"""
        # Count image tags
        image_count = len(re.findall(r'<img[^>]*>', body, re.IGNORECASE))
        
        # Count text content (excluding HTML tags)
        text_content = re.sub(r'<[^>]+>', '', body)
        text_length = len(text_content.strip())
        
        if text_length == 0:
            return float('inf') if image_count > 0 else 0.0
        
        return image_count / max(text_length / 100, 1)  # Normalize by text length
    
    def _count_attachments(self, headers: Optional[Dict[str, str]]) -> int:
        """Count number of attachments"""
        if not headers:
            return 0
        
        # This is simplified - would need proper MIME parsing
        content_type = headers.get('Content-Type', '').lower()
        
        if 'multipart' in content_type:
            # Count attachment-like content types
            attachment_patterns = ['application/', 'image/', 'audio/', 'video/']
            return sum(1 for pattern in attachment_patterns if pattern in content_type)
        
        return 0
    
    def _detect_time_anomaly(self, headers: Optional[Dict[str, str]]) -> float:
        """Detect time-related anomalies"""
        if not headers:
            return 0.0
        
        # This would analyze Date headers for unusual patterns
        # For now, return a default value
        return 0.0
    
    def _analyze_qr_source(self, qr_source: Optional[str]) -> bool:
        """Analyze if QR source is suspicious"""
        if not qr_source:
            return False
        
        suspicious_sources = [
            'email attachment', 'random poster', 'social media ad',
            'unsolicited message', 'parking meter', 'public bathroom'
        ]
        
        source_lower = qr_source.lower()
        return any(sus in source_lower for sus in suspicious_sources)
    
    def _calculate_location_risk(self, scan_location: Optional[str]) -> float:
        """Calculate risk score for scan location"""
        if not scan_location:
            return 0.5
        
        high_risk_locations = [
            'parking lot', 'public bathroom', 'bus stop', 'train station'
        ]
        
        location_lower = scan_location.lower()
        
        if any(risky in location_lower for risky in high_risk_locations):
            return 0.8
        elif 'restaurant' in location_lower or 'store' in location_lower:
            return 0.3
        
        return 0.5
    
    def _has_qr_specific_patterns(self, decoded_url: str) -> bool:
        """Check for QR-specific suspicious patterns"""
        # URLs commonly used in QR phishing
        qr_patterns = [
            r'qr-?code',
            r'scan-?me',
            r'mobile-?pay',
            r'quick-?link'
        ]
        
        url_lower = decoded_url.lower()
        return any(re.search(pattern, url_lower) for pattern in qr_patterns)
    
    def _estimate_qr_complexity(self, decoded_url: str) -> float:
        """Estimate QR code complexity based on URL"""
        # Longer URLs typically create more complex QR codes
        return min(len(decoded_url) / 100.0, 1.0)
    
    def _analyze_qr_placement(self, qr_source: Optional[str]) -> bool:
        """Analyze if QR placement is suspicious"""
        if not qr_source:
            return False
        
        suspicious_placements = [
            'sticker over original', 'handwritten note', 'temporary sign',
            'loose flyer', 'unmarked poster'
        ]
        
        source_lower = qr_source.lower()
        return any(sus in source_lower for sus in suspicious_placements)
    
    def _detect_qr_masquerading(self, decoded_url: str, qr_source: Optional[str]) -> bool:
        """Detect if QR is masquerading as legitimate service"""
        if not qr_source:
            return False
        
        # Check if source claims to be legitimate service but URL doesn't match
        legitimate_services = ['paypal', 'venmo', 'cashapp', 'zelle', 'apple pay']
        
        source_lower = qr_source.lower()
        url_lower = decoded_url.lower()
        
        for service in legitimate_services:
            if service in source_lower and service not in url_lower:
                return True
        
        return False
    
    def _get_default_text_features(self) -> Dict[str, Any]:
        """Return default text features on error"""
        return {
            'text_length': 0, 'word_count': 0, 'sentence_count': 0,
            'num_urls': 0, 'num_phone_numbers': 0, 'num_emails': 0,
            'contains_links': False, 'has_urgent_keywords': False,
            'has_financial_keywords': False, 'has_suspicious_patterns': False,
            'has_call_to_action': False, 'time_sensitivity': 0.0,
            'spelling_errors': 0, 'grammar_errors': 0,
            'sentiment_score': 0.0, 'negative_sentiment': 0.0,
            'positive_sentiment': 0.0, 'has_suspicious_sender': False,
            'sender_reputation': 0.5, 'exclamation_ratio': 0.0,
            'uppercase_ratio': 0.0, 'digit_ratio': 0.0
        }
    
    def _get_default_email_features(self) -> Dict[str, Any]:
        """Return default email features on error"""
        text_features = self._get_default_text_features()
        email_features = {
            'subject_length': 0, 'subject_urgent': False, 'subject_suspicious': False,
            'body_length': 0, 'is_html_email': False, 'html_content': 0,
            'num_links': 0, 'external_links_ratio': 0.0, 'has_hidden_links': False,
            'contains_forms': False, 'sender_domain': '', 'has_spoofed_sender': False,
            'domain_reputation': 0.5, 'reply_to_mismatch': False,
            'authentication_passed': False, 'suspicious_headers': 0,
            'image_text_ratio': 0.0, 'num_attachments': 0, 'time_anomaly': 0.0
        }
        return {**text_features, **email_features}
    
    def _get_default_qr_features(self) -> Dict[str, Any]:
        """Return default QR features on error"""
        return {
            'qr_source_suspicious': False, 'scan_location_risk': 0.5,
            'decoded_url_length': 0, 'has_qr_specific_patterns': False,
            'visual_similarity_score': 0.0, 'qr_complexity': 0.0,
            'suspicious_qr_placement': False, 'qr_masquerading': False
        }
