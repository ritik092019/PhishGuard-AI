"""
Text Processing Utilities
NLP utilities for preprocessing and analyzing SMS and email content.
"""

import re
import string
import logging
from typing import List, Dict, Any
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.stem import WordNetLemmatizer
from nltk.sentiment import SentimentIntensityAnalyzer

logger = logging.getLogger(__name__)

for package, resource in (
    ("punkt_tab", "tokenizers/punkt_tab/english/"),
    ("stopwords", "corpora/stopwords"),
    ("wordnet", "corpora/wordnet.zip"),
    ("vader_lexicon", "sentiment/vader_lexicon.zip"),
):
    try:
        nltk.data.find(resource)
    except LookupError:
        try:
            nltk.download(package, quiet=True)
        except Exception as exc:
            logger.warning("Failed to download NLTK package %s: %s", package, exc)

class TextProcessor:
    """Utility class for text preprocessing and analysis"""
    
    def __init__(self):
        try:
            self.stop_words = set(stopwords.words('english'))
            self.lemmatizer = WordNetLemmatizer()
            self.sentiment_analyzer = SentimentIntensityAnalyzer()
        except Exception as e:
            logger.warning(f"Failed to initialize NLTK components: {e}")
            self.stop_words = set()
            self.lemmatizer = None
            self.sentiment_analyzer = None
        
        # Phishing-related keywords and patterns
        self.urgent_keywords = [
            'urgent', 'immediate', 'asap', 'expire', 'expires', 'deadline',
            'limited time', 'act now', 'hurry', 'quick', 'fast', 'instantly'
        ]
        
        self.financial_keywords = [
            'bank', 'account', 'card', 'credit', 'debit', 'payment', 'paypal',
            'money', 'cash', 'refund', 'tax', 'irs', 'loan', 'mortgage',
            'investment', 'bitcoin', 'crypto', 'wire transfer'
        ]
        
        self.suspicious_patterns = [
            r'\b(?:click|tap|press)\s+(?:here|link|button)\b',
            r'\b(?:verify|confirm|update)\s+(?:your|account|information)\b',
            r'\b(?:suspended|locked|blocked|frozen)\s+(?:account|card)\b',
            r'\$\d+(?:,\d{3})*(?:\.\d{2})?',  # Money amounts
            r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',  # Credit card patterns
        ]
    
    def preprocess_text(self, text: str) -> str:
        """
        Clean and preprocess text for analysis
        
        Args:
            text: Raw text to preprocess
            
        Returns:
            Cleaned and preprocessed text
        """
        if not text:
            return ""
        
        try:
            # Convert to lowercase
            text = text.lower()
            
            # Remove extra whitespace
            text = re.sub(r'\s+', ' ', text).strip()
            
            # Remove HTML tags if present
            text = re.sub(r'<[^>]+>', '', text)
            
            # Remove URLs but keep them for separate analysis
            text = re.sub(r'http[s]?://\S+', '[URL]', text)
            
            # Remove email addresses but keep them for separate analysis
            text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', '[EMAIL]', text)
            
            # Remove phone numbers but keep them for separate analysis
            text = re.sub(r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b', '[PHONE]', text)
            
            return text
            
        except Exception as e:
            logger.error(f"Error preprocessing text: {e}")
            return text
    
    def tokenize_text(self, text: str) -> List[str]:
        """
        Tokenize text into words
        
        Args:
            text: Text to tokenize
            
        Returns:
            List of tokens
        """
        try:
            if not text:
                return []
            
            # Tokenize
            tokens = word_tokenize(text) if word_tokenize else text.split()
            
            # Remove punctuation and non-alphabetic tokens
            tokens = [token for token in tokens if token.isalpha()]
            
            # Remove stop words
            tokens = [token for token in tokens if token.lower() not in self.stop_words]
            
            # Lemmatize
            if self.lemmatizer:
                tokens = [self.lemmatizer.lemmatize(token) for token in tokens]
            
            return tokens
            
        except Exception as e:
            logger.error(f"Error tokenizing text: {e}")
            return text.split() if text else []
    
    def analyze_sentiment(self, text: str) -> Dict[str, float]:
        """
        Analyze sentiment of text
        
        Args:
            text: Text to analyze
            
        Returns:
            Dictionary with sentiment scores
        """
        try:
            if not text or not self.sentiment_analyzer:
                return {'compound': 0.0, 'positive': 0.0, 'negative': 0.0, 'neutral': 1.0}
            
            scores = self.sentiment_analyzer.polarity_scores(text)
            return scores
            
        except Exception as e:
            logger.error(f"Error analyzing sentiment: {e}")
            return {'compound': 0.0, 'positive': 0.0, 'negative': 0.0, 'neutral': 1.0}
    
    def extract_urls(self, text: str) -> List[str]:
        """
        Extract URLs from text
        
        Args:
            text: Text to search for URLs
            
        Returns:
            List of found URLs
        """
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        return re.findall(url_pattern, text)
    
    def extract_phone_numbers(self, text: str) -> List[str]:
        """
        Extract phone numbers from text
        
        Args:
            text: Text to search for phone numbers
            
        Returns:
            List of found phone numbers
        """
        phone_patterns = [
            r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
            r'\b[0-9]{3}[-.]?[0-9]{3}[-.]?[0-9]{4}\b'
        ]
        
        phone_numbers = []
        for pattern in phone_patterns:
            phone_numbers.extend(re.findall(pattern, text))
        
        return list(set(phone_numbers))  # Remove duplicates
    
    def extract_email_addresses(self, text: str) -> List[str]:
        """
        Extract email addresses from text
        
        Args:
            text: Text to search for email addresses
            
        Returns:
            List of found email addresses
        """
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        return re.findall(email_pattern, text)
    
    def count_spelling_errors(self, text: str) -> int:
        """
        Count potential spelling errors in text
        This is a simplified implementation
        
        Args:
            text: Text to check
            
        Returns:
            Number of potential spelling errors
        """
        try:
            # This is a basic implementation
            # In production, you might use a library like pyspellchecker
            
            words = self.tokenize_text(text)
            if not words:
                return 0
            
            # Simple heuristics for potential misspellings
            errors = 0
            for word in words:
                # Check for common patterns that might indicate misspellings
                if len(word) > 2:
                    # Multiple consecutive identical characters (except common ones)
                    if re.search(r'(.)\1{2,}', word) and not re.search(r'[lostef]{3,}', word):
                        errors += 1
                    
                    # Mix of numbers and letters in unusual patterns
                    if re.search(r'\d[a-z]\d|\d{2,}[a-z]|[a-z]\d{2,}', word):
                        errors += 1
            
            return errors
            
        except Exception as e:
            logger.error(f"Error counting spelling errors: {e}")
            return 0
    
    def has_urgent_keywords(self, text: str) -> bool:
        """Check if text contains urgent keywords"""
        text_lower = text.lower()
        return any(keyword in text_lower for keyword in self.urgent_keywords)
    
    def has_financial_keywords(self, text: str) -> bool:
        """Check if text contains financial keywords"""
        text_lower = text.lower()
        return any(keyword in text_lower for keyword in self.financial_keywords)
    
    def has_suspicious_patterns(self, text: str) -> bool:
        """Check if text contains suspicious patterns"""
        text_lower = text.lower()
        return any(re.search(pattern, text_lower) for pattern in self.suspicious_patterns)
    
    def analyze_text_structure(self, text: str) -> Dict[str, Any]:
        """
        Analyze the structure of text
        
        Args:
            text: Text to analyze
            
        Returns:
            Dictionary with structural analysis
        """
        try:
            sentences = sent_tokenize(text) if sent_tokenize else [text]
            words = self.tokenize_text(text)
            
            analysis = {
                'sentence_count': len(sentences),
                'word_count': len(words),
                'char_count': len(text),
                'avg_sentence_length': len(words) / len(sentences) if sentences else 0,
                'avg_word_length': sum(len(word) for word in words) / len(words) if words else 0,
                'punctuation_count': sum(1 for char in text if char in string.punctuation),
                'uppercase_count': sum(1 for char in text if char.isupper()),
                'digit_count': sum(1 for char in text if char.isdigit()),
                'exclamation_count': text.count('!'),
                'question_count': text.count('?')
            }
            
            return analysis
            
        except Exception as e:
            logger.error(f"Error analyzing text structure: {e}")
            return {}
    
    def clean_html(self, html_text: str) -> str:
        """
        Clean HTML content and extract text
        
        Args:
            html_text: HTML content to clean
            
        Returns:
            Clean text content
        """
        try:
            # Remove HTML tags
            text = re.sub(r'<[^>]+>', '', html_text)
            
            # Decode HTML entities
            text = text.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&')
            text = text.replace('&quot;', '"').replace('&apos;', "'").replace('&nbsp;', ' ')
            
            # Clean up whitespace
            text = re.sub(r'\s+', ' ', text).strip()
            
            return text
            
        except Exception as e:
            logger.error(f"Error cleaning HTML: {e}")
            return html_text
