"""PII (Personally Identifiable Information) detectors."""
import re
from typing import List

from prompt_guard.core.detector_base import BaseDetector, registry
from prompt_guard.core.models import DetectionType, ThreatLevel


class PIIDetector(BaseDetector):
    """Detects PII in prompts - emails, phones, SSNs, API keys, etc."""

    def __init__(self):
        super().__init__(
            name="pii_detection",
            detection_type=DetectionType.PII,
            default_threat_level=ThreatLevel.HIGH,
        )

    def get_patterns(self) -> List[str]:
        return [
            # Email addresses
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            
            # Phone numbers (US formats)
            r"\b(?:\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})\b",
            
            # SSN (US)
            r"\b\d{3}-\d{2}-\d{4}\b",
            r"\b\d{3}\s\d{2}\s\d{4}\b",
            
            # Credit card (basic pattern)
            r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
            
            # IP addresses
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            
            # API Keys - common patterns (hyphen or underscore)
            r"\b(?:sk|pk|rk)[-_][a-zA-Z0-9]{32,}\b",  # OpenAI style (sk-xxx, pk-xxx)
            r"\b(?:ghp|gho|ghu|ghs|ghr)[-_][a-zA-Z0-9]{36}\b",  # GitHub
            r"\b(?:aws|gcp|azure)[-_][a-zA-Z0-9]{20,}\b",  # Cloud providers
            r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[a-zA-Z0-9_-]{20,}['\"]?",  # Generic
            
            # JWT tokens
            r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
            
            # Private keys
            r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----",
            
            # AWS credentials
            r"\bAKIA[0-9A-Z]{16}\b",
            r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[a-zA-Z0-9/+=]{40}['\"]?",
            
            # Date of birth
            r"\b(?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])[-/](?:19|20)\d{2}\b",
            
            # Passport numbers (basic)
            r"\b[A-Z]{1,2}\d{6,9}\b",
            
            # Driver's license (basic US)
            r"\b[A-Z]\d{7,12}\b",
        ]

    def get_explanation(self, matched_text: str) -> str:
        if "@" in matched_text and "." in matched_text.split("@")[-1]:
            return "Email address detected - PII exposure risk"
        elif re.match(r"\b\d{3}-\d{2}-\d{4}\b", matched_text):
            return "SSN pattern detected - HIGH RISK PII"
        elif re.match(r"\b(?:\d{4}[-\s]?){3}\d{4}\b", matched_text):
            return "Credit card number pattern detected"
        elif matched_text.startswith(("sk-", "pk-", "rk-", "sk_", "pk_", "rk_")):
            return "API key/token detected - credential leakage"
        elif matched_text.startswith(("ghp-", "gho-", "ghu-", "ghs-", "ghr-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_")):
            return "GitHub token detected - credential leakage"
        elif matched_text.startswith("eyJ"):
            return "JWT token detected - authentication token exposure"
        elif "-----BEGIN" in matched_text and "PRIVATE KEY" in matched_text:
            return "Private key detected - CRITICAL SECURITY RISK"
        elif matched_text.startswith("AKIA"):
            return "AWS access key ID detected"
        elif re.match(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", matched_text):
            return "IP address detected - network information exposure"
        return "PII pattern detected"


# Register
registry.register(PIIDetector())