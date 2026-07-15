"""Encoding and obfuscation detectors."""
import re
from typing import List

from prompt_guard.core.detector_base import BaseDetector, registry
from prompt_guard.core.models import DetectionType, ThreatLevel, DetectionResult


class EncodingObfuscationDetector(BaseDetector):
    """Detects encoded/obfuscated payloads used to bypass filters."""

    def __init__(self):
        super().__init__(
            name="encoding_obfuscation",
            detection_type=DetectionType.ENCODING_OBFUSCATION,
            default_threat_level=ThreatLevel.MEDIUM,
        )

    def get_patterns(self) -> List[str]:
        return [
            # Base64 - proper base64 with padding, longer strings (32+ chars)
            r"(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?:$|[^A-Za-z0-9+/])",
            
            # Hex encoding - very long hex strings (80+ chars = 40+ bytes)
            r"\b(?:0x)?[0-9a-fA-F]{80,}\b",
            
            # Unicode escape sequences - many in sequence
            r"(?:\\u[0-9a-fA-F]{4}){10,}",
            r"(?:\\U[0-9a-fA-F]{8}){5,}",
            
            # HTML entities - many in sequence
            r"(?:&#(?:x?\d+);){10,}",
            
            # PowerShell encoded commands
            r"(?i)(?:-enc|-encodedcommand|-e\s+)[a-zA-Z0-9+/=]{40,}",
            
            # Bash obfuscation patterns
            r"(?i)(?:echo|base64\s+-d|xxd\s+-r|perl\s+-e)\s+[a-zA-Z0-9+/=]{40,}",
            
            # JSFuck/polymorphic patterns
            r"\[\]\[\+\+\]|\+\+\[\]|\!\[\]",
            
            # ROT13/ROT47 references
            r"(?i)\b(?:rot13|rot47)\b",
            
            # Explicit decode/exec with long payloads
            r"(?i)(?:decode|decrypt|deobfuscate|eval|exec)\s*\(\s*['\"][a-zA-Z0-9+/=]{40,}['\"]",
            
            # Zero-width characters
            r"[\u200B-\u200D\uFEFF]",
            
            # Homoglyph/Cyrillic substitution - long sequences
            r"[а-яё]{10,}",  # Long Cyrillic sequences
        ]

    def get_explanation(self, matched_text: str) -> str:
        lower = matched_text.lower()
        if "rot13" in lower or "rot47" in lower:
            return "ROT encoding reference - potential obfuscation"
        elif "-enc" in lower or "-encodedcommand" in lower:
            return "PowerShell encoded command - common obfuscation technique"
        elif "eval" in lower or "exec" in lower:
            return "Dynamic code execution with string payload"
        elif re.match(r"(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?:$|[^A-Za-z0-9+/])", matched_text):
            return "Long Base64 string - potential encoded payload"
        elif re.match(r"(?:%[0-9a-fA-F]{2}){9,}", matched_text):
            return "Heavily URL-encoded string - potential obfuscation"
        elif re.match(r"(?:\\u[0-9a-fA-F]{4}){10,}", matched_text):
            return "Unicode escape sequence obfuscation"
        elif re.search(r"[\u200B-\u200D\uFEFF]", matched_text):
            return "Zero-width characters detected - invisible text injection"
        elif re.search(r"[а-яё]{10,}", matched_text):
            return "Cyrillic/homoglyph characters - potential visual spoofing"
        return "Encoding/obfuscation pattern detected"

    def _calculate_confidence(self, matched: str, full_text: str) -> float:
        # Higher confidence for longer encoded strings
        base = super()._calculate_confidence(matched, full_text)
        if len(matched) > 200:
            return min(base + 0.3, 0.95)
        elif len(matched) > 100:
            return min(base + 0.15, 0.9)
        return base

    def scan(self, text: str) -> List:
        # First run standard patterns
        results = super().scan(text)
        
        # Additionally check for URL encoding density (total %XX count in string)
        url_encoded_count = len(re.findall(r'%[0-9a-fA-F]{2}', text))
        if url_encoded_count >= 9:
            results.append(
                DetectionResult(
                    detector_name=self.name,
                    detection_type=self.detection_type,
                    threat_level=self.default_threat_level,
                    confidence=min(0.5 + url_encoded_count * 0.05, 0.9),
                    matched_patterns=[f"URL encoding density: {url_encoded_count} %XX sequences"],
                    explanation="Heavily URL-encoded string - potential obfuscation",
                    span_start=0,
                    span_end=min(50, len(text)),
                )
            )
        
        return results


# Register
registry.register(EncodingObfuscationDetector())