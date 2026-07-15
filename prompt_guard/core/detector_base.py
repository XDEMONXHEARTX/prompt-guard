"""Base classes for detectors."""
from abc import ABC, abstractmethod
from typing import List, Optional
import re

from prompt_guard.core.models import DetectionResult, DetectionType, ThreatLevel


class BaseDetector(ABC):
    """Base class for all detectors."""

    def __init__(
        self,
        name: str,
        detection_type: DetectionType,
        default_threat_level: ThreatLevel = ThreatLevel.MEDIUM,
    ):
        self.name = name
        self.detection_type = detection_type
        self.default_threat_level = default_threat_level

    @abstractmethod
    def get_patterns(self) -> List[str]:
        """Return list of regex patterns to match."""
        pass

    @abstractmethod
    def get_explanation(self, matched_text: str) -> str:
        """Return explanation for a matched pattern."""
        pass

    def scan(self, text: str) -> List[DetectionResult]:
        """Scan text and return detections."""
        results = []
        for pattern in self.get_patterns():
            for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
                matched = match.group(0)
                # Skip empty matches
                if not matched or not matched.strip():
                    continue
                explanation = self.get_explanation(matched)
                results.append(
                    DetectionResult(
                        detector_name=self.name,
                        detection_type=self.detection_type,
                        threat_level=self.default_threat_level,
                        confidence=self._calculate_confidence(matched, text),
                        matched_patterns=[matched[:200]],  # Limit length
                        explanation=explanation,
                        span_start=match.start(),
                        span_end=match.end(),
                    )
                )
        return results

    def _calculate_confidence(self, matched: str, full_text: str) -> float:
        """Calculate confidence score. Override for custom logic."""
        # Base confidence on match length relative to text
        ratio = len(matched) / max(len(full_text), 1)
        return min(0.5 + ratio * 2, 0.95)


class DetectorRegistry:
    """Registry for all detectors."""

    def __init__(self):
        self._detectors: List[BaseDetector] = []

    def register(self, detector: BaseDetector) -> None:
        """Register a detector."""
        self._detectors.append(detector)

    def get_all(self) -> List[BaseDetector]:
        """Get all registered detectors."""
        return self._detectors

    def get_by_name(self, name: str) -> Optional[BaseDetector]:
        """Get detector by name."""
        for d in self._detectors:
            if d.name == name:
                return d
        return None


registry = DetectorRegistry()