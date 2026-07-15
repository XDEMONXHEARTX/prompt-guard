"""Main scanner orchestrating all detectors."""
from typing import List, Optional
import time
from dataclasses import dataclass, field

from prompt_guard.core.models import (
    ScanResult, DetectionResult, ThreatLevel, DetectionType
)
from prompt_guard.core.detector_base import registry, BaseDetector
from prompt_guard.detectors import prompt_injection, pii, encoding


@dataclass
class ScannerConfig:
    """Configuration for the scanner."""
    enabled_detectors: List[str] = field(default_factory=lambda: [
        "prompt_injection",
        "indirect_injection",
        "pii_detection",
        "encoding_obfuscation",
    ])
    threat_threshold: ThreatLevel = ThreatLevel.MEDIUM
    max_text_length: int = 100_000
    return_spans: bool = True


class PromptGuardScanner:
    """Main scanner class that orchestrates all detectors."""

    def __init__(self, config: Optional[ScannerConfig] = None):
        self.config = config or ScannerConfig()
        self._detectors = self._load_detectors()

    def _load_detectors(self) -> List[BaseDetector]:
        """Load detectors based on config."""
        all_detectors = registry.get_all()
        if not self.config.enabled_detectors:
            return all_detectors
        return [d for d in all_detectors if d.name in self.config.enabled_detectors]

    def scan(self, text: str) -> ScanResult:
        """Scan text for threats."""
        start_time = time.perf_counter()

        if len(text) > self.config.max_text_length:
            text = text[:self.config.max_text_length]

        all_detections = []
        for detector in self._detectors:
            try:
                detections = detector.scan(text)
                all_detections.extend(detections)
            except Exception as e:
                # Log error but continue scanning
                all_detections.append(
                    DetectionResult(
                        detector_name=detector.name,
                        detection_type=detector.detection_type,
                        threat_level=ThreatLevel.BENIGN,
                        confidence=0.0,
                        matched_patterns=[],
                        explanation=f"Detector error: {str(e)}",
                    )
                )

        # Determine overall threat level
        max_threat = ThreatLevel.BENIGN
        is_malicious = False
        risk_score = 0.0

        for detection in all_detections:
            if detection.threat_level.value > max_threat.value:
                max_threat = detection.threat_level
            if detection.threat_level != ThreatLevel.BENIGN:
                is_malicious = True
            # Risk score: max of (confidence * threat_weight)
            threat_weights = {
                ThreatLevel.BENIGN: 0.0,
                ThreatLevel.LOW: 0.25,
                ThreatLevel.MEDIUM: 0.5,
                ThreatLevel.HIGH: 0.75,
                ThreatLevel.CRITICAL: 1.0,
            }
            weight = threat_weights.get(detection.threat_level, 0.0)
            risk_score = max(risk_score, detection.confidence * weight)

        processing_time = (time.perf_counter() - start_time) * 1000

        return ScanResult(
            is_malicious=is_malicious,
            max_threat_level=max_threat,
            risk_score=round(risk_score, 3),
            processing_time_ms=processing_time,
            detections=all_detections,
        )

    def scan_batch(self, texts: List[str]) -> List[ScanResult]:
        """Scan multiple texts."""
        return [self.scan(text) for text in texts]

    def quick_check(self, text: str) -> bool:
        """Quick boolean check - returns True if malicious content detected."""
        result = self.scan(text)
        return result.is_malicious


# Convenience function
def scan_text(text: str, config: Optional[ScannerConfig] = None) -> ScanResult:
    """Convenience function for single text scan."""
    scanner = PromptGuardScanner(config)
    return scanner.scan(text)