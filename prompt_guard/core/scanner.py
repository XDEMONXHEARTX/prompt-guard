"""Main scanner - orchestrates all detectors."""
import time
from typing import List, Optional

from prompt_guard.core.detector_base import registry
from prompt_guard.core.models import (
    ScanResult, 
    ThreatLevel, 
    DetectionResult,
    DetectionType,
)
from prompt_guard.detectors import prompt_injection, pii, encoding


class PromptGuardScanner:
    """Main scanner class that runs all detectors and aggregates results."""

    def __init__(
        self,
        detectors: Optional[List[str]] = None,
        threshold: ThreatLevel = ThreatLevel.LOW,
    ):
        """
        Initialize scanner.
        
        Args:
            detectors: List of detector names to use. None = all registered.
            threshold: Minimum threat level to flag as malicious.
        """
        self.threshold = threshold
        self._enabled_detectors = detectors

    def scan(self, text: str, metadata: Optional[dict] = None) -> ScanResult:
        """
        Scan text for threats.
        
        Args:
            text: Input text to scan
            metadata: Optional metadata (source, user_id, etc.)
            
        Returns:
            ScanResult with aggregated findings
        """
        start_time = time.perf_counter()
        
        # Get detectors to run
        all_detectors = registry.get_all()
        if self._enabled_detectors:
            detectors = [d for d in all_detectors if d.name in self._enabled_detectors]
        else:
            detectors = all_detectors
        
        # Run all detectors
        all_detections = []
        for detector in detectors:
            try:
                detections = detector.scan(text)
                all_detections.extend(detections)
            except Exception as e:
                # Log but don't fail the whole scan
                pass
        
        # Aggregate results
        result = ScanResult(
            original_text=text,
            detections=all_detections,
            processing_time_ms=(time.perf_counter() - start_time) * 1000,
        )
        
        # Calculate aggregate metrics
        if all_detections:
            # Use enum comparison (ThreatLevel has custom __lt__)
            result.is_malicious = any(
                d.threat_level >= self.threshold 
                for d in all_detections
            )
            result.max_threat_level = max(
                (d.threat_level for d in all_detections), 
                key=lambda t: t.value  # Use the enum's ordering
            )
            # Risk score: weighted by threat level and confidence
            threat_weights = {
                ThreatLevel.BENIGN: 0.0,
                ThreatLevel.LOW: 0.2,
                ThreatLevel.MEDIUM: 0.4,
                ThreatLevel.HIGH: 0.7,
                ThreatLevel.CRITICAL: 1.0,
            }
            result.risk_score = max(
                (d.confidence * threat_weights.get(d.threat_level, 0.0))
                for d in all_detections
            )
        
        return result

    def scan_batch(self, texts: List[str]) -> List[ScanResult]:
        """Scan multiple texts efficiently."""
        return [self.scan(text) for text in texts]


def create_scanner(
    detectors: Optional[List[str]] = None,
    threshold: ThreatLevel = ThreatLevel.LOW,
) -> PromptGuardScanner:
    """Factory function to create a configured scanner."""
    return PromptGuardScanner(detectors=detectors, threshold=threshold)


# Quick scan function for convenience
def quick_scan(text: str) -> ScanResult:
    """Quick scan with default settings."""
    scanner = create_scanner()
    return scanner.scan(text)