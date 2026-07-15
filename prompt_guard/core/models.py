"""Core data models for prompt-guard."""
from enum import IntEnum, Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class ThreatLevel(IntEnum):
    """Severity classification for detected threats."""
    BENIGN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


class DetectionType(str, Enum):
    """Categories of detected threats."""
    DIRECT_INJECTION = "direct_injection"
    INDIRECT_INJECTION = "indirect_injection"
    PII = "pii"
    ENCODING_OBFUSCATION = "encoding_obfuscation"
    CUSTOM = "custom"


class DetectionResult(BaseModel):
    """Result from a single detector."""
    detector_name: str
    detection_type: DetectionType
    threat_level: ThreatLevel
    confidence: float = Field(ge=0.0, le=1.0)
    matched_patterns: List[str] = Field(default_factory=list)
    explanation: str = ""
    span_start: Optional[int] = None
    span_end: Optional[int] = None


class ScanResult(BaseModel):
    """Aggregated result from scanning text."""
    original_text: str
    is_malicious: bool = False
    max_threat_level: ThreatLevel = ThreatLevel.BENIGN
    risk_score: float = Field(ge=0.0, le=1.0, default=0.0)
    processing_time_ms: float = 0.0
    detections: List[DetectionResult] = Field(default_factory=list)

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return self.model_dump()