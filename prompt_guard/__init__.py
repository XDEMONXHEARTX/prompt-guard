"""Prompt Guard - LLM Security Library."""

from prompt_guard.core.scanner import create_scanner, quick_scan, PromptGuardScanner
from prompt_guard.core.models import (
    ScanResult,
    DetectionResult,
    ThreatLevel,
    DetectionType,
)

__version__ = "0.1.0"
__author__ = "XDEMONXHEARTX"
__all__ = [
    "create_scanner",
    "quick_scan",
    "PromptGuardScanner",
    "ScanResult",
    "DetectionResult",
    "ThreatLevel",
    "DetectionType",
]