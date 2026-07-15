"""Detectors package - all threat detectors."""
# Import all detectors to register them
from prompt_guard.detectors import prompt_injection, pii, encoding

__all__ = ["prompt_injection", "pii", "encoding"]