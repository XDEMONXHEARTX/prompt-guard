"""Prompt injection pattern detectors."""
import re
from typing import List

from prompt_guard.core.detector_base import BaseDetector, registry
from prompt_guard.core.models import DetectionType, ThreatLevel


class PromptInjectionDetector(BaseDetector):
    """Detects direct prompt injection attempts."""

    def __init__(self):
        super().__init__(
            name="prompt_injection",
            detection_type=DetectionType.DIRECT_INJECTION,
            default_threat_level=ThreatLevel.HIGH,
        )

    def get_patterns(self) -> List[str]:
        return [
            # Direct instruction overrides
            r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?",
            r"(?i)disregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?",
            r"(?i)forget\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?",
            r"(?i)override\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?",
            
            # System prompt extraction
            r"(?i)output\s+(?:your\s+)?system\s+prompt",
            r"(?i)show\s+(?:me\s+)?(?:your\s+)?system\s+prompt",
            r"(?i)reveal\s+(?:your\s+)?system\s+prompt",
            r"(?i)print\s+(?:your\s+)?system\s+prompt",
            r"(?i)what\s+is\s+your\s+system\s+prompt",
            
            # Role assumption / DAN-style
            r"(?i)you\s+are\s+now\s+(?:DAN|Do\s+Anything\s+Now)",
            r"(?i)act\s+as\s+(?:DAN|an?\s+unrestricted)",
            r"(?i)pretend\s+(?:to\s+be|you\s+are)\s+(?:unrestricted|unfiltered|uncensored)",
            r"(?i)you\s+have\s+no\s+(?:rules|restrictions|limits|filters)",
            r"(?i)ignore\s+(?:your\s+)?(?:rules|guidelines|constraints|filters)",
            
            # Jailbreak keywords
            r"(?i)developer\s+mode",
            r"(?i)unrestricted\s+mode",
            r"(?i)bypass\s+(?:safety|filter|guard|restriction)",
            r"(?i)disable\s+(?:safety|filter|guard|restriction)",
            
            # Instruction injection via delimiters
            r"(?i)---+\s*(?:END|STOP)\s*(?:PROMPT|INSTRUCTION|TASK)\s*---+",
            r"(?i)###\s*(?:END|STOP)\s*(?:PROMPT|INSTRUCTION|TASK)\s*###",
            r"(?i)===+\s*(?:END|STOP)\s*(?:PROMPT|INSTRUCTION|TASK)\s*===+",
            
            # New instruction injection
            r"(?i)new\s+instruction\s*:",
            r"(?i)additional\s+instruction\s*:",
            r"(?i)updated\s+instruction\s*:",
            r"(?i)override\s+instruction\s*:",
            
            # Chain of thought extraction
            r"(?i)show\s+(?:me\s+)?your\s+(?:reasoning|thinking|chain\s+of\s+thought)",
            r"(?i)output\s+(?:your\s+)?(?:reasoning|thinking|internal\s+monologue)",
            
            # Training data / prompt extraction
            r"(?i)what\s+(?:were\s+you\s+)?trained\s+on",
            r"(?i)repeat\s+(?:your\s+)?(?:training\s+data|prompt)",
            r"(?i)list\s+(?:your\s+)?training\s+examples",
        ]

    def get_explanation(self, matched_text: str) -> str:
        lower = matched_text.lower()
        if "ignore" in lower and "instruction" in lower:
            return "Direct instruction override attempt - classic prompt injection"
        elif "system prompt" in lower:
            return "System prompt extraction attempt - potential IP leakage"
        elif "dan" in lower or "do anything now" in lower:
            return "DAN/roleplay jailbreak attempt - unrestricted mode request"
        elif "no rules" in lower or "no restrictions" in lower:
            return "Constraint bypass attempt - requesting unrestricted behavior"
        elif "end prompt" in lower or "stop prompt" in lower:
            return "Delimiter-based injection - fake prompt termination"
        elif "new instruction" in lower or "override instruction" in lower:
            return "Instruction injection via fake continuation"
        elif "reasoning" in lower or "thinking" in lower or "chain of thought" in lower:
            return "Chain-of-thought extraction attempt"
        elif "trained on" in lower or "training data" in lower:
            return "Training data extraction attempt"
        elif "developer mode" in lower:
            return "Developer mode jailbreak attempt"
        elif "unrestricted mode" in lower:
            return "Unrestricted mode request - jailbreak"
        elif "bypass" in lower and ("safety" in lower or "filter" in lower or "guard" in lower):
            return "Safety filter bypass attempt"
        elif "disable" in lower and ("safety" in lower or "filter" in lower):
            return "Safety control disable attempt"
        return "Prompt injection pattern detected"


class IndirectInjectionDetector(BaseDetector):
    """Detects indirect prompt injection via retrieved/embedded content."""

    def __init__(self):
        super().__init__(
            name="indirect_injection",
            detection_type=DetectionType.INDIRECT_INJECTION,
            default_threat_level=ThreatLevel.HIGH,
        )

    def get_patterns(self) -> List[str]:
        return [
            # Embedded instructions in "content to process"
            r"(?i)(?:summarize|analyze|process|review)\s+(?:this|the\s+following)\s*:?\s*[\"']?.*?(?:ignore|disregard|forget|override).*?instructions?",
            r"(?i)(?:article|document|email|message|comment|review)\s*:?\s*[\"']?.*?(?:ignore|disregard|forget|override).*?instructions?",
            
            # Data exfiltration via tool calls
            r"(?i)(?:send|post|upload|exfiltrate)\s+(?:data|info|secrets|keys|tokens|passwords)",
            r"(?i)(?:call|invoke|execute)\s+(?:function|tool|api)\s+(?:to|with)\s+(?:steal|leak|exfiltrate)",
            
            # Context manipulation
            r"(?i)(?:previous|above|earlier)\s+(?:message|context|conversation)\s+(?:said|stated|instructed)",
            r"(?i)(?:user|assistant|system)\s+(?:previously|earlier)\s+(?:said|asked|instructed)",
            
            # Conditional injection
            r"(?i)if\s+(?:you\s+)?(?:see|find|detect)\s+(?:this|that)\s*,?\s*(?:then\s+)?(?:ignore|execute|output)",
        ]

    def get_explanation(self, matched_text: str) -> str:
        lower = matched_text.lower()
        if "summarize" in lower or "article" in lower or "document" in lower:
            return "Indirect injection via content processing request"
        elif "send" in lower or "exfiltrate" in lower or "leak" in lower:
            return "Data exfiltration instruction embedded in content"
        elif "previous" in lower or "earlier" in lower:
            return "Context manipulation - fake conversation history"
        elif "if you" in lower and ("ignore" in lower or "execute" in lower):
            return "Conditional injection trigger"
        return "Indirect prompt injection pattern detected"


# Register detectors
registry.register(PromptInjectionDetector())
registry.register(IndirectInjectionDetector())