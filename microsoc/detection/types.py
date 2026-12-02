from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from microsoc.events import Event


class AttackType(str, Enum):
    NORMAL = "normal"
    SQLI = "sqli"
    XSS = "xss"
    BRUTE_FORCE = "brute_force"
    ABNORMAL = "abnormal"  # scanning, path traversal, request floods, unusual payloads


@dataclass
class Detection:
    """A single suspicious finding raised by a detector."""

    event: Event
    attack_type: AttackType
    source: str  # "rule", "lstm" or "hybrid"
    confidence: float  # 0.0 - 1.0
    rule_ids: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    explanation: dict | None = None  # see microsoc.detection.explain

    def to_dict(self) -> dict:
        return {
            "event": self.event.to_dict(),
            "attack_type": self.attack_type.value,
            "source": self.source,
            "confidence": round(self.confidence, 3),
            "rule_ids": self.rule_ids,
            "evidence": self.evidence,
            "explanation": self.explanation,
        }
