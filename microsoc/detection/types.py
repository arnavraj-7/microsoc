"""The result type every detector returns.

``rules.py``, ``hybrid.py`` and ``sequence/detector.py`` create ``Detection`` objects. The pipeline passes
them to adaptive learning (may lower the confidence) and then to the store, which groups them into incidents.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from microsoc.events import Event


class AttackType(str, Enum):
    """Attack categories. Also a ``str``, so values save to SQLite and JSON as plain text."""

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
    # "rule" = rules alone, "lstm" = a model alone (payload or session), "hybrid" = both were combined
    source: str  # "rule", "lstm" or "hybrid"
    confidence: float  # 0.0 - 1.0; below 0.5 is not reported (REPORT_THRESHOLD in hybrid.py)
    # Which rules fired, e.g. SQLI-001. "LSTM" = payload model alone, "SEQ-LSTM" = session model.
    rule_ids: list[str] = field(default_factory=list)
    # Plain-English lines shown to the analyst and given to the planner.
    evidence: list[str] = field(default_factory=list)
    explanation: dict | None = None  # see microsoc.detection.explain

    def to_dict(self) -> dict:
        """JSON-ready form, sent to the dashboard over the WebSocket."""
        return {
            "event": self.event.to_dict(),
            "attack_type": self.attack_type.value,
            "source": self.source,
            "confidence": round(self.confidence, 3),
            "rule_ids": self.rule_ids,
            "evidence": self.evidence,
            "explanation": self.explanation,
        }
