"""Hybrid detector: fuses rule-engine hits with the payload BiLSTM.

Fusion per event:

* rule and model agree on the attack type → noisy-OR of both confidences (``hybrid``)
* rule fires but model disagrees → weighted blend, rule's attack type kept (``hybrid``)
* only the model fires (no signature) → model confidence discounted (``lstm``);
  this is what catches obfuscated payloads the regexes miss
* behaviour rules (brute force, scan, flood) pass through unchanged
"""

from __future__ import annotations

import logging
from pathlib import Path

from microsoc.detection.rules import BEHAVIOUR_RULE_IDS, RuleEngine
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event

log = logging.getLogger(__name__)

RULE_WEIGHT = 0.6
MODEL_ONLY_THRESHOLD = 0.85
MODEL_ONLY_DISCOUNT = 0.9
REPORT_THRESHOLD = 0.5


class HybridDetector:
    def __init__(self, rules: RuleEngine | None = None, model_path: str | Path | None = "models/payload_lstm.pt"):
        self.rules = rules or RuleEngine()
        self.classifier = None
        if model_path and Path(model_path).exists():
            from microsoc.detection.lstm.infer import PayloadClassifier  # torch only needed if a model exists

            self.classifier = PayloadClassifier(model_path)
        else:
            log.warning("No LSTM weights at %s, running rules only", model_path)

    @property
    def mode(self) -> str:
        return "hybrid" if self.classifier else "rules-only"

    def inspect(self, event: Event) -> list[Detection]:
        rule_hits = self.rules.inspect(event)
        behaviour_hits = [d for d in rule_hits if set(d.rule_ids) & BEHAVIOUR_RULE_IDS]
        signature_hits = [d for d in rule_hits if not set(d.rule_ids) & BEHAVIOUR_RULE_IDS]

        if self.classifier is None:
            return [d for d in rule_hits if d.confidence >= REPORT_THRESHOLD]

        pred = self.classifier.predict_one(event.payload)
        model_note = f"LSTM: {pred.label} ({pred.confidence:.2f}), focus on \"{pred.focus.strip()}\""
        fused: list[Detection] = []

        for det in signature_hits:
            r = det.confidence
            if pred.label == det.attack_type.value:
                conf = 1 - (1 - r) * (1 - pred.confidence)
            else:
                conf = RULE_WEIGHT * r + (1 - RULE_WEIGHT) * pred.probs.get(det.attack_type.value, 0.0)
            det.source, det.confidence = "hybrid", conf
            det.evidence.append(model_note)
            fused.append(det)

        flagged_types = {d.attack_type.value for d in signature_hits}
        if pred.label != AttackType.NORMAL.value and pred.label not in flagged_types \
                and pred.confidence >= MODEL_ONLY_THRESHOLD:
            fused.append(Detection(
                event=event,
                attack_type=AttackType(pred.label),
                source="lstm",
                confidence=pred.confidence * MODEL_ONLY_DISCOUNT,
                rule_ids=["LSTM"],
                evidence=[model_note, "No signature matched; flagged by the model only"],
            ))

        return [d for d in fused + behaviour_hits if d.confidence >= REPORT_THRESHOLD]
