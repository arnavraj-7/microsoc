"""Hybrid detector: fuses rule-engine hits with the payload BiLSTM.

Fusion per event:

* rule and model agree on the attack type → noisy-OR of both confidences (``hybrid``)
* rule fires but model disagrees → weighted blend, rule's attack type kept (``hybrid``)
* only the model fires (no signature) and P(attack) = 1 - P(normal) >= 0.85 → discounted
  model-only detection (``lstm``); this is what catches obfuscated payloads the regexes miss
* behaviour rules (brute force, scan, flood) pass through unchanged
* the session LSTM (per-IP behaviour) confirms a behaviour rule (noisy-OR) or, on its
  own, catches patterns under the rule thresholds such as a low-and-slow brute force
"""

from __future__ import annotations

import logging
from pathlib import Path

from microsoc.detection import explain
from microsoc.detection.rules import BEHAVIOUR_RULE_IDS, RuleEngine
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event

log = logging.getLogger(__name__)

RULE_WEIGHT = 0.6
MODEL_ONLY_THRESHOLD = 0.85
MODEL_ONLY_DISCOUNT = 0.9
REPORT_THRESHOLD = 0.5


class HybridDetector:
    def __init__(self, rules: RuleEngine | None = None, model_path: str | Path | None = "models/payload_lstm.pt",
                 session_path: str | Path | None = "models/session_lstm.pt"):
        self.rules = rules or RuleEngine()
        self.classifier = None
        self.sequence = None
        if model_path and Path(model_path).exists():
            from microsoc.detection.lstm.infer import PayloadClassifier  # torch only needed if a model exists

            self.classifier = PayloadClassifier(model_path)
        else:
            log.warning("No LSTM weights at %s, running rules only", model_path)
        if session_path and Path(session_path).exists():
            from microsoc.detection.sequence.detector import SequenceDetector

            self.sequence = SequenceDetector(session_path)

    @property
    def mode(self) -> str:
        base = "hybrid" if self.classifier else "rules-only"
        return base + ("+session" if self.sequence else "")

    def inspect(self, event: Event) -> list[Detection]:
        rule_hits = self.rules.inspect(event)
        pred = None
        if self.classifier is None:
            found = [d for d in rule_hits if d.confidence >= REPORT_THRESHOLD]
        else:
            pred = self.classifier.predict_one(event.payload)
            found = self.fuse(event, rule_hits, pred)
        if self.sequence is not None:
            session_hit = self.sequence.observe(event)
            if session_hit is not None:
                found = self._merge_session(found, session_hit)
        for det in found:
            det.explanation = explain.build(det, self.rules.signatures, pred)
        return found

    @staticmethod
    def _merge_session(found: list[Detection], hit: Detection) -> list[Detection]:
        for det in found:
            if det.attack_type == hit.attack_type and set(det.rule_ids) & BEHAVIOUR_RULE_IDS:
                det.confidence = 1 - (1 - det.confidence) * (1 - hit.confidence)
                det.source = "hybrid"
                det.rule_ids.append("SEQ-LSTM")
                det.evidence += hit.evidence
                return found
        hit.evidence.append("No behaviour rule fired yet; flagged by the session model")
        return found + [hit]

    def fuse(self, event: Event, rule_hits: list[Detection], pred) -> list[Detection]:
        """Combine rule hits with a model prediction (split out so evaluation can batch the model)."""
        behaviour_hits = [d for d in rule_hits if set(d.rule_ids) & BEHAVIOUR_RULE_IDS]
        signature_hits = [d for d in rule_hits if not set(d.rule_ids) & BEHAVIOUR_RULE_IDS]
        model_note = f"LSTM: {pred.label} ({pred.confidence:.2f}), focus on \"{explain.visible_focus(event, pred)}\""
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

        # Model-only: the model is sure the request is *not normal* (even if it hesitates
        # between attack classes) and no signature fired.
        attack_prob = 1.0 - pred.probs.get(AttackType.NORMAL.value, 0.0)
        if not signature_hits and attack_prob >= MODEL_ONLY_THRESHOLD:
            attack_label = max((k for k in pred.probs if k != AttackType.NORMAL.value), key=pred.probs.get)
            fused.append(Detection(
                event=event,
                attack_type=AttackType(attack_label),
                source="lstm",
                confidence=attack_prob * MODEL_ONLY_DISCOUNT,
                rule_ids=["LSTM"],
                evidence=[model_note, f"No signature matched; flagged by the model only "
                                      f"(P(attack) = {attack_prob:.2f})"],
            ))

        return [d for d in fused + behaviour_hits if d.confidence >= REPORT_THRESHOLD]
