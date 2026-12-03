"""Hybrid detector: fuses rule-engine hits with the payload BiLSTM.

Fusion per event:

* rule and model agree on the attack type -> noisy-OR of both confidences (``hybrid``)
* rule fires but model disagrees -> weighted blend, rule's attack type kept (``hybrid``)
* only the model fires (no signature) and P(attack) = 1 - P(normal) >= 0.85 -> discounted
  model-only detection (``lstm``); this is what catches obfuscated payloads the regexes miss
* behaviour rules (brute force, scan, flood) pass through unchanged
* the session LSTM (per-IP behaviour) confirms a behaviour rule (noisy-OR) or, on its
  own, catches patterns under the rule thresholds such as a low-and-slow brute force

Where it sits: ``Pipeline.process_event`` calls ``HybridDetector.inspect`` for every event. The returned
detections go to adaptive learning, then to the store (incidents) and the agents.

Noisy-OR: ``1 - (1 - a) * (1 - b)``. Each source can be wrong on its own; both being wrong is less
likely, so agreement raises the confidence. Example: 0.9 and 0.8 give 1 - 0.1 * 0.2 = 0.98.
"""

from __future__ import annotations

import logging
from pathlib import Path

from microsoc.detection import explain
from microsoc.detection.rules import BEHAVIOUR_RULE_IDS, RuleEngine
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event

log = logging.getLogger(__name__)

# On disagreement the rule counts 60%, the model 40%. If the model gives the rule's attack type probability 0,
# the rule needs more than 0.83 to still be reported (0.6 * 0.84 = 0.504), so weak rules can be overruled.
RULE_WEIGHT = 0.6
# With no rule as backup the model must be very sure, to keep false alarms low.
MODEL_ONLY_THRESHOLD = 0.85
# Model-only findings lose 10%, because nothing else confirms them.
MODEL_ONLY_DISCOUNT = 0.9
# Below this a finding is dropped. The pipeline applies it again after adaptive learning.
REPORT_THRESHOLD = 0.5


class HybridDetector:
    """Runs rules, payload model and session model on an event and merges what they say.

    Missing model files are not an error: the detector works with whatever is available.
    """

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
        """Which parts are active, e.g. "hybrid+session" (shown by the health endpoint)."""
        base = "hybrid" if self.classifier else "rules-only"
        return base + ("+session" if self.sequence else "")

    def inspect(self, event: Event) -> list[Detection]:
        """Detect attacks in one event. An empty list means the request looks clean."""
        rule_hits = self.rules.inspect(event)
        pred = None
        if self.classifier is None:  # no trained weights: rules alone decide
            found = [d for d in rule_hits if d.confidence >= REPORT_THRESHOLD]
        else:
            pred = self.classifier.predict_one(event.payload)
            found = self.fuse(event, rule_hits, pred)
        if self.sequence is not None:
            session_hit = self.sequence.observe(event)
            if session_hit is not None:
                found = self._merge_session(found, session_hit)
        # Last step, when confidence and evidence of this detector are final
        for det in found:
            det.explanation = explain.build(det, self.rules.signatures, pred)
        return found

    @staticmethod
    def _merge_session(found: list[Detection], hit: Detection) -> list[Detection]:
        """Join a session-model hit with a behaviour rule that fired on the same request, else add it."""
        for det in found:
            if det.attack_type == hit.attack_type and set(det.rule_ids) & BEHAVIOUR_RULE_IDS:
                # Two methods came to the same conclusion: noisy-OR (see top of file)
                det.confidence = 1 - (1 - det.confidence) * (1 - hit.confidence)
                det.source = "hybrid"
                det.rule_ids.append("SEQ-LSTM")
                det.evidence += hit.evidence
                return found
        hit.evidence.append("No behaviour rule fired yet; flagged by the session model")
        return found + [hit]

    def fuse(self, event: Event, rule_hits: list[Detection], pred) -> list[Detection]:
        """Combine rule hits with a model prediction (split out so evaluation can batch the model)."""
        # The payload model reads one request, so it has no opinion on request patterns. Keep them apart.
        behaviour_hits = [d for d in rule_hits if set(d.rule_ids) & BEHAVIOUR_RULE_IDS]
        signature_hits = [d for d in rule_hits if not set(d.rule_ids) & BEHAVIOUR_RULE_IDS]
        model_note = f"LSTM: {pred.label} ({pred.confidence:.2f}), focus on \"{explain.visible_focus(event, pred)}\""
        fused: list[Detection] = []

        for det in signature_hits:
            r = det.confidence
            if pred.label == det.attack_type.value:  # agreement: noisy-OR
                conf = 1 - (1 - r) * (1 - pred.confidence)
            else:  # disagreement: weighted average with the model's probability for the *rule's* attack type
                conf = RULE_WEIGHT * r + (1 - RULE_WEIGHT) * pred.probs.get(det.attack_type.value, 0.0)
            det.source, det.confidence = "hybrid", conf
            det.evidence.append(model_note)
            fused.append(det)

        # Model-only: the model is sure the request is *not normal* (even if it hesitates
        # between attack classes) and no signature fired.
        attack_prob = 1.0 - pred.probs.get(AttackType.NORMAL.value, 0.0)
        if not signature_hits and attack_prob >= MODEL_ONLY_THRESHOLD:
            # Name it after the most likely class other than "normal"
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
