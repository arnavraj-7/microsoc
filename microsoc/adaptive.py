"""Adaptive intelligence: MicroSOC learns from analyst feedback (Rogue Protocol: adaptive learning).

When an analyst marks an incident as a true or false positive:

1. **Rule reliability.** Every rule that fired gets a TP/FP count. Its weight is
   ``(tp + 4) / (tp + fp + 4)``: 1.0 with no feedback, 0.8 after one false positive, 0.5
   after four. Live detections are multiplied by their best rule's weight, so a noisy rule
   stops opening incidents on its own while a confirmed one keeps full strength.
2. **Human review for noisy sources.** An IP with 2+ false positives is routed to a human
   for every containment action, instead of being auto-throttled again.
3. **Retraining data.** The payloads are written to ``data/feedback/payloads.jsonl`` with
   the corrected label; ``train --feedback`` folds them into the next model.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path

from microsoc.detection.types import Detection
from microsoc.store import Store

PRIOR = 4.0
VERDICTS = ("true_positive", "false_positive")
FEEDBACK_FILE = Path("data/feedback/payloads.jsonl")
PAYLOAD_LABELS = ("sqli", "xss", "abnormal")
BEHAVIOUR = {"BF-001", "ABN-SCAN", "ABN-FLOOD", "SEQ-LSTM"}
REVIEW_AFTER_FP = 2
HIDDEN_VALUE = re.compile(r"(?:=|:\s*\")\*+(?=[&\"]|$)")


class AdaptiveLearner:
    def __init__(self, store: Store, feedback_file: Path | str | None = None):
        self.store = store
        if feedback_file is None:  # next to the database (data/feedback/payloads.jsonl by default)
            feedback_file = (FEEDBACK_FILE if store.path == ":memory:"
                             else Path(store.path).parent / "feedback" / "payloads.jsonl")
        self.feedback_file = Path(feedback_file)
        self.write_samples = store.path != ":memory:"
        self._weights: dict[str, float] = {}
        self._lock = threading.Lock()
        self.reload()

    def reload(self) -> None:
        with self._lock:
            self._weights = {r["rule_id"]: (r["tp"] + PRIOR) / (r["tp"] + r["fp"] + PRIOR)
                             for r in self.store.rule_feedback()}

    # ------------------------------------------------------------------ live use
    def weight(self, rule_id: str) -> float:
        return self._weights.get(rule_id, 1.0)

    def reliability(self, rule_ids: list[str]) -> float:
        return max((self.weight(r) for r in rule_ids), default=1.0)

    def adjust(self, detections: list[Detection]) -> list[Detection]:
        """Scale confidences by learned rule reliability (in place)."""
        for det in detections:
            w = self.reliability(det.rule_ids)
            if w < 0.999:
                det.confidence *= w
                note = f"Adaptive: analysts confirmed these rules {w:.0%} of the time, confidence scaled"
                det.evidence.append(note)
                if det.explanation:
                    det.explanation["factors"].append({"factor": note, "weight": round(w, 3)})
        return detections

    def incident_reliability(self, incident_id: int) -> float:
        dets = self.store.detections(incident_id, limit=50)
        if not dets:
            return 1.0
        return sum(self.reliability(d["rule_ids"] or []) for d in dets) / len(dets)

    def needs_review(self, ip: str) -> bool:
        return self.store.false_positive_count(ip) >= REVIEW_AFTER_FP

    # ------------------------------------------------------------------ feedback
    def record(self, incident_id: int, verdict: str, analyst: str, note: str = "") -> dict:
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        inc = self.store.incident(incident_id)
        if inc is None:
            raise ValueError(f"incident {incident_id} not found")
        dets = self.store.detections(incident_id, limit=200)
        rules = sorted({r for d in dets for r in (d["rule_ids"] or [])})
        self.store.add_feedback(incident_id, inc["src_ip"], verdict, analyst, note)
        for rule in rules:
            self.store.bump_rule_feedback(rule, tp=verdict == "true_positive")
        self.reload()
        samples = self._save_samples(dets, verdict)
        self.store.audit("analyst", f"feedback_{verdict}", incident_id, analyst=analyst, note=note,
                         rules=rules, new_weights={r: round(self.weight(r), 2) for r in rules},
                         training_samples=samples)
        return {"incident_id": incident_id, "verdict": verdict, "rules": {r: round(self.weight(r), 3) for r in rules},
                "training_samples_added": samples, "ip_under_review": self.needs_review(inc["src_ip"])}

    def _save_samples(self, dets: list[dict], verdict: str) -> int:
        rows, seen = [], set()
        for d in dets:
            if set(d["rule_ids"] or []) & BEHAVIOUR or d["payload"] in seen:
                continue  # request patterns are not payload training data
            if HIDDEN_VALUE.search(d["payload"]):
                continue  # the password was hidden, so this is not the text the model saw
            seen.add(d["payload"])
            label = "normal" if verdict == "false_positive" else d["attack_type"]
            if label == "normal" or label in PAYLOAD_LABELS:
                rows.append({"payload": d["payload"], "label": label, "incident_id": d["incident_id"]})
        if rows and self.write_samples:
            self.feedback_file.parent.mkdir(parents=True, exist_ok=True)
            with self.feedback_file.open("a", encoding="utf-8") as fh:
                for r in rows:
                    fh.write(json.dumps(r) + "\n")
        return len(rows)

    def summary(self) -> dict:
        rules = [{**r, "weight": round((r["tp"] + PRIOR) / (r["tp"] + r["fp"] + PRIOR), 3)}
                 for r in self.store.rule_feedback()]
        buffer = 0
        if self.feedback_file.exists():
            buffer = sum(1 for _ in self.feedback_file.open(encoding="utf-8"))
        return {"rules": sorted(rules, key=lambda r: r["weight"]), "feedback": self.store.feedback(limit=50),
                "retraining_samples": buffer, "ips_under_review": self.store.review_ips(REVIEW_AFTER_FP)}
