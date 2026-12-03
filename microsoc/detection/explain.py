"""Explainable detections.

Every detection gets an ``explanation``:

* ``highlights``: character spans of the payload that drove the decision, from the
  signatures that matched (exact regex spans) and from the BiLSTM's attention weights
* ``factors``: each piece of evidence with its weight (rule confidence, model probability,
  session model, behaviour counters)
* ``model``: the payload model's class probabilities
* ``summary``: one plain-English sentence an analyst can read in two seconds

The agents quote these summaries in their reasoning, and the dashboard renders the
highlights over the payload.
"""

from __future__ import annotations

from microsoc.detection.rules import Signature
from microsoc.detection.types import Detection

MAX_PAYLOAD = 600
BEHAVIOUR_IDS = {"BF-001", "ABN-SCAN", "ABN-FLOOD", "SEQ-LSTM"}
LABEL = {"sqli": "SQL injection", "xss": "cross-site scripting", "brute_force": "brute-force login",
         "abnormal": "abnormal activity", "normal": "normal"}


def rule_spans(payload: str, signatures: list[Signature]) -> list[dict]:
    spans = []
    for sig in signatures:
        for i, m in enumerate(sig.pattern.finditer(payload)):
            if i == 2 or m.end() > MAX_PAYLOAD:
                break
            if m.end() > m.start():
                spans.append({"start": m.start(), "end": m.end(), "source": "rule",
                              "label": f"{sig.rule_id}: {sig.description}"})
    return spans


def attention_spans(payload: str, attention: list[float], top: int = 3, ratio: float = 3.0) -> list[dict]:
    """Merge characters with well-above-average attention into at most ``top`` spans."""
    n = min(len(payload), len(attention), MAX_PAYLOAD)
    if n == 0:
        return []
    threshold = ratio / n
    hot = [i for i in range(n) if attention[i] >= threshold]
    spans: list[list[int]] = []
    for i in hot:
        if spans and i - spans[-1][1] <= 2:
            spans[-1][1] = i + 1
        else:
            spans.append([i, i + 1])
    scored = sorted(((sum(attention[s:e]), s, e) for s, e in spans), reverse=True)[:top]
    return [{"start": max(0, s - 1), "end": min(n, e + 1), "source": "model", "weight": round(w, 3),
             "label": f"model attention {w:.0%}"} for w, s, e in sorted(scored, key=lambda x: x[1])]


def visible_focus(event, pred) -> str:
    """The text the model focused on, unless that would reveal a hidden password."""
    focus = pred.focus.strip()
    return focus if focus in event.safe_payload else "a hidden password field"


def build(det: Detection, signatures: list[Signature], pred=None) -> dict:
    """Explanation for one detection. ``pred`` is the payload model's Prediction, if any."""
    payload = det.event.payload
    kind = det.attack_type.value
    sig_by_id = {s.rule_id: s for s in signatures}
    matched = [sig_by_id[r] for r in det.rule_ids if r in sig_by_id]

    highlights = rule_spans(payload, matched)
    factors = [{"factor": f"Signature {s.rule_id}: {s.description}", "weight": s.confidence} for s in matched]
    model = None
    payload_based = not set(det.rule_ids) & BEHAVIOUR_IDS
    if pred is not None and payload_based:
        model = {"label": pred.label, "confidence": round(pred.confidence, 3),
                 "probs": {k: round(v, 3) for k, v in pred.probs.items()}}
        if pred.label != "normal":
            highlights += attention_spans(payload, pred.attention)
        factors.append({"factor": f"Payload BiLSTM says {LABEL.get(pred.label, pred.label)}",
                        "weight": round(pred.probs.get(kind, 0.0), 3)})
    for line in det.evidence:
        if line.startswith(("BF-001", "ABN-SCAN", "ABN-FLOOD", "Session LSTM")):
            factors.append({"factor": line, "weight": round(det.confidence, 3)})

    return {
        "payload": det.event.safe_payload[:MAX_PAYLOAD],
        "highlights": sorted(highlights, key=lambda h: (h["start"], h["source"])),
        "factors": factors,
        "model": model,
        "summary": summarize(det, matched, pred),
    }


def summarize(det: Detection, matched: list[Signature], pred=None) -> str:
    kind = LABEL.get(det.attack_type.value, det.attack_type.value)
    reasons = []
    if matched:
        reasons.append("it matches " + ", ".join(f"{s.rule_id} ({s.description})" for s in matched[:3]))
    behaviour = [e.split(": ", 1)[-1] for e in det.evidence if e.startswith(("BF-001", "ABN-SCAN", "ABN-FLOOD"))]
    if behaviour:
        reasons.append(behaviour[0])
    session = [e for e in det.evidence if e.startswith("Session LSTM")]
    if session:
        reasons.append("the session model recognised the pattern in the " + session[0].split(" over the ", 1)[-1])
    if behaviour or session:
        pred = None  # the payload model says nothing about request patterns
    focus = visible_focus(det.event, pred)[:40] if pred is not None else ""
    if pred is not None and not matched:
        reasons.append(f"the BiLSTM is {pred.confidence:.0%} sure, focusing on \"{focus}\", "
                       "although no signature matched (likely obfuscated)")
    elif pred is not None and pred.label == det.attack_type.value:
        reasons.append(f"the BiLSTM agrees ({pred.confidence:.0%}), focusing on \"{focus}\"")
    if not reasons:
        reasons.append("of the detector output")
    return f"Flagged as {kind} ({det.confidence:.0%} confidence) because " + "; ".join(reasons) + "."
