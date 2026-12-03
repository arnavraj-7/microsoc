"""Load a trained payload BiLSTM and score payloads.

Where it sits: ``HybridDetector`` creates one ``PayloadClassifier`` at startup and calls ``predict_one`` for
every event. ``evaluate.py`` uses ``predict`` on batches. The ``Prediction`` goes to ``hybrid.py`` (fusion)
and ``explain.py`` (highlights). Nothing is learned here; the weights are fixed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import torch

from microsoc.detection.lstm import LABELS
from microsoc.detection.lstm.model import PayloadBiLSTM
from microsoc.detection.lstm.vocab import MAX_LEN, encode


@dataclass
class Prediction:
    """What the model says about one payload."""

    label: str
    confidence: float  # probability of ``label``
    probs: dict[str, float]  # probability of every class, sums to 1
    focus: str  # the stretch of the payload the model attended to most
    attention: list[float] = field(default_factory=list, repr=False)  # per character, sums to 1


class PayloadClassifier:
    """The trained payload model, ready for use on the CPU."""

    def __init__(self, weights: str | Path = "models/payload_lstm.pt"):
        # weights_only=True: load plain data only, never run code hidden in a model file
        ckpt = torch.load(weights, map_location="cpu", weights_only=True)
        self.labels = ckpt.get("labels", LABELS)
        self.model = PayloadBiLSTM(num_classes=len(self.labels))
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()  # turns dropout off, so the same input always gives the same answer

    @staticmethod
    def _focus(text: str, weights: list[float], width: int = 24) -> str:
        """Return the window of ``width`` chars with the highest total attention."""
        n = min(len(text), MAX_LEN)
        if n <= width:
            return text[:n]
        # Sliding window: add the character that enters, subtract the one that leaves
        best, best_i = -1.0, 0
        running = sum(weights[:width])
        for i in range(n - width + 1):
            if i:
                running += weights[i + width - 1] - weights[i - 1]
            if running > best:
                best, best_i = running, i
        return text[best_i:best_i + width]

    @torch.no_grad()  # no learning here, so skip the bookkeeping needed for it
    def predict(self, payloads: list[str]) -> list[Prediction]:
        """Score a batch of payloads."""
        x = torch.tensor([encode(p) for p in payloads], dtype=torch.long)
        logits, attn = self.model(x)
        probs = torch.softmax(logits, dim=-1)  # turn raw scores into probabilities
        results = []
        for text, p, w in zip(payloads, probs.tolist(), attn.tolist()):
            # idx = class with the highest probability
            idx = max(range(len(p)), key=p.__getitem__)
            results.append(Prediction(
                label=self.labels[idx],
                confidence=p[idx],
                probs=dict(zip(self.labels, p)),
                focus=self._focus(text, w),
                attention=[round(a, 5) for a in w[:min(len(text), MAX_LEN)]],
            ))
        return results

    def predict_one(self, payload: str) -> Prediction:
        """Score a single payload (live traffic)."""
        return self.predict([payload])[0]
