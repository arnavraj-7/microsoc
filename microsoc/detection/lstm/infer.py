"""Load a trained payload BiLSTM and score payloads."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import torch

from microsoc.detection.lstm import LABELS
from microsoc.detection.lstm.model import PayloadBiLSTM
from microsoc.detection.lstm.vocab import MAX_LEN, encode


@dataclass
class Prediction:
    label: str
    confidence: float
    probs: dict[str, float]
    focus: str  # the stretch of the payload the model attended to most
    attention: list[float] = field(default_factory=list, repr=False)  # per character, sums to 1


class PayloadClassifier:
    def __init__(self, weights: str | Path = "models/payload_lstm.pt"):
        ckpt = torch.load(weights, map_location="cpu", weights_only=True)
        self.labels = ckpt.get("labels", LABELS)
        self.model = PayloadBiLSTM(num_classes=len(self.labels))
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()

    @staticmethod
    def _focus(text: str, weights: list[float], width: int = 24) -> str:
        """Return the window of ``width`` chars with the highest total attention."""
        n = min(len(text), MAX_LEN)
        if n <= width:
            return text[:n]
        best, best_i = -1.0, 0
        running = sum(weights[:width])
        for i in range(n - width + 1):
            if i:
                running += weights[i + width - 1] - weights[i - 1]
            if running > best:
                best, best_i = running, i
        return text[best_i:best_i + width]

    @torch.no_grad()
    def predict(self, payloads: list[str]) -> list[Prediction]:
        x = torch.tensor([encode(p) for p in payloads], dtype=torch.long)
        logits, attn = self.model(x)
        probs = torch.softmax(logits, dim=-1)
        results = []
        for text, p, w in zip(payloads, probs.tolist(), attn.tolist()):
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
        return self.predict([payload])[0]
