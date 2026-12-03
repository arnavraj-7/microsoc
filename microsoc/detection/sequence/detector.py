"""Live session detector: keeps each IP's last requests and scores them with the session LSTM."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

import torch

from microsoc.detection.sequence import MIN_EVENTS, SESSION_LABELS, WINDOW
from microsoc.detection.sequence.features import describe, failed_logins, featurize
from microsoc.detection.sequence.model import SessionLSTM
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event

ATTACK_FOR = {"brute_force": AttackType.BRUTE_FORCE, "scan": AttackType.ABNORMAL, "flood": AttackType.ABNORMAL}
THRESHOLD = 0.9
COOLDOWN = timedelta(seconds=60)
MIN_FAILED_LOGINS = 5  # a person mistyping a password a few times is not a brute force


class SequenceDetector:
    def __init__(self, weights: str | Path = "models/session_lstm.pt"):
        ckpt = torch.load(weights, map_location="cpu", weights_only=True)
        self.labels = ckpt.get("labels", SESSION_LABELS)
        self.model = SessionLSTM(num_classes=len(self.labels))
        self.model.load_state_dict(ckpt["state_dict"])
        self.model.eval()
        self._windows: dict[str, deque[Event]] = defaultdict(lambda: deque(maxlen=WINDOW))
        self._last: dict[tuple[str, str], datetime] = {}

    @torch.no_grad()
    def score(self, events: list[Event]) -> dict[str, float]:
        x = torch.tensor([featurize(events)], dtype=torch.float32)
        probs = torch.softmax(self.model(x), dim=-1)[0].tolist()
        return dict(zip(self.labels, probs))

    def observe(self, event: Event) -> Detection | None:
        window = self._windows[event.src_ip]
        window.append(event)
        if len(window) < MIN_EVENTS:
            return None
        events = list(window)
        probs = self.score(events)
        label = max(probs, key=probs.get)
        if label == "normal" or probs[label] < THRESHOLD:
            return None
        if label == "brute_force" and failed_logins(events) < MIN_FAILED_LOGINS:
            return None
        key = (event.src_ip, label)
        last = self._last.get(key)
        if last is not None and event.timestamp - last < COOLDOWN:
            return None
        self._last[key] = event.timestamp
        return Detection(
            event=event,
            attack_type=ATTACK_FOR[label],
            source="lstm",
            confidence=probs[label],
            rule_ids=["SEQ-LSTM"],
            evidence=[f"Session LSTM: {label.replace('_', ' ')} ({probs[label]:.2f}) over the {describe(events)}"],
        )
