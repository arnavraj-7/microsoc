"""LSTM over per-request feature vectors of one IP's recent traffic.

Only the network is defined here. ``train.py`` teaches it, ``detector.py`` uses it live. Unlike the payload
model it does not read text: each step is one request, described by the 12 numbers from ``features.py``.
"""

from __future__ import annotations

import torch
from torch import nn

from microsoc.detection.sequence import SESSION_LABELS
from microsoc.detection.sequence.features import N_FEATURES


class SessionLSTM(nn.Module):
    """Two LSTM layers over the window, then one score per class in ``SESSION_LABELS``."""

    def __init__(self, hidden: int = 48, num_classes: int = len(SESSION_LABELS)):
        super().__init__()
        # One direction only (old to new). Dropout between the layers makes plain memorising harder.
        self.lstm = nn.LSTM(N_FEATURES, hidden, batch_first=True, num_layers=2, dropout=0.1)
        self.out = nn.Linear(hidden, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """x has shape (B, T, 12): B windows of T = 20 requests. Returns raw class scores."""
        h, _ = self.lstm(x)  # (B, T, H); windows are left-padded so the last step is the newest request
        return self.out(h[:, -1])
