"""LSTM over per-request feature vectors of one IP's recent traffic."""

from __future__ import annotations

import torch
from torch import nn

from microsoc.detection.sequence import SESSION_LABELS
from microsoc.detection.sequence.features import N_FEATURES


class SessionLSTM(nn.Module):
    def __init__(self, hidden: int = 48, num_classes: int = len(SESSION_LABELS)):
        super().__init__()
        self.lstm = nn.LSTM(N_FEATURES, hidden, batch_first=True, num_layers=2, dropout=0.1)
        self.out = nn.Linear(hidden, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h, _ = self.lstm(x)  # (B, T, H); windows are left-padded so the last step is the newest request
        return self.out(h[:, -1])
