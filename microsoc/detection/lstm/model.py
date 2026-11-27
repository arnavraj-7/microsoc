"""BiLSTM + attention classifier over request characters."""

from __future__ import annotations

import torch
from torch import nn

from microsoc.detection.lstm import LABELS
from microsoc.detection.lstm.vocab import PAD, VOCAB_SIZE


class PayloadBiLSTM(nn.Module):
    """Embedding → BiLSTM → additive attention pooling → linear classifier.

    The attention weights show which characters drove the prediction, which the
    agents use as evidence when explaining a detection.
    """

    def __init__(self, embed_dim: int = 48, hidden: int = 64, num_classes: int = len(LABELS), dropout: float = 0.2):
        super().__init__()
        self.embed = nn.Embedding(VOCAB_SIZE, embed_dim, padding_idx=PAD)
        self.lstm = nn.LSTM(embed_dim, hidden, batch_first=True, bidirectional=True)
        self.attn = nn.Linear(2 * hidden, 1)
        self.dropout = nn.Dropout(dropout)
        self.out = nn.Linear(2 * hidden, num_classes)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        mask = x != PAD  # (B, T)
        h, _ = self.lstm(self.embed(x))  # (B, T, 2H)
        scores = self.attn(h).squeeze(-1).masked_fill(~mask, float("-inf"))
        weights = torch.softmax(scores, dim=-1)  # (B, T)
        weights = torch.nan_to_num(weights)  # all-pad rows
        pooled = (h * weights.unsqueeze(-1)).sum(dim=1)
        return self.out(self.dropout(pooled)), weights
