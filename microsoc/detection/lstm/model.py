"""BiLSTM + attention classifier over request characters.

Only the network is defined here. ``train.py`` teaches it and ``infer.py`` loads the saved weights for
live use. Input: character ids from ``vocab.encode``. Output: one score per class in ``LABELS``, plus the
attention weights that ``explain.py`` turns into highlights.

Shapes in the comments: B = requests in the batch, T = 256 characters, H = hidden size.
"""

from __future__ import annotations

import torch
from torch import nn

from microsoc.detection.lstm import LABELS
from microsoc.detection.lstm.vocab import PAD, VOCAB_SIZE


class PayloadBiLSTM(nn.Module):
    """Embedding -> BiLSTM -> attention pooling -> linear classifier.

    The attention weights show which characters drove the prediction, which the
    agents use as evidence when explaining a detection.
    """

    def __init__(self, embed_dim: int = 48, hidden: int = 64, num_classes: int = len(LABELS), dropout: float = 0.2):
        super().__init__()
        # Each character id becomes a vector of 48 learned numbers
        self.embed = nn.Embedding(VOCAB_SIZE, embed_dim, padding_idx=PAD)
        self.lstm = nn.LSTM(embed_dim, hidden, batch_first=True, bidirectional=True)
        self.attn = nn.Linear(2 * hidden, 1)  # one importance score per character (2 * hidden: both directions)
        # During training, randomly switch off 20% of the values so the model does not just memorise
        self.dropout = nn.Dropout(dropout)
        self.out = nn.Linear(2 * hidden, num_classes)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        """Return (class scores, attention weight of every character)."""
        mask = x != PAD  # (B, T), True where there is a real character
        h, _ = self.lstm(self.embed(x))  # (B, T, 2H)
        # A score of -inf becomes weight 0 after softmax, so padding gets no attention
        scores = self.attn(h).squeeze(-1).masked_fill(~mask, float("-inf"))
        weights = torch.softmax(scores, dim=-1)  # (B, T), weights of one request sum to 1
        weights = torch.nan_to_num(weights)  # all-pad rows (empty payload): softmax gives NaN, use 0
        # Weighted average over all characters: one vector that describes the whole request
        pooled = (h * weights.unsqueeze(-1)).sum(dim=1)
        return self.out(self.dropout(pooled)), weights
