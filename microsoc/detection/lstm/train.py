"""Train the payload BiLSTM.

Usage::

    python -m microsoc.detection.lstm.train --data synth          # bootstrap, no download
    python -m microsoc.detection.lstm.train --data csic --epochs 8

Prints per-class precision/recall/F1 on a held-out split and saves the weights to
``models/payload_lstm.pt``.
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path

import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from microsoc.detection.lstm import LABELS, csic, synth
from microsoc.detection.lstm.model import PayloadBiLSTM
from microsoc.detection.lstm.vocab import MAX_LEN, encode

DEFAULT_OUT = Path("models/payload_lstm.pt")


def to_tensors(rows: list[tuple[str, str]]) -> TensorDataset:
    x = torch.tensor([encode(p) for p, _ in rows], dtype=torch.long)
    y = torch.tensor([LABELS.index(label) for _, label in rows], dtype=torch.long)
    return TensorDataset(x, y)


def per_class_report(y_true: list[int], y_pred: list[int]) -> str:
    lines = [f"{'class':<10}{'prec':>8}{'recall':>8}{'f1':>8}{'n':>7}"]
    f1s = []
    for c, name in enumerate(LABELS):
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == c and p != c)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        f1s.append(f1)
        lines.append(f"{name:<10}{prec:>8.3f}{rec:>8.3f}{f1:>8.3f}{tp + fn:>7}")
    lines.append(f"macro F1: {sum(f1s) / len(f1s):.3f}")
    return "\n".join(lines)


def evaluate(model: nn.Module, loader: DataLoader) -> tuple[list[int], list[int]]:
    model.eval()
    y_true, y_pred = [], []
    with torch.no_grad():
        for x, y in loader:
            logits, _ = model(x)
            y_true += y.tolist()
            y_pred += logits.argmax(dim=-1).tolist()
    return y_true, y_pred


def train(rows, epochs=5, batch_size=128, lr=2e-3, out=DEFAULT_OUT, seed=7):
    torch.manual_seed(seed)
    random.Random(seed).shuffle(rows)
    split = int(0.85 * len(rows))
    train_dl = DataLoader(to_tensors(rows[:split]), batch_size=batch_size, shuffle=True)
    test_dl = DataLoader(to_tensors(rows[split:]), batch_size=256)

    model = PayloadBiLSTM()
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    loss_fn = nn.CrossEntropyLoss()
    for epoch in range(1, epochs + 1):
        model.train()
        total = 0.0
        for x, y in train_dl:
            opt.zero_grad()
            logits, _ = model(x)
            loss = loss_fn(logits, y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            total += loss.item() * len(y)
        print(f"epoch {epoch}: loss {total / split:.4f}")

    report = per_class_report(*evaluate(model, test_dl))
    print(report)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "labels": LABELS, "max_len": MAX_LEN}, out)
    print(f"saved {out}")
    return model, report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=["synth", "csic"], default="synth")
    ap.add_argument("--csic-dir", default="data/raw/csic2010")
    ap.add_argument("--samples", type=int, default=20000, help="synthetic sample count")
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()
    rows = synth.generate(args.samples) if args.data == "synth" else csic.load(args.csic_dir)
    print(f"{len(rows)} samples from {args.data}")
    train(rows, epochs=args.epochs, out=args.out)


if __name__ == "__main__":
    main()
