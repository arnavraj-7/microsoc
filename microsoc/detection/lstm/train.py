"""Train the payload BiLSTM.

Usage::

    python -m microsoc.detection.lstm.train --data csic+synth     # what ships in models/
    python -m microsoc.detection.lstm.train --data csic           # CSIC 2010 only
    python -m microsoc.detection.lstm.train --data synth          # bootstrap, no download

Normal CSIC requests come from two separate files, one for training and one for testing (see
``csic.load_split``). The contents overlap, though: 26,713 of 36,000 normal and 3,127 of 7,520
anomalous test requests also occur in training.

``--data csic+synth`` adds synthetic requests shaped like the demo shop, so the model also knows
what *our* normal traffic looks like. ``--feedback`` adds payloads that analysts labelled
through the dashboard (adaptive learning).

Prints per-class precision/recall/F1 on the held-out split and saves the weights to
``models/payload_lstm.pt``. Run ``python -m microsoc.detection.lstm.evaluate`` afterwards
for the comparison against the baselines.

Run by hand, never by the live system. The saved file is loaded by ``infer.PayloadClassifier``.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from microsoc.detection.lstm import LABELS, csic, synth
from microsoc.detection.lstm.model import PayloadBiLSTM
from microsoc.detection.lstm.vocab import MAX_LEN, encode

DEFAULT_OUT = Path("models/payload_lstm.pt")
FEEDBACK_FILE = Path("data/feedback/payloads.jsonl")


def to_tensors(rows: list[tuple[str, str]]) -> TensorDataset:
    """(payload, label) pairs to number arrays: x = character ids, y = class numbers."""
    x = torch.tensor([encode(p) for p, _ in rows], dtype=torch.long)
    y = torch.tensor([LABELS.index(label) for _, label in rows], dtype=torch.long)
    return TensorDataset(x, y)


def per_class_report(y_true: list[int], y_pred: list[int]) -> str:
    """Text table per class.

    Precision: of the requests flagged as this class, how many really were.
    Recall: of the real requests of this class, how many were found.
    F1: one number that is only high if both are. Macro F1: plain average over the classes.
    """
    lines = [f"{'class':<10}{'prec':>8}{'recall':>8}{'f1':>8}{'n':>7}"]
    f1s = []
    for c, name in enumerate(LABELS):
        # tp = found correctly, fp = wrongly flagged, fn = missed
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == c and p == c)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != c and p == c)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == c and p != c)
        if tp + fn == 0:  # class does not occur in the test data
            continue
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        f1s.append(f1)
        lines.append(f"{name:<10}{prec:>8.3f}{rec:>8.3f}{f1:>8.3f}{tp + fn:>7}")
    lines.append(f"macro F1: {sum(f1s) / max(len(f1s), 1):.3f}")
    return "\n".join(lines)


def evaluate(model: nn.Module, loader: DataLoader) -> tuple[list[int], list[int]]:
    """Run the model on test data. Returns (true classes, predicted classes)."""
    model.eval()
    y_true, y_pred = [], []
    with torch.no_grad():
        for x, y in loader:
            logits, _ = model(x)
            y_true += y.tolist()
            y_pred += logits.argmax(dim=-1).tolist()
    return y_true, y_pred


def load_feedback(path: Path = FEEDBACK_FILE, repeat: int = 5) -> list[tuple[str, str]]:
    """Analyst-labelled payloads, repeated so a handful of corrections actually move the model."""
    # The file is written by AdaptiveLearner (microsoc/adaptive.py)
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get("label") in LABELS and item.get("payload"):
            rows.append((item["payload"], item["label"]))
    return rows * repeat


def load_data(kind: str, csic_dir: str, samples: int, seed: int = 7):
    """Return (train_rows, test_rows)."""
    train_rows, test_rows = [], []
    if "csic" in kind:
        tr, te = csic.load_split(csic_dir, seed=seed)
        train_rows += tr
        test_rows += te
    if "synth" in kind:
        rows = synth.generate(samples, seed=seed)  # already in random order, so it can simply be cut 85/15
        cut = int(0.85 * len(rows))
        train_rows += rows[:cut]
        test_rows += rows[cut:]
    return train_rows, test_rows


def train(train_rows, test_rows, epochs=5, batch_size=128, lr=2e-3, out=DEFAULT_OUT, seed=7):
    """Train a new model, print the report on the test rows and save the weights.

    An epoch is one pass over all training rows. The test rows only measure the result; they do not
    choose settings or the best epoch.
    """
    torch.manual_seed(seed)  # fixed seed for the random starting weights
    random.Random(seed).shuffle(train_rows)
    train_dl = DataLoader(to_tensors(train_rows), batch_size=batch_size, shuffle=True)
    test_dl = DataLoader(to_tensors(test_rows), batch_size=512)

    model = PayloadBiLSTM()
    # Adam adjusts the weights; the schedule lowers the step size smoothly so the last epochs fine-tune
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    loss_fn = nn.CrossEntropyLoss()  # large when the model gives the correct class a low probability
    for epoch in range(1, epochs + 1):
        model.train()
        total, start = 0.0, time.time()
        for x, y in train_dl:
            opt.zero_grad()
            logits, _ = model(x)
            loss = loss_fn(logits, y)
            loss.backward()  # work out how each weight contributed to the error
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)  # cap the update; LSTM training can otherwise blow up
            opt.step()
            total += loss.item() * len(y)
        sched.step()
        print(f"epoch {epoch}: loss {total / len(train_rows):.4f} ({time.time() - start:.0f}s)", flush=True)

    report = per_class_report(*evaluate(model, test_dl))
    print(report)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "labels": LABELS, "max_len": MAX_LEN}, out)
    print(f"saved {out}")
    return model, report


def main():
    """Command line entry point."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", choices=["synth", "csic", "csic+synth"], default="csic+synth")
    ap.add_argument("--csic-dir", default="data/raw/csic2010")
    ap.add_argument("--samples", type=int, default=30000, help="synthetic sample count")
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--feedback", action="store_true", help="add analyst-labelled payloads from the dashboard")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()
    train_rows, test_rows = load_data(args.data, args.csic_dir, args.samples)
    if args.feedback:
        fb = load_feedback()
        print(f"{len(fb)} feedback samples (with repeats)")
        train_rows += fb
    print(f"{len(train_rows)} train / {len(test_rows)} test samples from {args.data}")
    train(train_rows, test_rows, epochs=args.epochs, out=args.out)


if __name__ == "__main__":
    main()
