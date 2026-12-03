"""Train and evaluate the session LSTM.

    python -m microsoc.detection.sequence.train

Trains on simulated sessions and tests on sessions from a different seed. Also runs the
behaviour rules on the same test sessions, to show what the model adds (early and
low-and-slow detection). Saves ``models/session_lstm.pt`` and ``models/session_metrics.json``.

Run by hand, never by the live system. ``detector.py`` loads the weights and ``lstm/evaluate.py`` copies
the metrics into ``docs/evaluation.md``. Training and test sessions come from the same simulator, so
the scores show what the model can separate, not accuracy on real traffic.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from microsoc.detection.rules import RuleEngine
from microsoc.detection.sequence import SESSION_LABELS, simulate
from microsoc.detection.sequence.features import featurize
from microsoc.detection.sequence.model import SessionLSTM

# The behaviour rule that corresponds to each session class
RULE_FOR = {"brute_force": "BF-001", "scan": "ABN-SCAN", "flood": "ABN-FLOOD"}


def tensors(samples) -> TensorDataset:
    """Sessions to number arrays: x = feature matrices, y = class numbers."""
    x = torch.tensor([featurize(events) for events, _ in samples], dtype=torch.float32)
    y = torch.tensor([SESSION_LABELS.index(label) for _, label in samples], dtype=torch.long)
    return TensorDataset(x, y)


def rules_detect(events, label: str) -> bool:
    """Do the rules flag this session? For a normal session, any hit counts (a false alarm)."""
    engine = RuleEngine()
    hits = [rid for ev in events for d in engine.inspect(ev) for rid in d.rule_ids]
    return RULE_FOR.get(label, "") in hits if label != "normal" else bool(hits)


def main():
    """Command line entry point: train, test, compare with the rules, save."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", type=int, default=16000)
    ap.add_argument("--test", type=int, default=4000)
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--out", default="models/session_lstm.pt")
    args = ap.parse_args()

    torch.manual_seed(5)  # fixed start; the two simulator seeds below give different train and test sessions
    train_set, test_set = simulate.generate(args.train, seed=11), simulate.generate(args.test, seed=12345)
    train_dl = DataLoader(tensors(train_set), batch_size=128, shuffle=True)
    test_x = tensors(test_set)

    model = SessionLSTM()
    # Standard training loop; the steps are explained in lstm/train.py
    opt = torch.optim.Adam(model.parameters(), lr=3e-3)
    loss_fn = nn.CrossEntropyLoss()
    for epoch in range(1, args.epochs + 1):
        model.train()
        total, start = 0.0, time.time()
        for x, y in train_dl:
            opt.zero_grad()
            loss = loss_fn(model(x), y)
            loss.backward()
            opt.step()
            total += loss.item() * len(y)
        print(f"epoch {epoch}: loss {total / len(train_set):.4f} ({time.time() - start:.1f}s)", flush=True)

    model.eval()
    with torch.no_grad():
        probs = torch.softmax(model(test_x.tensors[0]), dim=-1)
    pred = [SESSION_LABELS[i] for i in probs.argmax(dim=-1).tolist()]
    conf = probs.max(dim=-1).values.tolist()
    truth = [label for _, label in test_set]

    per_class = {}
    for name in SESSION_LABELS:
        # tp = found correctly, fp = wrongly flagged, fn = missed
        tp = sum(t == name and p == name for t, p in zip(truth, pred))
        fp = sum(t != name and p == name for t, p in zip(truth, pred))
        fn = sum(t == name and p != name for t, p in zip(truth, pred))
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        per_class[name] = {"precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
                           "n": tp + fn}

    # What the live detector would report (label != normal and confidence >= 0.9) vs the behaviour rules.
    def model_flags(i):
        return pred[i] != "normal" and conf[i] >= 0.9

    comparison = {}
    for label in ("brute_force", "scan", "flood"):
        idx = [i for i, t in enumerate(truth) if t == label]
        comparison[label] = {"model": sum(model_flags(i) for i in idx) / len(idx),
                             "rules": sum(rules_detect(test_set[i][0], label) for i in idx) / len(idx), "n": len(idx)}
    # Low-and-slow: the average gap over the last 5 requests is above 4 s (the slowest band in simulate.py)
    slow = [i for i, (events, t) in enumerate(test_set) if t == "brute_force"
            and (events[-1].timestamp - events[-6].timestamp).total_seconds() / 5 > 4.0]
    comparison["low_and_slow_brute_force"] = {
        "model": sum(model_flags(i) for i in slow) / max(len(slow), 1),
        "rules": sum(rules_detect(test_set[i][0], "brute_force") for i in slow) / max(len(slow), 1), "n": len(slow)}
    normal_idx = [i for i, t in enumerate(truth) if t == "normal"]
    false_alarm = {"model": sum(model_flags(i) for i in normal_idx) / len(normal_idx),
                   "rules": sum(rules_detect(test_set[i][0], "normal") for i in normal_idx) / len(normal_idx)}

    metrics = {"per_class": per_class, "detection_rate": comparison, "normal_false_alarm_rate": false_alarm,
               "train_sessions": len(train_set), "test_sessions": len(test_set)}
    for k, v in metrics.items():
        print(k, json.dumps(v, indent=1))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    torch.save({"state_dict": model.state_dict(), "labels": SESSION_LABELS}, out)
    out.with_name("session_metrics.json").write_text(json.dumps(metrics, indent=2), newline="\n")
    print(f"saved {out}")


if __name__ == "__main__":
    main()
