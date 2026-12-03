"""Evaluate MicroSOC's detectors on the CSIC 2010 held-out split.

    python -m microsoc.detection.lstm.evaluate

Compares, on exactly the same test requests:

* **Rules only**: the OWASP CRS-style signatures
* **TF-IDF + Logistic Regression**: the classic ML baseline (char 1-3 grams)
* **BiLSTM**: the payload model on its own
* **Hybrid**: rules + BiLSTM fused the way the live pipeline does it

CSIC only says normal / anomalous, so the headline numbers are binary (attack vs normal).
A second table measures obfuscated attacks (inline comments, mixed case, encodings),
which is where the model is supposed to beat the regexes.

Writes ``models/metrics.json`` and ``docs/evaluation.md``.

Run by hand after training; the live system does not use it. Read the CSIC scores with one limit in
mind: many test requests also occur in training (see ``csic.load_split``).
"""

from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

from microsoc.detection.hybrid import HybridDetector
from microsoc.detection.lstm import synth
from microsoc.detection.lstm.train import load_data
from microsoc.detection.rules import RuleEngine
from microsoc.events import Event


# The rules and the fusion expect an Event, so dataset texts are wrapped in one.
class PayloadEvent(Event):
    """An Event whose payload is given directly (dataset payloads are already decoded)."""

    def __init__(self, text: str, ip: str):
        super().__init__(datetime.now(timezone.utc), ip, "GET", "/")
        self._text = text

    @property
    def payload(self) -> str:
        return self._text


def binary_metrics(truth: list[bool], pred: list[bool]) -> dict:
    """Scores for attack (True) vs normal (False).

    False-positive rate = share of normal requests wrongly flagged. Accuracy alone would mislead: most
    test requests are normal, so a detector that flags nothing would already score above 80%.
    """
    tp = sum(t and p for t, p in zip(truth, pred))
    fp = sum(p and not t for t, p in zip(truth, pred))
    fn = sum(t and not p for t, p in zip(truth, pred))
    tn = sum(not t and not p for t, p in zip(truth, pred))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "accuracy": (tp + tn) / len(truth),
        "precision": prec,
        "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def _ip(i: int) -> str:
    """A different IP for every request, so the per-IP behaviour rules never trigger."""
    return f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"


def run_rules(payloads: list[str]) -> list[bool]:
    """True for each payload the rules flag on their own."""
    rules = RuleEngine()
    return [any(d.confidence >= 0.5 for d in rules.inspect(PayloadEvent(p, _ip(i)))) for i, p in enumerate(payloads)]


def run_model_and_hybrid(payloads: list[str], model_path: str) -> tuple[list, list[bool], list[bool]]:
    """Returns (predictions, flags of the model alone, flags of the hybrid).

    Uses the live ``HybridDetector.fuse``, so the numbers describe the code that really runs. The session
    model takes no part, because it needs several requests of one IP over time.
    """
    det = HybridDetector(rules=RuleEngine(), model_path=model_path)
    if det.classifier is None:
        raise SystemExit(f"no model at {model_path}; train it first")
    preds = []
    for i in range(0, len(payloads), 512):
        # in batches of 512, faster than one by one
        preds += det.classifier.predict(payloads[i:i + 512])
    model_flags = [p.label != "normal" for p in preds]
    hybrid_flags = []
    for i, (text, pred) in enumerate(zip(payloads, preds)):
        ev = PayloadEvent(text, _ip(i))
        hybrid_flags.append(bool(det.fuse(ev, det.rules.inspect(ev), pred)))
    return preds, model_flags, hybrid_flags


def tfidf_baseline(train_rows, test_payloads: list[list[str]]):
    """Classic machine learning for comparison: does the neural network earn its place?

    TF-IDF counts pieces of 1-3 characters and gives rare pieces more weight. Logistic regression then
    learns one weight per piece.
    """
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    clf = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(1, 3), min_df=2, sublinear_tf=True, max_features=100_000),
        LogisticRegression(max_iter=2000, C=4.0),
    )
    clf.fit([p for p, _ in train_rows], [label != "normal" for _, label in train_rows])
    return [[bool(x) for x in clf.predict(ps)] for ps in test_payloads]


def obfuscated_attacks(n: int = 2000, seed: int = 99) -> list[str]:
    """Attack payloads with evasion applied (different seed from training).

    They use the same templates as the training data (``synth.SQLI`` and ``synth.XSS``), so this tests
    resistance to disguise, not attacks of a completely new kind.
    """
    rng = random.Random(seed)
    out = []
    while len(out) < n:
        template = rng.choice(synth.SQLI + synth.XSS)
        attack = template.format(v=rng.randint(1, 999))
        attack = "".join(c.upper() if rng.random() < 0.5 else c for c in attack)  # case mixing
        attack = attack.replace(" ", rng.choice(["/**/", "\t", "%0a", "+"]))
        out.append(f"/{rng.choice(['products', 'search', 'cart'])}?{rng.choice(['id', 'q', 'ref'])}={attack}")
    return out


def timed(fn, *args):
    """Call ``fn`` and return (result, seconds)."""
    start = time.perf_counter()
    result = fn(*args)
    return result, (time.perf_counter() - start)


def pct(x: float) -> str:
    """0.961 -> "96.1%"."""
    return f"{100 * x:.1f}%"


def session_section(path: Path) -> list[str]:
    """Markdown for the session LSTM results written by ``microsoc.detection.sequence.train``."""
    if not path.exists():
        return []
    m = json.loads(path.read_text())
    names = {"brute_force": "Brute force", "scan": "Scanning", "flood": "Request flood",
             "low_and_slow_brute_force": "Low-and-slow brute force (one try every 4-12 s)"}
    rows = [f"| {names[k]} | {pct(v['model'])} | {pct(v['rules'])} | {v['n']} |" for k, v in m["detection_rate"].items()]
    return [
        "## Session model (per-IP behaviour)",
        "",
        f"Simulated sessions ({m['test_sessions']:,} test windows of 8-20 requests, different seed from the "
        f"{m['train_sessions']:,} training windows). Share of attack windows flagged by the session LSTM "
        "(confidence >= 0.9) vs the fixed behaviour rules (10 failed logins / 15 missing paths / 300 requests "
        "per minute) on the same requests:",
        "",
        "| Behaviour | Session LSTM | Behaviour rules | Windows |",
        "|---|---:|---:|---:|",
        *rows,
        "",
        f"False alarms on normal sessions (including users who mistype a password and uptime checkers): "
        f"session LSTM {pct(m['normal_false_alarm_rate']['model'])}, rules {pct(m['normal_false_alarm_rate']['rules'])}.",
        "",
        "The windows are short on purpose: the point is catching the pattern within the first 20 requests and "
        "under the rule thresholds. Over a full minute the rules also catch fast floods and scans. These sessions "
        "are simulated, so the numbers show what the model can separate, not field accuracy.",
        "",
    ]


def main():
    """Run all detectors on the same test data and write the JSON and markdown results."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csic-dir", default="data/raw/csic2010")
    ap.add_argument("--model", default="models/payload_lstm.pt")
    ap.add_argument("--json", default="models/metrics.json")
    ap.add_argument("--markdown", default="docs/evaluation.md")
    args = ap.parse_args()

    # train_rows are only for the TF-IDF baseline; the BiLSTM is already trained. The test set is CSIC only.
    train_rows, _ = load_data("csic+synth", args.csic_dir, 20000)
    _, csic_test = load_data("csic", args.csic_dir, 0)
    payloads = [p for p, _ in csic_test]
    truth = [label != "normal" for _, label in csic_test]
    obf = obfuscated_attacks()
    print(f"CSIC test: {len(payloads)} requests ({sum(truth)} anomalous); obfuscated set: {len(obf)}", flush=True)

    rules_flags, t_rules = timed(run_rules, payloads)
    (tfidf_flags, tfidf_obf), t_tfidf = timed(tfidf_baseline, train_rows, [payloads, obf])
    (preds, model_flags, hybrid_flags), t_model = timed(run_model_and_hybrid, payloads, args.model)
    _, obf_model, obf_hybrid = run_model_and_hybrid(obf, args.model)
    obf_rules = run_rules(obf)

    results = {
        "dataset": "HTTP DATASET CSIC 2010, held-out split (normalTrafficTest + 30% of anomalousTrafficTest)",
        "test_requests": len(payloads), "test_anomalous": sum(truth),
        "csic": {
            "rules_only": binary_metrics(truth, rules_flags),
            "tfidf_logreg": binary_metrics(truth, tfidf_flags),
            "bilstm": binary_metrics(truth, model_flags),
            "hybrid": binary_metrics(truth, hybrid_flags),
        },
        "obfuscated_detection_rate": {
            "rules_only": sum(obf_rules) / len(obf),
            "tfidf_logreg": sum(tfidf_obf) / len(obf),
            "bilstm": sum(obf_model) / len(obf),
            "hybrid": sum(obf_hybrid) / len(obf),
        },
        "seconds": {"rules_only": t_rules, "tfidf_train_and_predict": t_tfidf, "bilstm_and_hybrid": t_model},
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    Path(args.json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json).write_text(json.dumps(results, indent=2), newline="\n")

    names = {"rules_only": "Rules only (signatures)", "tfidf_logreg": "TF-IDF + Logistic Regression",
             "bilstm": "BiLSTM (payload model)", "hybrid": "**Hybrid: rules + BiLSTM**"}
    rows = [f"| {names[k]} | {pct(m['precision'])} | {pct(m['recall'])} | {pct(m['f1'])} | "
            f"{pct(m['false_positive_rate'])} | {pct(m['accuracy'])} |" for k, m in results["csic"].items()]
    obf_rows = [f"| {names[k]} | {pct(v)} |" for k, v in results["obfuscated_detection_rate"].items()]
    md = "\n".join([
        "# Detection evaluation",
        "",
        "Generated by `python -m microsoc.detection.lstm.evaluate`.",
        "",
        f"**Test set:** {results['dataset']}: {len(payloads):,} requests, {sum(truth):,} of them anomalous. "
        "Normal test requests come from a different file than the normal training requests.",
        "",
        "**Training data** (for both learned models): `normalTrafficTraining` + 70% of the anomalous file, plus "
        "synthetic requests shaped like the demo shop.",
        "",
        "## CSIC 2010: attack vs normal",
        "",
        "| Detector | Precision | Recall | F1 | False-positive rate | Accuracy |",
        "|---|---:|---:|---:|---:|---:|",
        *rows,
        "",
        "## Obfuscated attacks",
        "",
        f"{len(obf):,} SQLi/XSS payloads with evasion applied (mixed case, `/**/` and tab/newline instead of "
        "spaces), generated with a different random seed from the training data. Share detected:",
        "",
        "| Detector | Detected |",
        "|---|---:|",
        *obf_rows,
        "",
        "## Notes",
        "",
        "- CSIC labels anomalies broadly (unusual parameter values, malformed requests), not only SQLi/XSS, so "
        "signatures alone miss most of them. The learned models pick up those patterns.",
        "- The hybrid keeps rule hits (high precision, explainable) and adds model-only detections when the model "
        "is confident (>= 0.85), which is how it catches obfuscated payloads the regexes miss.",
        "- The obfuscated set is synthetic: it shows robustness to evasion tricks, not real-world accuracy.",
        "",
        *session_section(Path(args.model).with_name("session_metrics.json")),
    ])
    Path(args.markdown).parent.mkdir(parents=True, exist_ok=True)
    Path(args.markdown).write_text(md, encoding="utf-8", newline="\n")
    print(md)


if __name__ == "__main__":
    main()
