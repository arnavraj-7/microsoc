"""Loader for the HTTP DATASET CSIC 2010.

Download the three raw files and put them in ``data/raw/csic2010/``:

* ``normalTrafficTraining.txt``  (36,000 normal requests)
* ``normalTrafficTest.txt``      (36,000 normal requests)
* ``anomalousTrafficTest.txt``   (25,065 anomalous requests)

CSIC labels requests only as normal / anomalous. Anomalous requests are given a finer
label (sqli / xss / abnormal) using the rule engine's signatures, which is good enough
for training a multi-class model; anything no signature recognises stays ``abnormal``.

Payloads are URL-decoded exactly like ``Event.payload`` so the model sees the same text
at training time and in production.
"""

from __future__ import annotations

import random
from pathlib import Path
from urllib.parse import unquote_plus

from microsoc.detection.rules import SIGNATURES
from microsoc.detection.types import AttackType

NORMAL_TRAIN, NORMAL_TEST, ANOMALOUS = "normalTrafficTraining.txt", "normalTrafficTest.txt", "anomalousTrafficTest.txt"


def _iter_requests(text: str):
    """Split a raw CSIC file into requests (request line, headers, optional body)."""
    blocks = text.replace("\r\n", "\n").split("\n\n")
    i = 0
    while i < len(blocks):
        head = blocks[i].strip()
        i += 1
        if not head:
            continue
        first = head.split("\n", 1)[0]
        parts = first.split(" ")
        if len(parts) < 2 or parts[0] not in ("GET", "POST", "PUT"):
            continue
        method, url = parts[0], parts[1]
        body = ""
        if method in ("POST", "PUT") and i < len(blocks) and not blocks[i].lstrip().startswith(("GET ", "POST ", "PUT ")):
            body = blocks[i].strip()
            i += 1
        path = url.split("://", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else "/"
        yield unquote_plus(path + ((" " + body) if body else ""), encoding="latin-1")


def fine_label(payload: str) -> str:
    for attack in (AttackType.SQLI, AttackType.XSS):
        if any(s.attack_type is attack and s.pattern.search(payload) for s in SIGNATURES):
            return attack.value
    return AttackType.ABNORMAL.value


def _read(root: Path, name: str) -> list[str]:
    path = root / name
    if not path.exists():
        raise FileNotFoundError(f"Missing CSIC file: {path} (see microsoc/detection/lstm/csic.py)")
    return list(_iter_requests(path.read_text(encoding="latin-1")))


def load_split(root: str | Path = "data/raw/csic2010", test_fraction: float = 0.3, seed: int = 7):
    """Train/test split that never mixes the two normal files:

    train = normalTrafficTraining + 70% of anomalous, test = normalTrafficTest + 30% of anomalous.
    Returns two lists of (payload, label).
    """
    root = Path(root)
    anomalous = [(p, fine_label(p)) for p in _read(root, ANOMALOUS)]
    random.Random(seed).shuffle(anomalous)
    cut = int(len(anomalous) * (1 - test_fraction))
    train = [(p, "normal") for p in _read(root, NORMAL_TRAIN)] + anomalous[:cut]
    test = [(p, "normal") for p in _read(root, NORMAL_TEST)] + anomalous[cut:]
    return train, test


def load(root: str | Path = "data/raw/csic2010") -> list[tuple[str, str]]:
    train, test = load_split(root)
    return train + test
