"""Loader for the HTTP DATASET CSIC 2010.

Download the three raw files and put them in ``data/raw/csic2010/``:

* ``normalTrafficTraining.txt``  (36,000 normal requests)
* ``normalTrafficTest.txt``      (36,000 normal requests)
* ``anomalousTrafficTest.txt``   (25,065 anomalous requests)

CSIC labels requests only as normal / anomalous. Anomalous requests are given a finer
label (sqli / xss / abnormal) using the rule engine's signatures, which is good enough
for training a multi-class model; anything no signature recognises stays ``abnormal``.

Payloads are laid out and URL-decoded like ``Event.payload`` so the model sees the same kind of text
at training time and in production. One difference: the CSIC files are read as latin-1, live payloads
are decoded as UTF-8. Only non-ASCII characters are affected, and the vocabulary has no ids for them.

Who calls it: ``train.load_data`` (and through it ``evaluate.py``). Not used in live detection.
"""

from __future__ import annotations

import random
from pathlib import Path
from urllib.parse import unquote_plus

from microsoc.detection.rules import SIGNATURES
from microsoc.detection.types import AttackType

# File names inside data/raw/csic2010/
NORMAL_TRAIN, NORMAL_TEST, ANOMALOUS = "normalTrafficTraining.txt", "normalTrafficTest.txt", "anomalousTrafficTest.txt"


def _iter_requests(text: str):
    """Split a raw CSIC file into requests (request line, headers, optional body)."""
    # In HTTP a blank line ends the headers. So each block is a request head, or the body of the one before.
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
        # POST and PUT: the next block is the body, unless it already looks like a new request
        body = ""
        if method in ("POST", "PUT") and i < len(blocks) and not blocks[i].lstrip().startswith(("GET ", "POST ", "PUT ")):
            body = blocks[i].strip()
            i += 1
        # CSIC has full URLs ("http://localhost:8080/x"); keep only "/x", as in an access log
        path = url.split("://", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else "/"
        yield unquote_plus(path + ((" " + body) if body else ""), encoding="latin-1")


def fine_label(payload: str) -> str:
    """Finer label for an anomalous request: sqli or xss if a signature matches, else abnormal."""
    for attack in (AttackType.SQLI, AttackType.XSS):
        if any(s.attack_type is attack and s.pattern.search(payload) for s in SIGNATURES):
            return attack.value
    return AttackType.ABNORMAL.value


def _read(root: Path, name: str) -> list[str]:
    """All payloads of one CSIC file."""
    path = root / name
    if not path.exists():
        raise FileNotFoundError(f"Missing CSIC file: {path} (see microsoc/detection/lstm/csic.py)")
    return list(_iter_requests(path.read_text(encoding="latin-1")))


def load_split(root: str | Path = "data/raw/csic2010", test_fraction: float = 0.3, seed: int = 7):
    """Train/test split that keeps the two normal files apart:

    train = normalTrafficTraining + 70% of anomalous, test = normalTrafficTest + 30% of anomalous.
    Returns two lists of (payload, label).

    Separate files do not mean unseen text. CSIC repeats many requests, so identical ones occur in both
    parts. Measured: 26,713 of 36,000 normal and 3,127 of 7,520 anomalous test requests also occur in
    training. Scores on this split therefore partly reward requests the model has already seen.
    """
    root = Path(root)
    anomalous = [(p, fine_label(p)) for p in _read(root, ANOMALOUS)]
    random.Random(seed).shuffle(anomalous)  # fixed seed: the same split every time
    cut = int(len(anomalous) * (1 - test_fraction))
    train = [(p, "normal") for p in _read(root, NORMAL_TRAIN)] + anomalous[:cut]
    test = [(p, "normal") for p in _read(root, NORMAL_TEST)] + anomalous[cut:]
    return train, test


def load(root: str | Path = "data/raw/csic2010") -> list[tuple[str, str]]:
    """The whole dataset, train and test together."""
    train, test = load_split(root)
    return train + test
