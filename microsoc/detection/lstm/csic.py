"""Loader for the HTTP DATASET CSIC 2010.

Download the three raw files and put them in ``data/raw/csic2010/``:

* ``normalTrafficTraining.txt``
* ``normalTrafficTest.txt``
* ``anomalousTrafficTest.txt``

CSIC labels requests only as normal / anomalous. Anomalous requests are given a finer
label (sqli / xss / abnormal) using the rule engine's signatures, which is good enough
for training a multi-class model; anything no signature recognises stays ``abnormal``.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import unquote_plus

from microsoc.detection.rules import SIGNATURES
from microsoc.detection.types import AttackType

FILES = {
    "normalTrafficTraining.txt": "normal",
    "normalTrafficTest.txt": "normal",
    "anomalousTrafficTest.txt": "anomalous",
}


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
        if len(parts) < 2:
            continue
        method, url = parts[0], parts[1]
        body = ""
        if method == "POST" and i < len(blocks) and not blocks[i].startswith(("GET ", "POST ", "PUT ")):
            body = blocks[i].strip()
            i += 1
        path = url.split("://", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else "/"
        yield path + ((" " + body) if body else "")


def _fine_label(payload: str) -> str:
    decoded = unquote_plus(payload)
    for attack in (AttackType.SQLI, AttackType.XSS):
        if any(s.attack_type is attack and s.pattern.search(decoded) for s in SIGNATURES):
            return attack.value
    return AttackType.ABNORMAL.value


def load(root: str | Path = "data/raw/csic2010") -> list[tuple[str, str]]:
    root = Path(root)
    data: list[tuple[str, str]] = []
    for name, kind in FILES.items():
        path = root / name
        if not path.exists():
            raise FileNotFoundError(f"Missing CSIC file: {path}")
        for payload in _iter_requests(path.read_text(encoding="latin-1")):
            data.append((payload, "normal" if kind == "normal" else _fine_label(payload)))
    return data
