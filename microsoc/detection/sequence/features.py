"""Turn a window of events from one IP into a feature matrix for the session LSTM."""

from __future__ import annotations

import math

from microsoc.detection.rules import LOGIN_PATHS
from microsoc.detection.sequence import WINDOW
from microsoc.events import Event

FEATURES = [
    "get", "post", "status_2xx", "status_3xx", "status_404", "status_401_403", "status_4xx_other",
    "status_5xx", "login_path", "new_path", "log_gap", "log_payload_len",
]
N_FEATURES = len(FEATURES)


def featurize(events: list[Event]) -> list[list[float]]:
    """One row per event, left-padded with zeros to ``WINDOW`` rows."""
    rows: list[list[float]] = []
    seen: set[str] = set()
    prev = None
    for ev in events[-WINDOW:]:
        method, status, path = ev.method.upper(), ev.status, ev.path.lower()
        gap = (ev.timestamp - prev).total_seconds() if prev is not None else 5.0
        gap = max(gap, 0.0)
        rows.append([
            float(method == "GET"),
            float(method == "POST"),
            float(200 <= status < 300),
            float(300 <= status < 400),
            float(status == 404),
            float(status in (401, 403)),
            float(400 <= status < 500 and status not in (401, 403, 404)),
            float(status >= 500),
            float(path.startswith(LOGIN_PATHS)),
            float(path not in seen),
            min(math.log1p(gap) / 3.0, 1.5),
            min(math.log1p(len(ev.payload)) / 7.0, 1.5),
        ])
        seen.add(path)
        prev = ev.timestamp
    return [[0.0] * N_FEATURES] * (WINDOW - len(rows)) + rows


def failed_logins(events: list[Event]) -> int:
    return sum(1 for e in events if e.status in (401, 403) and e.path.lower().startswith(LOGIN_PATHS))


def describe(events: list[Event]) -> str:
    """Short human summary of a window, used as evidence."""
    n = len(events)
    failed = failed_logins(events)
    missing = len({e.path for e in events if e.status == 404})
    gaps = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(events, events[1:])]
    mean_gap = sum(gaps) / len(gaps) if gaps else 0.0
    return f"last {n} requests: {failed} failed logins, {missing} distinct missing paths, mean gap {mean_gap:.2f}s"
