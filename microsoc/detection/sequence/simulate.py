"""Synthetic per-IP sessions for training the session LSTM.

Each sample is the last few requests one IP made, labelled normal / brute_force / scan /
flood. Attacks are generated at many speeds, including **low-and-slow** variants that
stay under the rule thresholds (fewer than 10 failed logins per minute), and normal
traffic includes the hard cases: a user mistyping a password twice, fast browsing, an
uptime checker polling one URL.

Who calls it: ``train.py`` only. The speeds and shares in the generators are assumptions about typical
behaviour, not measurements.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from microsoc.detection.sequence import MIN_EVENTS, SESSION_LABELS, WINDOW
from microsoc.events import Event

# Pages a normal visitor opens
SHOP = ["/", "/search", "/products", "/cart", "/checkout", "/orders", "/profile", "/category", "/reviews"]
# Paths a scanner guesses; most do not exist
PROBES = ["/admin", "/.env", "/.git/config", "/wp-admin", "/phpmyadmin", "/backup.zip", "/config.php", "/server-status",
          "/api/v1/users", "/debug", "/.aws/credentials", "/old", "/test", "/db.sql", "/install.php", "/shell.php",
          "/cgi-bin/test", "/console", "/actuator/env", "/xmlrpc.php", "/.htaccess", "/web.config", "/login.bak"]

Step = tuple[float, str, str, int, int]  # gap seconds, method, path, status, payload length


def _normal(rng: random.Random, n: int) -> list[Step]:
    """Normal browsing, including the awkward cases that must not raise an alert."""
    steps: list[Step] = []
    style = rng.random()
    for _ in range(n):
        if style < 0.12:  # uptime checker / polling client
            steps.append((rng.uniform(1, 6), "GET", "/health", 200, 7))
            continue
        # Log-normal = human reading time: mostly a few seconds, sometimes much longer
        gap = rng.lognormvariate(1.0, 0.9) if style > 0.3 else rng.uniform(0.2, 1.5)  # fast browser
        path = rng.choice(SHOP)
        status = 404 if rng.random() < 0.04 else 200  # an occasional dead link
        steps.append((gap, "GET", path + ("?id=%d" % rng.randint(1, 9) if path == "/products" else ""), status,
                      rng.randint(1, 40)))
    if rng.random() < 0.35:  # mistyped password once or twice, then success
        at = rng.randrange(max(1, n - 4))
        fails = rng.choice([1, 1, 2, 3])
        login = [(rng.uniform(2, 8), "POST", "/login", 401, rng.randint(20, 40)) for _ in range(fails)]
        login.append((rng.uniform(2, 8), "POST", "/login", 200, rng.randint(20, 40)))
        steps[at:at + len(login)] = login
    return steps[:n]


def _brute_force(rng: random.Random, n: int) -> list[Step]:
    """Password guessing at one of three speeds: 40% fast, 30% medium, 30% slow."""
    speed = rng.random()
    lo, hi = (0.05, 1.0) if speed < 0.4 else (1.0, 4.0) if speed < 0.7 else (4.0, 12.0)  # last band: low-and-slow
    steps = []
    for _ in range(n):
        if rng.random() < 0.1:  # now and then the attacker reloads the login page
            steps.append((rng.uniform(lo, hi), "GET", "/login", 200, 6))
        else:
            steps.append((rng.uniform(lo, hi), "POST", rng.choice(["/login", "/login", "/wp-login.php"]), 401,
                          rng.randint(20, 60)))
    return steps


def _scan(rng: random.Random, n: int) -> list[Step]:
    """Guessing hidden paths, mixed with 15% normal pages so it is not too easy to learn."""
    lo, hi = (0.01, 0.5) if rng.random() < 0.6 else (0.5, 6.0)
    paths = rng.sample(PROBES, k=min(n, len(PROBES)))
    steps = []
    for i in range(n):
        path = paths[i % len(paths)] if rng.random() < 0.85 else rng.choice(SHOP)
        status = 404 if path not in SHOP else 200
        if path in ("/admin", "/wp-admin") and rng.random() < 0.5:
            status = 403
        steps.append((rng.uniform(lo, hi), rng.choice(["GET", "GET", "GET", "HEAD"]), path, status, len(path)))
    return steps


def _flood(rng: random.Random, n: int) -> list[Step]:
    """Hammering one or two pages, many times per second."""
    targets = rng.sample(SHOP, k=rng.randint(1, 2))
    return [(rng.uniform(0.001, 0.12), "GET", rng.choice(targets), 200, rng.randint(1, 20)) for _ in range(n)]


GENERATORS = {"normal": _normal, "brute_force": _brute_force, "scan": _scan, "flood": _flood}


def to_events(steps: list[Step], ip: str, start: datetime | None = None) -> list[Event]:
    """Turn steps into Events. The body is filler: only its length matters to the model."""
    t = start or datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for gap, method, path, status, length in steps:
        t += timedelta(seconds=gap)
        path, _, query = path.partition("?")
        events.append(Event(t, ip, method, path, query=query, body="x" * max(0, length - len(path)), status=status))
    return events


def sample(rng: random.Random, label: str) -> list[Event]:
    """A window of MIN_EVENTS..WINDOW events ending in the labelled behaviour."""
    n = rng.randint(MIN_EVENTS, WINDOW)
    if label == "normal":
        steps = _normal(rng, n)
    else:
        # Often some normal requests first: a live window also holds what the IP did before the attack
        attack_n = rng.randint(max(MIN_EVENTS - 2, 6), n) if n > 6 else n
        steps = _normal(rng, n - attack_n) + GENERATORS[label](rng, attack_n)
    return to_events(steps, "198.51.100.%d" % rng.randint(1, 254))


def generate(n: int = 12000, seed: int = 11) -> list[tuple[list[Event], str]]:
    """``n`` labelled sessions, about 55% normal and 15% of each attack. Same seed, same sessions."""
    rng = random.Random(seed)
    weights = [0.55, 0.15, 0.15, 0.15]
    return [(sample(rng, label), label) for label in rng.choices(SESSION_LABELS, weights=weights, k=n)]
