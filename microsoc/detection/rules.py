"""Rule-based detection layer.

Two kinds of rules:

* **Signature rules** look at a single request payload (OWASP CRS-inspired regexes for
  SQL injection, XSS and path traversal).
* **Behaviour rules** keep a sliding window per source IP to catch brute-force logins,
  scanning (many 404s on different paths) and request floods.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event


@dataclass(frozen=True)
class Signature:
    rule_id: str
    attack_type: AttackType
    pattern: re.Pattern
    confidence: float
    description: str


def _sig(rule_id, attack_type, regex, confidence, description) -> Signature:
    return Signature(rule_id, attack_type, re.compile(regex, re.IGNORECASE), confidence, description)


SIGNATURES: list[Signature] = [
    # --- SQL injection ---
    _sig("SQLI-001", AttackType.SQLI, r"'\s*(or|and)\s+['\"\w]+\s*(=|like|>|<)", 0.9, "Tautology (' OR 1=1)"),
    _sig("SQLI-002", AttackType.SQLI, r"\bunion\b(\s+all)?\s+select\b", 0.95, "UNION SELECT"),
    _sig("SQLI-003", AttackType.SQLI, r";\s*(drop|delete|insert|update|alter|truncate)\s", 0.95, "Stacked query"),
    _sig("SQLI-004", AttackType.SQLI, r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(?", 0.85, "Time-based blind SQLi"),
    _sig("SQLI-005", AttackType.SQLI, r"\binformation_schema\b|\bsysobjects\b|\bsqlite_master\b", 0.9, "Schema enumeration"),
    _sig("SQLI-006", AttackType.SQLI, r"'\s*(--|#|/\*)", 0.75, "Quote followed by SQL comment"),
    # --- Cross-site scripting ---
    _sig("XSS-001", AttackType.XSS, r"<\s*script\b", 0.95, "<script> tag"),
    _sig("XSS-002", AttackType.XSS, r"\bjavascript\s*:", 0.85, "javascript: URI"),
    _sig("XSS-003", AttackType.XSS, r"<[^>]+\bon(error|load|click|mouseover|focus)\s*=", 0.9, "Inline event handler"),
    _sig("XSS-004", AttackType.XSS, r"<\s*(iframe|svg|object|embed)\b", 0.75, "Dangerous HTML tag"),
    _sig("XSS-005", AttackType.XSS, r"document\.(cookie|location)|\balert\s*\(", 0.7, "Script sink / probe"),
    # --- Abnormal: path traversal / file inclusion ---
    _sig("ABN-001", AttackType.ABNORMAL, r"\.\./|\.\.\\", 0.8, "Path traversal"),
    _sig("ABN-002", AttackType.ABNORMAL, r"/etc/passwd|win\.ini|boot\.ini", 0.9, "Sensitive file access"),
]

BEHAVIOUR_RULE_IDS = frozenset({"BF-001", "ABN-SCAN", "ABN-FLOOD"})

LOGIN_PATHS = ("/login", "/signin", "/auth", "/admin/login", "/wp-login.php")


@dataclass
class BehaviourConfig:
    window: timedelta = timedelta(seconds=60)
    brute_force_failures: int = 10  # failed logins per IP per window
    scan_distinct_404: int = 15  # distinct missing paths per IP per window
    flood_requests: int = 300  # requests per IP per window
    cooldown: timedelta = timedelta(seconds=60)  # don't re-alert the same IP/rule within this


class RuleEngine:
    def __init__(self, config: BehaviourConfig | None = None):
        self.config = config or BehaviourConfig()
        self._requests: dict[str, deque[datetime]] = defaultdict(deque)
        self._failed_logins: dict[str, deque[datetime]] = defaultdict(deque)
        self._not_found: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
        self._last_alert: dict[tuple[str, str], datetime] = {}
        self.extra_signatures: list[Signature] = []

    def add_signature(self, rule_id: str, attack_type: AttackType, regex: str, confidence: float,
                      description: str) -> None:
        """Register an extra signature at runtime (used by plugins)."""
        self.extra_signatures.append(_sig(rule_id, attack_type, regex, confidence, description))

    @property
    def signatures(self) -> list[Signature]:
        return SIGNATURES + self.extra_signatures

    # ---------------- signature rules ----------------
    def match_signatures(self, event: Event) -> list[Signature]:
        payload = event.payload
        return [sig for sig in self.signatures if sig.pattern.search(payload)]

    def _signature_detections(self, event: Event) -> list[Detection]:
        hits = self.match_signatures(event)
        if not hits:
            return []
        by_type: dict[AttackType, list[Signature]] = defaultdict(list)
        for sig in hits:
            by_type[sig.attack_type].append(sig)
        detections = []
        for attack_type, sigs in by_type.items():
            # Several independent signatures raise confidence: 1 - prod(1 - c)
            miss = 1.0
            for sig in sigs:
                miss *= 1.0 - sig.confidence
            detections.append(Detection(
                event=event,
                attack_type=attack_type,
                source="rule",
                confidence=1.0 - miss,
                rule_ids=[s.rule_id for s in sigs],
                evidence=[f"{s.rule_id}: {s.description}" for s in sigs],
            ))
        return detections

    # ---------------- behaviour rules ----------------
    def _trim(self, window: deque, now: datetime, key=lambda x: x) -> None:
        while window and now - key(window[0]) > self.config.window:
            window.popleft()

    def _cooled_down(self, ip: str, rule_id: str, now: datetime) -> bool:
        last = self._last_alert.get((ip, rule_id))
        if last is not None and now - last < self.config.cooldown:
            return False
        self._last_alert[(ip, rule_id)] = now
        return True

    def _behaviour_detections(self, event: Event) -> list[Detection]:
        cfg, ip, now = self.config, event.src_ip, event.timestamp
        detections: list[Detection] = []

        reqs = self._requests[ip]
        reqs.append(now)
        self._trim(reqs, now)
        if len(reqs) >= cfg.flood_requests and self._cooled_down(ip, "ABN-FLOOD", now):
            detections.append(Detection(
                event, AttackType.ABNORMAL, "rule", 0.8, ["ABN-FLOOD"],
                [f"ABN-FLOOD: {len(reqs)} requests from {ip} in {cfg.window.seconds}s"],
            ))

        if event.path.lower().startswith(LOGIN_PATHS) and event.status in (401, 403):
            fails = self._failed_logins[ip]
            fails.append(now)
            self._trim(fails, now)
            if len(fails) >= cfg.brute_force_failures and self._cooled_down(ip, "BF-001", now):
                detections.append(Detection(
                    event, AttackType.BRUTE_FORCE, "rule", 0.9, ["BF-001"],
                    [f"BF-001: {len(fails)} failed logins from {ip} in {cfg.window.seconds}s"],
                ))

        if event.status == 404:
            nf = self._not_found[ip]
            nf.append((now, event.path))
            self._trim(nf, now, key=lambda x: x[0])
            distinct = {p for _, p in nf}
            if len(distinct) >= cfg.scan_distinct_404 and self._cooled_down(ip, "ABN-SCAN", now):
                detections.append(Detection(
                    event, AttackType.ABNORMAL, "rule", 0.85, ["ABN-SCAN"],
                    [f"ABN-SCAN: {len(distinct)} distinct missing paths probed by {ip}"],
                ))
        return detections

    # ---------------- public API ----------------
    def inspect(self, event: Event) -> list[Detection]:
        """Run all rules on one event (updates per-IP behaviour state)."""
        return self._signature_detections(event) + self._behaviour_detections(event)
