"""Deterministic risk scoring so severity never depends on the LLM."""

from __future__ import annotations

BASE_RISK = {"sqli": 60, "xss": 50, "brute_force": 55, "abnormal": 40}


def risk_score(attack_type: str, max_confidence: float, detection_count: int) -> int:
    score = BASE_RISK.get(attack_type, 40) + 20 * max_confidence + min(detection_count - 1, 20)
    return max(0, min(100, round(score)))


def severity_for(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
