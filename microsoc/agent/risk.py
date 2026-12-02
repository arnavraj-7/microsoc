"""Deterministic risk scoring so severity never depends on the LLM.

``risk_score`` is the base score from the detections alone. ``assess`` adds context the
Investigator gathered (campaigns, IP reputation, repeat offences, analyst feedback) and
returns the full breakdown, so the analyst can see exactly where every point came from.
"""

from __future__ import annotations

BASE_RISK = {"sqli": 60, "xss": 50, "brute_force": 55, "abnormal": 40}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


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


def assess(incident: dict, campaigns: list[dict] | None = None, reputation: dict | None = None,
           history: dict | None = None, reliability: float = 1.0) -> dict:
    """Full risk assessment with an itemised breakdown.

    ``reliability`` (0-1) comes from adaptive learning: detections from rules that analysts
    often mark as false positives count for less.
    """
    from microsoc.correlation import boost_for

    conf = incident["max_confidence"] * reliability
    base = risk_score(incident["attack_type"], conf, incident["detection_count"])
    parts = [{"factor": f"base: {incident['attack_type']}, confidence {conf:.2f}, "
                        f"{incident['detection_count']} detection(s)", "points": base}]
    if campaigns:
        pts = boost_for(campaigns)
        parts.append({"factor": "part of campaign: " + "; ".join(c["description"] for c in campaigns[:3]),
                      "points": pts})
    if reputation and reputation.get("score", 0) >= 50:
        pts = 10 if reputation["score"] >= 80 else 5
        parts.append({"factor": f"bad IP reputation ({reputation['score']}/100, {reputation.get('source', '?')})",
                      "points": pts})
    if history:
        earlier = [i for i in history.get("incidents", []) if i["id"] != incident["id"]]
        if earlier:
            parts.append({"factor": f"repeat offender: {len(earlier)} earlier incident(s)", "points": min(10, 3 * len(earlier))})
    if reliability < 0.95:
        parts.append({"factor": f"analyst feedback: these rules are {reliability:.0%} reliable", "points": 0})
    score = max(0, min(100, sum(p["points"] for p in parts)))
    return {"score": score, "severity": severity_for(score), "breakdown": parts}
