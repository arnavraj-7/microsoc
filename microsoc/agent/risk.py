"""Deterministic risk scoring so severity never depends on the LLM.

``risk_score`` is the base score from the detections alone. ``assess`` adds context the
Investigator gathered (campaigns, IP reputation, repeat offences, analyst feedback) and
returns the full breakdown, so the analyst can see exactly where every point came from.

Who calls it: the Risk Assessor in ``graph.py`` (stores score and severity) and the pipeline (checks
whether an open incident has become more severe). Plain arithmetic, so the same input always gives the
same score. The point values are hand-set.
"""

from __future__ import annotations

# Starting points by attack type. SQL injection is highest because it can expose the whole database.
BASE_RISK = {"sqli": 60, "xss": 50, "brute_force": 55, "abnormal": 40}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def risk_score(attack_type: str, max_confidence: float, detection_count: int) -> int:
    """Base score 0-100: attack type + up to 20 for confidence + 1 per extra detection (at most 20).

    Example: SQLi, confidence 0.9, 3 detections = 60 + 18 + 2 = 80.
    """
    score = BASE_RISK.get(attack_type, 40) + 20 * max_confidence + min(detection_count - 1, 20)
    return max(0, min(100, round(score)))


def severity_for(score: int) -> str:
    """Turn a 0-100 score into one of the four severity names."""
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
    # Each block below adds one line to ``parts``; the final score is the sum of their points.
    from microsoc.correlation import boost_for

    conf = incident["max_confidence"] * reliability
    base = risk_score(incident["attack_type"], conf, incident["detection_count"])
    parts = [{"factor": f"base: {incident['attack_type']}, confidence {conf:.2f}, "
                        f"{incident['detection_count']} detection(s)", "points": base}]
    if campaigns:
        pts = boost_for(campaigns)  # at most 20
        parts.append({"factor": "part of campaign: " + "; ".join(c["description"] for c in campaigns[:3]),
                      "points": pts})
    if reputation and reputation.get("score", 0) >= 50:
        # Reputation scores below 50 are too weak to count
        pts = 10 if reputation["score"] >= 80 else 5
        parts.append({"factor": f"bad IP reputation ({reputation['score']}/100, {reputation.get('source', '?')})",
                      "points": pts})
    if history:
        earlier = [i for i in history.get("incidents", []) if i["id"] != incident["id"]]
        # 3 points per earlier incident of this IP, at most 10
        if earlier:
            parts.append({"factor": f"repeat offender: {len(earlier)} earlier incident(s)", "points": min(10, 3 * len(earlier))})
    if reliability < 0.95:  # 0 points: it already lowered the confidence above, this line only tells the analyst
        parts.append({"factor": f"analyst feedback: these rules are {reliability:.0%} reliable", "points": 0})
    score = max(0, min(100, sum(p["points"] for p in parts)))
    return {"score": score, "severity": severity_for(score), "breakdown": parts}
