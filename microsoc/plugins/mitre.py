"""MITRE ATT&CK mapping for incidents.

Each detection is mapped to ATT&CK techniques from its attack type and the rules that fired,
so analysts (and the PDF report) can talk about incidents in a standard vocabulary.

    GET /api/mitre/incident/{id}   techniques for one incident
    GET /api/mitre/matrix          how often each technique was seen, grouped by tactic

The mapping is a fixed table, not a model. ``dashboard/src/features/MitreAttack.jsx`` shows it, and
``report_pdf.py`` uses ``incident_techniques`` too.
"""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, HTTPException, Request

from microsoc import plugin_api

router = APIRouter(tags=["mitre"])

# Technique id -> (name, tactic), from attack.mitre.org. The ones MicroSOC maps to.
TECHNIQUES = {
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1059.007": ("Command and Scripting Interpreter: JavaScript", "Execution"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1005": ("Data from Local System", "Collection"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
    "T1213": ("Data from Information Repositories", "Collection"),
}

# Order of tactics in the kill chain, used to sort the matrix.
TACTICS = ["Reconnaissance", "Initial Access", "Execution", "Credential Access", "Discovery", "Collection", "Impact"]

# Techniques every incident of this attack type gets.
BY_ATTACK_TYPE = {
    "sqli": ["T1190", "T1213"],
    "xss": ["T1190", "T1059.007"],
    "brute_force": ["T1110", "T1110.001"],
    "abnormal": ["T1595"],
}

# Extra techniques when a specific rule fired.
BY_RULE = {
    "SQLI-005": ["T1213"],           # schema enumeration
    "ABN-001": ["T1083"],            # path traversal
    "ABN-002": ["T1083", "T1005"],   # /etc/passwd, win.ini
    "ABN-SCAN": ["T1595.003"],       # many missing paths
    "ABN-FLOOD": ["T1499"],          # request flood
    "BF-001": ["T1110.001"],
    "HP-001": ["T1595.003"],         # honeypot trap (scanner looking for admin pages)
}


def techniques_for(attack_type: str, rule_ids: list[str]) -> list[str]:
    """Technique ids for an attack type plus the rules that fired."""
    ids = list(BY_ATTACK_TYPE.get(attack_type, []))
    for rule in rule_ids:
        ids += BY_RULE.get(rule, [])
    return list(dict.fromkeys(ids))  # keep order, drop duplicates


def describe(technique_id: str) -> dict:
    """Name, tactic and link of one technique (T1110.001 lives at .../T1110/001/)."""
    name, tactic = TECHNIQUES[technique_id]
    url = "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
    return {"id": technique_id, "name": name, "tactic": tactic, "url": url}


def incident_techniques(store, incident_id: int) -> list[dict]:
    """Techniques of one incident, from its type and every rule seen in its detections."""
    inc = store.incident(incident_id)
    if inc is None:
        return []
    # Sorted, so the same incident always lists its techniques in the same order.
    rules = {r for d in store.detections(incident_id, limit=200) for r in (d["rule_ids"] or [])}
    return [describe(t) for t in techniques_for(inc["attack_type"], sorted(rules))]


# Technique badges on one incident.
@router.get("/mitre/incident/{incident_id}")
def for_incident(incident_id: int, request: Request):
    store = plugin_api.store(request)
    if store.incident(incident_id) is None:
        raise HTTPException(404, "incident not found")
    return incident_techniques(store, incident_id)


# Matrix tab: each technique counts once per incident (newest 1000), techniques never seen show 0.
@router.get("/mitre/matrix")
def matrix(request: Request):
    store = plugin_api.store(request)
    counts: Counter = Counter()
    for inc in store.incidents(limit=1000):
        for tech in incident_techniques(store, inc["id"]):
            counts[tech["id"]] += 1
    columns = []
    for tactic in TACTICS:
        techs = [{**describe(t), "count": counts.get(t, 0)} for t, (_, tac) in TECHNIQUES.items() if tac == tactic]
        columns.append({"tactic": tactic, "techniques": techs})
    return {"columns": columns, "total_incidents": sum(1 for _ in store.incidents(limit=1000))}
