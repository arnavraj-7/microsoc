"""MITRE ATT&CK mapping for incidents.

Each detection is mapped to ATT&CK techniques from its attack type and the rules that fired,
so analysts (and the PDF report) can talk about incidents in a standard vocabulary.
"""

from __future__ import annotations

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

BY_ATTACK_TYPE = {
    "sqli": ["T1190", "T1213"],
    "xss": ["T1190", "T1059.007"],
    "brute_force": ["T1110", "T1110.001"],
    "abnormal": ["T1595"],
}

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
    ids = list(BY_ATTACK_TYPE.get(attack_type, []))
    for rule in rule_ids:
        ids += BY_RULE.get(rule, [])
    return list(dict.fromkeys(ids))  # keep order, drop duplicates


def describe(technique_id: str) -> dict:
    name, tactic = TECHNIQUES[technique_id]
    url = "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
    return {"id": technique_id, "name": name, "tactic": tactic, "url": url}
