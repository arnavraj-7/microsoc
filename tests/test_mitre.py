"""MITRE ATT&CK mapping."""

from microsoc.plugins import mitre


def test_attack_types_and_rules_map_to_techniques():
    """Types and rules map to the expected techniques without duplicates; every id has a tactic and a link."""
    assert mitre.techniques_for("sqli", ["SQLI-001"]) == ["T1190", "T1213"]
    assert mitre.techniques_for("abnormal", ["ABN-002", "ABN-001"]) == ["T1595", "T1083", "T1005"]
    assert mitre.techniques_for("brute_force", ["BF-001"]) == ["T1110", "T1110.001"]
    for tid in {t for ids in list(mitre.BY_ATTACK_TYPE.values()) + list(mitre.BY_RULE.values()) for t in ids}:
        info = mitre.describe(tid)
        assert info["tactic"] in mitre.TACTICS and info["url"].startswith("https://attack.mitre.org/techniques/T")
    assert mitre.describe("T1110.001")["url"].endswith("/T1110/001/")
