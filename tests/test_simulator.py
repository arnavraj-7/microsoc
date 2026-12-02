"""Attack simulator plugin."""

from microsoc.plugins import simulator


def test_every_scenario_builds_requests():
    for name, (description, build) in simulator.SCENARIOS.items():
        reqs = build()
        assert description and reqs, name
        for ip, method, path, params, data, delay in reqs:
            assert method in ("GET", "POST") and path.startswith("/") and delay >= 0


def test_distributed_scenario_uses_several_ips_in_one_subnet():
    ips = {r[0] for r in simulator.SCENARIOS["distributed"][1]()}
    assert len(ips) >= 3 and len({ip.rsplit(".", 1)[0] for ip in ips}) == 1
