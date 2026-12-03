"""Threat correlation across IPs, endpoints and attack types (Rogue Protocol: threat correlation).

Recent detections are turned into a graph (NetworkX): attacker IPs on one side, targeted
endpoints on the other, edges labelled with the attack types seen. Campaigns are patterns
no single incident shows on its own:

* **distributed**: 3+ different IPs attacking the same endpoint (one target, many sources)
* **multi_vector**: one IP using 2+ different attack types (e.g. scan, then SQLi)
* **subnet**: 3+ attacking IPs from the same /24 (one actor rotating addresses)

Campaign membership raises an incident's risk and is shown to the agents and the analyst.

Called by the pipeline shortly after new detections, by the Investigator agent, by the copilot and by
``GET /api/correlation`` (the dashboard graph). It only reads the store.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict

import networkx as nx

from microsoc.store import Store

WINDOW_MINUTES = 30  # only recent detections count
MIN_IPS = 3  # different IPs needed for distributed and subnet
MIN_TYPES = 2  # different attack types needed for multi_vector
BOOST = {"distributed": 12, "multi_vector": 10, "subnet": 8}  # risk points per kind of campaign


def _subnet(ip: str) -> str | None:
    """Network an IP belongs to: /24 for IPv4, /64 for IPv6. None if it is not an IP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def build_graph(detections: list[dict]) -> nx.Graph:
    """Graph of who attacked what: IP nodes, endpoint nodes, and one edge per IP-endpoint pair."""
    g = nx.Graph()
    for d in detections:
        ip_node, ep_node = f"ip:{d['src_ip']}", f"ep:{d['path'] or '/'}"  # prefixes keep the two kinds of node apart
        g.add_node(ip_node, kind="ip", label=d["src_ip"])
        g.add_node(ep_node, kind="endpoint", label=d["path"] or "/")
        if g.has_edge(ip_node, ep_node):  # same IP on the same endpoint again: strengthen the edge
            e = g.edges[ip_node, ep_node]
            e["count"] += 1
            e["attack_types"].add(d["attack_type"])
            e["incidents"].add(d["incident_id"])
        else:
            g.add_edge(ip_node, ep_node, count=1, attack_types={d["attack_type"]}, incidents={d["incident_id"]})
    return g


def find_campaigns(g: nx.Graph) -> list[dict]:
    """Look for the three patterns from the module docstring in the graph."""
    campaigns = []

    def incidents_of(edges):
        """Ids of the incidents behind a set of edges."""
        return sorted({i for e in edges for i in g.edges[e]["incidents"] if i is not None})

    for node, data in g.nodes(data=True):
        edges = list(g.edges(node))
        types = sorted({t for e in edges for t in g.edges[e]["attack_types"]})
        # Endpoint node: its neighbours are the attacking IPs. Many sources on one target = distributed.
        if data["kind"] == "endpoint":
            ips = sorted(g.nodes[n]["label"] for n in g.neighbors(node))
            if len(ips) >= MIN_IPS:
                campaigns.append({"id": f"distributed:{data['label']}", "kind": "distributed", "key": data["label"],
                                  "ips": ips, "attack_types": types, "incident_ids": incidents_of(edges),
                                  "description": f"{len(ips)} IPs attacking {data['label']}"})
        # IP node: several attack types from one source = multi_vector.
        elif len(types) >= MIN_TYPES:
            campaigns.append({"id": f"multi_vector:{data['label']}", "kind": "multi_vector", "key": data["label"],
                              "ips": [data["label"]], "attack_types": types, "incident_ids": incidents_of(edges),
                              "description": f"{data['label']} used {len(types)} attack types: {', '.join(types)}"})

    # Subnet pattern: group the attacking IPs by network, whatever endpoint they hit.
    by_subnet: dict[str, list[str]] = defaultdict(list)
    for node, data in g.nodes(data=True):
        if data["kind"] == "ip" and (net := _subnet(data["label"])):
            by_subnet[net].append(node)
    for net, nodes in by_subnet.items():
        if len(nodes) >= MIN_IPS:
            edges = [e for n in nodes for e in g.edges(n)]
            campaigns.append({"id": f"subnet:{net}", "kind": "subnet", "key": net,
                              "ips": sorted(g.nodes[n]["label"] for n in nodes),
                              "attack_types": sorted({t for e in edges for t in g.edges[e]["attack_types"]}),
                              "incident_ids": incidents_of(edges),
                              "description": f"{len(nodes)} attacking IPs in {net}"})
    return campaigns


class Correlator:
    """Runs the analysis on the store's recent detections."""
    def __init__(self, store: Store, window_minutes: int = WINDOW_MINUTES):
        self.store = store
        self.window = window_minutes

    def analyze(self) -> dict:
        """Nodes, edges and campaigns for the last `window` minutes, ready to send as JSON."""
        g = build_graph(self.store.detections_since(self.window))
        campaigns = find_campaigns(g)
        nodes = [{"id": n, **d, "degree": g.degree(n)} for n, d in g.nodes(data=True)]
        # Sets are not JSON, so the attack types become a sorted list.
        edges = [{"source": a, "target": b, "count": d["count"], "attack_types": sorted(d["attack_types"])}
                 for a, b, d in g.edges(data=True)]
        return {"window_minutes": self.window, "nodes": nodes, "edges": edges, "campaigns": campaigns}

    def campaigns_for(self, incident_id: int) -> list[dict]:
        """Campaigns that one incident belongs to."""
        return [c for c in self.analyze()["campaigns"] if incident_id in c["incident_ids"]]


def boost_for(campaigns: list[dict]) -> int:
    """Risk points added for campaign membership (each kind counts once)."""
    return min(20, sum(BOOST[k] for k in {c["kind"] for c in campaigns}))  # at most 20 of the 100 risk points
