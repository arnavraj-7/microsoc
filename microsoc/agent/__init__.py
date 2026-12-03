"""Agentic response: assess -> plan (with reasoning) -> human approval -> act via MCP -> verify.

Start reading at ``graph.py`` (the team of agents). It uses ``risk.py`` (score), ``planner.py`` (what to
do), ``tools.py`` (carry it out) and ``verify.py`` (check it worked). The pipeline starts a run for each
new incident, and again when an open incident gets more severe.
"""
