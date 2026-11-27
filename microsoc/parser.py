"""Parse access-log lines into :class:`Event` objects.

Two formats are supported:

* Apache/Nginx **Combined Log Format**, e.g.
  ``1.2.3.4 - - [10/Oct/2026:13:55:36 +0530] "GET /a?b=1 HTTP/1.1" 200 512 "-" "curl/8"``
* **JSON lines** written by the MicroSOC demo app, which also capture the POST body
  (needed to catch attacks sent in login forms).
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Iterable, Iterator

from microsoc.events import Event

_CLF = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_CLF_TIME = "%d/%b/%Y:%H:%M:%S %z"


def _split_target(target: str) -> tuple[str, str]:
    path, _, query = target.partition("?")
    return path, query


def parse_clf(line: str) -> Event | None:
    match = _CLF.match(line.strip())
    if not match:
        return None
    path, query = _split_target(match["target"])
    return Event(
        timestamp=datetime.strptime(match["ts"], _CLF_TIME),
        src_ip=match["ip"],
        method=match["method"],
        path=path,
        query=query,
        status=int(match["status"]),
        bytes_sent=0 if match["bytes"] == "-" else int(match["bytes"]),
        referrer="" if match["ref"] in (None, "-") else match["ref"],
        user_agent=match["ua"] or "",
        raw=line.rstrip("\n"),
    )


def parse_json(line: str) -> Event | None:
    try:
        data = json.loads(line)
        path, query = _split_target(data["path"])
        return Event(
            timestamp=datetime.fromisoformat(data["timestamp"]),
            src_ip=data["src_ip"],
            method=data.get("method", "GET"),
            path=path,
            query=data.get("query", query),
            body=data.get("body", ""),
            status=int(data.get("status", 0)),
            bytes_sent=int(data.get("bytes_sent", 0)),
            user_agent=data.get("user_agent", ""),
            referrer=data.get("referrer", ""),
            raw=line.rstrip("\n"),
        )
    except (ValueError, KeyError, TypeError):
        return None


def parse_line(line: str) -> Event | None:
    """Parse one log line in either supported format. Returns None if unparseable."""
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        return parse_json(stripped)
    return parse_clf(stripped)


def parse_lines(lines: Iterable[str]) -> Iterator[Event]:
    for line in lines:
        event = parse_line(line)
        if event is not None:
            yield event
