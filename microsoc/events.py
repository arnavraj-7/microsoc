"""Normalised event model shared by every MicroSOC stage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus


@dataclass
class Event:
    """One HTTP request seen in an access log."""

    timestamp: datetime
    src_ip: str
    method: str
    path: str
    query: str = ""
    body: str = ""
    status: int = 0
    bytes_sent: int = 0
    user_agent: str = ""
    referrer: str = ""
    raw: str = field(default="", repr=False)

    @property
    def payload(self) -> str:
        """Decoded path + query + body: the text that attack detectors inspect."""
        parts = [self.path]
        if self.query:
            parts.append("?" + self.query)
        if self.body:
            parts.append(" " + self.body)
        return unquote_plus("".join(parts))

    def to_dict(self) -> dict:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data.pop("raw", None)
        return data
