"""Normalised event model shared by every MicroSOC stage."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from urllib.parse import unquote_plus

_KEY = r"[\w.%\[\]-]*(?:password|passwd|passphrase|pwd)[\w.%\[\]-]*|pass"
_FORM_SECRET = re.compile(rf"((?:^|[?&])(?:{_KEY})=)([^&]*)", re.IGNORECASE)
_JSON_SECRET = re.compile(rf'("(?:{_KEY})"\s*:\s*")((?:[^"\\]|\\.)*)', re.IGNORECASE)


def hide_passwords(text: str) -> str:
    """Replace password values with stars, one per decoded character so highlights stay aligned."""
    def stars(m: re.Match) -> str:
        return m[1] + "*" * len(unquote_plus(m[2]))

    return _JSON_SECRET.sub(stars, _FORM_SECRET.sub(stars, text))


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

    @property
    def safe_payload(self) -> str:
        """``payload`` with passwords hidden: the text that is stored, shown and sent to the LLM."""
        query, body = hide_passwords(self.query), hide_passwords(self.body)
        if (query, body) == (self.query, self.body):
            return self.payload
        return replace(self, query=query, body=body).payload

    def to_dict(self) -> dict:
        data = asdict(self)
        for key in ("query", "body", "referrer"):
            data[key] = hide_passwords(data[key])
        data["timestamp"] = self.timestamp.isoformat()
        data.pop("raw", None)
        return data
