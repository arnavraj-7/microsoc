"""Normalised event model shared by every MicroSOC stage.

Where it sits: ``microsoc/parser.py`` turns each log line into one ``Event``. The pipeline passes it to
the detector, which puts it inside every ``Detection``, and the store saves it with the incident.

Two views of the same request matter here:

* ``payload``: the real text, used only by the detectors
* ``safe_payload``: the same text with passwords starred out, used for storage, dashboard and LLM
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from urllib.parse import unquote_plus

# Field names that hold a password: any name containing password/passwd/passphrase/pwd, or exactly "pass".
_KEY = r"[\w.%\[\]-]*(?:password|passwd|passphrase|pwd)[\w.%\[\]-]*|pass"
# password=secret in a query string or form body, and "password": "secret" in a JSON body.
# Group 1 is the part to keep (name and separator), group 2 is the value to hide.
_FORM_SECRET = re.compile(rf"((?:^|[?&])(?:{_KEY})=)([^&]*)", re.IGNORECASE)
_JSON_SECRET = re.compile(rf'("(?:{_KEY})"\s*:\s*")((?:[^"\\]|\\.)*)', re.IGNORECASE)


def hide_passwords(text: str) -> str:
    """Replace password values with stars, one per decoded character so highlights stay aligned."""
    def stars(m: re.Match) -> str:
        # "%40" is one character once decoded, so it must become one star, not three.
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
        # Decode %27 and "+" once, so "%27+OR+1" is inspected as "' OR 1".
        return unquote_plus("".join(parts))

    @property
    def safe_payload(self) -> str:
        """``payload`` with passwords hidden: the text that is stored, shown and sent to the LLM."""
        query, body = hide_passwords(self.query), hide_passwords(self.body)
        if (query, body) == (self.query, self.body):
            return self.payload
        return replace(self, query=query, body=body).payload

    def to_dict(self) -> dict:
        """JSON-ready copy for the dashboard and API, with passwords hidden."""
        data = asdict(self)
        for key in ("query", "body", "referrer"):
            data[key] = hide_passwords(data[key])
        data["timestamp"] = self.timestamp.isoformat()
        data.pop("raw", None)  # the raw log line still holds the real password
        return data
