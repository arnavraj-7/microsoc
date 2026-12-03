"""Log parsing and password hiding (microsoc/parser.py, microsoc/events.py)."""

import json

from microsoc.parser import parse_line, parse_lines

# One request as Apache or Nginx writes it.
CLF = (
    '203.0.113.7 - - [27/Nov/2026:10:15:32 +0530] '
    '"GET /products?id=1%27%20OR%201%3D1-- HTTP/1.1" 200 512 "-" "sqlmap/1.8"'
)


def test_parses_combined_log_format():
    """Combined Log Format: every field is read and the payload is decoded."""
    event = parse_line(CLF)
    assert event is not None
    assert event.src_ip == "203.0.113.7"
    assert event.method == "GET"
    assert event.path == "/products"
    assert event.status == 200
    assert event.bytes_sent == 512
    assert event.user_agent == "sqlmap/1.8"
    assert "' OR 1=1--" in event.payload


def test_parses_json_line_with_body():
    """JSON lines carry the POST body, which access logs normally lack."""
    line = json.dumps({
        "timestamp": "2026-11-27T10:15:32+05:30",
        "src_ip": "198.51.100.4",
        "method": "POST",
        "path": "/login",
        "body": "username=admin&password=x",
        "status": 401,
    })
    event = parse_line(line)
    assert event is not None
    assert event.method == "POST"
    assert event.status == 401
    assert "username=admin" in event.payload


def test_skips_garbage_and_blank_lines():
    """Lines that are not log entries are skipped without an error."""
    events = list(parse_lines(["", "not a log line", "{bad json", CLF]))
    assert len(events) == 1


def test_hide_passwords():
    """Password values become stars, one per decoded character; other text is left alone."""
    from microsoc.events import hide_passwords

    assert hide_passwords("username=a&password=abc&x=1") == "username=a&password=***&x=1"
    assert hide_passwords("log=root&pwd=t%40or") == "log=root&pwd=****"
    assert hide_passwords('{"user": "a", "password": "a\\"bc"}').endswith('"password": "*****"}')
    for text in ("q=password", "id=1 UNION SELECT username,password FROM users", "compass=north"):
        assert hide_passwords(text) == text
