"""Telegram approval plugin."""

import asyncio

from microsoc.plugins import telegram


def test_telegram_message_and_callbacks():
    """The message carries the right buttons, and only valid button data is accepted."""
    inc = {"id": 7, "attack_type": "sqli", "src_ip": "203.0.113.66", "severity": "critical", "risk_score": 92,
           "reasoning": "UNION SELECT"}
    action = {"id": 12, "tool": "block_ip", "args": {"ip": "203.0.113.66", "duration_minutes": 60}, "reasoning": "r"}
    msg = telegram.approval_message(inc, action)
    buttons = msg["reply_markup"]["inline_keyboard"][0]
    assert [b["callback_data"] for b in buttons] == ["approve:12", "reject:12"]
    assert "block_ip(ip=203.0.113.66" in msg["text"]
    assert telegram.parse_callback("approve:12") == (True, 12)
    assert telegram.parse_callback("reject:3") == (False, 3)
    assert telegram.parse_callback("delete:3") is None and telegram.parse_callback("approve:x") is None


def test_telegram_button_press_decides_action():
    """A button press reaches Pipeline.decide with the person's name, and the chat is updated."""
    calls = []

    class Pipeline:
        async def decide(self, action_id, approve, analyst, note):
            calls.append((action_id, approve, analyst))
            return {"id": action_id, "tool": "block_ip"}

    class Client:
        def __init__(self):
            self.posts = []

        async def post(self, url, json):
            self.posts.append((url.rsplit("/", 1)[-1], json))

    telegram.state["pipeline"] = Pipeline()
    client = Client()
    query = {"id": "q1", "data": "approve:12", "from": {"username": "arnav"},
             "message": {"chat": {"id": 1}, "message_id": 5, "text": "Incident #7"}}
    asyncio.run(telegram.handle_callback(query, client))
    assert calls == [(12, True, "telegram:arnav")]
    assert [name for name, _ in client.posts] == ["answerCallbackQuery", "editMessageText"]
