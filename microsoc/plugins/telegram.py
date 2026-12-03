"""Approve or reject blocks from your phone with a Telegram bot.

Set two environment variables (for example in .env, loaded with `uvicorn ... --env-file .env`)
and restart the backend:

    TELEGRAM_BOT_TOKEN   from @BotFather
    TELEGRAM_CHAT_ID     your chat id (message the bot, then open
                         https://api.telegram.org/bot<TOKEN>/getUpdates and copy chat.id)

When the agents ask for approval, the bot sends a message with Approve / Reject buttons.
Pressing one calls the same code path as the dashboard buttons. Without the variables the
plugin does nothing.

Two directions: ``on_message`` (pipeline to phone) and ``poll`` (phone to pipeline).
"""

from __future__ import annotations

import asyncio
import logging
import os

import httpx

from microsoc import plugin_api

log = logging.getLogger(__name__)

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
API = f"https://api.telegram.org/bot{TOKEN}"

state: dict = {"pipeline": None, "sent": set()}  # sent: action ids already asked about


def enabled() -> bool:
    """True if both environment variables are set."""
    return bool(TOKEN and CHAT_ID)


def approval_message(incident: dict, action: dict) -> dict:
    """The chat message for one action: what, against whom, why, and the two buttons."""
    args = ", ".join(f"{k}={v}" for k, v in action["args"].items())
    text = (f"Incident #{incident['id']}: {incident['attack_type']} from {incident['src_ip']}\n"
            f"Severity {incident['severity']}, risk {incident['risk_score']}/100\n\n"
            f"Agent wants to run: {action['tool']}({args})\n"
            f"Why: {action.get('reasoning') or incident.get('reasoning') or '-'}")
    # callback_data is what Telegram sends back when a button is pressed.
    keyboard = {"inline_keyboard": [[
        {"text": "Approve", "callback_data": f"approve:{action['id']}"},
        {"text": "Reject", "callback_data": f"reject:{action['id']}"},
    ]]}
    return {"chat_id": CHAT_ID, "text": text[:4000], "reply_markup": keyboard}  # Telegram's length limit


def parse_callback(data: str) -> tuple[bool, int] | None:
    """Turn approve:12 into (True, 12). None for anything else: the data comes from outside."""
    verb, _, action_id = data.partition(":")
    if verb not in ("approve", "reject") or not action_id.isdigit():
        return None
    return verb == "approve", int(action_id)


async def on_message(kind: str, data) -> None:
    """Called by the Broadcaster for every live update; only approval requests matter here."""
    if kind != "approval_requested" or not enabled():
        return
    async with httpx.AsyncClient(timeout=10) as client:
        for action in data["actions"]:
            if action["id"] in state["sent"]:  # do not ask twice for the same action
                continue
            state["sent"].add(action["id"])
            try:
                await client.post(f"{API}/sendMessage", json=approval_message(data["incident"], action))
            except httpx.HTTPError as exc:
                log.warning("telegram send failed: %s", exc)


async def handle_callback(query: dict, client: httpx.AsyncClient) -> None:
    """One button press: decide the action, then show the result in the chat."""
    parsed = parse_callback(query.get("data", ""))
    if parsed is None:
        return
    approve, action_id = parsed
    # Recorded in the audit trail as the person who decided.
    who = "telegram:" + (query.get("from", {}).get("username") or str(query.get("from", {}).get("id", "?")))
    try:
        action = await state["pipeline"].decide(action_id, approve, who, "decided from Telegram")
        reply = f"{'Approved' if approve else 'Rejected'} action #{action_id} ({action['tool']})."
    except Exception as exc:  # already decided, unknown id, ...
        reply = f"Could not decide action #{action_id}: {exc}"
    # Stops the button's loading state and shows the result as a short notice.
    await client.post(f"{API}/answerCallbackQuery", json={"callback_query_id": query["id"], "text": reply[:200]})
    msg = query.get("message")
    if msg:
        # Replacing the text also removes the buttons, so nobody presses them again.
        await client.post(f"{API}/editMessageText", json={
            "chat_id": msg["chat"]["id"], "message_id": msg["message_id"], "text": msg.get("text", "") + "\n\n" + reply})


async def poll() -> None:
    """Ask Telegram for button presses forever. Polling needs no public URL, unlike a webhook."""
    offset = 0
    async with httpx.AsyncClient(timeout=35) as client:  # longer than the 25 s long poll below
        while True:
            try:
                resp = await client.get(f"{API}/getUpdates", params={"timeout": 25, "offset": offset,
                                                                     "allowed_updates": '["callback_query"]'})
                for update in resp.json().get("result", []):
                    offset = update["update_id"] + 1  # tells Telegram this update is done
                    if "callback_query" in update:
                        await handle_callback(update["callback_query"], client)
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("telegram poll failed: %s", exc)
                await asyncio.sleep(5)  # network trouble: wait, then try again


async def setup(ctx: plugin_api.PluginContext) -> None:
    """Keep the pipeline for later and start polling, if the bot is configured."""
    state["pipeline"] = ctx.pipeline
    if enabled():
        ctx.tasks.append(asyncio.create_task(poll()))
        log.info("telegram approvals enabled")
