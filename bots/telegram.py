"""Telegram adapter (PHISH-012, first stage).

Webhook handler logic only: verifies the secret token Telegram sends in
X-Telegram-Bot-Api-Secret-Token, deduplicates update_id, and returns the
sendMessage payload (link previews disabled) or None to stay silent.
The caller performs the actual API call with its own token; no
credential lives in this repo.
"""
from __future__ import annotations

import hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bots.core import Dedupe, verdict_text  # noqa: E402


def handle_update(update: object, secret_header: str | None,
                  expected_secret: str, dedupe: Dedupe,
                  analyzer=None) -> dict | None:
    if not expected_secret or not secret_header or not hmac.compare_digest(
            secret_header, expected_secret):
        return None
    if not isinstance(update, dict):
        return None
    update_id = update.get("update_id")
    message = update.get("message")
    if not isinstance(update_id, int) or not isinstance(message, dict):
        return None
    chat = message.get("chat")
    text = message.get("text")
    if not isinstance(chat, dict) or not isinstance(text, str):
        return None
    if chat.get("type") != "private":  # no group monitoring
        return None
    if not dedupe.first_time(f"telegram:{update_id}"):
        return None
    lang = (message.get("from") or {}).get("language_code")
    kwargs = {"analyzer": analyzer} if analyzer else {}
    return {
        "method": "sendMessage",
        "chat_id": chat.get("id"),
        "text": verdict_text(text, lang, **kwargs),
        "disable_web_page_preview": True,
    }
