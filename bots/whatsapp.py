"""WhatsApp adapter stub (PHISH-012, feasibility-gated).

Disabled by default: docs/bots.md records the feasibility decision as
deferred (platform account, per-conversation cost, webhook hosting,
privacy boundary). The handler exists so synthetic events can prove the
shared core meets the same bar if the decision ever approves rollout.
Signature verification follows Meta's X-Hub-Signature-256 HMAC scheme.
"""
from __future__ import annotations

import hashlib
import hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bots.core import Dedupe, verdict_text  # noqa: E402

ENABLED = False  # flip only after the recorded feasibility decision


def verify_signature(raw_body: bytes, signature_header: str | None,
                     app_secret: str) -> bool:
    if not signature_header or not app_secret:
        return False
    expected = "sha256=" + hmac.new(
        app_secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature_header, expected)


def handle_event(event: object, dedupe: Dedupe, analyzer=None,
                 enabled: bool = ENABLED) -> dict | None:
    if not enabled or not isinstance(event, dict):
        return None
    try:
        value = event["entry"][0]["changes"][0]["value"]
        message = value["messages"][0]
        text = message["text"]["body"]
        sender = message["from"]
        message_id = message["id"]
    except (KeyError, IndexError, TypeError):
        return None
    if not dedupe.first_time(f"whatsapp:{message_id}"):
        return None
    kwargs = {"analyzer": analyzer} if analyzer else {}
    return {
        "messaging_product": "whatsapp",
        "to": sender,
        "type": "text",
        "text": {"body": verdict_text(text, "pt", **kwargs),
                 "preview_url": False},
    }
