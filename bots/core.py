"""Shared message handling for opt-in verdict bots (PHISH-012).

One supported URL per explicit request. Replies never repost the
submitted link (redacted host only), never trigger link previews, and
errors never echo the URL. No user message is retained: dedupe state
holds only provider event ids, bounded.
"""
from __future__ import annotations

import re
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phish_or_not import InvalidURL, analyze, parse_url_input, redact_url  # noqa: E402

_URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)

TEXT = {
    "en": {
        "help": "Send one link and I will check it. Nothing is stored.",
        "invalid": "That link could not be checked. Send one http(s) link.",
        "failure": "The check failed. A failure does NOT mean it is safe.",
        "risk": "Risk",
        "caution": "Heuristic score, not a guarantee. When in doubt, open "
                   "the official app or type the address yourself.",
    },
    "pt": {
        "help": "Envie um link e eu verifico. Nada fica guardado.",
        "invalid": "Esse link não pôde ser verificado. Envie um link http(s).",
        "failure": "A verificação falhou. Falha NÃO significa que é seguro.",
        "risk": "Risco",
        "caution": "Pontuação heurística, não é garantia. Na dúvida, abra "
                   "o app oficial ou digite o endereço você mesmo.",
    },
}


def pick_lang(code: str | None) -> str:
    return "pt" if str(code or "").lower().startswith("pt") else "en"


def extract_one_url(text: str) -> str | None:
    if not isinstance(text, str):
        return None
    match = _URL_RE.search(text)
    if not match:
        return None
    candidate = match.group(0).rstrip(").,!?;:")
    try:
        parse_url_input(candidate)
    except InvalidURL:
        return None
    return candidate


class Dedupe:
    """Bounded set of provider event ids: retries answer at most once."""

    def __init__(self, capacity: int = 1000):
        self.capacity = capacity
        self._seen: OrderedDict[str, None] = OrderedDict()

    def first_time(self, event_id: str) -> bool:
        if event_id in self._seen:
            return False
        self._seen[event_id] = None
        while len(self._seen) > self.capacity:
            self._seen.popitem(last=False)
        return True


def verdict_text(text: str, lang: str = "en", analyzer=analyze) -> str:
    t = TEXT[pick_lang(lang)]
    url = extract_one_url(text)
    if url is None:
        return t["help"] if not (text or "").strip().startswith("http") \
            else t["invalid"]
    try:
        report = analyzer(url)
    except InvalidURL:
        return t["invalid"]
    except Exception:
        return t["failure"]
    level_pt, level_en = report.level
    level = level_pt if pick_lang(lang) == "pt" else level_en
    lines = [f"{t['risk']}: {report.score}/100 — {level}",
             f"Host: {redact_url(report.url)}"]
    for finding in sorted(report.findings, key=lambda f: -f.points)[:4]:
        if finding.points:
            lines.append(f"• (+{finding.points}) "
                         f"{finding.pt if pick_lang(lang) == 'pt' else finding.en}")
    lines.append(t["caution"])
    return "\n".join(lines)
