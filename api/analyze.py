#!/usr/bin/env python3
"""
phish-or-not web API — Vercel serverless function (v0.4).

POST /api/analyze  {"url": "https://..."}  ->  JSON report (same shape as --json)

Security notes / Notas de segurança:
- The submitted URL is analyzed, never stored and never logged here.
  A URL enviada é analisada, nunca armazenada nem registrada aqui.
- Redirect resolution only runs for known shorteners (the CLI default),
  HEAD requests only, and every hop connects only to a validated public
  address (see phish_or_not.resolve_redirects_detailed) — SSRF hygiene
  for a public endpoint.
- URLs carrying credentials (user:pass@host) are analyzed offline:
  we never replay someone's credentials to a third-party server.
- Best-effort per-IP rate limit (in-memory, per instance). It raises the
  cost of abuse; it is not a hard guarantee on serverless infrastructure.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phish_or_not import analyze, fetch_domain_age_days, resolve_redirects_detailed  # noqa: E402

MAX_BODY_BYTES = 4096
MAX_URL_CHARS = 2048
RATE_LIMIT = 30          # requests …
RATE_WINDOW = 600        # … per 10 minutes, per IP (best effort)

_hits: dict[str, deque] = defaultdict(deque)


def _rate_limited(ip: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    bucket = _hits[ip]
    while bucket and bucket[0] <= now - RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT:
        return True
    bucket.append(now)
    return False


def handle_analyze(payload: object, analyzer=analyze) -> tuple[int, dict]:
    """Validate the payload and run the analysis. Pure enough to unit-test."""
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_json"}
    url = payload.get("url")
    if not isinstance(url, str):
        return 400, {"error": "missing_url"}
    url = url.strip()
    if not url or len(url) > MAX_URL_CHARS:
        return 400, {"error": "invalid_url"}
    if any(ord(c) < 0x20 or c.isspace() for c in url):
        return 400, {"error": "invalid_url"}

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!\d)", url)
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        return 400, {"error": "invalid_url"}
    parsed = urlparse(url if "://" in url else "http://" + url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return 400, {"error": "invalid_url"}

    has_credentials = bool(parsed.username or parsed.password)
    report = analyzer(
        url,
        # Shorteners only (analyzer default); never with embedded credentials.
        resolve=False if has_credentials else None,
        resolver=lambda u: resolve_redirects_detailed(u, max_hops=5, timeout=3.0, total_timeout=8.0),
        check_age=True,
        age_provider=lambda d: fetch_domain_age_days(d, timeout=4.0),
    )
    return 200, report.to_dict()


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, body: dict) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802 (Vercel/BaseHTTPRequestHandler API)
        ip = (self.headers.get("x-forwarded-for") or self.client_address[0]).split(",")[0].strip()
        if _rate_limited(ip):
            self._send_json(429, {"error": "rate_limited"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "invalid_body"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        try:
            status, body = handle_analyze(payload)
        except Exception:  # never leak internals (or the URL) in an error
            self._send_json(500, {"error": "analysis_failed"})
            return
        self._send_json(status, body)

    def do_GET(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "method_not_allowed"})

    def log_message(self, format: str, *args: object) -> None:
        pass  # analyzed URLs stay out of the logs
