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
- URLs with embedded credentials stay fully offline in both entry
  points (no redirect resolution, no RDAP), under the shared
  phish_or_not.parse_url_input contract.
- URLs com credenciais embutidas ficam totalmente offline nas duas
  entradas (sem redirecionamentos, sem RDAP), pelo contrato compartilhado
  phish_or_not.parse_url_input.
- Rate limiting is enforced first at the platform edge (Vercel WAF rule:
  30 requests / 600s per IP on POST /api/analyze, fixed window, 429;
  counters are per region — see SECURITY.md). The in-function limiter
  below is defense in depth for environments the edge rule does not
  cover (previews, local runs): best-effort, in-memory, per instance.
- Client identity comes from headers the platform sets/overwrites at
  its edge (x-vercel-forwarded-for, then x-forwarded-for); values are
  validated as IP addresses before use. Outside that trust boundary
  (e.g. running this handler directly) forwarding headers are
  client-controlled and identity is only as good as the deployment.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phish_or_not import InvalidURL, analyze, fetch_domain_age_days, parse_url_input, redact_url, resolve_redirects_detailed  # noqa: E402

MAX_BODY_BYTES = 4096
MAX_URL_CHARS = 2048
RATE_LIMIT = 30          # requests …
RATE_WINDOW = 600        # … per 10 minutes, per IP
MAX_TRACKED_CLIENTS = 10_000  # bounded retention for the fallback limiter


class _RateLimiter:
    """Sliding-window limiter with bounded, expiring state.

    Idle client entries are removed, the number of tracked clients is
    capped (oldest-idle evicted first), and a lock makes concurrent
    requests on one instance share one budget. This is the fallback
    layer; the shared cross-instance budget lives at the platform edge.
    """

    def __init__(self, limit: int = RATE_LIMIT, window: float = RATE_WINDOW,
                 max_clients: int = MAX_TRACKED_CLIENTS):
        self.limit = limit
        self.window = window
        self.max_clients = max_clients
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        cutoff = now - self.window
        idle = [ip for ip, bucket in self._hits.items()
                if not bucket or bucket[-1] <= cutoff]
        for ip in idle:
            del self._hits[ip]
        while len(self._hits) > self.max_clients:
            oldest = min(self._hits, key=lambda ip: self._hits[ip][-1])
            del self._hits[oldest]

    def allow(self, ip: str, now: float | None = None) -> tuple[bool, int]:
        """Record a request; return (allowed, retry_after_seconds)."""
        now = time.time() if now is None else now
        with self._lock:
            bucket = self._hits.setdefault(ip, deque())
            while bucket and bucket[0] <= now - self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(bucket[0] + self.window - now) + 1)
                return False, retry_after
            bucket.append(now)
            if len(self._hits) > self.max_clients:
                self._prune(now)
            return True, 0

    def __len__(self) -> int:
        return len(self._hits)


_limiter = _RateLimiter()


def _rate_limited(ip: str, now: float | None = None) -> bool:
    return not _limiter.allow(ip, now)[0]


def _client_ip(headers, fallback: str) -> str:
    """Derive client identity from platform-set forwarding headers.

    Only values that parse as IP addresses are accepted (normalized, so
    equivalent spellings share one budget); anything else falls back to
    the direct peer address. See the trust-boundary note at the top.
    """
    for name in ("x-vercel-forwarded-for", "x-forwarded-for"):
        raw = headers.get(name)
        if not raw:
            continue
        candidate = raw.split(",")[0].strip()
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return str(ip)
    return fallback


def handle_analyze(payload: object, analyzer=analyze) -> tuple[int, dict]:
    """Validate the payload and run the analysis. Pure enough to unit-test."""
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_json"}
    url = payload.get("url")
    if not isinstance(url, str):
        return 400, {"error": "missing_url"}
    try:
        parsed_input = parse_url_input(url)
    except InvalidURL:
        return 400, {"error": "invalid_url"}
    report = analyzer(
        url,
        # Shorteners only (analyzer default); credentials stay offline.
        resolve=False if parsed_input.has_credentials else None,
        resolver=lambda u: resolve_redirects_detailed(u, max_hops=5, timeout=3.0, total_timeout=8.0),
        check_age=True,
        age_provider=lambda d: fetch_domain_age_days(d, timeout=4.0),
    )
    body = report.to_dict()
    # PHISH-006: web output never echoes credentials, path, query or
    # fragment of the submitted link or of redirect hops.
    sensitive = [body["url"], *body["redirect_chain"]]
    body["url"] = redact_url(body["url"])
    body["redirect_chain"] = [redact_url(hop) for hop in body["redirect_chain"]]
    for finding in body["findings"]:
        for raw in sensitive:
            if raw and raw in finding["en"]:
                finding["en"] = finding["en"].replace(raw, redact_url(raw))
            if raw and raw in finding["pt"]:
                finding["pt"] = finding["pt"].replace(raw, redact_url(raw))
    return 200, body


class handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, body: dict,
                   extra_headers: dict | None = None) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802 (Vercel/BaseHTTPRequestHandler API)
        ip = _client_ip(self.headers, self.client_address[0])
        allowed, retry_after = _limiter.allow(ip)
        if not allowed:
            self._send_json(429, {"error": "rate_limited"},
                            {"Retry-After": str(retry_after)})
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
