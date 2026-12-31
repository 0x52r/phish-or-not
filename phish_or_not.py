#!/usr/bin/env python3
"""
phish-or-not — analisador de links suspeitos / suspicious link analyzer.

Analisa sinais clássicos de phishing em uma URL e explica, em português
e inglês, por que o link parece (ou não) um golpe.

Analyzes classic phishing signals in a URL and explains, in Portuguese
and English, why the link does (or doesn't) look like a scam.

Usage / Uso:
    python3 phish_or_not.py <url> [--lang en|pt|both] [--json] [--resolve] [--no-resolve]

Shortened links are resolved automatically (redirect chain followed safely,
without downloading page content) so the real destination gets scored too.
Links encurtados são resolvidos automaticamente (cadeia de redirecionamentos
seguida com segurança, sem baixar o conteúdo da página).

Sem dependências externas / No external dependencies (Python 3.10+).
"""

from __future__ import annotations

import argparse
import http.client
import json
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urljoin, urlparse

# ---------------------------------------------------------------------------
# Dados de referência / Reference data
# ---------------------------------------------------------------------------

# Marcas muito imitadas em golpes no Brasil e no mundo.
# Brands commonly impersonated in scams (Brazil + global).
BRANDS: dict[str, list[str]] = {
    # Brazil — banks & payments
    "nubank": ["nubank.com.br"],
    "itau": ["itau.com.br"],
    "bradesco": ["bradesco.com.br"],
    "santander": ["santander.com.br"],
    "caixa": ["caixa.gov.br"],
    "bancodobrasil": ["bb.com.br"],
    "bb": ["bb.com.br"],
    "inter": ["bancointer.com.br", "inter.co"],
    "picpay": ["picpay.com", "picpay.com.br"],
    "sicoob": ["sicoob.com.br"],
    "sicredi": ["sicredi.com.br"],
    "c6": ["c6bank.com.br"],
    "c6bank": ["c6bank.com.br"],
    "next": ["next.me"],
    "original": ["original.com.br"],
    "pagseguro": ["pagseguro.uol.com.br", "pagbank.com.br"],
    "pagbank": ["pagbank.com.br", "pagseguro.uol.com.br"],
    "mercadopago": ["mercadopago.com.br", "mercadopago.com", "mercadopago.com.ar"],
    "pix": ["bcb.gov.br"],
    # Brazil — government & services
    "gov": ["gov.br"],
    "receita": ["gov.br"],
    "correios": ["correios.com.br"],
    "detran": [],  # state sites under *.gov.br; scams use other TLDs
    # Brazil — commerce & platforms
    "mercadolivre": ["mercadolivre.com.br", "mercadolibre.com"],
    "magalu": ["magazineluiza.com.br"],
    "americanas": ["americanas.com.br"],
    "shopee": ["shopee.com.br", "shopee.com"],
    "ifood": ["ifood.com.br"],
    "99app": ["99app.com"],
    "uber": ["uber.com", "uber.com.br"],
    # Global
    "amazon": ["amazon.com", "amazon.com.br"],
    "netflix": ["netflix.com"],
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "facebook": ["facebook.com", "fb.com"],
    "linkedin": ["linkedin.com"],
}

# Brands too short/generic for naive substring matching on the full host.
# For these we only match whole DNS labels or hyphen-separated tokens.
SHORT_BRANDS = frozenset({
    "bb", "c6", "next", "inter", "original", "gov", "pix", "uber", "detran",
})

# Common words that only count as brand when they are a whole label/token
# (avoids receitas.com.br, amazonia.com.br, caixadagua.com.br, pineapple.com).
TOKEN_BRANDS = frozenset({
    "receita", "amazon", "caixa", "apple",
})

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at", "encurtador.dev",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "live", "online", "site", "fun",
    "icu", "buzz", "work", "rest", "quest", "sbs", "cfd", "zip", "mov",
}

# Palavras de urgência/pressão comuns em golpes / Urgency words common in scams.
URGENCY_WORDS = [
    "urgente", "urgent", "bloqueado", "blocked", "suspenso", "suspended",
    "verifique", "verify", "atualize", "update", "confirme", "confirm",
    "senha", "password", "login", "entrar", "sign-in", "signin",
    "pix", "premio", "prize", "ganhou", "winner", "gratis", "free",
    "expira", "expires", "imediatamente", "immediately",
]

# Substituições visuais clássicas / Classic look-alike substitutions.
LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


@dataclass
class Finding:
    points: int
    pt: str
    en: str


@dataclass
class Report:
    url: str
    host: str
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    chain: list[str] = field(default_factory=list)  # redirect chain / cadeia
    # True only when the final destination was actually visited and verified;
    # False when resolution stopped early; None when it never ran.
    redirect_complete: bool | None = None
    # True when the input had no scheme and HTTPS was assumed (PHISH-005).
    scheme_assumed: bool = False
    # ok | unknown | skipped — missing RDAP data is never inferred trust
    # or risk (PHISH-009).
    domain_age_status: str = "skipped"
    domain_age_days: int | None = None

    def add(self, points: int, pt: str, en: str) -> None:
        self.score += points
        self.findings.append(Finding(points, pt, en))

    @property
    def level(self) -> tuple[str, str]:
        if self.score >= 60:
            return ("ALTO RISCO — provavelmente golpe", "HIGH RISK — likely a scam")
        if self.score >= 30:
            return ("SUSPEITO — tenha muito cuidado", "SUSPICIOUS — be very careful")
        if self.score >= 10:
            return ("ATENÇÃO — alguns sinais estranhos", "CAUTION — a few odd signals")
        return ("NENHUM SINAL ÓBVIO — mas nunca baixe a guarda",
                "NO OBVIOUS SIGNS — but never let your guard down")

    def to_dict(self) -> dict:
        """Machine-readable report (for --json)."""
        level_pt, level_en = self.level
        return {
            "url": self.url,
            "host": self.host,
            "score": self.score,
            "level": {"en": level_en, "pt": level_pt},
            "redirect_chain": self.chain,
            "redirect_complete": self.redirect_complete,
            "scheme_assumed": self.scheme_assumed,
            "domain_age_status": self.domain_age_status,
            "domain_age_days": self.domain_age_days,
            "findings": [
                {"points": f.points, "en": f.en, "pt": f.pt}
                for f in sorted(self.findings, key=lambda x: -x.points)
            ],
        }


def levenshtein(a: str, b: str) -> int:
    """Distância de edição / Edit distance between two strings."""
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


# ---------------------------------------------------------------------------
# Public Suffix List / Lista de Sufixos Públicos (PHISH-004)
# ---------------------------------------------------------------------------
# Pinned snapshot in public_suffix_list.dat next to this module (MPL-2.0;
# VERSION/COMMIT in its header, SHA-256 in public_suffix_list.json).
# Private-section suffixes (github.io, vercel.app, ...) count as public
# suffixes here: a hosted subdomain is its own registrable domain, which
# is exactly the boundary brand comparison and RDAP need. Update with
# tools/update_public_suffix_list.py; never fetched at runtime.

_PSL_RULES: tuple[frozenset, frozenset, frozenset] | None = None


def _psl_rules() -> tuple[frozenset, frozenset, frozenset]:
    """(exact, wildcard, exception) rule sets, IDNA-normalized, cached."""
    global _PSL_RULES
    if _PSL_RULES is not None:
        return _PSL_RULES
    import os
    # Source checkout / Vercel bundle: next to this module. Installed
    # wheel: setuptools data-files lands it at sys.prefix (pyproject).
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "public_suffix_list.dat"),
        os.path.join(sys.prefix, "public_suffix_list.dat"),
    ]
    path = next((c for c in candidates if os.path.exists(c)), candidates[0])
    exact, wildcard, exception = set(), set(), set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rule = line.strip()
            if not rule or rule.startswith("//"):
                continue
            target = exact
            if rule.startswith("!"):
                rule, target = rule[1:], exception
            elif rule.startswith("*."):
                rule, target = rule[2:], wildcard
            try:
                rule = rule.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                continue
            target.add(rule)
    _PSL_RULES = (frozenset(exact), frozenset(wildcard), frozenset(exception))
    return _PSL_RULES


def public_suffix(host: str) -> str:
    """Longest public suffix of host per the pinned PSL ("" if none).

    Unknown TLDs fall back to the PSL default rule: the last label is
    the public suffix.
    """
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(labels) < 2:
        return ""
    exact, wildcard, exception = _psl_rules()
    best = ""
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exception:
            # Exception: suffix is the rule minus its leftmost label.
            return ".".join(labels[i + 1:])
        if candidate in exact and len(candidate) > len(best):
            best = candidate
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in wildcard:
            wild = candidate
            if len(wild) > len(best):
                best = wild
    return best or labels[-1]


def registrable_domain(host: str) -> str:
    """Domínio registrável (eTLD+1) / Registrable domain (eTLD+1).

    "" for IP literals, single labels and bare public suffixes — none
    of those is a registered domain.
    """
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    suffix = public_suffix(host)
    if not suffix or host == suffix:
        return ""
    labels = host.split(".")
    suffix_labels = suffix.count(".") + 1
    if len(labels) <= suffix_labels:
        return ""
    return ".".join(labels[-(suffix_labels + 1):])


# ---------------------------------------------------------------------------
# URL input contract / Contrato de entrada de URL (PHISH-005)
# ---------------------------------------------------------------------------
# One parser for CLI, web API and resolver, so the same input always gets
# the same scheme and host — or the same stable rejection, offline.
# Scheme-less links assume HTTPS everywhere (recorded as scheme_assumed);
# credential-bearing URLs are valid input but must stay fully offline.

MAX_URL_CHARS = 2048


class InvalidURL(ValueError):
    """Input that is not a usable HTTP(S) URL; never touches the network."""


@dataclass(frozen=True)
class ParsedURL:
    url: str                 # normalized URL (scheme always present)
    scheme: str              # "http" | "https"
    host: str                # normalized: lowercase, IDNA, no trailing dot
    port: int | None
    has_credentials: bool
    scheme_assumed: bool


def parse_url_input(raw: object) -> ParsedURL:
    """Validate and normalize one user-supplied URL, or raise InvalidURL."""
    if not isinstance(raw, str):
        raise InvalidURL("url must be a string")
    url = raw.strip()
    if not url or len(url) > MAX_URL_CHARS:
        raise InvalidURL("url is empty or too long")
    if any(ord(c) < 0x20 or c.isspace() for c in url):
        raise InvalidURL("url contains whitespace or control characters")
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!\d)", url)
    scheme_assumed = "://" not in url
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        raise InvalidURL(f"unsupported scheme: {scheme_match.group(1).lower()}")
    if scheme_assumed:
        # A bare "https:example.com" is not scheme-less; reject it rather
        # than guessing. Host:port (digit after colon) stays scheme-less.
        if scheme_match:
            raise InvalidURL("scheme without '//' is not a usable URL")
        url = "https://" + url
    try:
        parsed = urlparse(url)
        port = parsed.port  # raises on out-of-range / non-numeric port
    except ValueError as exc:
        raise InvalidURL(str(exc)) from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise InvalidURL(f"unsupported scheme: {parsed.scheme.lower()}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise InvalidURL("url has no host")
    if port is not None and not 1 <= port <= 65535:
        raise InvalidURL("port out of range")
    try:
        ipaddress.ip_address(host)  # IPv4/IPv6 literal: already normalized
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise InvalidURL("host is not valid IDNA") from exc
        if not host or ".." in host or host.startswith((".", "-")):
            raise InvalidURL("host is malformed")
    return ParsedURL(
        url=url,
        scheme=parsed.scheme.lower(),
        host=host,
        port=port,
        has_credentials=bool(parsed.username or parsed.password),
        scheme_assumed=scheme_assumed,
    )


def redact_url(raw: str) -> str:
    """Scheme + host only; credentials/path/query/fragment never shared.

    Used for web output and shared verdicts (PHISH-006): the sensitive
    parts of a submitted link stay with the person who submitted it.
    """
    try:
        parsed = parse_url_input(raw)
    except InvalidURL:
        return "(redacted)"
    host = f"[{parsed.host}]" if ":" in parsed.host else parsed.host
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}/…"


# ---------------------------------------------------------------------------
# Redirect resolution / Resolução de redirecionamentos (v0.2, hardened v0.4.x)
# ---------------------------------------------------------------------------
#
# Public-only outbound policy: every hop is resolved once, *all* returned
# addresses must be globally routable, and the TCP connection is pinned to
# one of those validated addresses — the hostname is never re-resolved at
# connect time, so a DNS answer that changes between check and connection
# cannot redirect the request elsewhere. TLS still verifies the certificate
# against the original hostname (SNI + hostname check). Only the default
# port for the scheme is allowed, credential-bearing URLs are never
# requested, and page content is never downloaded (HEAD only).

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_USER_AGENT = "phish-or-not/0.3.1 (+https://github.com/0x52r/phish-or-not)"


@dataclass
class RedirectResolution:
    """Outcome of walking a redirect chain.

    ``chain`` holds only URLs that were actually visited, in order.
    ``complete`` is True only when the final destination answered and is
    the last entry; a blocked, looping, over-budget or failed chain is
    incomplete and its last visited hop must not be reported as the
    verified destination.
    """

    chain: list[str] = field(default_factory=list)
    complete: bool = False
    blocked: bool = False
    reason: str = ""
    final_status: int | None = None


def _is_public_ip(value: str) -> bool:
    """True only for a globally routable unicast address."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global and not ip.is_multicast
                and not ip.is_unspecified and not ip.is_reserved)


def _validated_addresses(host: str, port: int, getaddrinfo=socket.getaddrinfo) -> list[str] | None:
    """Resolve ``host`` once; return its addresses iff every one is public.

    A mixed answer (any non-public address) blocks the whole hop: picking
    the public subset would let a hostile DNS answer choose which clients
    reach the private target. Returns None when resolution fails, is
    empty, or contains a non-public address.
    """
    try:
        infos = getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    addresses: list[str] = []
    for info in infos:
        raw = str(info[4][0])
        if not _is_public_ip(raw):
            return None
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            raw = str(ip.ipv4_mapped)
        if raw not in addresses:
            addresses.append(raw)
    return addresses or None


def _host_is_public(host: str) -> bool:
    """Back-compat helper: True iff every address for ``host`` is public."""
    return _validated_addresses(host, 443) is not None


def _connect_validated(address: str, port: int, timeout: float,
                       server_hostname: str | None):
    """Connect to a pre-validated address, pinning TLS to the hostname."""
    sock = socket.create_connection((address, port), timeout=timeout)
    if server_hostname is None:
        return sock
    try:
        context = ssl.create_default_context()
        return context.wrap_socket(sock, server_hostname=server_hostname)
    except Exception:
        sock.close()
        raise


def _hop_target(parsed) -> str:
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=~._-")
    if parsed.query:
        path += "?" + quote(parsed.query, safe="/?%:@!$&'()*+,;=~._-")
    return path


def _head_once(url: str, timeout: float, getaddrinfo, connect, deadline=None, clock=time.monotonic):
    """One HEAD request under the public-only policy.

    Returns ``(status, location, reason)``; on a policy block or network
    failure status is None and reason says why, without ever connecting
    to a non-public address.
    """
    if len(url) > 4096 or any(ord(c) < 0x20 or c.isspace() for c in url):
        return None, None, "invalid_url"
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parsed.hostname:
        return None, None, "invalid_url"
    if parsed.username or parsed.password:
        return None, None, "credentials"
    try:
        port = parsed.port
    except ValueError:
        return None, None, "invalid_url"
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        return None, None, "unsupported_port"
    port = _DEFAULT_PORTS[scheme]

    host = parsed.hostname.rstrip(".")
    if "%" in host:
        return None, None, "invalid_url"
    try:
        # IP literals pass through unchanged; names become IDNA/punycode.
        ipaddress.ip_address(host)
        dns_host = host
    except ValueError:
        if "." not in host:
            # Single-label names can resolve through search domains or the
            # hosts file to intranet targets; public destinations are FQDNs.
            return None, None, "blocked_destination"
        try:
            dns_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None, None, "invalid_url"

    addresses = _validated_addresses(dns_host, port, getaddrinfo)
    if addresses is None:
        return None, None, "blocked_destination"

    server_hostname = dns_host if scheme == "https" else None
    host_header = f"[{dns_host}]" if ":" in dns_host else dns_host
    last_error: Exception | None = None
    for address in addresses[:4]:  # bounded attempts, all already validated
        attempt_timeout = timeout
        if deadline is not None:
            attempt_timeout = min(timeout, deadline - clock())
            if attempt_timeout <= 0:
                return None, None, "timeout"
        try:
            sock = connect(address, port, attempt_timeout, server_hostname)
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
            continue
        conn = http.client.HTTPConnection(host_header, port, timeout=attempt_timeout)
        conn.sock = sock
        try:
            if deadline is not None:
                sock.settimeout(max(0.1, deadline - clock()))
            conn.putrequest("HEAD", _hop_target(parsed),
                            skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", _USER_AGENT)
            conn.putheader("Accept", "*/*")
            conn.putheader("Connection", "close")
            conn.endheaders()
            response = conn.getresponse()
            return response.status, response.getheader("Location"), ""
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            conn.close()
    return None, None, "network_error" if last_error else "blocked_destination"


def resolve_redirects_detailed(url: str, max_hops: int = 10, timeout: float = 8.0,
                               total_timeout: float = 20.0,
                               _getaddrinfo=socket.getaddrinfo,
                               _connect=_connect_validated,
                               _clock=time.monotonic) -> RedirectResolution:
    """
    Walk the redirect chain with HEAD requests (no page content downloaded),
    connecting only to validated public addresses, within a total time and
    hop budget. See RedirectResolution for the result contract.

    Segue a cadeia com requisições HEAD (sem baixar conteúdo da página),
    conectando apenas a endereços públicos validados.
    """
    try:
        url = parse_url_input(url).url
    except InvalidURL:
        return RedirectResolution(reason="invalid_url", blocked=True)
    result = RedirectResolution()
    deadline = _clock() + total_timeout
    current = url
    for hop in range(max_hops + 1):
        remaining = deadline - _clock()
        if remaining <= 0:
            result.reason = "timeout"
            return result
        status, location, reason = _head_once(
            current, min(timeout, remaining), _getaddrinfo, _connect,
            deadline=deadline, clock=_clock)
        if status is None:
            result.reason = reason
            result.blocked = reason in {
                "blocked_destination", "credentials", "unsupported_port"}
            return result
        result.chain.append(current)
        result.final_status = status
        if status not in _REDIRECT_STATUSES or not location:
            result.complete = True
            return result
        if hop >= max_hops:
            result.reason = "too_many_redirects"
            return result
        nxt = urljoin(current, location)
        if nxt in result.chain:
            result.reason = "redirect_loop"
            return result
        current = nxt
    result.reason = "too_many_redirects"
    return result


def resolve_redirects(url: str, max_hops: int = 10, timeout: float = 8.0) -> list[str]:
    """Visited redirect chain only; a blocked target is never included."""
    return resolve_redirects_detailed(url, max_hops=max_hops, timeout=timeout).chain


RDAP_MAX_BYTES = 256 * 1024
RDAP_MAX_REDIRECTS = 3


class _BoundedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """RDAP redirects: HTTPS only, at most RDAP_MAX_REDIRECTS hops."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https":
            raise urllib.error.URLError("RDAP redirect left HTTPS")
        if getattr(req, "_rdap_hops", 0) >= RDAP_MAX_REDIRECTS:
            raise urllib.error.URLError("too many RDAP redirects")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new._rdap_hops = getattr(req, "_rdap_hops", 0) + 1
        return new


def _rdap_open(req, timeout):
    opener = urllib.request.build_opener(_BoundedRedirectHandler())
    return opener.open(req, timeout=timeout)


def fetch_domain_age_days(domain: str, timeout: float = 8.0,
                          opener=None, now=None) -> int | None:
    """
    Domain age in days via RDAP (the modern WHOIS), or None if unknown.
    Idade do domínio em dias via RDAP (o WHOIS moderno), ou None se desconhecida.

    Bounded (PHISH-009): overall deadline, 256 KB response cap, at most
    3 HTTPS redirects, structure/date validation. Only the normalized,
    IDNA-encoded registrable domain is sent, quoted in the path. A
    future registration date is unreliable data, not a new domain:
    it returns None and adds no risk points. Note: some registries
    (e.g. registro.br) may refuse automated queries.
    """
    try:
        normalized = domain.strip().lower().rstrip(".").encode("idna").decode("ascii")
    except (UnicodeError, AttributeError):
        return None
    if not normalized or "." not in normalized:
        return None
    url = f"https://rdap.org/domain/{quote(normalized, safe='')}"
    req = urllib.request.Request(url, headers={
        "Accept": "application/rdap+json",
        "User-Agent": "phish-or-not/0.3.1 (+https://github.com/0x52r/phish-or-not)"})
    deadline = time.monotonic() + timeout
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        with (opener or _rdap_open)(req, remaining) as resp:
            body = resp.read(RDAP_MAX_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    if len(body) > RDAP_MAX_BYTES or time.monotonic() > deadline:
        return None
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        return None
    for event in data["events"]:
        if not isinstance(event, dict) or event.get("eventAction") != "registration":
            continue
        raw = event.get("eventDate")
        if not isinstance(raw, str):
            return None
        try:
            registered = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        if registered.tzinfo is None:
            registered = registered.replace(tzinfo=timezone.utc)
        current = now or datetime.now(timezone.utc)
        if registered > current:
            return None  # future date: unreliable, never "0 days"
        return (current - registered).days
    return None

def analyze(raw_url: str, resolve: bool | None = None, resolver=None,
            check_age: bool = True, age_provider=None) -> Report:
    parsed_input = parse_url_input(raw_url)  # raises InvalidURL, offline
    url = parsed_input.url
    parsed = urlparse(url)
    host = parsed_input.host
    report = Report(url=raw_url.strip(), host=host,
                    scheme_assumed=parsed_input.scheme_assumed)
    full = unquote(url).lower()

    domain = registrable_domain(host)
    labels = host.split(".")
    main_label = domain.split(".")[0]

    # 1. Sem HTTPS / No HTTPS
    if parsed.scheme != "https":
        report.add(15, "O link não usa HTTPS (conexão sem cadeado).",
                   "The link does not use HTTPS (no padlock).")

    # 2. Endereço IP no lugar do domínio / IP address instead of a domain
    try:
        ipaddress.ip_address(host)
        report.add(35, "O link usa um endereço IP em vez de um nome de site — clássico de golpe.",
                   "The link uses an IP address instead of a site name — a classic scam sign.")
    except ValueError:
        pass

    # 3. "@" na URL esconde o destino real / "@" hides the real destination
    if "@" in parsed.netloc:
        report.add(35, "Há um '@' no endereço: tudo antes dele é disfarce, o destino real vem depois.",
                   "There is an '@' in the address: everything before it is a disguise, the real destination comes after.")

    # 4. Punycode (caracteres de outros alfabetos disfarçados)
    if "xn--" in host:
        report.add(30, "Domínio em punycode (xn--): pode esconder letras de outros alfabetos imitando um site conhecido.",
                   "Punycode domain (xn--): may hide look-alike letters from other alphabets imitating a known site.")

    # 5. Encurtador / URL shortener
    if host in SHORTENERS:
        report.add(20, "Link encurtado: o destino real fica escondido até você clicar.",
                   "Shortened link: the real destination stays hidden until you click.")

    # 6. TLD muito usado em golpes / TLD heavily abused by scams
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        report.add(15, f"Terminação '.{tld}' é muito usada em sites de golpe (barata e descartável).",
                   f"The '.{tld}' ending is heavily used by scam sites (cheap and disposable).")

    # 7. Subdomínios demais / Too many subdomains
    # A leading "www" is convention, not camouflage (PHISH-008): official
    # hosts like www.receita.fazenda.gov.br must not score for it.
    subdomains = host[: -len(domain)].strip(".") if domain and host != domain else ""
    if subdomains == "www":
        subdomains = ""
    elif subdomains.startswith("www."):
        subdomains = subdomains[4:]
    if subdomains and len(subdomains.split(".")) >= 2:
        report.add(15, f"Muitos subdomínios ('{subdomains}.') — truque para o nome parecer oficial.",
                   f"Many subdomains ('{subdomains}.') — a trick to make the name look official.")

    # 8. Hífens e números no domínio / Hyphens and digits in the domain
    if main_label.count("-") >= 2:
        report.add(10, "Domínio cheio de hífens, padrão comum em sites falsos.",
                   "Domain full of hyphens, a common pattern in fake sites.")
    if sum(c.isdigit() for c in main_label) >= 3:
        report.add(10, "Domínio com muitos números, incomum em sites oficiais.",
                   "Domain with many digits, unusual for official sites.")

    # 9. URL muito longa / Very long URL
    if len(url) > 100:
        report.add(10, "Link muito longo — golpeadores usam isso para esconder o destino.",
                   "Very long link — scammers use this to hide the destination.")

    # 10. Palavras de urgência / Urgency words
    found = sorted({w for w in URGENCY_WORDS if w in full})
    if found:
        report.add(min(5 * len(found), 20),
                   f"Palavras de pressão no link: {', '.join(found)}. Golpe adora urgência.",
                   f"Pressure words in the link: {', '.join(found)}. Scams love urgency.")

    # 11. Imitação de marca / Brand impersonation
    # First: is this host genuinely official for *any* brand? If so, skip all brand signals.
    all_official: set[str] = set()
    for offs in BRANDS.values():
        all_official.update(offs)
    is_official = (
        domain in all_official
        or any(host == o or host.endswith("." + o) for o in all_official)
        # Legitimate state DETRAN sites: detran.<uf>.gov.br
        or (host.startswith("detran.") and host.endswith(".gov.br"))
        or (host == "detran.gov.br")
    )

    if not is_official:
        normalized = main_label.translate(LOOKALIKES).replace("-", "")
        host_labels = {lbl.replace("-", "") for lbl in host.split(".")}
        host_flat = host.replace("-", "").replace(".", "")
        # Hyphen-separated tokens in every label (login-inter, seguro-bb, …)
        hyphen_tokens: set[str] = set()
        for lbl in host.split("."):
            hyphen_tokens.update(t for t in lbl.split("-") if t)

        for brand, official in BRANDS.items():
            official_hint = official[0] if official else (
                "detran.<uf>.gov.br" if brand == "detran" else brand
            )

            if brand in SHORT_BRANDS or brand in TOKEN_BRANDS:
                # Whole label, exact main label, or hyphen token (prefix or suffix)
                label_hit = (
                    main_label.replace("-", "") == brand
                    or brand in host_labels
                    or brand in hyphen_tokens
                )
            else:
                label_hit = brand in host_flat

            if label_hit:
                report.add(40,
                           f"O endereço cita '{brand}', mas NÃO é o domínio oficial ({official_hint}).",
                           f"The address mentions '{brand}' but is NOT the official domain ({official_hint}).")
                break

            # Look-alike digit substitution (e.g. paypa1 → paypal)
            if len(brand) >= 5 and normalized == brand and normalized != main_label.replace("-", ""):
                report.add(40,
                           f"O domínio '{main_label}' imita '{brand}' trocando letras por números parecidos ({official_hint}).",
                           f"The domain '{main_label}' imitates '{brand}' by swapping letters for look-alike digits ({official_hint}).")
                break

            # Edit distance: skip short/token brands entirely
            if brand in SHORT_BRANDS or brand in TOKEN_BRANDS:
                max_dist = 0
            elif len(brand) >= 6:
                max_dist = 2
            elif len(brand) >= 5:
                max_dist = 1
            else:
                max_dist = 0
            if max_dist and 0 < levenshtein(normalized, brand) <= max_dist:
                report.add(40,
                           f"O domínio '{main_label}' imita '{brand}' com letras trocadas ({official_hint}).",
                           f"The domain '{main_label}' imitates '{brand}' with swapped letters ({official_hint}).")
                break

    # 12. Idade do domínio / Domain age (v0.3) — golpe usa domínio recém-criado.
    #     Skipped for shorteners: the destination's age is what matters.
    if check_age and domain and host not in SHORTENERS and not parsed_input.has_credentials:
        age_days = (age_provider or fetch_domain_age_days)(domain)
        report.domain_age_status = "ok" if age_days is not None else "unknown"
        report.domain_age_days = age_days
        if age_days is None:
            report.add(0,
                       "Não consegui confirmar a idade do domínio (RDAP indisponível) — isso não conta nem a favor nem contra.",
                       "Couldn't confirm the domain's age (RDAP unavailable) — that counts neither for nor against it.")
        if age_days is not None:
            if age_days < 30:
                report.add(25,
                           f"Domínio criado há apenas {age_days} dia(s) — golpe adora domínio novinho.",
                           f"Domain registered only {age_days} day(s) ago — scams love brand-new domains.")
            elif age_days < 90:
                report.add(15,
                           f"Domínio bem novo: {age_days} dias de registro.",
                           f"Very new domain: registered {age_days} days ago.")
            elif age_days < 180:
                report.add(8,
                           f"Domínio relativamente novo: {age_days} dias de registro.",
                           f"Fairly new domain: registered {age_days} days ago.")
            elif age_days >= 730:
                report.add(0,
                           f"Domínio antigo ({age_days // 365} anos de registro) — bom sinal.",
                           f"Long-established domain ({age_days // 365} years old) — a good sign.")

    # 13. Resolver encurtador/redirecionamentos e pontuar o destino real.
    #     Resolve shorteners/redirects and score the real destination (v0.2).
    should_resolve = ((host in SHORTENERS) if resolve is None else resolve) and not parsed_input.has_credentials
    if should_resolve:
        resolution = (resolver or resolve_redirects_detailed)(report.url)
        if isinstance(resolution, RedirectResolution):
            chain = resolution.chain
            complete = resolution.complete
        else:  # injected resolver returning a plain visited chain
            chain = list(resolution)
            complete = len(chain) > 1
        report.chain = chain
        report.redirect_complete = complete
        if complete and len(chain) > 1:
            final = analyze(chain[-1], resolve=False, check_age=check_age, age_provider=age_provider)
            hops = len(chain) - 1
            report.add(0,
                       f"O link redireciona {hops}x e o destino real é: {chain[-1]}",
                       f"The link redirects {hops}x and the real destination is: {chain[-1]}")
            if hops >= 3:
                report.add(10,
                           "Muitos redirecionamentos em cadeia — técnica comum para despistar filtros.",
                           "Long redirect chain — a common trick to dodge filters.")
            seen = {f.en for f in report.findings}
            for f in final.findings:
                if f.en not in seen:
                    report.add(f.points, f"[destino] {f.pt}", f"[destination] {f.en}")
            report.host = final.host or report.host
        elif host in SHORTENERS and len(chain) <= 1:
            report.add(10,
                       "Não foi possível revelar o destino do link encurtado — desconfie ainda mais.",
                       "Could not reveal where the shortened link leads — be extra suspicious.")
        elif not complete:
            # Stopped early (blocked, looping, over budget or network error):
            # the last visited hop is not the verified destination, so its
            # findings are not merged and the host stays the original one.
            report.add(10,
                       "A cadeia de redirecionamentos não pôde ser verificada até o fim — destino final não confirmado.",
                       "The redirect chain could not be verified to the end — final destination unconfirmed.")

    report.score = min(report.score, 100)
    return report


def render(report: Report, lang: str = "en") -> str:
    """English is the primary language; Portuguese is fully supported."""
    lines: list[str] = []
    level_pt, level_en = report.level
    if lang in ("en", "both"):
        lines.append(f"🔎 Analyzed link: {report.url}")
        lines.append(f"🌐 Real domain: {report.host or '(unknown)'}")
        lines.append(f"⚠️  Risk: {report.score}/100 — {level_en}")
    if lang in ("pt", "both"):
        if lang == "both":
            lines.append("")
        lines.append(f"🔎 Link analisado: {report.url}")
        lines.append(f"🌐 Domínio real: {report.host or '(desconhecido)'}")
        lines.append(f"⚠️  Risco: {report.score}/100 — {level_pt}")

    if len(report.chain) > 1:
        lines.append("")
        if lang in ("en", "both"):
            lines.append("🔀 Redirect chain / Cadeia de redirecionamentos:")
        elif lang == "pt":
            lines.append("🔀 Cadeia de redirecionamentos:")
        for i, hop in enumerate(report.chain):
            lines.append(f"   {i}. {hop}")

    if report.findings:
        lines.append("")
        for f in sorted(report.findings, key=lambda x: -x.points):
            if lang in ("en", "both"):
                lines.append(f"  • (+{f.points}) {f.en}")
            if lang in ("pt", "both"):
                lines.append(f"  • (+{f.points}) {f.pt}")
    else:
        lines.append("")
        if lang in ("en", "both"):
            lines.append("  • No classic scam signals found in this link.")
        if lang in ("pt", "both"):
            lines.append("  • Nenhum sinal clássico de golpe encontrado neste link.")

    lines.append("")
    if lang in ("en", "both"):
        lines.append("💡 When in doubt: don't click. Open the official app or site by typing the address yourself.")
    if lang in ("pt", "both"):
        lines.append("💡 Na dúvida: não clique. Abra o app ou site oficial digitando o endereço você mesmo.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analisa sinais de phishing em um link / Analyzes phishing signals in a link.")
    parser.add_argument("url", help="O link suspeito / The suspicious link")
    parser.add_argument("--lang", choices=["pt", "en", "both"], default="en",
                        help="Output language / Idioma da saída (default/padrão: en)")
    parser.add_argument("--json", action="store_true",
                        help="Machine-readable JSON output / Saída JSON")
    parser.add_argument("--resolve", action="store_true",
                        help="Follow redirects for any link / Seguir redirecionamentos de qualquer link")
    parser.add_argument("--no-age", action="store_true",
                        help="Skip the domain-age (RDAP) lookup / Pular a consulta de idade do domínio")
    parser.add_argument("--offline", action="store_true",
                        help="No network at all / Sem rede nenhuma")
    parser.add_argument("--no-resolve", action="store_true",
                        help="Never follow redirects (offline) / Nunca seguir redirecionamentos")
    args = parser.parse_args(argv)
    resolve = False if (args.no_resolve or args.offline) else (True if args.resolve else None)
    try:
        report = analyze(args.url, resolve=resolve,
                         check_age=not (args.no_age or args.offline))
    except InvalidURL:
        print("Invalid URL: expected an http(s) link with a host. / "
              "URL inválida: esperado um link http(s) com domínio.",
              file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render(report, args.lang))
    return 0


if __name__ == "__main__":
    sys.exit(main())
