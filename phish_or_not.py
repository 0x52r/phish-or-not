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
import json
import ipaddress
import re
import socket
from datetime import datetime, timezone
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin, urlparse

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


def registrable_domain(host: str) -> str:
    """Aproxima o domínio principal / Approximates the registrable domain."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "gov", "net", "org", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


# ---------------------------------------------------------------------------
# Redirect resolution / Resolução de redirecionamentos (v0.2)
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects automatically — we walk the chain ourselves."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _host_is_public(host: str) -> bool:
    """Block loopback/private/reserved targets (SSRF hygiene)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        blocked = [ipaddress.ip_network(n) for n in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
            "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")]
        if ip.is_multicast or ip.is_unspecified or any(ip in net for net in blocked if ip.version == net.version):
            return False
    return bool(infos)


def resolve_redirects(url: str, max_hops: int = 10, timeout: float = 8.0) -> list[str]:
    """
    Follow the redirect chain with HEAD requests (no page content downloaded).
    Returns the chain of URLs visited, starting with the original.
    Segue a cadeia com requisições HEAD (sem baixar conteúdo da página).
    """
    if "://" not in url:
        url = "https://" + url
    chain = [url]
    opener = urllib.request.build_opener(_NoRedirect)
    current = url
    for _ in range(max_hops):
        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            break
        if not _host_is_public(parsed.hostname):
            break
        req = urllib.request.Request(
            current, method="HEAD",
            headers={"User-Agent": "phish-or-not/0.3.1 (+https://github.com/0x52r/phish-or-not)"})
        try:
            with opener.open(req, timeout=timeout) as resp:
                location = resp.headers.get("Location")
                status = resp.status
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location") if e.headers else None
            status = e.code
        except (urllib.error.URLError, TimeoutError, OSError):
            break
        if status in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            if current in chain:  # redirect loop
                break
            chain.append(current)
        else:
            break
    return chain


def fetch_domain_age_days(domain: str, timeout: float = 8.0) -> int | None:
    """
    Domain age in days via RDAP (the modern WHOIS), or None if unknown.
    Idade do domínio em dias via RDAP (o WHOIS moderno), ou None se desconhecida.
    Note: some registries (e.g. registro.br) may refuse automated queries.
    """
    url = f"https://rdap.org/domain/{domain}"
    req = urllib.request.Request(url, headers={
        "Accept": "application/rdap+json",
        "User-Agent": "phish-or-not/0.3.1 (+https://github.com/0x52r/phish-or-not)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            raw = str(event.get("eventDate", "")).replace("Z", "+00:00")
            try:
                registered = datetime.fromisoformat(raw)
            except ValueError:
                return None
            if registered.tzinfo is None:
                registered = registered.replace(tzinfo=timezone.utc)
            return max(0, (datetime.now(timezone.utc) - registered).days)
    return None


def analyze(raw_url: str, resolve: bool | None = None, resolver=None,
            check_age: bool = True, age_provider=None) -> Report:
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    report = Report(url=raw_url.strip(), host=host)
    full = unquote(url).lower()

    if not host:
        report.add(50, "Não consegui identificar o domínio do link.",
                   "Could not identify the link's domain.")
        return report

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
    subdomains = host[: -len(domain)].strip(".") if host != domain else ""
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
    if check_age and domain and host not in SHORTENERS:
        age_days = (age_provider or fetch_domain_age_days)(domain)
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
    should_resolve = (host in SHORTENERS) if resolve is None else resolve
    if should_resolve:
        chain = (resolver or resolve_redirects)(report.url)
        report.chain = chain
        if len(chain) > 1:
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
        elif host in SHORTENERS:
            report.add(10,
                       "Não foi possível revelar o destino do link encurtado — desconfie ainda mais.",
                       "Could not reveal where the shortened link leads — be extra suspicious.")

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
    report = analyze(args.url, resolve=resolve,
                     check_age=not (args.no_age or args.offline))
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render(report, args.lang))
    return 0


if __name__ == "__main__":
    sys.exit(main())
