"""Testes do phish-or-not / Tests for phish-or-not.

Rodar / Run:  python3 -m pytest tests/   (ou/or: python3 tests/test_phish_or_not.py)
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import phish_or_not as phish
from phish_or_not import BRANDS, analyze as _analyze


def analyze(*args, **kwargs):
    kwargs.setdefault("check_age", False)  # testes offline por padrão
    return _analyze(*args, **kwargs)  # noqa: E402


def test_official_bank_is_low_risk():
    assert analyze("https://www.nubank.com.br").score < 10


def test_brand_imitation_is_high_risk():
    assert analyze("http://nubank-seguro-login.xyz/verifique").score >= 60


def test_typosquat_detected():
    assert analyze("https://www.paypa1.com/login").score >= 40


def test_ip_address_flagged():
    assert analyze("http://192.168.0.10/login").score >= 35


def test_shortener_flagged():
    assert analyze("https://bit.ly/3xYzAbc", resolve=False).score >= 20


def test_at_sign_disguise():
    assert analyze("https://www.google.com@evil.example.com/").score >= 35


def test_clean_site():
    assert analyze("https://github.com/0x52r").score < 10


def test_shortener_resolved_to_scam():
    fake = lambda url: [url, "http://nubank-seguro-login.xyz/verifique"]
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert len(r.chain) == 2
    assert r.score >= 60, r.score


def test_shortener_resolved_to_official():
    fake = lambda url: [url, "https://www.nubank.com.br"]
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert r.score < 30, r.score


def test_unresolvable_shortener_extra_suspicious():
    fake = lambda url: [url]
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert r.score >= 25, r.score


def test_brand_new_domain_flagged():
    r = analyze("https://loja-promo-exemplo.com", check_age=True,
                age_provider=lambda d: 5)
    assert r.score >= 25, r.score


def test_old_domain_good_sign():
    r = analyze("https://www.github.com", check_age=True,
                age_provider=lambda d: 6000)
    assert r.score == 0, r.score
    assert any("years old" in f.en for f in r.findings)


def test_unknown_age_no_penalty():
    r = analyze("https://www.github.com", check_age=True,
                age_provider=lambda d: None)
    assert r.score == 0, r.score


def test_all_official_domains_low_risk():
    """Every domain listed as official in BRANDS scores < 10 offline."""
    seen = set()
    for brand, domains in BRANDS.items():
        for d in domains:
            if d in seen or "." not in d:
                continue
            seen.add(d)
            r = analyze(f"https://{d}/")
            assert r.score < 10, (
                f"official {d} (brand={brand}) scored {r.score}: "
                f"{[f.en for f in r.findings]}"
            )


def test_pagseguro_official_not_flagged():
    assert analyze("https://pagseguro.uol.com.br").score < 10
    assert analyze("https://pagbank.com.br").score < 10


def test_c6bank_official_not_flagged():
    assert analyze("https://c6bank.com.br").score < 10


def test_detran_state_sites_not_flagged():
    assert analyze("https://detran.sp.gov.br").score < 10
    assert analyze("https://detran.rj.gov.br").score < 10


def test_receita_scam_flagged():
    assert analyze("https://receita-federal.xyz/restituicao").score >= 40
    assert analyze("https://receita.evil.com").score >= 40


def test_detran_scam_flagged():
    assert analyze("https://detran.com.br/consultar-multas").score >= 40
    assert analyze("https://detran-multas.xyz").score >= 40


def test_short_brand_false_positives():
    benign = [
        "https://bbc.com",
        "https://winter.com",
        "https://nextdoor.com",
        "https://1999.com",
        "https://nest.com",
        "https://text.com",
        "https://user.com",
        "https://originality.com",
        "https://government.com",
        "https://receitas.com.br",
        "https://amazonia.com.br",
        "https://pineapple.com",
        "https://caixadagua.com.br",
    ]
    for url in benign:
        r = analyze(url)
        assert r.score < 30, f"{url} scored {r.score}: {[f.en for f in r.findings]}"


def test_short_brand_real_scams_still_caught():
    assert analyze("https://inter-login.xyz").score >= 40
    assert analyze("https://login-inter.xyz").score >= 40
    assert analyze("https://bb-seguro.com").score >= 40
    assert analyze("https://seguro-bb.com").score >= 40
    assert analyze("https://c6-login.xyz").score >= 40
    assert analyze("https://picpay-seguro.xyz/login").score >= 40
    assert analyze("https://99app-seguro.xyz").score >= 40


def test_official_variants_not_flagged():
    assert analyze("https://uber.com.br").score < 10
    assert analyze("https://picpay.com.br").score < 10
    assert analyze("https://shopee.com").score < 10
    assert analyze("https://mercadopago.com.ar").score < 10


def test_to_dict_shape():
    r = analyze("http://nubank-seguro-login.xyz/verifique")
    d = r.to_dict()
    assert d["url"]
    assert d["host"]
    assert isinstance(d["score"], int)
    assert "en" in d["level"] and "pt" in d["level"]
    assert isinstance(d["findings"], list)
    assert d["score"] >= 60
    json.dumps(d)


def test_json_cli():
    from phish_or_not import main
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(["http://example.com", "--json", "--offline"])
    assert rc == 0
    data = json.loads(buf.getvalue())
    assert "score" in data



# --- Public-only outbound policy (PHISH-001): simulated DNS + fake transport ---

class _FakeSocket:
    """Socket stand-in that replays one canned HTTP response."""

    def __init__(self, response: bytes):
        self._response = response
        self.sent = b""

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        import io
        return io.BytesIO(self._response)

    def settimeout(self, timeout):
        pass

    def close(self):
        pass


def _fake_dns(answers):
    """getaddrinfo stand-in: answers maps host -> list of IPs (or raises)."""
    calls = []

    def getaddrinfo(host, port, type=None):
        calls.append(host)
        result = answers[host]
        if isinstance(result, Exception):
            raise result
        return [(2, 1, 6, "", (ip, port)) for ip in result]

    getaddrinfo.calls = calls
    return getaddrinfo


def _fake_connect(responses):
    """Connector stand-in recording (address, port, server_hostname)."""
    calls = []
    queue = list(responses)

    def connect(address, port, timeout, server_hostname):
        calls.append((address, port, server_hostname))
        return _FakeSocket(queue.pop(0))

    connect.calls = calls
    return connect


def _http(status, location=None):
    lines = [f"HTTP/1.1 {status} X"]
    if location:
        lines.append(f"Location: {location}")
    lines += ["Content-Length: 0", "", ""]
    return "\r\n".join(lines).encode()


def test_public_ip_classification():
    from phish_or_not import _is_public_ip
    for good in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"):
        assert _is_public_ip(good), good
    for bad in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
                "169.254.169.254", "100.64.0.1", "192.0.2.1", "198.18.0.1",
                "224.0.0.1", "240.0.0.1", "255.255.255.255", "0.0.0.0",
                "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1",
                "2001:db8::1", "not-an-ip"):
        assert not _is_public_ip(bad), bad


def test_resolver_connects_only_to_validated_address():
    # DNS answer changes after the check would be rebinding; the resolver
    # resolves once per hop and pins the connection to the validated IP,
    # keeping TLS hostname verification on the original name.
    from phish_or_not import resolve_redirects_detailed
    dns = _fake_dns({"bit.ly": ["93.184.216.34"],
                     "example.com": ["93.184.216.35"]})
    connect = _fake_connect([_http(301, "https://example.com/final"),
                             _http(200)])
    result = resolve_redirects_detailed("https://bit.ly/abc",
                                        _getaddrinfo=dns, _connect=connect)
    assert result.complete and not result.blocked
    assert result.chain == ["https://bit.ly/abc", "https://example.com/final"]
    assert connect.calls == [("93.184.216.34", 443, "bit.ly"),
                             ("93.184.216.35", 443, "example.com")]
    assert dns.calls == ["bit.ly", "example.com"]  # once per hop, no re-resolve


def test_resolver_blocks_mixed_and_private_answers():
    from phish_or_not import resolve_redirects_detailed
    for answers in ({"bit.ly": ["93.184.216.34", "127.0.0.1"]},
                    {"bit.ly": ["169.254.169.254"]},
                    {"bit.ly": []}):
        connect = _fake_connect([])
        result = resolve_redirects_detailed("https://bit.ly/abc",
                                            _getaddrinfo=_fake_dns(answers),
                                            _connect=connect)
        assert not result.complete and result.blocked, answers
        assert result.chain == []
        assert connect.calls == []  # zero connections to denied endpoints


def test_resolver_blocked_redirect_target_is_not_the_destination():
    from phish_or_not import resolve_redirects_detailed
    dns = _fake_dns({"bit.ly": ["93.184.216.34"],
                     "internal.example": ["10.0.0.5"]})
    connect = _fake_connect([_http(302, "http://internal.example/admin")])
    result = resolve_redirects_detailed("https://bit.ly/abc",
                                        _getaddrinfo=dns, _connect=connect)
    assert not result.complete and result.blocked
    assert result.chain == ["https://bit.ly/abc"]  # target never visited/listed
    assert len(connect.calls) == 1


def test_resolver_rejects_credentials_and_nondefault_ports():
    from phish_or_not import resolve_redirects_detailed
    dns = _fake_dns({"bit.ly": ["93.184.216.34"],
                     "example.com": ["93.184.216.35"]})
    for target in ("https://user:pass@example.com/",
                   "https://example.com:8443/",
                   "ftp://example.com/file"):
        connect = _fake_connect([_http(302, target)])
        result = resolve_redirects_detailed("https://bit.ly/abc",
                                            _getaddrinfo=dns, _connect=connect)
        assert not result.complete, target
        assert result.chain == ["https://bit.ly/abc"]
        assert len(connect.calls) == 1  # second hop never connected


def test_resolver_loop_hop_and_time_budgets():
    from phish_or_not import resolve_redirects_detailed
    dns = _fake_dns({"a.example": ["93.184.216.34"],
                     "b.example": ["93.184.216.35"]})
    connect = _fake_connect([_http(302, "https://b.example/"),
                             _http(302, "https://a.example/")])
    result = resolve_redirects_detailed("https://a.example/",
                                        _getaddrinfo=dns, _connect=connect)
    assert not result.complete and result.reason == "redirect_loop"

    connect = _fake_connect([_http(302, "https://b.example/1"),
                             _http(302, "https://a.example/2"),
                             _http(302, "https://b.example/3")])
    result = resolve_redirects_detailed("https://a.example/", max_hops=2,
                                        _getaddrinfo=dns, _connect=connect)
    assert not result.complete and result.reason == "too_many_redirects"
    assert len(result.chain) == 3

    connect = _fake_connect([])
    result = resolve_redirects_detailed("https://a.example/", total_timeout=0,
                                        _getaddrinfo=dns, _connect=connect)
    assert not result.complete and result.reason == "timeout"
    assert connect.calls == []


def test_tls_verifies_original_hostname():
    # The real connector wraps the pinned-IP socket with the hostname, so
    # SNI and certificate verification stay bound to the name, not the IP.
    import phish_or_not
    seen = {}

    class FakeContext:
        check_hostname = True

        def wrap_socket(self, sock, server_hostname=None):
            seen["server_hostname"] = server_hostname
            return sock

    real_create = phish_or_not.socket.create_connection
    real_context = phish_or_not.ssl.create_default_context
    phish_or_not.socket.create_connection = lambda addr, timeout=None: _FakeSocket(b"")
    phish_or_not.ssl.create_default_context = lambda: FakeContext()
    try:
        phish_or_not._connect_validated("93.184.216.34", 443, 3.0, "bit.ly")
    finally:
        phish_or_not.socket.create_connection = real_create
        phish_or_not.ssl.create_default_context = real_context
    assert seen["server_hostname"] == "bit.ly"


def test_unverified_chain_is_not_scored_as_destination():
    from phish_or_not import RedirectResolution
    fake = lambda url: RedirectResolution(
        chain=[url, "https://www.nubank.com.br"], complete=False, blocked=True)
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert r.redirect_complete is False
    assert r.host == "bit.ly"  # official destination was never verified
    assert r.score >= 30, r.score
    assert r.to_dict()["redirect_complete"] is False


def test_offline_never_resolves():
    def exploding(url):
        raise AssertionError("resolver must not run offline")
    r = analyze("https://bit.ly/3xYzAbc", resolve=False, resolver=exploding)
    assert r.redirect_complete is None


def test_numeric_ip_forms_are_blocked():
    # inet_aton-style spellings of loopback must not slip past validation.
    from phish_or_not import _validated_addresses
    for host in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1"):
        assert _validated_addresses(host, 80) is None, host


def test_shortener_without_redirect_stays_unresolved():
    from phish_or_not import RedirectResolution
    fake = lambda url: RedirectResolution(chain=[url], complete=True,
                                          final_status=403)
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert r.score >= 25, r.score  # shortener + unresolved destination


def test_resolver_rejects_single_label_hosts():
    from phish_or_not import resolve_redirects_detailed
    dns = _fake_dns({"bit.ly": ["93.184.216.34"]})
    connect = _fake_connect([_http(302, "http://metadata/latest/meta-data/")])
    result = resolve_redirects_detailed("https://bit.ly/abc",
                                        _getaddrinfo=dns, _connect=connect)
    assert not result.complete and result.blocked
    assert len(connect.calls) == 1



# --- PHISH-005: shared URL input contract ---------------------------------

VALID_URLS = [
    ("https://www.Example.COM./path", "https", "www.example.com", False),
    ("http://example.com:8080/", "http", "example.com", False),
    ("example.com/login", "https", "example.com", True),
    ("example.com:8443/login", "https", "example.com", True),
    ("https://[2001:db8::1]/", "https", "2001:db8::1", False),
    ("https://münchen.example/", "https", "xn--mnchen-3ya.example", False),
    ("https://user:pass@example.com/", "https", "example.com", False),
]

INVALID_URLS = [
    "", "   ", "https://", "https:///path", "ftp://example.com/",
    "javascript:alert(1)", "https:example.com", "exa mple.com",
    "https://example.com:0/", "https://example.com:65536/",
    "https://example.com:99999/", "https://.example.com/",
    "https://example..com/", "x" * 2049,
]


def test_url_input_valid_table_normalizes():
    from phish_or_not import parse_url_input
    for raw, scheme, host, assumed in VALID_URLS:
        parsed = parse_url_input(raw)
        assert (parsed.scheme, parsed.host, parsed.scheme_assumed) == \
            (scheme, host, assumed), raw


def test_url_input_invalid_table_rejected():
    from phish_or_not import InvalidURL, parse_url_input
    for raw in INVALID_URLS:
        try:
            parse_url_input(raw)
        except InvalidURL:
            continue
        raise AssertionError(f"accepted invalid input: {raw!r}")


def test_scheme_less_is_not_scored_as_http():
    report = analyze("example.com/login", resolve=False)
    assert report.scheme_assumed
    assert not any("does not use HTTPS" in f.en for f in report.findings)
    explicit = analyze("http://example.com/login", resolve=False)
    assert any("does not use HTTPS" in f.en for f in explicit.findings)


def test_credentials_never_touch_network():
    def exploding(*args, **kwargs):
        raise AssertionError("network provider called for credential URL")
    report = analyze("https://www.google.com@evil.example.com/",
                     resolve=True, resolver=exploding,
                     check_age=True, age_provider=exploding)
    assert report.score >= 35


def test_cli_invalid_input_exit_2():
    from phish_or_not import main
    assert main(["ftp://example.com/"]) == 2
    assert main(["https://example.com/", "--offline"]) == 0



# --- PHISH-004: Public Suffix List -----------------------------------------

def test_registrable_domain_psl_corpus():
    from phish_or_not import registrable_domain
    cases = {
        "www.nubank.com.br": "nubank.com.br",       # BR
        "detran.sp.gov.br": "detran.sp.gov.br",     # BR state gov
        "www.example.co.uk": "example.co.uk",       # international
        "foo.github.io": "foo.github.io",           # private section
        "a.b.vercel.app": "b.vercel.app",           # private section
        "example.com": "example.com",
        "example.unknowntld": "example.unknowntld", # PSL default rule
        "a.www.ck": "www.ck",                       # exception !www.ck
        "x.y.ck": "x.y.ck",                         # wildcard *.ck
        "a.city.kawasaki.jp": "city.kawasaki.jp",   # exception
        "a.b.kawasaki.jp": "a.b.kawasaki.jp",       # wildcard
        "com.br": "",                               # bare suffix
        "192.168.0.1": "",                          # IP literal
        "metadata": "",                             # single label
    }
    for host, expected in cases.items():
        assert registrable_domain(host) == expected, host


def test_psl_snapshot_integrity():
    import hashlib, json, os
    root = os.path.join(os.path.dirname(__file__), "..")
    data = open(os.path.join(root, "public_suffix_list.dat"), "rb").read()
    meta = json.load(open(os.path.join(root, "public_suffix_list.json")))
    assert hashlib.sha256(data).hexdigest() == meta["sha256"]
    assert meta["version"] in data.decode("utf-8", "ignore")
    assert meta["license"] == "MPL-2.0"



class _FakeResp:
    def __init__(self, body): self._body = body
    def read(self, n=-1): return self._body[:n] if n and n > 0 else self._body
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _rdap_opener(body, seen=None):
    def opener(req, timeout):
        if seen is not None: seen.append(req.full_url)
        if isinstance(body, Exception): raise body
        return _FakeResp(body)
    return opener


def test_rdap_valid_and_quoted_domain():
    import json as _json
    from datetime import datetime, timezone
    seen = []
    body = _json.dumps({"events": [{"eventAction": "registration",
                                     "eventDate": "2026-12-01T00:00:00Z"}]}).encode()
    age = phish.fetch_domain_age_days(
        "München.example", opener=_rdap_opener(body, seen),
        now=datetime(2026, 12, 31, tzinfo=timezone.utc))
    assert age == 30, age
    assert seen == ["https://rdap.org/domain/xn--mnchen-3ya.example"], seen


def test_rdap_unreliable_data_is_unknown_not_risk():
    import json as _json, urllib.error
    from datetime import datetime, timezone
    now = datetime(2026, 12, 31, tzinfo=timezone.utc)
    cases = [
        _json.dumps({"events": [{"eventAction": "registration",
                                 "eventDate": "2027-06-01T00:00:00Z"}]}).encode(),  # future
        _json.dumps({"events": "nope"}).encode(),
        _json.dumps({"events": [{"eventAction": "registration", "eventDate": 42}]}).encode(),
        b"not json",
        b"x" * (phish.RDAP_MAX_BYTES + 1),  # oversized
        urllib.error.HTTPError("u", 429, "rate", {}, None),
        TimeoutError("slow"),
    ]
    for body in cases:
        assert phish.fetch_domain_age_days("example.com", opener=_rdap_opener(body), now=now) is None, body[:40]
    # unknown age: status distinct, zero points, no crash
    report = phish.analyze("https://example.com", resolve=False, check_age=True, age_provider=lambda d: None)
    assert report.domain_age_status == "unknown" and report.score == 0
    assert report.to_dict()["domain_age_status"] == "unknown"
    skipped = phish.analyze("https://example.com", resolve=False, check_age=False)
    assert skipped.domain_age_status == "skipped"


def test_rdap_redirects_bounded_https_only():
    import urllib.error, urllib.request
    handler = phish._BoundedRedirectHandler()
    req = urllib.request.Request("https://rdap.org/domain/example.com")
    try:
        handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/")
        raise AssertionError("http redirect allowed")
    except urllib.error.URLError:
        pass
    req._rdap_hops = phish.RDAP_MAX_REDIRECTS
    try:
        handler.redirect_request(req, None, 302, "Found", {}, "https://rdap.example/")
        raise AssertionError("redirect budget exceeded")
    except urllib.error.URLError:
        pass



def test_benchmark_metrics_hand_counted():
    import importlib.util, os
    spec = importlib.util.spec_from_file_location(
        "run_benchmark",
        os.path.join(os.path.dirname(__file__), "..", "benchmark", "run_benchmark.py"))
    bench = importlib.util.module_from_spec(spec); spec.loader.exec_module(bench)
    pairs = [("phishing", True), ("phishing", True), ("phishing", False),
             ("legitimate", True), ("legitimate", False), ("legitimate", False)]
    m = bench.metrics(pairs)
    assert m["confusion"] == {"tp": 2, "fn": 1, "fp": 1, "tn": 2}
    assert abs(m["precision"] - 2/3) < 1e-9 and abs(m["recall"] - 2/3) < 1e-9
    assert abs(m["false_positive_rate"] - 1/3) < 1e-9
    empty = bench.metrics([])
    assert empty["precision"] is None and empty["recall"] is None
    # duplicate groups never split across calibration/held-out
    corpus = bench.load_corpus()
    from urllib.parse import urlparse
    by_domain = {}
    for row in corpus:
        host = urlparse(row["url"]).hostname or ""
        group = phish.registrable_domain(host) or row["family"]
        by_domain.setdefault((row["family"], group), set()).add(bench.split_of(row))
    assert all(len(s) == 1 for s in by_domain.values())
    report1, report2 = bench.run(corpus), bench.run(corpus)
    assert report1["overall"] == report2["overall"]  # repeatable offline
    assert report1["overall"]["counts"] == {"phishing": 30, "legitimate": 30}
    assert "not field accuracy" in report1["limitations"]



def test_www_is_not_subdomain_camouflage():
    # PHISH-008: official hosts must not score for a leading www.
    assert analyze("https://www.pagseguro.uol.com.br").score == 0
    assert analyze("https://www.receita.fazenda.gov.br").score == 0
    # ...but real subdomain stacking still fires, www or not.
    stacked = analyze("https://login.seguro.banco-exemplo.com.br")
    assert any("subdom" in f.en.lower() for f in stacked.findings)
    stacked_www = analyze("https://www.login.seguro.banco-exemplo.com.br")
    assert any("subdom" in f.en.lower() for f in stacked_www.findings)
    # score cap and threshold boundary stay put
    worst = analyze("http://nubank-seguro-login.xyz/verifique-urgente")
    assert worst.score <= 100


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        fn()
        print(f"OK {name}")
    print(f"Todos os {len(tests)} testes passaram / All {len(tests)} tests passed ✅")
