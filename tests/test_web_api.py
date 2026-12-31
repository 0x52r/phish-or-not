"""Testes da API web / Tests for the web API (api/analyze.py).

Rodar / Run:  python3 tests/test_web_api.py   (offline; analyzer is faked)
"""

import importlib.util
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

_spec = importlib.util.spec_from_file_location(
    "web_analyze", os.path.join(os.path.dirname(__file__), "..", "api", "analyze.py"))
web = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(web)

from phish_or_not import analyze as real_analyze  # noqa: E402


def fake_analyzer_factory(calls):
    def fake(url, **kwargs):
        calls.append((url, kwargs))
        # Offline real analysis: same heuristics, no network.
        return real_analyze(url, resolve=False, check_age=False)
    return fake


def test_valid_url_returns_report():
    calls = []
    status, body = web.handle_analyze(
        {"url": "http://nubank-seguro-login.xyz/verifique"},
        analyzer=fake_analyzer_factory(calls))
    assert status == 200
    assert body["score"] >= 60
    assert body["host"] == "nubank-seguro-login.xyz"
    assert body["level"]["en"] and body["level"]["pt"]
    assert calls and calls[0][1]["resolve"] is None  # shortener default


def test_rejects_bad_payloads():
    for payload in (None, [], {}, {"url": 42}, {"url": ""}, {"url": "  "}):
        status, body = web.handle_analyze(payload, analyzer=fake_analyzer_factory([]))
        assert status == 400, payload


def test_rejects_non_http_schemes_and_garbage():
    for url in ("javascript:alert(1)", "file:///etc/passwd", "ftp://x.com/a",
                "http://", "https://exa mple.com", "http://x.com/\nSet-Cookie: a"):
        status, _ = web.handle_analyze({"url": url}, analyzer=fake_analyzer_factory([]))
        assert status == 400, url


def test_rejects_oversized_url():
    status, _ = web.handle_analyze(
        {"url": "https://example.com/" + "a" * 3000},
        analyzer=fake_analyzer_factory([]))
    assert status == 400


def test_credentials_never_resolved():
    calls = []
    status, body = web.handle_analyze(
        {"url": "https://user:secret@bit.ly/abc"},
        analyzer=fake_analyzer_factory(calls))
    assert status == 200
    assert calls[0][1]["resolve"] is False  # credentials are never replayed


def test_rate_limit():
    web._limiter = web._RateLimiter()
    for _ in range(web.RATE_LIMIT):
        assert not web._rate_limited("203.0.113.7", now=1000.0)
    assert web._rate_limited("203.0.113.7", now=1000.0)
    assert not web._rate_limited("203.0.113.8", now=1000.0)  # other IP unaffected
    assert not web._rate_limited("203.0.113.7", now=1000.0 + web.RATE_WINDOW + 1)


def test_rate_limit_retry_after_and_window_expiry():
    limiter = web._RateLimiter(limit=2, window=600)
    assert limiter.allow("203.0.113.7", now=1000.0) == (True, 0)
    assert limiter.allow("203.0.113.7", now=1100.0) == (True, 0)
    allowed, retry_after = limiter.allow("203.0.113.7", now=1200.0)
    assert not allowed and 400 < retry_after <= 401
    # Oldest hit expires first (sliding window), freeing exactly one slot.
    assert limiter.allow("203.0.113.7", now=1600.1)[0]
    assert not limiter.allow("203.0.113.7", now=1600.1)[0]


def test_rate_limiter_idle_entries_removed_and_bounded():
    limiter = web._RateLimiter(limit=5, window=600, max_clients=3)
    for i in range(3):
        limiter.allow(f"203.0.113.{i}", now=1000.0)
    assert len(limiter) == 3
    # A later request prunes idle entries instead of growing forever.
    limiter.allow("198.51.100.1", now=1000.0 + 601)
    assert len(limiter) == 1
    # Hard cap: tracked clients never exceed max_clients.
    for i in range(10):
        limiter.allow(f"192.0.2.{i}", now=2000.0 + i)
    assert len(limiter) <= 3


def test_rate_limiter_concurrent_workers_share_budget():
    import threading
    limiter = web._RateLimiter(limit=50, window=600)
    results = []
    def worker():
        for _ in range(25):
            results.append(limiter.allow("203.0.113.7", now=1000.0)[0])
    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(results) == 50  # exactly the budget, no race overshoot


def test_client_ip_identity():
    # Platform header wins; equivalent spellings normalize to one identity.
    headers = {"x-vercel-forwarded-for": "203.0.113.7",
               "x-forwarded-for": "198.51.100.9"}
    assert web._client_ip(headers, "10.0.0.1") == "203.0.113.7"
    assert web._client_ip({"x-forwarded-for": "203.0.113.7, 10.0.0.1"},
                          "10.0.0.1") == "203.0.113.7"
    assert web._client_ip({"x-forwarded-for": "::ffff:203.0.113.7"},
                          "10.0.0.1") == "203.0.113.7"
    # Garbage forwarding metadata cannot mint a fresh identity.
    assert web._client_ip({"x-forwarded-for": "not-an-ip"},
                          "203.0.113.7") == "203.0.113.7"
    assert web._client_ip({}, "203.0.113.7") == "203.0.113.7"



def test_api_agrees_with_cli_on_normalized_hosts():
    from phish_or_not import analyze as real_analyze
    cases = [
        ("https://www.Example.COM./path", "www.example.com", False),
        ("example.com/login", "example.com", True),
        ("https://[2001:db8::1]/", "2001:db8::1", False),
        ("https://münchen.example/", "xn--mnchen-3ya.example", False),
    ]
    for raw, host, assumed in cases:
        status, body = web.handle_analyze(
            {"url": raw},
            analyzer=lambda u, **kw: real_analyze(u, resolve=False, check_age=False))
        assert status == 200, raw
        assert body["host"] == host and body["scheme_assumed"] is assumed, raw


def test_api_rejects_shared_invalid_table():
    for raw in ["https://", "ftp://example.com/", "https:example.com",
                "exa mple.com", "https://example.com:0/",
                "https://example.com:65536/", "https://.example.com/"]:
        status, body = web.handle_analyze({"url": raw})
        assert status == 400 and body == {"error": "invalid_url"}, raw



def test_web_output_redacts_sensitive_url_parts():
    import json as _json
    marker = "SECRET-MARKER-52"
    status, body = web.handle_analyze(
        {"url": f"https://user:{marker}@example.com/{marker}?token={marker}#{marker}"},
        analyzer=fake_analyzer_factory([]))
    assert status == 200
    assert marker not in _json.dumps(body)
    assert body["url"] == "https://example.com/…"


def test_index_never_shares_or_auto_submits_url():
    import os
    html = open(os.path.join(os.path.dirname(__file__), "..", "index.html"),
                encoding="utf-8").read()
    assert "location.href" not in html          # share = verdict + site root
    assert '"#u=" +' not in html                # URL never written to fragment
    legacy = html.split('location.hash.startsWith("#u=")')[1]
    assert "analyze(" not in legacy             # legacy link needs a click
    assert "RDAP" in html                       # privacy notice matches behavior



def test_load_harness_metrics_have_no_urls():
    # PHISH-010: local harness, stubbed providers, metrics carry no URLs.
    import importlib.util
    import json as _json
    spec = importlib.util.spec_from_file_location(
        "load_api", os.path.join(os.path.dirname(__file__), "..", "benchmark", "load_api.py"))
    load_api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(load_api)
    report = load_api.run(requests=20, concurrency=4)
    blob = _json.dumps(report)
    assert "http" not in blob and "nubank" not in blob and "bit.ly" not in blob
    assert report["passed"], report["checks"]
    names = {s["scenario"] for s in report["scenarios"]}
    assert {"normal_fast_providers", "burst", "delayed_providers_200ms",
            "partial_failure_age_down",
            "partial_failure_resolver_down"} <= names
    for s in report["scenarios"]:
        assert s["completion_rate"] == 1.0
        assert s["server_errors_5xx"] == 0 and s["timeouts"] == 0



def test_extension_minimal_permissions_no_idle_traffic():
    # PHISH-011: documented permissions only; background never fetches.
    import json as _json
    root = os.path.join(os.path.dirname(__file__), "..", "extension")
    with open(os.path.join(root, "manifest.json")) as fh:
        manifest = _json.load(fh)
    assert manifest["manifest_version"] == 3
    assert sorted(manifest["permissions"]) == ["contextMenus", "storage"]
    assert manifest["host_permissions"] == [
        "https://phish-or-not-0x52r.vercel.app/*"]
    assert "content_scripts" not in manifest
    with open(os.path.join(root, "background.js")) as fh:
        background = fh.read()
    assert "fetch(" not in background
    with open(os.path.join(root, "popup.js")) as fh:
        popup = fh.read()
    assert "innerHTML" not in popup



def test_bots_synthetic_events_no_real_messages():
    # PHISH-012: mocked adapters, synthetic events, nothing real sent.
    import hashlib
    import hmac as _hmac
    import sys as _sys
    root = os.path.join(os.path.dirname(__file__), "..")
    _sys.path.insert(0, root)
    from bots.core import Dedupe, verdict_text
    from bots.telegram import handle_update
    from bots.whatsapp import ENABLED, handle_event, verify_signature

    def offline(url, **kw):
        return real_analyze(url, resolve=False, check_age=False)

    secret = "synthetic-secret"
    update = {"update_id": 52, "message": {
        "chat": {"id": 1, "type": "private"},
        "from": {"language_code": "pt-BR"},
        "text": "olha https://nubank-seguro-login.xyz/verifique?token=SECRET-MARKER"}}
    dedupe = Dedupe()
    reply = handle_update(update, secret, secret, dedupe, analyzer=offline)
    assert reply["disable_web_page_preview"] is True
    assert "Risco:" in reply["text"] and "SECRET-MARKER" not in reply["text"]
    assert "nubank-seguro-login.xyz/verifique" not in reply["text"]
    # duplicate delivery and bad secret stay silent
    assert handle_update(update, secret, secret, dedupe, analyzer=offline) is None
    assert handle_update(update, "wrong", secret, Dedupe(), analyzer=offline) is None
    group = {"update_id": 53, "message": {
        "chat": {"id": 2, "type": "group"}, "text": "https://example.com"}}
    assert handle_update(group, secret, secret, Dedupe(), analyzer=offline) is None
    assert handle_update({"bogus": True}, secret, secret, Dedupe()) is None

    # WhatsApp: disabled by default; synthetic replay only when enabled
    event = {"entry": [{"changes": [{"value": {"messages": [{
        "id": "wamid.synthetic", "from": "5500000000000",
        "text": {"body": "https://bit.ly/exemplo52"}}]}}]}]}
    assert ENABLED is False
    assert handle_event(event, Dedupe(), analyzer=offline) is None
    wa_dedupe = Dedupe()
    wa = handle_event(event, wa_dedupe, analyzer=offline, enabled=True)
    assert wa["text"]["preview_url"] is False and "Risco:" in wa["text"]["body"]
    assert handle_event(event, wa_dedupe, analyzer=offline, enabled=True) is None
    body = b'{"synthetic":true}'
    sig = "sha256=" + _hmac.new(b"app-secret", body, hashlib.sha256).hexdigest()
    assert verify_signature(body, sig, "app-secret")
    assert not verify_signature(body, sig, "other")

    # failure never echoes the URL and never implies safety
    def boom(url, **kw):
        raise RuntimeError("down")
    text = verdict_text("https://example.com/SECRET-MARKER", "en", analyzer=boom)
    assert "SECRET-MARKER" not in text and "NOT mean" in text


if __name__ == "__main__":
    failures = 0
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        try:
            fn()
            print(f"OK {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")
    if failures:
        print(f"{failures} de {len(tests)} testes falharam / "
              f"{failures} of {len(tests)} tests failed ❌")
        sys.exit(1)
    print(f"Todos os {len(tests)} testes passaram / All {len(tests)} tests passed ✅")
