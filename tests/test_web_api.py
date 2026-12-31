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
    web._hits.clear()
    for _ in range(web.RATE_LIMIT):
        assert not web._rate_limited("203.0.113.7", now=1000.0)
    assert web._rate_limited("203.0.113.7", now=1000.0)
    assert not web._rate_limited("203.0.113.8", now=1000.0)  # other IP unaffected
    assert not web._rate_limited("203.0.113.7", now=1000.0 + web.RATE_WINDOW + 1)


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
