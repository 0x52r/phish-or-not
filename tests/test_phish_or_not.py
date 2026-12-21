"""Testes do phish-or-not / Tests for phish-or-not.

Rodar / Run:  python3 -m pytest tests/   (ou/or: python3 tests/test_phish_or_not.py)
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phish_or_not import analyze as _analyze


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
    assert r.score >= 60, r.score  # destino golpe domina a nota


def test_shortener_resolved_to_official():
    fake = lambda url: [url, "https://www.nubank.com.br"]
    r = analyze("https://bit.ly/3xYzAbc", resolver=fake)
    assert r.score < 30, r.score  # só o sinal de encurtador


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


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"OK {name}")
    print("Todos os testes passaram / All tests passed ✅")
