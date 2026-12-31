"""Testes do phish-or-not / Tests for phish-or-not.

Rodar / Run:  python3 -m pytest tests/   (ou/or: python3 tests/test_phish_or_not.py)
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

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


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        fn()
        print(f"OK {name}")
    print(f"Todos os {len(tests)} testes passaram / All {len(tests)} tests passed ✅")
