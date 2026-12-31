# 🎣 phish-or-not

**Paste a suspicious link. Get a plain-English verdict on whether it looks like a scam — and why.**

*Cole um link suspeito e receba um veredito em português simples: parece golpe ou não — e por quê.* ([versão em português abaixo](#-em-português))

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Languages](https://img.shields.io/badge/languages-EN%20%7C%20PT--BR-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![CI](https://img.shields.io/github/actions/workflow/status/0x52r/phish-or-not/tests.yml?branch=main&label=tests)

## Why

Phishing links are the #1 digital scam in Brazil and everywhere else — fake bank pages, fake delivery tracking, fake Pix refunds. The signals are usually there, but nobody teaches regular people to spot them. **phish-or-not** checks a link against classic scam patterns and *explains each red flag in plain language*, in English and Portuguese.

## Quick start

No installation, no dependencies. Just Python 3.10+:

```bash
git clone https://github.com/0x52r/phish-or-not.git
cd phish-or-not
python3 phish_or_not.py "http://nubank-seguro-login.xyz/verifique-sua-senha"
```

Output:

```
🔎 Analyzed link: http://nubank-seguro-login.xyz/verifique-sua-senha
🌐 Real domain: nubank-seguro-login.xyz
⚠️  Risk: 95/100 — HIGH RISK — likely a scam

  • (+40) The address mentions 'nubank' but is NOT the official domain (nubank.com.br).
  • (+15) The link does not use HTTPS (no padlock).
  • (+15) The '.xyz' ending is heavily used by scam sites (cheap and disposable).
  • (+15) Pressure words in the link: login, senha, verifique. Scams love urgency.
  • (+10) Domain full of hyphens, a common pattern in fake sites.

💡 When in doubt: don't click. Open the official app or site by typing the address yourself.
```

Portuguese output: `--lang pt` · Both languages: `--lang both` · JSON output: `--json` · Follow redirects on any link: `--resolve` · Offline mode: `--offline`

## Web version (v0.4) — live 🎣

**[phish-or-not-0x52r.vercel.app](https://phish-or-not-0x52r.vercel.app)** — paste a link, get a shareable verdict page, no install. The page (`index.html`) is static and tracker-free; analysis runs in a Python serverless function (`api/analyze.py`) that reuses the exact same heuristics as the CLI, so both always agree.

Privacy by design: the submitted link is analyzed, never stored or logged; shareable verdict links carry the analyzed URL in the `#fragment`, which browsers never send to the server. Redirect resolution only runs for known shorteners, with HEAD requests to public IPs only (SSRF hygiene), and URLs with embedded credentials are analyzed offline.

Deployed on Vercel (`vercel.json` wires the function and security headers). Connecting this repository in Vercel enables automatic deploys on every push, with a preview URL per branch/PR.

## What it checks

- 🔒 Missing HTTPS
- 🎭 Brand impersonation (mentions a bank/brand but isn't the official domain)
- 🔤 Typosquatting & look-alike digits (`paypa1.com`, `nubank-seguro.xyz`)
- 🌐 IP address instead of a domain name
- 🎩 `@` disguise trick (`google.com@evil.com`)
- 🈳 Punycode look-alike domains (`xn--…`)
- 🔗 URL shorteners hiding the destination — **resolved automatically**, the real destination is scored too (v0.2)
- 🔀 Long redirect chains used to dodge filters
- 💸 Scam-heavy TLDs (`.xyz`, `.top`, `.click`, …)
- 🪆 Excessive subdomains, hyphens, digits, very long URLs
- 📅 Domain age via RDAP — registered days ago = big red flag; years old = good sign (v0.3)
- ⏰ Urgency/pressure words (`urgente`, `verify`, `senha`, `pix`, …)

## Roadmap

- [x] **v0.1** — CLI analyzer, EN/PT-BR, zero dependencies
- [x] **v0.2** — Resolve shorteners & follow redirect chains, scoring the real destination
- [x] **v0.3** — Domain age via RDAP (scams use brand-new domains)
- [x] **v0.3.1** — More Brazilian brands, `--json` output, packaging scaffolding, safer brand matching
- [x] **v0.4** — Web version: paste a link, get a shareable verdict page ([live](https://phish-or-not-0x52r.vercel.app))
- [ ] **v1.0** — Browser extension + WhatsApp/Telegram bot

## Disclaimer

This is an educational heuristic tool, not a guarantee. A low score doesn't prove a link is safe, and a high score doesn't prove it's a scam. When in doubt, don't click — open the official app yourself.

## Tests

```bash
python3 tests/test_phish_or_not.py
python3 tests/test_web_api.py
```

Both suites run offline and in every CI matrix job (Python 3.10–3.13).

---

## 🇧🇷 Em português

**Cole um link suspeito e receba um veredito em português simples: parece golpe ou não — e por quê.**

Golpe de link é o crime digital mais comum no Brasil: página falsa de banco, rastreio falso dos Correios, Pix falso. Os sinais quase sempre estão lá — só ninguém ensina as pessoas a enxergar. O **phish-or-not** analisa o link contra os padrões clássicos de golpe e *explica cada sinal em linguagem simples*, em inglês e português.

### Como usar

Sem instalação e sem dependências, só Python 3.10+:

```bash
git clone https://github.com/0x52r/phish-or-not.git
cd phish-or-not
python3 phish_or_not.py "http://nubank-seguro-login.xyz/verifique-sua-senha" --lang pt
```

Saída JSON: `--json` · Seguir redirecionamentos: `--resolve` · Modo offline: `--offline`

### Versão web (v0.4) — no ar 🎣

**[phish-or-not-0x52r.vercel.app](https://phish-or-not-0x52r.vercel.app)** — cole um link e receba uma página de veredito compartilhável, sem instalar nada. A página (`index.html`) é estática e sem rastreadores; a análise roda numa função serverless em Python (`api/analyze.py`) que reaproveita exatamente as mesmas heurísticas da CLI, então os dois sempre concordam.

Privacidade por desenho: o link enviado é analisado, nunca armazenado nem registrado em log; o link de veredito compartilhável carrega a URL analisada no `#fragmento`, que o navegador nunca envia ao servidor. A resolução de redirecionamentos só roda para encurtadores conhecidos, com requisições HEAD apenas para IPs públicos (higiene anti-SSRF), e URLs com credenciais embutidas são analisadas offline.

Publicado na Vercel (o `vercel.json` configura a função e os cabeçalhos de segurança). Conectar este repositório na Vercel ativa deploy automático a cada push, com URL de preview por branch/PR.

### O que ele verifica

- 🔒 Falta de HTTPS (sem cadeado)
- 🎭 Imitação de marca (cita o banco, mas não é o domínio oficial)
- 🔤 Domínio com letras trocadas ou números parecidos (`paypa1.com`)
- 🌐 Endereço IP no lugar do nome do site
- 🎩 Truque do `@` (`google.com@site-do-golpe.com`)
- 🔗 Encurtadores escondendo o destino — **resolvidos automaticamente**, o destino real também é pontuado (v0.2)
- 💸 Terminações típicas de golpe (`.xyz`, `.top`, `.click`…)
- 📅 Idade do domínio via RDAP — registrado há poucos dias = sinal forte de golpe (v0.3)
- ⏰ Palavras de urgência (`urgente`, `verifique`, `senha`, `pix`…)

### Aviso

Ferramenta educacional baseada em heurísticas — não é garantia. Nota baixa não prova que o link é seguro. Na dúvida, não clique: abra o app oficial você mesmo.

---

*Built in the dark by [@0x52r](https://github.com/0x52r) — `0x52 = 'R'` · learning cybersecurity in public.*
