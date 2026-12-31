# API latency and availability / Latência e disponibilidade da API

## EN

Local baseline for PHISH-010. Command:
`python3 benchmark/load_api.py [--json]`. Synthetic traffic against
`handle_analyze` with stubbed resolver/RDAP providers — no network, and
production was **not** load-tested.

**Targets declared before measuring**: p95 < 500 ms with fast providers,
completion rate >= 0.99, zero 5xx, and every response bounded well
before the 30 s platform deadline (`maxDuration` in `vercel.json`); the
analyzer budgets (resolver 8 s total, RDAP 4 s) bound the provider path.
429s count as deliberate throttling, separate from failures.

**Measured locally** (Python 3.12, in-process): normal n=200 c=10 —
cold first call ~42 ms (includes PSL load), p50 ~0.3 ms, p95 ~1 ms,
p99 ~6 ms, completion 1.0, 429=0, 5xx=0, timeouts=0. Burst c=40 held
the same shape. Delayed providers (200 ms stub) moved p50 to ~201 ms
with completion still 1.0. Partial failures (age provider down, resolver
down) still completed 1.0 with no 5xx — the verdict degrades to
"unknown/unconfirmed", it does not fail. All checks passed.

**Release decision**: no latency blocker found locally; the bounded
budgets keep worst-case provider time far under the platform deadline.

**Limitations**: this is an in-process baseline. Real Vercel cold
starts, edge rate limiting (PHISH-003) and live provider latency are
not measured here and would need an explicitly authorized staging
environment.

## PT-BR

Baseline local da PHISH-010. Comando:
`python3 benchmark/load_api.py [--json]`. Tráfego sintético contra
`handle_analyze` com resolver/RDAP stubados — sem rede, e produção
**não** sofreu load test.

**Metas declaradas antes de medir**: p95 < 500 ms com provedores
rápidos, taxa de conclusão >= 0.99, zero 5xx, e toda resposta limitada
bem antes do prazo de 30 s da plataforma (`maxDuration` no
`vercel.json`); os orçamentos do analisador (resolver 8 s total, RDAP
4 s) limitam o caminho dos provedores. 429 conta como throttling
deliberado, separado de falha.

**Medido localmente** (Python 3.12, in-process): normal n=200 c=10 —
primeira chamada fria ~42 ms (inclui carga da PSL), p50 ~0.3 ms,
p95 ~1 ms, p99 ~6 ms, conclusão 1.0, 429=0, 5xx=0, timeouts=0. Burst
c=40 manteve o formato. Provedores atrasados (stub de 200 ms) levaram o
p50 a ~201 ms com conclusão 1.0. Falhas parciais (idade fora, resolver
fora) concluíram 1.0 sem 5xx — o veredito degrada para
"desconhecido/não confirmado", não falha. Todos os checks passaram.

**Decisão de release**: nenhum bloqueador de latência local; os
orçamentos mantêm o pior caso de provedor bem abaixo do prazo da
plataforma.

**Limitações**: baseline in-process. Cold starts reais da Vercel, rate
limit de borda (PHISH-003) e latência viva de provedores não são
medidos aqui e exigiriam staging explicitamente autorizado.
