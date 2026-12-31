# Offline classification benchmark / Benchmark de classificação offline

## EN

Reproduce the baseline before changing scoring weights:

```bash
python3 benchmark/run_benchmark.py          # human-readable report
python3 benchmark/run_benchmark.py --json   # machine-readable
```

- **Dataset**: `benchmark/corpus.jsonl`, version `corpus-v1` — 60 synthetic
  URLs authored for this project (30 legitimate patterns, 30 phishing
  patterns: typosquats, brand-in-subdomain, credential tricks, IP literals,
  shorteners, prize/urgency lures). Provenance is this repository; no real
  phishing sample is published and no URL is ever visited.
- **Split**: calibration vs held-out is assigned deterministically by a
  hash of family + registrable domain, so the same domain/family never
  appears on both sides.
- **Frozen operating point**: positive = score >= 30 (the SUSPECT level),
  fixed before scoring. Enrichment is mocked — `resolve=False` and domain
  age unknown for every row — so the report measures the heuristic rules
  only, offline and repeatably.
- **Report**: per-class counts, confusion matrix, precision, recall, F1
  and false-positive rate, overall and per split, plus dataset version,
  code revision, threshold, exclusions (none in v1) and every error by id.
- **Limitations**: a synthetic corpus authored alongside the rules cannot
  estimate field accuracy. It exists to catch regressions and to make
  weight changes measurable, not to claim real-world performance. Known
  v1 misses are bare shorteners (score 20, below the frozen threshold)
  because offline scoring cannot see their destination.

## PT-BR

Reproduza a linha de base antes de mudar pesos de pontuação:

```bash
python3 benchmark/run_benchmark.py          # relatório legível
python3 benchmark/run_benchmark.py --json   # legível por máquina
```

- **Dataset**: `benchmark/corpus.jsonl`, versão `corpus-v1` — 60 URLs
  sintéticas escritas para este projeto (30 padrões legítimos, 30 padrões
  de golpe: typosquats, marca em subdomínio, truque de credencial, IP
  literal, encurtadores, iscas de prêmio/urgência). A proveniência é este
  repositório; nenhuma amostra real de phishing é publicada e nenhuma URL
  é visitada.
- **Split**: calibração × held-out por hash determinístico de família +
  domínio registrável; o mesmo domínio/família nunca aparece dos dois lados.
- **Ponto de operação congelado**: positivo = score >= 30 (nível SUSPEITO),
  fixado antes de pontuar. Enriquecimento mockado — `resolve=False` e
  idade do domínio desconhecida para todas as linhas — medindo só as
  regras heurísticas, offline e de forma repetível.
- **Relatório**: contagens por classe, matriz de confusão, precisão,
  recall, F1 e taxa de falso positivo, geral e por split, mais versão do
  dataset, revisão do código, threshold, exclusões (nenhuma na v1) e cada
  erro por id.
- **Limitações**: corpus sintético escrito junto das regras não estima
  acurácia de campo. Ele existe para pegar regressões e tornar mudanças
  de peso mensuráveis, não para afirmar desempenho no mundo real. Os
  erros conhecidos da v1 são encurtadores puros (score 20, abaixo do
  threshold congelado), porque a pontuação offline não vê o destino.
