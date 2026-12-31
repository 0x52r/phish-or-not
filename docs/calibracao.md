# Score calibration / Calibração de pontuação

## EN

Calibration record for PHISH-008, against `benchmark/corpus.jsonl`
(corpus-v1, synthetic — not field accuracy; see `docs/benchmark.md`).

**Predeclared criteria** (fixed before tuning): no new false positives on
the held-out split, no recall loss on either split, official legitimate
hosts must not score for a leading `www`, and a change that only improves
the synthetic corpus without a real-world justification is rejected.

**Baseline** (threshold >= 30): TP=28 FN=2 FP=0 TN=30, precision 1.000,
recall 0.933. But two official hosts scored 15 for subdomains alone —
`www.pagseguro.uol.com.br` and `www.receita.fazenda.gov.br` — because the
subdomain counter treated the conventional `www` as camouflage. At the
caution threshold (>= 10) that is FP=2: a false positive waiting for one
more weak signal.

**Adopted change**: a leading `www` label is excluded from the subdomain
count; the signal still fires for two or more remaining labels.
After: TP=28 FN=2 FP=0 TN=30 at >= 30 (held-out recall 1.000, unchanged),
FP=0 at >= 10, and both official hosts score 0. Criteria met.

**Rejected change**: raising the shortener weight 20 -> 30 would zero the
two corpus misses, but legitimate shortener use is common; offline, a
bare shortener is "destination hidden", not "scam confirmed". That would
overfit the synthetic corpus, so the baseline weight is retained and the
misses stay named.

**Threshold sweep** (after): >= 10 → TP=30 FN=0 FP=0 TN=30, recall 1.000;
>= 30 → TP=28 FN=2 FP=0 TN=30, recall 0.933; >= 60 → TP=16 FN=14 FP=0
TN=30, recall 0.533. Scores stay bounded (cap 100) and explanations
bilingual; CLI and API share the same `analyze()`.

## PT-BR

Registro de calibração da PHISH-008, contra `benchmark/corpus.jsonl`
(corpus-v1, sintético — não é acurácia de campo; ver `docs/benchmark.md`).

**Critérios pré-declarados** (fixados antes do ajuste): nenhum falso
positivo novo no held-out, nenhuma perda de recall nos splits, hosts
oficiais legítimos não pontuam pelo `www` inicial, e mudança que só
melhora o corpus sintético sem justificativa real é rejeitada.

**Baseline** (threshold >= 30): TP=28 FN=2 FP=0 TN=30, precisão 1.000,
recall 0.933. Mas dois hosts oficiais pontuavam 15 só por subdomínios —
`www.pagseguro.uol.com.br` e `www.receita.fazenda.gov.br` — porque o
contador tratava o `www` convencional como camuflagem. No threshold de
atenção (>= 10) isso é FP=2: falso positivo esperando mais um sinal fraco.

**Mudança adotada**: o rótulo inicial `www` sai da contagem de
subdomínios; o sinal continua valendo para dois ou mais rótulos restantes.
Depois: TP=28 FN=2 FP=0 TN=30 em >= 30 (recall held-out 1.000, inalterado),
FP=0 em >= 10, e os dois hosts oficiais pontuam 0. Critérios atendidos.

**Mudança rejeitada**: subir o peso do encurtador de 20 -> 30 zeraria os
dois erros do corpus, mas encurtador legítimo é comum; offline, encurtador
puro é "destino escondido", não "golpe confirmado". Seria overfit no
corpus sintético, então o peso baseline fica e os erros seguem nomeados.

**Sweep de thresholds** (depois): >= 10 → TP=30 FN=0 FP=0 TN=30, recall
1.000; >= 30 → TP=28 FN=2 FP=0 TN=30, recall 0.933; >= 60 → TP=16 FN=14
FP=0 TN=30, recall 0.533. Scores limitados (teto 100), explicações
bilíngues; CLI e API compartilham o mesmo `analyze()`.
