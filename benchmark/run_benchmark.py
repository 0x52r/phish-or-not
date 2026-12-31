#!/usr/bin/env python3
"""Offline classification benchmark for phish-or-not (PHISH-007).

Reproducible, synthetic, no network: every URL is scored locally with
resolve=False and a mocked age provider (unknown for all), so the
report measures the current heuristic rules only.

    python3 benchmark/run_benchmark.py [--json]

Synthetic results are NOT field accuracy. See docs/benchmark.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phish_or_not import analyze, registrable_domain  # noqa: E402

DATASET_VERSION = "corpus-v1"
# Frozen before scoring (PHISH-007): positive = SUSPECT level or above.
THRESHOLD = 30
CORPUS_PATH = os.path.join(os.path.dirname(__file__), "corpus.jsonl")


def load_corpus(path: str = CORPUS_PATH) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def split_of(row: dict) -> str:
    """Calibration vs held-out, by registrable-domain family hash.

    The same domain/family never appears on both sides, so near
    duplicates cannot leak across the split.
    """
    from urllib.parse import urlparse
    host = urlparse(row["url"]).hostname or ""
    group = registrable_domain(host) or row["family"]
    digest = hashlib.sha256(f"{row['family']}:{group}".encode()).digest()
    return "held_out" if digest[0] % 3 == 0 else "calibration"


def metrics(pairs: list[tuple[str, bool]]) -> dict:
    """pairs: (label, predicted_positive). Hand-countable, empty-safe."""
    tp = sum(1 for label, pos in pairs if label == "phishing" and pos)
    fn = sum(1 for label, pos in pairs if label == "phishing" and not pos)
    fp = sum(1 for label, pos in pairs if label == "legitimate" and pos)
    tn = sum(1 for label, pos in pairs if label == "legitimate" and not pos)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    return {
        "counts": {"phishing": tp + fn, "legitimate": tn + fp},
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def run(corpus: list[dict]) -> dict:
    scored = []
    for row in corpus:
        report = analyze(row["url"], resolve=False, check_age=True,
                         age_provider=lambda domain: None)
        scored.append({**row, "split": split_of(row),
                       "score": report.score,
                       "predicted_positive": report.score >= THRESHOLD})
    report = {
        "dataset_version": DATASET_VERSION,
        "threshold": THRESHOLD,
        "enrichment": "mocked: resolve=False, domain age unknown for all",
        "exclusions": "none",
        "limitations": ("Synthetic corpus authored for this project; "
                        "results measure the current rules on these "
                        "patterns only and are not field accuracy."),
        "overall": metrics([(r["label"], r["predicted_positive"]) for r in scored]),
        "calibration": metrics([(r["label"], r["predicted_positive"])
                                for r in scored if r["split"] == "calibration"]),
        "held_out": metrics([(r["label"], r["predicted_positive"])
                             for r in scored if r["split"] == "held_out"]),
        "threshold_sweep": {
            str(th): metrics([(r["label"], r["score"] >= th) for r in scored])
            for th in (10, 30, 60)},
        "errors": [{"id": r["id"], "label": r["label"], "score": r["score"],
                    "split": r["split"]}
                   for r in scored
                   if (r["label"] == "phishing") != r["predicted_positive"]],
    }
    try:
        report["code_revision"] = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True,
            cwd=os.path.join(os.path.dirname(__file__), ".."),
            check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        report["code_revision"] = "unknown"
    return report


def _fmt(value) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def format_report(report: dict) -> str:
    lines = [
        f"phish-or-not benchmark — dataset {report['dataset_version']}, "
        f"code {report['code_revision']}, threshold >= {report['threshold']}",
        f"enrichment: {report['enrichment']}; exclusions: {report['exclusions']}",
    ]
    for name in ("overall", "calibration", "held_out"):
        m = report[name]
        c = m["confusion"]
        lines.append(
            f"{name}: phishing={m['counts']['phishing']} "
            f"legitimate={m['counts']['legitimate']} | "
            f"TP={c['tp']} FN={c['fn']} FP={c['fp']} TN={c['tn']} | "
            f"precision={_fmt(m['precision'])} recall={_fmt(m['recall'])} "
            f"F1={_fmt(m['f1'])} FPR={_fmt(m['false_positive_rate'])}")
    for th, m in report["threshold_sweep"].items():
        c = m["confusion"]
        lines.append(f"threshold >= {th}: TP={c['tp']} FN={c['fn']} "
                     f"FP={c['fp']} TN={c['tn']} recall={_fmt(m['recall'])}")
    lines.append(f"errors: {report['errors']}")
    lines.append(f"limitations: {report['limitations']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()
    report = run(load_corpus())
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json
          else format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
