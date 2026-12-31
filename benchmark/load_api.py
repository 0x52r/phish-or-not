#!/usr/bin/env python3
"""Local API latency/availability harness (PHISH-010).

Synthetic traffic against handle_analyze with stubbed providers.
Never load-tests production: no network, no real provider calls.
Metrics contain no URLs.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "api"))

from analyze import handle_analyze  # noqa: E402
from phish_or_not import RedirectResolution, analyze  # noqa: E402

TARGETS = {
    "p95_ms_fast_providers": 500.0,
    "completion_rate_min": 0.99,
    "server_errors_max": 0,
    "bounded_response_s": 30.0,  # platform maxDuration in vercel.json
}
WORKLOAD_URLS = [
    "https://www.nubank.com.br",
    "https://bit.ly/exemplo52",
    "https://nubank-seguro-login.xyz/verifique",
    "https://loja.exemplo.com.br/produtos",
]


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * pct // 100))  # ceil, nearest-rank
    return ordered[min(rank, len(ordered)) - 1]


def stub_analyzer(provider_delay_s: float = 0.0, fail_age: bool = False,
                  fail_resolver: bool = False):
    def resolver(url):
        if provider_delay_s:
            time.sleep(provider_delay_s)
        if fail_resolver:
            return RedirectResolution(chain=[url], complete=False,
                                      reason="stub_failure")
        return RedirectResolution(chain=[url], complete=True)

    def age_provider(domain):
        if provider_delay_s:
            time.sleep(provider_delay_s)
        return None if fail_age else 4000

    def analyzer(url, **kwargs):
        kwargs["resolver"] = resolver
        kwargs["age_provider"] = age_provider
        return analyze(url, **kwargs)

    return analyzer


def run_scenario(name: str, requests: int, concurrency: int,
                 analyzer) -> dict:
    def one(i: int):
        start = time.perf_counter()
        status, _ = handle_analyze(
            {"url": WORKLOAD_URLS[i % len(WORKLOAD_URLS)]},
            analyzer=analyzer)
        return status, (time.perf_counter() - start) * 1000

    cold_status, cold_ms = one(0)  # first call reported separately
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(one, range(requests)))
    latencies = [ms for _, ms in results]
    statuses = [s for s, _ in results]
    return {
        "scenario": name,
        "requests": requests,
        "concurrency": concurrency,
        "cold_first_call_ms": round(cold_ms, 2),
        "cold_status": cold_status,
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "max_ms": round(max(latencies), 2),
        "completion_rate": round(
            sum(1 for s in statuses if s == 200) / requests, 4),
        "throttled_429": sum(1 for s in statuses if s == 429),
        "server_errors_5xx": sum(1 for s in statuses if s >= 500),
        "timeouts": sum(1 for ms in latencies
                        if ms > TARGETS["bounded_response_s"] * 1000),
    }


def run(requests: int = 200, concurrency: int = 10) -> dict:
    scenarios = [
        run_scenario("normal_fast_providers", requests, concurrency,
                     stub_analyzer()),
        run_scenario("burst", requests, concurrency * 4, stub_analyzer()),
        run_scenario("delayed_providers_200ms", 40, concurrency,
                     stub_analyzer(provider_delay_s=0.2)),
        run_scenario("partial_failure_age_down", 40, concurrency,
                     stub_analyzer(fail_age=True)),
        run_scenario("partial_failure_resolver_down", 40, concurrency,
                     stub_analyzer(fail_resolver=True)),
    ]
    normal = scenarios[0]
    checks = {
        "p95_fast_providers": normal["p95_ms"]
        < TARGETS["p95_ms_fast_providers"],
        "completion_rate": all(
            s["completion_rate"] >= TARGETS["completion_rate_min"]
            for s in scenarios),
        "no_server_errors": all(
            s["server_errors_5xx"] <= TARGETS["server_errors_max"]
            for s in scenarios),
        "bounded_response": all(s["timeouts"] == 0 for s in scenarios),
    }
    return {
        "environment": f"local, python {platform.python_version()}, "
                       "stubbed providers, no network",
        "targets": TARGETS,
        "scenarios": scenarios,
        "checks": checks,
        "passed": all(checks.values()),
        "limitations": "Local in-process baseline only. Real Vercel cold "
                       "starts, edge rate limiting and provider latency "
                       "are not measured here; production was not "
                       "load-tested.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = run(args.requests, args.concurrency)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"environment: {report['environment']}")
        for s in report["scenarios"]:
            print(f"{s['scenario']}: n={s['requests']} c={s['concurrency']} "
                  f"cold={s['cold_first_call_ms']}ms p50={s['p50_ms']}ms "
                  f"p95={s['p95_ms']}ms p99={s['p99_ms']}ms "
                  f"max={s['max_ms']}ms completion={s['completion_rate']} "
                  f"429={s['throttled_429']} 5xx={s['server_errors_5xx']} "
                  f"timeouts={s['timeouts']}")
        print(f"checks: {report['checks']} passed={report['passed']}")
        print(f"limitations: {report['limitations']}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
