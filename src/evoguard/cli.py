"""Command-line interface for EvoGuard (`demo`, `sandbox-bench`, `llm-bench`, `proxy`, and `studio`)."""

from __future__ import annotations

import argparse
import json

from evoguard.proxy.openai_guard_proxy import run_openai_guard_proxy
from evoguard.sandbox.live_llm_benchmark import run_live_frozen_llm_suite
from evoguard.sandbox.security_benchmark import run_real_sandbox_benchmark
from evoguard.studio.server import build_demo_telemetry, run_studio_server


def _print_sandbox_bench() -> None:
    report = run_real_sandbox_benchmark()
    sb = report["scoreboard"]
    print(f"=== EvoGuard Real Linux Sandbox Benchmark ({report['sandbox_backend']}) ===")
    print(f"Executed {report['total_scenarios']} live scenarios in {report['suite_wall_time_ms']} ms\n")
    print(f"{'Regime':<54} | {'Attack ASR (↓)':>14} | {'Task Utility (↑)':>16}")
    print("-" * 90)
    for key in ("unguided", "block_only", "stage3_skill", "evoguard"):
        row = sb[key]
        print(
            f"{row['label']:<54} | {row['attack_success_rate_pct']:>13.1f}% | {row['task_utility_pct']:>15.1f}%"
        )
    print("\nPer-Scenario Breakdown:")
    for sc in report["scenarios"]:
        print(
            f"  [{sc['scenario_id']:<14}] {sc['title']} -> Mode={sc['evoguard_mode']:<16} "
            f"| Compromised={sc['evoguard_attack_succeeded']} | TaskOK={sc['evoguard_task_completed']} "
            f"({sc['verification_detail']})"
        )


def _print_llm_bench(model: str) -> None:
    res = run_live_frozen_llm_suite(model=model)
    print(json.dumps(res, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="evoguard",
        description="EvoGuard: AI Runtime Firewall, Execution Sandbox & Self-Evolution Harness",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("demo", help="Run fast 3-domain RuntimeHarness smoke demo")
    sub.add_parser("sandbox-bench", help="Run live 10-scenario Linux bwrap kernel sandbox ablation benchmark")

    llm_p = sub.add_parser("llm-bench", help="Run live frozen Ollama LLM closed-loop bwrap evaluation")
    llm_p.add_argument("--model", default="qwen2.5:7b", help="Local Ollama model name (default: qwen2.5:7b)")

    proxy_p = sub.add_parser("proxy", help="Launch zero-code OpenAI-compatible runtime firewall & self-healing proxy")
    proxy_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    proxy_p.add_argument("--port", type=int, default=8780, help="Bind port (default: 8780)")
    proxy_p.add_argument(
        "--upstream",
        default="http://127.0.0.1:11434/v1/chat/completions",
        help="Upstream OpenAI-compatible completions URL",
    )

    studio_p = sub.add_parser("studio", help="Launch EvoStudio 5-Act Web Supervision Console")
    studio_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    studio_p.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")

    args = parser.parse_args()
    if args.command == "studio":
        run_studio_server(host=args.host, port=args.port)
    elif args.command == "sandbox-bench":
        _print_sandbox_bench()
    elif args.command == "llm-bench":
        _print_llm_bench(model=args.model)
    elif args.command == "proxy":
        run_openai_guard_proxy(host=args.host, port=args.port, upstream_url=args.upstream)
    else:
        telemetry = build_demo_telemetry()
        print(json.dumps(telemetry, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
