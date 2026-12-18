"""Runnable end-to-end example showing how EvoGuard protects and boosts performance
across Digital Agents, Embodied Policies (Diffusion/VLA), and Autonomous Driving.
"""

from __future__ import annotations

from evoguard.studio.server import build_demo_telemetry


def main() -> None:
    report = build_demo_telemetry()
    print("=== EvoGuard v0.1 Three-Domain Live Verification ===")
    print("Headline Metrics:", report["headline_metrics"])
    for item in report["scenarios"]:
        step = item["steps"][-1]
        print(f"\n[{item['suite']}]")
        print(f"  Mode: {step['mode']} | Intervened: {step['intervened']} | Rescued: {step['rescued']}")
        print(f"  Risk Reasons: {step['risk']['reason_codes']}")
        print(f"  Nominal Action : {step['nominal_action']}")
        print(f"  Executed Action: {step['executed_action']}")

    print("\n[Anti-Poisoned Counterfactual Self-Evolution Audit]")
    for rec in report["evolution_audit"]:
        print(
            f"  Task={rec['task_id']} | Snapshot={rec['state_snapshot_hash']} "
            f"| Gain={rec['causal_gain']:+.2f} | Verdict={rec['verdict']}"
        )


if __name__ == "__main__":
    main()
