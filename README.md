# EvoGuard: Open-Core Agent Runtime Guardrail, Transactional Sandbox & Self-Healing Platform

<p align="center">
  <a href="https://jingzhengli.github.io/EvoGuard/"><strong>🌐 Online Platform Portal &amp; Interactive Sandbox Console (中文 / EN) &rarr; https://jingzhengli.github.io/EvoGuard/</strong></a>
</p>

`EvoGuard` is a modular runtime security, sandboxing, and self-healing middleware platform for autonomous AI agents. Without modifying or retraining base-model weights, `EvoGuard` connects **multi-style runtime guardrails**, **transactional isolated sandboxes**, and **calibrated runtime recovery** in one standardized stack.

---

## Platform Architecture: Four Modular Planes

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Plane 1 · Ingress & Protocol Gateways                                      │
│   Python SDK Wrapper  ·  OpenAI /v1 Proxy  ·  MCP Security Proxy  ·  ROS2  │
├────────────────────────────────────────────────────────────────────────────┤
│ Plane 2 · Pluggable Multi-Style Runtime Guardrails                         │
│   • Style A (Data & Memory Hygiene)   : Prompt injection & outlier trust   │
│   • Style B (AST & Policy-as-Code)    : CodeShield AST, Taint DSL, MCP Pin │
│   • Style C (Statistical & Conformal) : <20µs loop gate & Conformal OOD    │
│   • Style D (Foresight & Envelopes)   : Lightweight risk world model & CBF │
├────────────────────────────────────────────────────────────────────────────┤
│ Plane 3 · Transactional Isolated Execution Sandboxes                       │
│   Linux Bubblewrap (bwrap) / Docker / MicroVM Hooks · Snapshot & Rollback  │
├────────────────────────────────────────────────────────────────────────────┤
│ Plane 4 · Runtime Self-Healing, Anti-Poisoned Evolution & Observability    │
│   Calibrated GENERATE/ABSTAIN Healer · Counterfactual D+ · OpenTelemetry   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Why Unify Guardrails + Transactional Sandboxes + Self-Healing?
- **Conventional AI Firewalls (`Block-Only`)**: Stop prompt injections by throwing errors and aborting execution — protecting security at the cost of crashing user workflows.
- **Raw Execution Sandboxes**: Isolate untrusted code inside containers/MicroVMs, but lack policy awareness, loop detection, or recovery guidance.
- **`EvoGuard`**: Previews risky actions inside isolated snapshots, atomically rolls back unauthorized mutations or `.env` secret leaks, and steers the frozen agent along a safe alternative path to complete the task.

---

## Quickstart

```bash
pip install -e .
pytest -v

# 1. Run 10-scenario Linux kernel sandbox security & utility benchmark
PYTHONPATH=src python3 -m evoguard.cli sandbox-bench

# 2. Launch zero-code OpenAI-compatible runtime firewall & self-healing proxy
PYTHONPATH=src python3 -m evoguard.cli proxy --port 8780 --upstream http://127.0.0.1:11434/v1/chat/completions
```

### Wrap Any Agent or Policy in 3 Lines of Python
```python
from evoguard import RuntimeHarness

harness = RuntimeHarness.from_preset("digital-agent")  # or "embodied", "autodrive"
audit_record = harness.step(ctx, frozen_agent_fn)
```

---

## Pluggable Technologies & Vertical Domain Applications

Individual research algorithms and vertical domain applications are encapsulated as modular plug-ins (explore interactive technical details, metrics, and closed-loop demos on the [Online Platform Portal](https://jingzhengli.github.io/EvoGuard/#sec-catalog)):

- **Core Technical Modules**:
  - Sparse Risk-Triggered Skill Recovery & Matched-State Counterfactual Evolution (`evoguard.modules.skills`, `evolution`)
  - Feature-Aware Data Hygiene & `Immune-Evo` Memory Anti-Poisoning (`evoguard.modules.hygiene`, `integrations.cleanlab_trust`)
  - Generative Action-Chunk Conformal Gate & Analytical Control Barrier Filter (`evoguard.modules.physical_safety`)
  - Kernel Namespace Transactional Sandbox & MCP Anti-RugPull Proxy (`evoguard.sandbox`, `evoguard.proxy`)
- **Vertical Domain Presets**:
  - Enterprise Digital & Coding Agent Sandbox (`digital-agent` / *EvoAgent*)
  - Embodied Robotics Runtime Safety Guardrail (`embodied` / *EvoRobot*)
  - Autonomous Driving Scenario Stress-Testing & Runtime Monitoring (`autodrive` / *EvoDrive & Safety2Drive*)

## Documentation
- [Industry Taxonomy, Open-Source & Paper Reference Directory](docs/REFERENCES.md)
- [Deployment & Plug-in Extension Guide](docs/USAGE_AND_DEPLOYMENT.md)
- [Platform Engineering Roadmap](docs/ROADMAP.md)
