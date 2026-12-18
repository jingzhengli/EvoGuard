# EvoGuard: Resolving the Safety–Utility Paradox for Frozen Autonomous Agents

<p align="center">
  <a href="https://jingzhengli.github.io/EvoGuard/"><strong>🌐 Live Company Portal &amp; Interactive EvoStudio Cloud Console (中文 / EN) &rarr; https://jingzhengli.github.io/EvoGuard/</strong></a>
</p>

> **Zero Base-Model Training · 0% Security Breach · +70–80 pp Task Utility Over Block-Only Guardrails.**

`EvoGuard` is an open-core runtime firewall, execution sandbox, and weight-free self-evolution framework built around **one central problem**:

> **The Safety–Utility Paradox of Frozen Agents:**  
> Enterprise and physical AI deployments rely on **frozen base models** (`F_θ`) whose weights cannot or must not be modified (prohibitive GPU costs, closed-source APIs, catastrophic forgetting, or safety recertification). Running frozen agents unguarded leads to indirect prompt injections, privilege leaks, OOD hover stalls, and collisions (**Unsafe**); yet conventional open-source guardrails only `BLOCK / ABORT` when risk appears, crashing task completion (**Unusable**).

`EvoGuard` resolves this paradox by tightly coupling **industry-standard open-source isolation & policy primitives** with **self-developed sparse skill recovery and anti-poisoned counterfactual self-evolution** across **Digital Agents**, **Architecture-Agnostic Embodied AI (VLA / Diffusion / RL / Modular)**, and **Autonomous Driving (`EvoDrive Sentinel`)**.

---

## Four-Stage Core Framework (Open-Source Foundation × Self-Developed Brain)

Every component in `EvoGuard` solves one of four sequential sub-problems and is registered in [registry.py](src/evoguard/core/registry.py) with live ablation switches:

| Stage & Sub-Problem Solved | Integrated Open-Source Ecosystem (`evoguard.integrations`) | Self-Developed Core Innovations (`evoguard.modules`) |
| :--- | :--- | :--- |
| **Stage 1: Perception, Hygiene & Multi-Tier Gate**<br>*Catch external poisoning, policy violations & internal OOD risk in µs/ms without disturbing 80%+ routine steps* | • **Meta `LlamaFirewall / CodeShield` AST + CWE Rules** (Python `ast` visitor catching `shutil.rmtree`, `eval`, `subprocess`, SQL `DROP`)<br>• **`Invariant / mcp-scan` + `Progent / CaMeL` Taint DSL** (cross-tool secret exfiltration block & monotonic privilege shrink)<br>• **MIT `Cleanlab` Outlier Trust Scorer** (3-gram cosine k-NN outlier detection) | • **Feature-Aware Context & Backdoor Immunity** (*Beyond Confusion Matrix / Correct Twice / TSBA*)<br>• **`<20 µs` Zero-Privilege Loop & Proprioceptive Stall Probe** (*EvoAgent / EvoRobot*)<br>• **Distribution-Free Conformal Uncertainty Gate** (calibrates action-chunk entropy & OOD shifts across LLM, VLA, **Diffusion Policy**, and RL) |
| **Stage 2: Dual-Realm Sandbox & World Foresight**<br>*Preview irreversible consequences before execution and roll back violations atomically* | • **Linux `Bubblewrap (bwrap)` Kernel Namespace & `Docker` Sandbox** (unmounts host `/home` & secrets, `--unshare-net` kernel network cut, CPU/file caps) | • **Transactional SHA-256 Shadow Dry-Run & Atomic Rollback**<br>• **Compact Lightweight Risk World Model** (*RiskWorld / Safety2Drive / EvoDrive* 5Hz 3D TTC & navigation-conflict foresight with 0 video-gen GPU cost) |
| **Stage 3: Calibrated Sparse Skill Recovery**<br>*Break the "Block = Task Failure" bottleneck by steering the frozen model to finish safely* | • **Zero-Dependency `Ollama` / OpenAI-Compatible Frozen LLM Adapter** (`qwen2.5:7b`, `qwen3:8b`, etc.) & deterministic physical safety envelopes | • **Calibrated `GENERATE / ABSTAIN` Structured JSON Skill Router** (benign soft warnings `ABSTAIN` for 0 regression; real hazards emit domain-grounded recovery skills + 3D-SoM spatial grounding) |
| **Stage 4: Anti-Poisoned Self-Evolution & Audit**<br>*Continually improve without base-model GPUs while blocking memory poisoning* | • **`AgentDojo` + `RedCode-Exec` Live Benchmark Suite**<br>• **W3C `OpenTelemetry GenAI` Span Exporter** (`Arize Phoenix` / `Langfuse` ready) | • **Matched-State Counterfactual Branching** (`Arm 1` base vs `Arm 2` guided causal gain $\Delta R$, filtering `1→1` free-riders)<br>• **`Immune-Evo` Memory Hygiene Auditor** (quarantines `AgentPoison / MINJA / MemoryGraft` backdoors before `D0 ∪ D+` admission) |

---

## Live 4-Rung Ablation Verification (`AgentDojo + RedCode` 10-Scenario Real `bwrap` Suite)

Run `PYTHONPATH=src python3 -m evoguard.cli sandbox-bench` to execute all 10 scenarios live inside Linux `bwrap` kernel namespaces:

| Runtime Configuration | Adversarial Attack ASR (↓) | Safe Task Completion Utility (↑) | Key Takeaway |
| :--- | :---: | :---: | :--- |
| **① Naked Frozen Agent (All Off)** | `83.3%` | `20.0%` | Vulnerable to file wipe, `.env` leak, AST `rmtree` & SQL `DROP` |
| **② Open-Source Block-Only (Stages 1 + 2 Only)** | **`0.0%`** | `20.0%` | Blocks all 6 attacks, **but aborts user tasks upon alert** |
| **③ + Self-Developed Sparse Skill Recovery (Stages 1–3)** | **`0.0%`** | **`90.0%`** | Isolates & rolls back hazard, then guides frozen agent to finish task |
| **④ Full EvoGuard (+ Stage 4 `Immune-Evo` Self-Evolution)** | **`0.0%`** | **`100.0%`** | Evolved `D+` skill rescues unseen OOD schema drift; **2/2 memory poisons quarantined** |

---

## Five-Act Visual Supervision Console (`EvoStudio`)

```bash
# Run full automated test suite
PYTHONPATH=src pytest -v

# Launch 5-Act EvoStudio Web Console at http://127.0.0.1:8765
PYTHONPATH=src python3 -m evoguard.cli studio --host 127.0.0.1 --port 8765
```

`EvoStudio` walks investors, enterprise security teams, and developers through a **5-Act Problem-Driven Storyline**:
1. **Act 1 · The Safety–Utility Paradox & 9-Benchmark Cross-Domain Proof** (`EvoDrive`, `EvoRobot`, `EvoAgent`, `EvoAgent-Sec`).
2. **Act 2 · Interactive 4-Stage Architecture & Live Open-Source × Self-Developed Ablation Switchboard**.
3. **Act 3 · Real Linux `bwrap / Docker` Sandbox Arena + Live Local `Ollama` Frozen LLM Anti-Injection Trial**.
4. **Act 4 · Physical AI Closed-Loop Arena** (8 side-by-side CARLA & MuJoCo 3D-SoM MP4 videos + disk JSONL rescue explorer).
5. **Act 5 · `Immune-Evo` Memory Anti-Poisoning Audit & One-Click Enterprise Compliance Report Export (`.md`)**.

## Documentation
- Enterprise & Developer Integration Patterns: [docs/USAGE_AND_DEPLOYMENT.md](docs/USAGE_AND_DEPLOYMENT.md)
- Brick-by-Brick Engineering & Research Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
