# 全流派开源项目、顶会论文与商业公司参考索引 (Verified Reference Directory)

本索引汇总了 **AI 智能体运行时安全护栏、隔离沙盒与无权重自进化** 六大技术流派的核心开源仓库、顶会论文与商业标杆，供深入阅读与生态扩展对照。

---

## 流派 1 · I/O 内容扫描与 AI 防火墙 (Input/Output Scanners & Firewalls)
- **Meta `LlamaFirewall` (`PromptGuard 2` + `AlignmentCheck` + `CodeShield`)**
  - GitHub: https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall
  - Paper (*LlamaFirewall: An open source guardrail system for building secure AI agents*): https://arxiv.org/abs/2505.03574
- **Protect AI `LLM Guard`**: https://github.com/protectai/llm-guard ｜ Website: https://protectai.com/
- **`Guardrails AI`**: https://github.com/guardrails-ai/guardrails
- **Commercial Firewalls**: [Lakera](https://www.lakera.ai/) ｜ [CalypsoAI](https://calypsoai.com/) ｜ [RealAI 瑞莱智慧](https://www.realai.ai/)

---

## 流派 2 · Agent 权限治理、轨迹 DSL 与 MCP 安全网关 (Agentic Governance & Policy-as-Code)
- **Invariant Labs `mcp-scan` & `Invariant Guardrails`**
  - `mcp-scan` GitHub: https://github.com/invariantlabs-ai/mcp-scan
  - `invariant` DSL GitHub: https://github.com/invariantlabs-ai/invariant ｜ Website: https://invariantlabs.ai/
- **Google DeepMind `CaMeL`** (*Defeating Prompt Injections by Design*)
  - Paper: https://arxiv.org/abs/2503.18813 ｜ Code: https://github.com/google-research/camel-prompt-injection
- **UC Berkeley `Progent`** (*Progent: Programmable Privilege Control for LLM Agents*)
  - Paper: https://arxiv.org/abs/2504.11703 ｜ Code: https://github.com/sunblaze-ucb/progent
- **`AgentSpec`** (*Customizable Runtime Enforcement for Safe and Reliable LLM Agents*)
  - Paper: https://arxiv.org/abs/2503.18666 ｜ Code: https://github.com/haoyuwang99/AgentSpec
- **`ShieldAgent`** (*Shielding Agents via Verifiable Safety Policy Reasoning*, ICML 2025)
  - Paper: https://arxiv.org/abs/2503.22738 ｜ Project Page: https://shieldagent-aiguard.github.io/
- **NVIDIA `NeMo Guardrails`** (Colang)
  - GitHub: https://github.com/NVIDIA/NeMo-Guardrails ｜ Paper: https://arxiv.org/abs/2310.10501
- **Policy Engines**: AWS [Cedar](https://github.com/cedar-policy/cedar) ｜ [Open Policy Agent (OPA)](https://github.com/open-policy-agent/opa)
- **Commercial Governance**: [Zenity](https://zenity.io/) ｜ [Prompt Security](https://www.prompt.security/) ｜ [Arcade.dev](https://www.arcade.dev/)

---

## 流派 3 · 强隔离执行沙盒与可分叉运行时 (Isolated Sandboxes & Forkable Runtimes)
- **Alibaba `OpenSandbox`**: https://github.com/alibaba/OpenSandbox
- **`E2B` (Firecracker MicroVM Sandbox)**: https://github.com/e2b-dev/E2B ｜ Website: https://e2b.dev/
- **`Daytona` (Forkable Agent Infrastructure)**: https://github.com/daytonaio/daytona ｜ Website: https://www.daytona.io/
- **Kernel & Virtualization Isolation Primitives**:
  - Linux `Bubblewrap (bwrap)`: https://github.com/containers/bubblewrap
  - Google `gVisor`: https://github.com/google/gvisor
  - AWS `Firecracker`: https://github.com/firecracker-microvm/firecracker
- **Agent Execution & Isolation Architecture**:
  - **`IsolateGPT / SecGPT`** (NDSS 2025): [arXiv:2403.04960](https://arxiv.org/abs/2403.04960) ｜ [GitHub](https://github.com/llm-platform-security/SecGPT/tree/IsolateGPT-AE)
  - **`SWE-ReX`**: https://github.com/SWE-agent/SWE-ReX ｜ **`OpenHands`**: https://github.com/All-Hands-AI/OpenHands

---

## 流派 4 · 数据置信清洗、红队评测、记忆投毒与可观测 (Data Trust, Eval & Observability)
- **`Cleanlab`** (*Confident Learning*)
  - GitHub: https://github.com/cleanlab/cleanlab ｜ Paper: https://arxiv.org/abs/1911.00068 ｜ Website: https://cleanlab.ai/
- **Agent Security Benchmarks**:
  - **`AgentDojo`**: [GitHub](https://github.com/ethz-spylab/agentdojo) ｜ [arXiv:2406.13352](https://arxiv.org/abs/2406.13352)
  - **`RedCode`**: [GitHub](https://github.com/AI-secure/RedCode) ｜ [arXiv:2411.07781](https://arxiv.org/abs/2411.07781)
- **Agent Memory & Experience Poisoning**:
  - **`AgentPoison`**: https://arxiv.org/abs/2407.12784
  - **`MemoryGraft`**: https://arxiv.org/abs/2512.16962
- **Red-Teaming & OpenTelemetry Observability**:
  - **`Promptfoo`**: https://github.com/promptfoo/promptfoo
  - **NVIDIA `Garak`**: https://github.com/NVIDIA/garak
  - **Microsoft `PyRIT`**: https://github.com/Azure/PyRIT
  - **UK AISI `Inspect AI`**: https://github.com/UKGovernmentBEIS/inspect_ai
  - **`Langfuse`**: https://github.com/langfuse/langfuse ｜ **`Arize Phoenix`**: https://github.com/Arize-ai/phoenix

---

## 流派 5 · 物理 AI 仿真验证与运行时安全保障 (Physical AI V&V & Runtime Assurance)
- **`FIPER`** (NeurIPS 2025, *Failure Prediction at Runtime for Generative Robot Policies*): https://arxiv.org/abs/2510.09459
- **`FAIL-Detect`** (*Uncertainty-Aware Runtime Failure Detection for Imitation Learning Policies*): https://arxiv.org/abs/2503.08558
- **`Sentinel`** (*Unpacking Failure Modes of Generative Policies: Runtime Monitoring of Consistency and Progress*): https://arxiv.org/abs/2410.04640
- **`KnowNo`** (CoRL 2023, *Robots That Ask For Help: Uncertainty Alignment for LLM Planners*): https://arxiv.org/abs/2307.01928
- **World-Model Safety Foresight & Control Barrier Functions (CBF)**:
  - *Control Barrier Functions: Theory and Applications* (Ames et al.): https://arxiv.org/abs/1903.11199
  - **`SafeDreamer`**: https://arxiv.org/abs/2307.07176
  - **`WebDreamer`**: https://arxiv.org/abs/2411.06559
  - **`ToolEmu`**: [arXiv:2309.15817](https://arxiv.org/abs/2309.15817) ｜ [GitHub](https://github.com/ryoungj/ToolEmu)
- **Closed-Loop Benchmarks**: [`Bench2Drive`](https://github.com/Thinklab-SJTU/Bench2Drive) ｜ [`LIBERO`](https://github.com/Lifelong-Robot-Learning/LIBERO)

---

## 流派 6 · 推理期自愈与无权重经验自进化 (Inference-Time Recovery & Self-Evolution)
- **`DSPy`**: https://github.com/stanfordnlp/dspy
- **`Letta` (MemGPT)**: https://github.com/letta-ai/letta ｜ **`Mem0`**: https://github.com/mem0ai/mem0
- **`Voyager`**: [GitHub](https://github.com/MineDojo/Voyager) ｜ [arXiv:2305.16291](https://arxiv.org/abs/2305.16291)
- **`Reflexion`**: [GitHub](https://github.com/noahshinn/reflexion) ｜ [arXiv:2303.11366](https://arxiv.org/abs/2303.11366)
- **`ExpeL`**: https://arxiv.org/abs/2308.10144
- **`AWM` (Agent Workflow Memory)**: https://arxiv.org/abs/2409.07429
