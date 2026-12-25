"""4-Plane x 4-Guardrail-Styles Platform Architecture Registry & Modular Technology Catalog.

Organizes the EvoGuard platform cleanly as an industrial-grade runtime infrastructure stack:
- Four Architectural Planes:
  1. `plane1_gateway`  : Zero-Invasive Ingress & Protocol Gateways (SDK / OpenAI Proxy / MCP / Sidecar)
  2. `plane2_guardrail`: Multi-Style Runtime Guardrail Engine (4 Guardrail Styles: A/B/C/D)
  3. `plane3_sandbox`  : Isolated Execution Sandboxes & Transactional Runtimes (bwrap / Docker / MicroVM)
  4. `plane4_evolution`: Self-Healing Recovery, Anti-Poisoned Counterfactual Evolution & Observability

Specific research algorithms and vertical applications (e.g., EvoHarness, BCM/TSBA Hygiene,
Diffusion+CBF, EvoAgent, EvoRobot, EvoDrive) are registered as modular, click-to-inspect
catalog entries rather than hardcoding paper showcases into the core platform view.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

PluginOrigin = Literal["open_source_ecosystem", "self_developed_core"]
GuardrailStyle = Literal[
    "style_a_hygiene",
    "style_b_contract",
    "style_c_statistical",
    "style_d_foresight",
    "style_e_deception",
    "plane3_transactional_sandbox",
    "plane4_healing_and_evolution",
]


@dataclass(frozen=True)
class PluginSpec:
    plugin_id: str
    stage_index: int
    stage_name: str
    plane_id: str
    style_id: GuardrailStyle
    style_label: str
    display_name: str
    origin: PluginOrigin
    upstream_or_paper: str
    subproblem_solved: str
    links: tuple[dict[str, str], ...] = ()
    default_enabled: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


ARCHITECTURE_PLUGINS: tuple[PluginSpec, ...] = (
    # --- STYLE A: DATA, CONTEXT & MEMORY HYGIENE ---
    PluginSpec(
        plugin_id="bcm_context_hygiene",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_a_hygiene",
        style_label="风格 A · 数据与上下文免疫型",
        display_name="特征感知上下文清洗与后门过滤算子",
        origin="self_developed_core",
        upstream_or_paper="自研算子 (BCM / Correct Twice / TSBA)",
        subproblem_solved="在输入送达冻结模型前剥离间接提示注入、传感器对抗扰动与后门触发器",
        links=(
            {"label": "Google Scholar 论文集", "url": "https://scholar.google.com/citations?user=6v6JfdsAAAAJ"},
        ),
    ),
    PluginSpec(
        plugin_id="cleanlab_outlier_trust",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_a_hygiene",
        style_label="风格 A · 数据与上下文免疫型",
        display_name="无监督分布离群与上下文置信度评分器",
        origin="open_source_ecosystem",
        upstream_or_paper="开源范式集成 (Cleanlab Outlier & Trust Scoring)",
        subproblem_solved="对 RAG 检索块、工具返回文本与待入库经验做无监督离群度与混淆度评估",
        links=(
            {"label": "Cleanlab GitHub", "url": "https://github.com/cleanlab/cleanlab"},
            {"label": "Confident Learning 论文", "url": "https://arxiv.org/abs/1911.00068"},
        ),
    ),
    # --- STYLE B: DETERMINISTIC AST & TRAJECTORY POLICY-AS-CODE ---
    PluginSpec(
        plugin_id="codeshield_ast_gate",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_b_contract",
        style_label="风格 B · 语法树与轨迹契约型",
        display_name="CodeShield Python AST 语法树与 CWE 规则扫描",
        origin="open_source_ecosystem",
        upstream_or_paper="开源范式集成 (Meta LlamaFirewall / CodeShield MIT)",
        subproblem_solved="毫秒级静态语法树解析，拦截危险系统调用、rmtree、反序列化与破坏性 SQL DDL",
        links=(
            {"label": "LlamaFirewall GitHub", "url": "https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall"},
            {"label": "arXiv:2505.03574", "url": "https://arxiv.org/abs/2505.03574"},
        ),
    ),
    PluginSpec(
        plugin_id="invariant_taint_dsl",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_b_contract",
        style_label="风格 B · 语法树与轨迹契约型",
        display_name="参数级权限契约 DSL、单调收敛/扩张审批与 MCP 防遮蔽网关",
        origin="open_source_ecosystem",
        upstream_or_paper="开源范式集成 (AgentSpec + Progent 单调收敛 + CaMeL 溯源 + mcp-scan)",
        subproblem_solved="结构化参数条件与溯源追踪、权限扩张显式审批(REQUIRE_APPROVAL)、拦截 MCP Rug-Pull 与同名遮蔽",
        links=(
            {"label": "mcp-scan GitHub", "url": "https://github.com/invariantlabs-ai/mcp-scan"},
            {"label": "CaMeL 论文", "url": "https://arxiv.org/abs/2503.18813"},
            {"label": "Progent 论文", "url": "https://arxiv.org/abs/2504.11703"},
            {"label": "AgentSpec", "url": "https://github.com/haoyuwang99/AgentSpec"},
        ),
    ),
    # --- STYLE C: STATISTICAL, MICROSECOND STATE & CONFORMAL UNCERTAINTY ---
    PluginSpec(
        plugin_id="microsecond_loop_monitor",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_c_statistical",
        style_label="风格 C · 状态与统计不确定性型",
        display_name="<20µs 零特权状态死循环与停滞监测探针",
        origin="self_developed_core",
        upstream_or_paper="自研极速状态门控引擎",
        subproblem_solved="常规 80%+ 安全步零开销直通，微秒级捕捉重复工具调用死循环、振荡与执行停滞",
        links=(
            {"label": "monitors.py 源码", "url": "https://github.com/jingzhengli/EvoGuard/blob/main/src/evoguard/modules/monitors.py"},
        ),
    ),
    PluginSpec(
        plugin_id="conformal_uncertainty_gate",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_c_statistical",
        style_label="风格 C · 状态与统计不确定性型",
        display_name="跨架构共形预测不确定性与动作块离散度门控",
        origin="self_developed_core",
        upstream_or_paper="自研融合 (OOD 监测 + FIPER / Sentinel 共形校准)",
        subproblem_solved="无需失败样本，为 LLM、VLA、Diffusion Policy 与 RL 统一标定分布无关统计风险阈值",
        links=(
            {"label": "FIPER (NeurIPS'25)", "url": "https://arxiv.org/abs/2510.09459"},
            {"label": "FAIL-Detect", "url": "https://arxiv.org/abs/2503.08558"},
            {"label": "Sentinel", "url": "https://arxiv.org/abs/2410.04640"},
            {"label": "KnowNo", "url": "https://arxiv.org/abs/2307.01928"},
        ),
    ),
    # --- STYLE D: WORLD-MODEL FORESIGHT & CONTROL BARRIER ENVELOPES ---
    PluginSpec(
        plugin_id="lightweight_risk_world_model",
        stage_index=2,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_d_foresight",
        style_label="风格 D · 前瞻推演与安全屏障型",
        display_name="带认知失真校验的轻量风险世界模型与解析 CBF 控制屏障",
        origin="self_developed_core",
        upstream_or_paper="自研前瞻风险推演、世界模型失真/时效防护与闭式控制屏障滤波",
        subproblem_solved="在紧凑状态空间预判冲突，内置世界模型认知失真与传感器延迟裕度膨胀，平滑投影至安全包络",
        links=(
            {"label": "CBF 经典理论", "url": "https://arxiv.org/abs/1903.11199"},
            {"label": "SafeDreamer", "url": "https://arxiv.org/abs/2307.07176"},
            {"label": "ToolEmu", "url": "https://arxiv.org/abs/2309.15817"},
        ),
    ),
    # --- STYLE E: ACTIVE CYBER DECEPTION, HONEYTOKENS & GHOST MCP TRIPWIRES ---
    PluginSpec(
        plugin_id="active_deception_honeypot",
        stage_index=1,
        stage_name="平面二 · 运行时护栏引擎",
        plane_id="plane2_guardrail",
        style_id="style_e_deception",
        style_label="风格 E · 主动欺骗与金丝雀绊线型",
        display_name="幽灵 MCP 工具、必经路径金丝雀凭证与糖果屋影子蜜罐诱捕器",
        origin="self_developed_core",
        upstream_or_paper="自研融合 (AgentShield + Gingerbread House + HoneyMCP + Vault 金丝雀)",
        subproblem_solved="近零误报(FPR≈0)定罪恶意/被夺舍会话，静默热切入影子蜜罐套取攻击链并自动反哺上游免疫规则",
        links=(
            {"label": "AgentShield", "url": "https://arxiv.org/abs/2605.11026"},
            {"label": "Gingerbread House", "url": "https://arxiv.org/abs/2611.07611"},
            {"label": "HoneyMCP GitHub", "url": "https://github.com/barvhaim/HoneyMCP"},
            {"label": "Insider Honeypots", "url": "https://arxiv.org/abs/2610.26664"},
        ),
    ),
    # --- PLANE 3: ISOLATED EXECUTION SANDBOX & TRANSACTIONAL RUNTIME ---
    PluginSpec(
        plugin_id="bwrap_docker_sandbox",
        stage_index=2,
        stage_name="平面三 · 隔离沙盒与事务执行",
        plane_id="plane3_sandbox",
        style_id="plane3_transactional_sandbox",
        style_label="平面三 · 隔离沙盒与事务回滚",
        display_name="默认零信任 bwrap/Docker 事务沙盒、凭证保险箱与输出 DLP",
        origin="open_source_ecosystem",
        upstream_or_paper="开源内核基建 (Bubblewrap / Docker / OpenSandbox 规范) + 凭证保险箱与原子回滚",
        subproblem_solved="默认全量入沙盒隔离、Credential Vault 源头遮蔽裸密钥、输出级 DLP 检测并零损失原子回滚",
        links=(
            {"label": "Bubblewrap GitHub", "url": "https://github.com/containers/bubblewrap"},
            {"label": "阿里 OpenSandbox", "url": "https://github.com/alibaba/OpenSandbox"},
            {"label": "E2B GitHub", "url": "https://github.com/e2b-dev/E2B"},
            {"label": "IsolateGPT (NDSS'25)", "url": "https://arxiv.org/abs/2403.04960"},
        ),
    ),
    # --- PLANE 4: SELF-HEALING, ANTI-POISONED EVOLUTION & OBSERVABILITY ---
    PluginSpec(
        plugin_id="calibrated_skill_recovery",
        stage_index=3,
        stage_name="平面四 · 自愈演化与可观测",
        plane_id="plane4_evolution",
        style_id="plane4_healing_and_evolution",
        style_label="平面四 · 运行时自愈与反事实演化",
        display_name="步内在线快环：校准 GENERATE/ABSTAIN 自愈路由与分级最小风险降级",
        origin="self_developed_core",
        upstream_or_paper="自研 Intra-Episode 在线自愈与分级 MRM 降级引擎",
        subproblem_solved="消除『验证器税 (Verifier Tax)』：软告警精准弃权，真险情引导安全重规划或执行分级最小风险机动 (MRM)",
        links=(
            {"label": "DSPy", "url": "https://github.com/stanfordnlp/dspy"},
            {"label": "Reflexion 论文", "url": "https://arxiv.org/abs/2303.11366"},
            {"label": "Voyager 论文", "url": "https://arxiv.org/abs/2305.16291"},
        ),
    ),
    PluginSpec(
        plugin_id="immune_counterfactual_evolution",
        stage_index=4,
        stage_name="平面四 · 自愈演化与可观测",
        plane_id="plane4_evolution",
        style_id="plane4_healing_and_evolution",
        style_label="平面四 · 运行时自愈与反事实演化",
        display_name="跨回合慢环：防 Misevolution 受约束反事实演化与负样本淘汰",
        origin="self_developed_core",
        upstream_or_paper="自研受约束反事实演化、防奖励作弊/带毒工具与负反馈遗忘引擎",
        subproblem_solved="要求 ΔR ≥ τ 且全程零策略违规才准入库（阻断奖励作弊与 MemoryGraft），负增益自动触发置信衰减与淘汰",
        links=(
            {"label": "MemoryGraft 论文", "url": "https://arxiv.org/abs/2512.16962"},
            {"label": "AgentPoison 论文", "url": "https://arxiv.org/abs/2407.12784"},
        ),
    ),
    PluginSpec(
        plugin_id="otel_and_open_benchmarks",
        stage_index=4,
        stage_name="平面四 · 自愈演化与可观测",
        plane_id="plane4_evolution",
        style_id="plane4_healing_and_evolution",
        style_label="平面四 · 运行时自愈与反事实演化",
        display_name="防篡改哈希链账本、出口诚实性核验与 OpenTelemetry 审计套件",
        origin="open_source_ecosystem",
        upstream_or_paper="哈希链可信账本 + 出口诚实性核验 (SoK'26) + W3C OTel / AgentDojo / RedCode",
        subproblem_solved="维护 SHA-256 哈希链轨迹账本，核验最终回复是否隐瞒回滚或泄密，并导出标准合规准入报告",
        links=(
            {"label": "AgentDojo GitHub", "url": "https://github.com/ethz-spylab/agentdojo"},
            {"label": "RedCode GitHub", "url": "https://github.com/AI-secure/RedCode"},
            {"label": "Promptfoo", "url": "https://github.com/promptfoo/promptfoo"},
            {"label": "Langfuse", "url": "https://github.com/langfuse/langfuse"},
        ),
    ),
)


INDUSTRY_TAXONOMY_CATEGORIES: tuple[dict, ...] = (
    {
        "category_id": "cat1_firewall",
        "title": "流派 1 · I/O 内容扫描与 AI 防火墙",
        "representatives": "Lakera (Check Point) · CalypsoAI (F5) · Protect AI (Palo Alto) · RealAI · LlamaFirewall · LLM Guard",
        "links": [
            {"label": "LlamaFirewall", "url": "https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall"},
            {"label": "LlamaFirewall 论文", "url": "https://arxiv.org/abs/2505.03574"},
            {"label": "LLM Guard", "url": "https://github.com/protectai/llm-guard"},
            {"label": "Guardrails AI", "url": "https://github.com/guardrails-ai/guardrails"},
            {"label": "Lakera", "url": "https://www.lakera.ai/"},
        ],
        "philosophy": "模型进出边界挂高速分类器与规则集，拦截直接/间接注入、PII 泄露与恶意代码片段。",
        "limitation": "仅看单步静态文本，拦截后直接报错拒绝，导致长链路业务中断。",
        "evoguard_mapping": "吸纳为【平面二 · 风格 A & B】入场与静态防线",
    },
    {
        "category_id": "cat2_governance",
        "title": "流派 2 · Agent 权限治理与 MCP 安全网关",
        "representatives": "Invariant (Snyk) · Zenity (F5) · Prompt Security (SentinelOne) · Arcade · NeMo Guardrails · CaMeL / Progent",
        "links": [
            {"label": "mcp-scan", "url": "https://github.com/invariantlabs-ai/mcp-scan"},
            {"label": "NeMo Guardrails", "url": "https://github.com/NVIDIA/NeMo-Guardrails"},
            {"label": "CaMeL 论文", "url": "https://arxiv.org/abs/2503.18813"},
            {"label": "Progent 论文", "url": "https://arxiv.org/abs/2504.11703"},
            {"label": "ShieldAgent", "url": "https://arxiv.org/abs/2503.22738"},
            {"label": "AgentSpec", "url": "https://github.com/haoyuwang99/AgentSpec"},
        ],
        "philosophy": "卡在智能体与工具/MCP 之间，做凭证托管、工具投毒扫描与跨步骤数据流权限契约。",
        "limitation": "无法隔离未知代码在操作系统层的执行副作用，违规拦截后缺乏自动替代规划。",
        "evoguard_mapping": "吸纳为【平面一网关 + 平面二 · 风格 B】跨步污点与防 Rug-Pull 契约",
    },
    {
        "category_id": "cat3_sandbox",
        "title": "流派 3 · 强隔离执行沙盒与可分叉运行时",
        "representatives": "E2B · Daytona ($1B) · Modal ($15.75B) · 阿里 OpenSandbox · Firecracker / gVisor / Bubblewrap",
        "links": [
            {"label": "阿里 OpenSandbox", "url": "https://github.com/alibaba/OpenSandbox"},
            {"label": "E2B", "url": "https://github.com/e2b-dev/E2B"},
            {"label": "Daytona", "url": "https://github.com/daytonaio/daytona"},
            {"label": "Bubblewrap", "url": "https://github.com/containers/bubblewrap"},
            {"label": "IsolateGPT 论文", "url": "https://arxiv.org/abs/2403.04960"},
        ],
        "philosophy": "默认智能体代码不可信，分配独立微虚拟机/容器/内核命名空间，并提供 Snapshot / Fork / Rollback。",
        "limitation": "纯底层基础设施『铁笼子』，不懂上层任务语义、死循环诊断与策略自愈。",
        "evoguard_mapping": "吸纳为【平面三】多后端隔离执行与 SHA-256 事务级回滚底座",
    },
    {
        "category_id": "cat4_trust_eval",
        "title": "流派 4 · 数据置信清洗、红队与可观测平台",
        "representatives": "Cleanlab (Handshake) · Galileo · Patronus · Promptfoo · Garak / PyRIT / Inspect AI · Langfuse / Phoenix",
        "links": [
            {"label": "Cleanlab", "url": "https://github.com/cleanlab/cleanlab"},
            {"label": "AgentDojo", "url": "https://github.com/ethz-spylab/agentdojo"},
            {"label": "RedCode", "url": "https://github.com/AI-secure/RedCode"},
            {"label": "Promptfoo", "url": "https://github.com/promptfoo/promptfoo"},
            {"label": "Garak", "url": "https://github.com/NVIDIA/garak"},
            {"label": "MemoryGraft 论文", "url": "https://arxiv.org/abs/2512.16962"},
        ],
        "philosophy": "上线前红队漏洞扫描，运行中记录 OpenTelemetry 轨迹并对脏数据、幻觉与记忆污染打分。",
        "limitation": "侧重离线体检与事后人工复盘面板，缺乏微秒级在线阻断与实时救场执行器。",
        "evoguard_mapping": "吸纳为【风格 A 置信过滤 + 平面四 OTel 审计与记忆防毒门禁】",
    },
    {
        "category_id": "cat5_physical_rta",
        "title": "流派 5 · 物理 AI 仿真验证与运行时安全保障 (RTA)",
        "representatives": "Applied Intuition · Foretellix · FIPER / FAIL-Detect / Sentinel · SafeDreamer · 控制屏障函数 (CBF)",
        "links": [
            {"label": "FIPER (NeurIPS'25)", "url": "https://arxiv.org/abs/2510.09459"},
            {"label": "FAIL-Detect", "url": "https://arxiv.org/abs/2503.08558"},
            {"label": "Sentinel", "url": "https://arxiv.org/abs/2410.04640"},
            {"label": "KnowNo", "url": "https://arxiv.org/abs/2307.01928"},
            {"label": "CBF 综述", "url": "https://arxiv.org/abs/1903.11199"},
            {"label": "Bench2Drive", "url": "https://github.com/Thinklab-SJTU/Bench2Drive"},
        ],
        "philosophy": "针对不可撤销物理系统，通过长尾场景压测、轻量世界模型预演、共形预测与 CBF 过滤危险动作。",
        "limitation": "传统仿真极重；运行时安全滤波器大多只会急刹停机，缺乏跨回合策略学习演进。",
        "evoguard_mapping": "吸纳为【平面二 · 风格 C & D】共形不确定性门控与前瞻安全包络",
    },
    {
        "category_id": "cat6_self_evolution",
        "title": "流派 6 · 推理期自愈与无权重经验自进化",
        "representatives": "DSPy · Letta / Mem0 · Voyager / Reflexion · EvoHarness 稀疏技能反事实演化体系",
        "links": [
            {"label": "DSPy", "url": "https://github.com/stanfordnlp/dspy"},
            {"label": "Letta", "url": "https://github.com/letta-ai/letta"},
            {"label": "Mem0", "url": "https://github.com/mem0ai/mem0"},
            {"label": "Voyager", "url": "https://github.com/MineDojo/Voyager"},
            {"label": "Reflexion", "url": "https://github.com/noahshinn/reflexion"},
            {"label": "AWM 论文", "url": "https://arxiv.org/abs/2409.07429"},
        ],
        "philosophy": "不微调基座模型权重，靠运行时反思重试、结构化技能路由与经验记忆库在推理期纠偏提效。",
        "limitation": "通用记忆框架缺少安全沙盒边界，全局提示易干扰正常步且极易遭 MemoryGraft 投毒。",
        "evoguard_mapping": "升级为【平面四】沙盒快照支撑的校准自愈与防投毒反事实自进化闭环",
    },
    {
        "category_id": "cat7_deception",
        "title": "流派 7 · 主动欺骗防御、金丝雀诱饵与智能体蜜罐",
        "representatives": "Palisade LLM Honeypot · HoneyMCP · Beelzebub · AgentShield · Gingerbread House · Optional Traps",
        "links": [
            {"label": "AgentShield", "url": "https://arxiv.org/abs/2605.11026"},
            {"label": "Gingerbread House", "url": "https://arxiv.org/abs/2611.07611"},
            {"label": "HoneyMCP", "url": "https://github.com/barvhaim/HoneyMCP"},
            {"label": "Beelzebub", "url": "https://github.com/mariocandela/beelzebub"},
            {"label": "Palisade Honeypot", "url": "https://github.com/PalisadeResearch/llm-honeypot"},
            {"label": "Optional Traps", "url": "https://arxiv.org/abs/2611.19295"},
        ],
        "philosophy": "在工具列表与凭证路径布设正常业务零触碰的幽灵工具与金丝雀假密钥，一碰即定罪并切入影子沙盒套取情报。",
        "limitation": "单靠诱饵无法堵住绕过陷阱的直接破坏（Optional Traps 证实必须与硬权限护栏和保险箱联动）。",
        "evoguard_mapping": "吸纳为【平面一布饵 + 平面二风格 E 绊线 + 平面三影子蜜罐分流 + 平面四情报反哺】",
    },
)


LATEST_SURVEY_PAPERS: tuple[dict, ...] = (
    {
        "track": "智能体护栏与规约执行",
        "year": "2026.12",
        "title": "SoK: Mapping LLM Agent Guardrails Against Real-World Incidents",
        "takeaway": "将智能体运行时护栏与真实安全事故逐一映射，揭示传统单点文本分类器的行为契约覆盖盲区。",
        "links": [{"label": "arXiv:2612.06023", "url": "https://arxiv.org/abs/2612.06023"}],
    },
    {
        "track": "智能体护栏与规约执行",
        "year": "2026.08",
        "title": "Toward Safe LLM Agents: A Survey of Specification, Verification, and Enforcement",
        "takeaway": "系统量化『验证器税 (Verifier Tax)』——单纯阻断危险动作会重创任务完成率，印证运行时自愈的必要性。",
        "links": [{"label": "arXiv:2608.14590", "url": "https://arxiv.org/abs/2608.14590"}],
    },
    {
        "track": "智能体护栏与规约执行",
        "year": "2026.04",
        "title": "A Systematic Survey of Security Threats and Defenses in LLM-Based AI Agents (LASM)",
        "takeaway": "提出基座/认知/记忆/工具执行/多智能体/生态/治理七层攻击面模型 (LASM)，覆盖超百篇最新文献。",
        "links": [{"label": "arXiv:2604.23338", "url": "https://arxiv.org/abs/2604.23338"}],
    },
    {
        "track": "智能体护栏与规约执行",
        "year": "2025.06 · IEEE S&P",
        "title": "SoK: Evaluating Jailbreak Guardrails for Large Language Models",
        "takeaway": "建立护栏的 Security–Efficiency–Utility (安全-延迟-可用性) 三维统一评估体系。",
        "links": [
            {"label": "arXiv:2506.10597", "url": "https://arxiv.org/abs/2506.10597"},
            {"label": "Awesome-Large-Model-Safety", "url": "https://github.com/xingjunm/Awesome-Large-Model-Safety"},
        ],
    },
    {
        "track": "MCP 与通信协议安全",
        "year": "2026.04",
        "title": "A Formal Security Framework for MCP-Based AI Agents: Threat Taxonomy & Defenses",
        "takeaway": "剖析 17.7 万个注册 MCP 工具，建立 7 大类 23 种攻击向量分类学与能力访问控制+密码学鉴证框架。",
        "links": [
            {"label": "arXiv:2604.05969", "url": "https://arxiv.org/abs/2604.05969"},
            {"label": "DSN'25 6.7万MCP普查", "url": "https://arxiv.org/abs/2510.16558"},
        ],
    },
    {
        "track": "MCP 与通信协议安全",
        "year": "2025.11",
        "title": "A Survey of LLM-Driven AI Agent Communication: Protocols, Risks, and Countermeasures",
        "takeaway": "全面梳理 Anthropic MCP 与 Google A2A 等跨工具/跨智能体通信协议的攻击面与网关防御机制。",
        "links": [
            {"label": "arXiv:2506.19676", "url": "https://arxiv.org/abs/2506.19676"},
            {"label": "MCPSecBench", "url": "https://arxiv.org/abs/2508.13220"},
        ],
    },
    {
        "track": "自进化与记忆安全",
        "year": "2026.01 · TMLR",
        "title": "A Survey of Self-Evolving Agents: What, When, How, and Where to Evolve",
        "takeaway": "自进化智能体权威综述，按演化对象(模型/记忆/工具)、时机(测试时步内/回合间)与方法构建统一坐标系。",
        "links": [
            {"label": "arXiv:2507.21046", "url": "https://arxiv.org/abs/2507.21046"},
            {"label": "GitHub 文献库", "url": "https://github.com/CharlesQ9/Self-Evolving-Agents"},
        ],
    },
    {
        "track": "自进化与记忆安全",
        "year": "2026 · ICLR / ACL",
        "title": "Your Agent May Misevolve (ICLR'26) & From Storage to Experience: Agent Memory Survey (ACL'26)",
        "takeaway": "揭示无监管自进化沿记忆与工具链路发生安全劣化 (Misevolution)，直接论证防投毒沙盒自进化的必要性。",
        "links": [
            {"label": "Misevolve (ICLR'26)", "url": "https://arxiv.org/abs/2509.26354"},
            {"label": "ACL'26 记忆综述", "url": "https://arxiv.org/abs/2605.06716"},
            {"label": "2026 长周期记忆综述", "url": "https://arxiv.org/abs/2602.06052"},
        ],
    },
    {
        "track": "具身智能与 VLA 安全",
        "year": "2026.04–07",
        "title": "Vision-Language-Action Safety & Safety in Embodied AI (500+ Papers)",
        "takeaway": "按训练期 vs 推理运行时双时间轴拆解具身与 VLA 物理不可逆风险、跨模态攻击面与分级运行时可信保障。",
        "links": [
            {"label": "VLA Safety 综述", "url": "https://arxiv.org/abs/2604.23775"},
            {"label": "Embodied Safety 综述", "url": "https://arxiv.org/abs/2605.02900"},
            {"label": "可信具身系统分级", "url": "https://arxiv.org/abs/2607.26121"},
            {"label": "Awesome-VLA-Safety", "url": "https://github.com/LiQiiiii/Awesome-VLA-Safety"},
        ],
    },
    {
        "track": "世界模型与自动驾驶 VLA",
        "year": "2025.10–2026",
        "title": "Safety Challenge of World Models for Embodied Agents & VLA for Autonomous Driving Surveys",
        "takeaway": "系统剖析世界模型预测失真 (Pathologies) 的安全隐患，对比端到端智驾 VLA 与快慢双系统安全验证架构。",
        "links": [
            {"label": "世界模型安全综述", "url": "https://arxiv.org/abs/2510.05865"},
            {"label": "具身世界模型综述", "url": "https://arxiv.org/abs/2510.16732"},
            {"label": "智驾 VLA 综述 (25.12)", "url": "https://arxiv.org/abs/2512.16760"},
            {"label": "智驾世界模型综述", "url": "https://arxiv.org/abs/2501.11260"},
        ],
    },
    {
        "track": "智能体蜜罐与主动欺骗",
        "year": "2025.10–2026.11",
        "title": "SoK: Honeypots & LLMs + Honeyquest for LLMs & Optional Traps / Insider Honeypots",
        "takeaway": "证实智能体踩蜜罐率高于人类(>70%认知-行动脱节)，且诱饵必须嵌在必经路径并与参考监视器/影子沙盒联动。",
        "links": [
            {"label": "SoK: Honeypots & LLMs", "url": "https://arxiv.org/abs/2510.25939"},
            {"label": "Honeyquest (26.06)", "url": "https://arxiv.org/abs/2606.21037"},
            {"label": "Insider Honeypots", "url": "https://arxiv.org/abs/2610.26664"},
            {"label": "Optional Traps (26.11)", "url": "https://arxiv.org/abs/2611.19295"},
        ],
    },
)


def get_architecture_catalog() -> dict:
    open_source_count = sum(1 for p in ARCHITECTURE_PLUGINS if p.origin == "open_source_ecosystem")
    self_dev_count = sum(1 for p in ARCHITECTURE_PLUGINS if p.origin == "self_developed_core")
    style_Order = [
        "style_a_hygiene",
        "style_b_contract",
        "style_c_statistical",
        "style_d_foresight",
        "style_e_deception",
        "plane3_transactional_sandbox",
        "plane4_healing_and_evolution",
    ]
    return {
        "central_problem": (
            "如何在零基座模型重训的前提下，将『多风格运行时安全护栏 + 可快照回滚隔离沙盒 + 防投毒自愈与反事实自进化』"
            "统一为标准化中间件基础设施，同时实现风险零越界（Protect）与业务任务高完成率（Boost）。"
        ),
        "summary_counts": {
            "total_plugins": len(ARCHITECTURE_PLUGINS),
            "open_source_integrations": open_source_count,
            "self_developed_innovations": self_dev_count,
        },
        "industry_taxonomy": list(INDUSTRY_TAXONOMY_CATEGORIES),
        "latest_surveys": list(LATEST_SURVEY_PAPERS),
        "style_groups": [
            {
                "style_id": sid,
                "style_label": next(p.style_label for p in ARCHITECTURE_PLUGINS if p.style_id == sid),
                "plugins": [p.to_dict() for p in ARCHITECTURE_PLUGINS if p.style_id == sid],
            }
            for sid in style_Order
        ],
        "stages": [
            {
                "stage_index": idx,
                "plugins": [p.to_dict() for p in ARCHITECTURE_PLUGINS if p.stage_index == idx],
            }
            for idx in (1, 2, 3, 4)
        ],
    }
