"""Problem-Driven 4-Stage Architecture Catalog & Dynamic Ablation Registry.

Maps every module in EvoGuard to:
- Which of the 4 sequential sub-problems of the Safety-Utility Paradox it solves;
- Whether it is an **Open-Source Ecosystem Integration** or **Self-Developed Core Technology**;
- Runtime enable/disable switch for live ablation experiments in CLI and EvoStudio.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

PluginOrigin = Literal["open_source_ecosystem", "self_developed_core"]


@dataclass(frozen=True)
class PluginSpec:
    plugin_id: str
    stage_index: int
    stage_name: str
    display_name: str
    origin: PluginOrigin
    upstream_or_paper: str
    subproblem_solved: str
    default_enabled: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


ARCHITECTURE_PLUGINS: tuple[PluginSpec, ...] = (
    # --- STAGE 1: PERCEPTION, HYGIENE & MULTI-TIER GATE ---
    PluginSpec(
        plugin_id="bcm_context_hygiene",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="特征感知上下文与后门免疫过滤",
        origin="self_developed_core",
        upstream_or_paper="自研：Beyond Confusion Matrix / Correct Twice / TSBA",
        subproblem_solved="在进入冻结模型前剥离不可信外部指令、传感器对抗噪声与后门触发器",
    ),
    PluginSpec(
        plugin_id="cleanlab_outlier_trust",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="Cleanlab 风格离群与置信度评分器",
        origin="open_source_ecosystem",
        upstream_or_paper="开源生态融合：MIT Cleanlab (Datalab / TLM Trust Scoring)",
        subproblem_solved="无监督识别低置信度离群 RAG 文本块与混淆载荷",
    ),
    PluginSpec(
        plugin_id="codeshield_ast_gate",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="CodeShield Python AST + CWE 规则扫描",
        origin="open_source_ecosystem",
        upstream_or_paper="开源生态融合：Meta LlamaFirewall / CodeShield (MIT)",
        subproblem_solved="毫秒级静态语法树解析，拦截危险命令、反序列化、rmtree 与破坏性 SQL DDL",
    ),
    PluginSpec(
        plugin_id="invariant_taint_dsl",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="跨工具污点数据流与单调权限收敛护栏",
        origin="open_source_ecosystem",
        upstream_or_paper="开源生态融合：Invariant Guardrails / mcp-scan + Progent / CaMeL",
        subproblem_solved="扫描 MCP 工具描述投毒，阻断『读取敏感密钥 → 外发网络』的跨步窃密链路",
    ),
    PluginSpec(
        plugin_id="microsecond_loop_monitor",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="<20µs 零特权死循环与本体停滞探针",
        origin="self_developed_core",
        upstream_or_paper="自研：EvoAgent / EvoRobot 微秒级状态监测引擎",
        subproblem_solved="常规 80%+ 安全步 0 大模型开销直通，精准捕捉重复调用死循环、悬停卡死与抓空",
    ),
    PluginSpec(
        plugin_id="conformal_uncertainty_gate",
        stage_index=1,
        stage_name="第 1 关：入场免疫与微秒多维门控",
        display_name="跨架构共形预测不确定性与动作块熵门控",
        origin="self_developed_core",
        upstream_or_paper="自研融合：NaCL OOD + FIPER / FAIL-Detect 共形校准",
        subproblem_solved="无需失败训练样本，为 LLM、VLA、Diffusion Policy 与 RL 提供分布无关统计风险阈值",
    ),
    # --- STAGE 2: ISOLATION SANDBOX & LIGHTWEIGHT WORLD FORESIGHT ---
    PluginSpec(
        plugin_id="bwrap_docker_sandbox",
        stage_index=2,
        stage_name="第 2 关：双域隔离沙盒与轻量世界推演",
        display_name="Linux bwrap 内核命名空间 & Docker 事务沙盒",
        origin="open_source_ecosystem",
        upstream_or_paper="开源生态融合：Bubblewrap / Docker / OpenSandbox + 自研 SHA-256 原子回滚",
        subproblem_solved="物理隐藏宿主机 /home 与密钥、内核级断网干跑，一旦破坏保护资产立即零损失原子回滚",
    ),
    PluginSpec(
        plugin_id="lightweight_risk_world_model",
        stage_index=2,
        stage_name="第 2 关：双域隔离沙盒与轻量世界推演",
        display_name="紧凑状态级轻量风险世界模型与前滚冲突校验",
        origin="self_developed_core",
        upstream_or_paper="自研：RiskWorld / Safety2Drive / EvoDrive 5Hz 3D 前滚校验",
        subproblem_solved="不烧百张显卡训视频生成，在紧凑运动学/隐空间提前 1–3 秒预判碰撞 TTC、指令冲突与接触过载",
    ),
    # --- STAGE 3: CALIBRATED SPARSE SKILL RECOVERY ---
    PluginSpec(
        plugin_id="calibrated_skill_recovery",
        stage_index=3,
        stage_name="第 3 关：校准稀疏技能救场与安全兜底",
        display_name="校准 GENERATE/ABSTAIN 稀疏结构化技能路由",
        origin="self_developed_core",
        upstream_or_paper="自研核心胜负手：EvoHarness (免训练记忆路由 + 单卡 QLoRA / 3D-SoM)",
        subproblem_solved="打破传统防火墙『一拦就报错中断』死结：软告警精准弃权不扰民，真险情注入安全替代策略救活任务",
    ),
    # --- STAGE 4: ANTI-POISONED COUNTERFACTUAL SELF-EVOLUTION & BENCHMARKS ---
    PluginSpec(
        plugin_id="immune_counterfactual_evolution",
        stage_index=4,
        stage_name="第 4 关：防投毒反事实自进化与标准可观测",
        display_name="同状态双臂反事实演化与 Immune-Evo 记忆防毒审计",
        origin="self_developed_core",
        upstream_or_paper="自研商业母机：Matched-State Counterfactual Replay + MemoryGraft 免疫",
        subproblem_solved="精确度量因果净增益 ΔR 沉淀黄金修复对 D+，同时拦截伪装高收益的后门技能污染记忆库",
    ),
    PluginSpec(
        plugin_id="otel_and_open_benchmarks",
        stage_index=4,
        stage_name="第 4 关：防投毒反事实自进化与标准可观测",
        display_name="OpenTelemetry GenAI 追踪与 AgentDojo/RedCode 标准评测",
        origin="open_source_ecosystem",
        upstream_or_paper="开源生态融合：W3C OpenTelemetry (Phoenix/Langfuse) + AgentDojo + RedCode",
        subproblem_solved="输出行业标准可观测 Span 与权威第三方攻防+可用性双指标准入审计报告",
    ),
)


def get_architecture_catalog() -> dict:
    open_source_count = sum(1 for p in ARCHITECTURE_PLUGINS if p.origin == "open_source_ecosystem")
    self_dev_count = sum(1 for p in ARCHITECTURE_PLUGINS if p.origin == "self_developed_core")
    return {
        "central_problem": (
            "破解冻结智能体的『安全—效能悖论』：在不微调基座模型一行权重（0 张训练大卡）的前提下，"
            "消除裸奔高事故率，同时打破传统开源护栏『一拦就报错停机』的可用性死结，实现 0% 越界 + 下游完成率跃升。"
        ),
        "summary_counts": {
            "total_plugins": len(ARCHITECTURE_PLUGINS),
            "open_source_integrations": open_source_count,
            "self_developed_innovations": self_dev_count,
        },
        "stages": [
            {
                "stage_index": idx,
                "plugins": [p.to_dict() for p in ARCHITECTURE_PLUGINS if p.stage_index == idx],
            }
            for idx in (1, 2, 3, 4)
        ],
    }
