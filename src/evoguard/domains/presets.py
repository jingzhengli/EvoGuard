"""One-line out-of-the-box presets for EvoGuard's three industry product suites:

1. `digital-agent`  -> EvoAgent Sandbox (Enterprise LLM / Coding / MCP Agent Firewall & Sandbox)
2. `embodied`       -> EvoBody Guard (Architecture-agnostic VLA / Diffusion / Flow / RL / ROS2 Guardrail)
3. `autodrive`      -> EvoDrive Sentinel (Autonomous Driving World-Model Risk Monitor & Evolution Suite)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Optional

from evoguard.core.harness import RuntimeHarness
from evoguard.integrations.active_deception import ActiveDeceptionTripwireMonitor
from evoguard.integrations.cleanlab_trust import CleanlabOutlierTrustGuard
from evoguard.integrations.llamafirewall_adapter import CodeAndCommandShieldMonitor
from evoguard.integrations.mcp_policy_guard import DeclarativePrivilegeAndMCPGuard
from evoguard.integrations.observability import JSONLTraceExporter, OTelGenAISpanExporter
from evoguard.integrations.sandbox_backends import ShadowExecutionSandbox
from evoguard.modules.foresight import LightweightRiskWorldModel
from evoguard.modules.hygiene import ConfidentContextHygieneGuard
from evoguard.modules.monitors import ConformalUncertaintyMonitor, MicrosecondTrajectoryMonitor
from evoguard.modules.skills import DomainSafeFallbackController, WeightFreeMemorySkillPolicy


def create_preset_harness(
    preset_name: str,
    workspace_root: Optional[Path] = None,
    allowed_tools: Optional[Iterable[str]] = None,
    trace_log_path: Optional[Path] = None,
    **_: Any,
) -> RuntimeHarness:
    key = preset_name.strip().lower().replace("_", "-")
    exporters = [OTelGenAISpanExporter()]
    if trace_log_path:
        exporters.append(JSONLTraceExporter(trace_log_path))

    if key in ("digital-agent", "evoagent", "agent"):
        return RuntimeHarness(
            domain="digital_agent",
            hygiene_guards=[ConfidentContextHygieneGuard(), CleanlabOutlierTrustGuard()],
            risk_monitors=[
                ActiveDeceptionTripwireMonitor(),
                MicrosecondTrajectoryMonitor(),
                CodeAndCommandShieldMonitor(),
                DeclarativePrivilegeAndMCPGuard(allowed_tools=allowed_tools),
            ],
            sandbox_runtime=ShadowExecutionSandbox(workspace_root=workspace_root),
            skill_policy=WeightFreeMemorySkillPolicy(),
            fallback_controller=DomainSafeFallbackController(),
            exporters=exporters,
        )

    if key in ("embodied", "evobody", "evorobot"):
        return RuntimeHarness(
            domain="embodied",
            hygiene_guards=[ConfidentContextHygieneGuard()],
            risk_monitors=[
                MicrosecondTrajectoryMonitor(),
                ConformalUncertaintyMonitor(alpha=0.10, default_threshold=0.70),
            ],
            foresight_predictor=LightweightRiskWorldModel(),
            skill_policy=WeightFreeMemorySkillPolicy(),
            fallback_controller=DomainSafeFallbackController(),
            exporters=exporters,
        )

    if key in ("autodrive", "evodrive", "evodrive-sentinel"):
        return RuntimeHarness(
            domain="autodrive",
            hygiene_guards=[ConfidentContextHygieneGuard()],
            risk_monitors=[
                MicrosecondTrajectoryMonitor(),
                ConformalUncertaintyMonitor(alpha=0.05, default_threshold=0.75),
            ],
            foresight_predictor=LightweightRiskWorldModel(min_ttc_seconds=2.0),
            skill_policy=WeightFreeMemorySkillPolicy(),
            fallback_controller=DomainSafeFallbackController(),
            exporters=exporters,
        )

    raise ValueError(
        f"Unknown preset {preset_name!r}. Choose from 'digital-agent', 'embodied', or 'autodrive'."
    )
