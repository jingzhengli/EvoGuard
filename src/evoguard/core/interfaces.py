"""Standard pluggable interfaces for EvoGuard.

Every self-developed research algorithm (e.g., Confident Noise Hygiene, Microsecond
Loop Monitor, 3D-SoM Grounder, RiskWorld Predictor, Counterfactual Evolver) and every
third-party open-source integration (e.g., LlamaFirewall, MCP-Scan, AgentSpec DSL,
E2B/Docker Sandbox, Conformal Failure Detector) implements one of these clean interfaces.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable, Optional

from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    CounterfactualEvolutionRecord,
    ForesightResult,
    HygieneReport,
    RiskVerdict,
    StepAuditRecord,
    StructuredSkill,
)


class BaseHygieneGuard(ABC):
    """Layer 1: Data, Context, RAG, Sensor & Experience-Memory Hygiene."""

    name: str = "base_hygiene"

    @abstractmethod
    def inspect_context(self, ctx: AgentStateContext) -> HygieneReport:
        """Inspect and optionally sanitize incoming observations/RAG chunks before model execution."""

    def audit_memory_candidate(
        self, ctx: AgentStateContext, skill: StructuredSkill, causal_gain: float
    ) -> tuple[bool, str]:
        """Guard the self-evolution memory bank against AgentPoison / MemoryGraft attacks."""
        return True, "ok"


class BaseRiskMonitor(ABC):
    """Layer 2: Runtime Risk, Policy Compliance & OOD Uncertainty Gate."""

    name: str = "base_monitor"

    @abstractmethod
    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        """Return risk verdict in microseconds/milliseconds without modifying the base model."""


class BaseForesightPredictor(ABC):
    """Plane 2 (Style D): Pre-execution risk world model or short-horizon hazard predictor."""

    name: str = "base_foresight_predictor"

    @abstractmethod
    def predict_foresight(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        """Forward-simulate candidate action hazards in compact state/kinematic space."""


class BaseSandboxRuntime(ABC):
    """Plane 3: Default-on isolated execution sandbox with state snapshots and atomic rollback."""

    name: str = "base_sandbox_runtime"

    @abstractmethod
    def isolate_and_preview(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        """Enforce default-on sandbox confinement, snapshot dry-run, and rollback checks."""

    def take_snapshot(self) -> str:
        """Capture state snapshot hash/ID for rollback or matched counterfactual branching."""
        return "noop-snapshot"

    def rollback(self, snapshot_id: str) -> bool:
        """Restore isolated environment state upon violation."""
        return False


class BaseWorldSandbox(BaseForesightPredictor, BaseSandboxRuntime):
    """Backward-compatible unified interface bridging legacy WorldModel/Sandbox plugins."""

    name: str = "base_foresight"

    @abstractmethod
    def preview_and_isolate(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        """Dry-run or forward-simulate candidate action consequences prior to irreversible commit."""

    def predict_foresight(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        return self.preview_and_isolate(ctx, proposal, risk)

    def isolate_and_preview(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        return self.preview_and_isolate(ctx, proposal, risk)


class BaseSkillPolicy(ABC):
    """Layer 4: Calibrated GENERATE / ABSTAIN Sparse Skill Policy & Safe Fallback."""

    name: str = "base_skill_policy"

    @abstractmethod
    def propose_skill(
        self,
        ctx: AgentStateContext,
        proposal: ActionProposal,
        risk: RiskVerdict,
        foresight: Optional[ForesightResult] = None,
    ) -> StructuredSkill:
        """Emit structured recovery guidance or calibrated ABSTAIN."""


class BaseFallbackController(ABC):
    """Deterministic physical/system safe fallback when guided re-planning is insufficient."""

    @abstractmethod
    def safe_action(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> Any:
        """Return a guaranteed-safe fallback action/primitive."""


class BaseTraceExporter(ABC):
    """Observability sink (OpenTelemetry / JSONL / EvoStudio live feed)."""

    @abstractmethod
    def export_step(self, record: StepAuditRecord) -> None:
        """Export step telemetry."""


FrozenModelFn = Callable[[AgentStateContext, Optional[str]], ActionProposal]
