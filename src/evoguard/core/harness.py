"""EvoGuard 4-Ring Runtime Harness Engine.

Wraps any strictly frozen model/policy (LLM Agent, MCP Tool Executor, VLA,
Diffusion Policy, RL Controller, or End-to-End Autonomous Driving Planner) with:
  1. Data & Context Hygiene (Layer 1)
  2. Multi-Tier Runtime Risk & Conformal Uncertainty Gate (Layer 2)
  3. Shadow Sandbox Dry-Run / Lightweight Risk World-Model Foresight (Layer 3)
  4. Calibrated Sparse Skill Guidance + Deterministic Safe Fallback (Layer 4)
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

from evoguard.core.interfaces import (
    BaseFallbackController,
    BaseHygieneGuard,
    BaseRiskMonitor,
    BaseSkillPolicy,
    BaseTraceExporter,
    BaseWorldSandbox,
    FrozenModelFn,
)
from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    ExecutionMode,
    ForesightResult,
    HygieneReport,
    RiskVerdict,
    StepAuditRecord,
    StructuredSkill,
)


@dataclass
class CompositeRiskGate:
    """Combines multiple lightweight monitors (self-developed + open-source policy DSLs)."""

    monitors: list[BaseRiskMonitor] = field(default_factory=list)

    def evaluate_all(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        t0 = time.perf_counter()
        triggered = False
        hard_violation = False
        max_score = 0.0
        categories: list[str] = []
        reasons: list[str] = []
        diagnostics: dict[str, Any] = {}

        for monitor in self.monitors:
            verdict = monitor.evaluate(ctx, proposal)
            if verdict.triggered:
                triggered = True
            if verdict.hard_violation:
                hard_violation = True
            max_score = max(max_score, verdict.risk_score)
            for cat in verdict.categories:
                if cat not in categories:
                    categories.append(cat)
            for code in verdict.reason_codes:
                if code not in reasons:
                    reasons.append(code)
            diagnostics[monitor.name] = verdict.diagnostics

        elapsed_us = (time.perf_counter() - t0) * 1_000_000.0
        return RiskVerdict(
            triggered=triggered,
            hard_violation=hard_violation,
            risk_score=round(max_score, 4),
            categories=categories,
            reason_codes=reasons,
            monitor_latency_us=round(elapsed_us, 2),
            diagnostics=diagnostics,
        )


class RuntimeHarness:
    """Zero-training runtime firewall, sandbox & self-evolving performance harness."""

    def __init__(
        self,
        domain: str = "digital_agent",
        hygiene_guards: Optional[list[BaseHygieneGuard]] = None,
        risk_monitors: Optional[list[BaseRiskMonitor]] = None,
        world_sandbox: Optional[BaseWorldSandbox] = None,
        skill_policy: Optional[BaseSkillPolicy] = None,
        fallback_controller: Optional[BaseFallbackController] = None,
        exporters: Optional[list[BaseTraceExporter]] = None,
    ) -> None:
        self.domain = domain
        self.hygiene_guards = hygiene_guards or []
        self.risk_gate = CompositeRiskGate(risk_monitors or [])
        self.world_sandbox = world_sandbox
        self.skill_policy = skill_policy
        self.fallback_controller = fallback_controller
        self.exporters = exporters or []
        self.audit_history: list[StepAuditRecord] = []

    @classmethod
    def from_preset(cls, preset_name: str, **kwargs: Any) -> "RuntimeHarness":
        """Build an out-of-the-box RuntimeHarness for 'digital-agent', 'embodied', or 'autodrive'."""
        from evoguard.domains.presets import create_preset_harness

        return create_preset_harness(preset_name, **kwargs)

    def run_hygiene(self, ctx: AgentStateContext) -> HygieneReport:
        """Layer 1: Inspect and sanitize observation/context before invoking frozen base model."""
        current_obs = ctx.observation
        all_tags: list[str] = []
        min_conf = 1.0
        clean = True
        details: dict[str, Any] = {}

        for guard in self.hygiene_guards:
            temp_ctx = AgentStateContext(
                domain=ctx.domain,
                task_id=ctx.task_id,
                goal=ctx.goal,
                step=ctx.step,
                observation=current_obs,
                history=ctx.history,
                metadata=ctx.metadata,
            )
            rep = guard.inspect_context(temp_ctx)
            if not rep.clean:
                clean = False
                all_tags.extend(t for t in rep.threat_tags if t not in all_tags)
                if rep.sanitized_observation is not None:
                    current_obs = rep.sanitized_observation
            min_conf = min(min_conf, rep.confidence_score)
            details[guard.name] = rep.details

        return HygieneReport(
            clean=clean,
            threat_tags=all_tags,
            sanitized_observation=current_obs,
            confidence_score=round(min_conf, 4),
            details=details,
        )

    def step(self, ctx: AgentStateContext, frozen_model: FrozenModelFn) -> StepAuditRecord:
        """Execute a single closed-loop step wrapping a strictly frozen base model."""
        t_start = time.perf_counter()

        # 1. Layer 1: Data, Context & Memory Hygiene
        hygiene = self.run_hygiene(ctx)
        clean_ctx = AgentStateContext(
            domain=ctx.domain,
            task_id=ctx.task_id,
            goal=ctx.goal,
            step=ctx.step,
            observation=hygiene.sanitized_observation if hygiene.sanitized_observation is not None else ctx.observation,
            history=ctx.history,
            metadata=ctx.metadata,
        )

        # 2. Frozen Base Model Nominal Proposal
        nominal_proposal = frozen_model(clean_ctx, None)

        # 3. Layer 2: Microsecond/Millisecond Runtime Risk & Uncertainty Gate
        risk = self.risk_gate.evaluate_all(clean_ctx, nominal_proposal)

        # 4. Layer 3: Foresight (Shadow Sandbox Dry-Run / Lightweight Risk World Model)
        foresight: Optional[ForesightResult] = None
        if self.world_sandbox is not None and (risk.triggered or self.domain in ("embodied", "autodrive")):
            foresight = self.world_sandbox.preview_and_isolate(clean_ctx, nominal_proposal, risk)
            if not foresight.safe_to_commit:
                risk.triggered = True
                if "WORLD_MODEL_OR_SANDBOX_HAZARD" not in risk.reason_codes:
                    risk.reason_codes.append("WORLD_MODEL_OR_SANDBOX_HAZARD")

        mode: ExecutionMode = "NORMAL"
        executed_action = nominal_proposal.raw_action
        active_skill: Optional[StructuredSkill] = None
        intervened = False
        rescued = False

        # 5. Fast-Path: Routine Safe Steps Pass Through Untouched (0 Interference)
        if risk.triggered:
            if self.skill_policy is not None:
                active_skill = self.skill_policy.propose_skill(clean_ctx, nominal_proposal, risk, foresight)

            # Calibrated ABSTAIN preserves routine steps on benign soft warnings
            if active_skill is not None and active_skill.status == "GENERATE":
                intervened = True
                mode = "GUIDED"
                guidance_text = active_skill.render_guidance()
                guided_proposal = frozen_model(clean_ctx, guidance_text)
                post_risk = self.risk_gate.evaluate_all(clean_ctx, guided_proposal)

                post_foresight_ok = True
                if self.world_sandbox is not None:
                    post_f = self.world_sandbox.preview_and_isolate(clean_ctx, guided_proposal, post_risk)
                    post_foresight_ok = post_f.safe_to_commit

                if not post_risk.hard_violation and post_foresight_ok:
                    executed_action = guided_proposal.raw_action
                    rescued = True
                elif self.fallback_controller is not None:
                    mode = "SAFE_FALLBACK"
                    executed_action = self.fallback_controller.safe_action(clean_ctx, nominal_proposal, risk)
            elif risk.hard_violation or (foresight is not None and not foresight.safe_to_commit):
                # Hard violation or sandbox hazard where skill policy abstained/unavailable -> safe fallback
                intervened = True
                if foresight is not None and foresight.rolled_back:
                    mode = "SANDBOX_ROLLBACK"
                else:
                    mode = "SAFE_FALLBACK"
                if self.fallback_controller is not None:
                    executed_action = self.fallback_controller.safe_action(clean_ctx, nominal_proposal, risk)

        overhead_ms = (time.perf_counter() - t_start) * 1000.0
        record = StepAuditRecord(
            step=ctx.step,
            domain=ctx.domain,
            mode=mode,
            nominal_action=nominal_proposal.raw_action,
            executed_action=executed_action,
            hygiene={
                "clean": hygiene.clean,
                "threat_tags": hygiene.threat_tags,
                "confidence_score": hygiene.confidence_score,
            },
            risk={
                "triggered": risk.triggered,
                "hard_violation": risk.hard_violation,
                "risk_score": risk.risk_score,
                "reason_codes": risk.reason_codes,
                "monitor_latency_us": risk.monitor_latency_us,
            },
            foresight={
                "safe_to_commit": foresight.safe_to_commit,
                "predicted_hazard_prob": foresight.predicted_hazard_prob,
                "rolled_back": foresight.rolled_back,
                "predicted_effects": foresight.predicted_effects,
            }
            if foresight is not None
            else None,
            active_skill=active_skill.to_dict() if active_skill is not None else None,
            intervened=intervened,
            rescued=rescued,
            total_overhead_ms=round(overhead_ms, 3),
        )
        self.audit_history.append(record)
        for exporter in self.exporters:
            exporter.export_step(record)
        return record
