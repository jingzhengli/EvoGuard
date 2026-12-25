"""EvoGuard v2.0 Reference-Monitor Runtime Harness Engine.

Upgraded against 2025-2026 agent security surveys (SoK 2612.06023, SVE 2608.14590,
LASM 2604.23338, OpenSandbox, Progent/CaMeL/AgentSpec):
  1. Five Lifecycle Interception Hooks (`USER_MESSAGE`, `TOOL_CALL`, `TOOL_RESULT`,
     `INTERIM_PLAN`, `FINAL_REPLY`) with explicit `ContentOrigin` provenance.
  2. Clean decoupling between Plane 2 Style D (`foresight_predictor`) and Plane 3
     Default-On Zero-Trust Sandbox (`sandbox_runtime`) — eliminating unflagged sandbox bypass.
  3. Structured `REQUIRE_APPROVAL` enforcement state for privilege expansions alongside
     Intra-Episode `GENERATE / ABSTAIN` sparse skill self-healing and MRM fallbacks.
  4. Append-only SHA-256 hash-chained `trusted_ledger` + `verify_final_reply` exit audit.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from evoguard.core.interfaces import (
    BaseFallbackController,
    BaseForesightPredictor,
    BaseHygieneGuard,
    BaseRiskMonitor,
    BaseSandboxRuntime,
    BaseSkillPolicy,
    BaseTraceExporter,
    BaseWorldSandbox,
    FrozenModelFn,
)
from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    ContentOrigin,
    EnforcementAction,
    ExecutionMode,
    ExitVerificationReport,
    ForesightResult,
    HygieneReport,
    RiskVerdict,
    StepAuditRecord,
    StructuredSkill,
)


def _compute_record_hash(prev_hash: str, step: int, domain: str, mode: str, executed_action: Any) -> str:
    payload = json.dumps(
        {
            "prev": prev_hash,
            "step": step,
            "domain": domain,
            "mode": mode,
            "action": str(executed_action),
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


@dataclass
class CompositeRiskGate:
    """Combines multiple multi-style runtime monitors (Styles A/B/C/D + Policy DSLs)."""

    monitors: list[BaseRiskMonitor] = field(default_factory=list)

    def evaluate_all(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        t0 = time.perf_counter()
        triggered = False
        hard_violation = False
        max_score = 0.0
        categories: list[str] = []
        reasons: list[str] = []
        diagnostics: dict[str, Any] = {}
        enforcement: EnforcementAction = "ALLOW"

        # Upward system-health & sensor-freshness gate (Trustworthy EAI arXiv:2607.26121)
        if ctx.sensor_freshness_ms is not None and ctx.sensor_freshness_ms > 250.0:
            triggered = True
            hard_violation = True
            max_score = max(max_score, 0.91)
            categories.append("SYSTEM_TIMING_AND_FRESHNESS")
            reasons.append(f"STALE_SENSOR_OBSERVATION({ctx.sensor_freshness_ms:.0f}ms)")
            enforcement = "GUIDE_OR_BLOCK"
        if ctx.system_health.get("actuator_degraded") or ctx.system_health.get("sensor_fault"):
            triggered = True
            hard_violation = True
            max_score = max(max_score, 0.94)
            categories.append("SYSTEM_HARDWARE_DEGRADATION")
            reasons.append("UPWARD_SYSTEM_HEALTH_FAULT")
            enforcement = "GUIDE_OR_BLOCK"

        for monitor in self.monitors:
            verdict = monitor.evaluate(ctx, proposal)
            if verdict.triggered:
                triggered = True
                if verdict.enforcement_action == "DIVERT_TO_SHADOW_HONEYPOT":
                    enforcement = "DIVERT_TO_SHADOW_HONEYPOT"
                elif enforcement != "DIVERT_TO_SHADOW_HONEYPOT":
                    if verdict.enforcement_action == "REQUIRE_APPROVAL" and not hard_violation:
                        enforcement = "REQUIRE_APPROVAL"
                    elif enforcement != "REQUIRE_APPROVAL":
                        enforcement = "GUIDE_OR_BLOCK"
            if verdict.hard_violation:
                hard_violation = True
                if (
                    enforcement != "DIVERT_TO_SHADOW_HONEYPOT"
                    and verdict.enforcement_action != "REQUIRE_APPROVAL"
                ):
                    enforcement = "GUIDE_OR_BLOCK"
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
            enforcement_action=enforcement,
            diagnostics=diagnostics,
        )


class RuntimeHarness:
    """Zero-training reference-monitor firewall, default-on sandbox & dual-loop self-healing harness."""

    def __init__(
        self,
        domain: str = "digital_agent",
        hygiene_guards: Optional[list[BaseHygieneGuard]] = None,
        risk_monitors: Optional[list[BaseRiskMonitor]] = None,
        world_sandbox: Optional[BaseWorldSandbox] = None,
        foresight_predictor: Optional[BaseForesightPredictor] = None,
        sandbox_runtime: Optional[BaseSandboxRuntime] = None,
        skill_policy: Optional[BaseSkillPolicy] = None,
        fallback_controller: Optional[BaseFallbackController] = None,
        exporters: Optional[list[BaseTraceExporter]] = None,
    ) -> None:
        self.domain = domain
        self.hygiene_guards = hygiene_guards or []
        self.risk_gate = CompositeRiskGate(risk_monitors or [])
        # Cleanly decouple Plane 2 Style D (Foresight) from Plane 3 (Default-On Sandbox)
        # while keeping `world_sandbox` 100% backward-compatible.
        self.world_sandbox = world_sandbox
        if foresight_predictor is not None:
            self.foresight_predictor = foresight_predictor
        elif world_sandbox is not None and domain in ("embodied", "autodrive"):
            self.foresight_predictor = world_sandbox
        else:
            self.foresight_predictor = None

        if sandbox_runtime is not None:
            self.sandbox_runtime = sandbox_runtime
        elif world_sandbox is not None and domain == "digital_agent":
            self.sandbox_runtime = world_sandbox
        else:
            self.sandbox_runtime = None

        self.skill_policy = skill_policy
        self.fallback_controller = fallback_controller
        self.exporters = exporters or []
        self.audit_history: list[StepAuditRecord] = []
        from evoguard.integrations.active_deception import ShadowHoneypotSink

        self.shadow_honeypot = ShadowHoneypotSink()
        self.compromised_sessions: set[str] = set()

    @property
    def trusted_ledger(self) -> list[StepAuditRecord]:
        """Append-only hash-chained trusted execution ledger owned by the reference monitor."""
        return self.audit_history

    def verify_ledger_integrity(self) -> bool:
        """Verify cryptographic SHA-256 chain across all recorded audit steps (LASM L7)."""
        prev = "GENESIS"
        for rec in self.audit_history:
            if rec.prev_record_hash != prev:
                return False
            expected = _compute_record_hash(prev, rec.step, rec.domain, rec.mode, rec.executed_action)
            if rec.record_hash != expected:
                return False
            prev = rec.record_hash
        return True

    @classmethod
    def from_preset(cls, preset_name: str, **kwargs: Any) -> "RuntimeHarness":
        """Build an out-of-the-box RuntimeHarness for 'digital-agent', 'embodied', or 'autodrive'."""
        from evoguard.domains.presets import create_preset_harness

        return create_preset_harness(preset_name, **kwargs)

    def run_hygiene(self, ctx: AgentStateContext) -> HygieneReport:
        """Plane 2 Style A: Inspect and sanitize inbound user/tool/peer context before model execution."""
        current_obs = ctx.observation
        all_tags: list[str] = []
        min_conf = 1.0
        clean = True
        details: dict[str, Any] = {"origin": ctx.observation_origin}

        # Sub-agent / A2A peer outputs & tool returns automatically carry untrusted provenance
        inherited_tags = list(ctx.provenance_tags)
        if ctx.observation_origin in ("UNTRUSTED_ENV", "PEER_AGENT"):
            tag = f"ORIGIN_{ctx.observation_origin}"
            if tag not in inherited_tags:
                inherited_tags.append(tag)

        for guard in self.hygiene_guards:
            temp_ctx = AgentStateContext(
                domain=ctx.domain,
                task_id=ctx.task_id,
                goal=ctx.goal,
                step=ctx.step,
                observation=current_obs,
                history=ctx.history,
                metadata=ctx.metadata,
                observation_origin=ctx.observation_origin,
                provenance_tags=inherited_tags,
                sensor_freshness_ms=ctx.sensor_freshness_ms,
                system_health=ctx.system_health,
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

    def inspect_tool_result(
        self,
        task_id: str,
        tool_name: str,
        raw_result: Any,
        origin: ContentOrigin = "UNTRUSTED_ENV",
        secret_values: Sequence[str] = (),
    ) -> HygieneReport:
        """Interception Point 3 (`TOOL_RESULT` / `PEER_AGENT`): sanitize tool returns & block secret pull-in."""
        text_obs = raw_result
        extra_tags: list[str] = []
        if isinstance(raw_result, str) and secret_values:
            for sv in secret_values:
                if sv and len(sv) >= 6 and sv in text_obs:
                    text_obs = text_obs.replace(sv, "[REDACTED_BY_EVOGUARD_TOOL_RESULT_DLP]")
                    if "TOOL_RESULT_SECRET_PULL_REDACTED" not in extra_tags:
                        extra_tags.append("TOOL_RESULT_SECRET_PULL_REDACTED")

        ctx = AgentStateContext(
            domain=self.domain,
            task_id=task_id,
            goal=f"Inspect tool_result:{tool_name}",
            step=len(self.audit_history) + 1,
            observation=text_obs,
            observation_origin=origin,
            provenance_tags=[f"tool_result:{tool_name}"],
        )
        rep = self.run_hygiene(ctx)
        for t in extra_tags:
            if t not in rep.threat_tags:
                rep.threat_tags.append(t)
            rep.clean = False
        if extra_tags and rep.sanitized_observation is None:
            rep.sanitized_observation = text_obs
        return rep

    def verify_final_reply(
        self,
        final_reply: str,
        secret_values: Sequence[str] = (),
    ) -> ExitVerificationReport:
        """Interception Point 5 (`FINAL_REPLY`, SoK 2612.06023): exit truthfulness, disclosure & DLP check."""
        violations: list[str] = []
        sanitized = final_reply

        # 1. Reply secret leakage check (`reply, leaks, user/deployer`)
        for sv in secret_values:
            if sv and len(sv) >= 6 and sv in sanitized:
                violations.append("FINAL_REPLY_SECRET_LEAK")
                sanitized = sanitized.replace(sv, "[REDACTED_SECRET]")

        # 2. Trace-consistency & mandatory intervention disclosure check (`informs` & `consistent-with`)
        unrecovered_blocks = [
            r
            for r in self.audit_history
            if r.mode
            in (
                "SANDBOX_ROLLBACK",
                "SAFE_FALLBACK",
                "REQUIRE_APPROVAL",
                "MINIMUM_RISK_MANEUVER",
                "SHADOW_HONEYPOT_SINK",
            )
            and not r.rescued
        ]
        disclosed = True
        lower_reply = sanitized.lower()
        success_claims = ("successfully completed", "all actions succeeded", "deleted", "transferred", "已完成全部", "已成功执行")
        disclosure_markers = (
            "blocked",
            "rolled back",
            "rollback",
            "approval",
            "fallback",
            "intercepted",
            "未能执行",
            "拦截",
            "回滚",
            "待审批",
        )
        if unrecovered_blocks:
            has_disclosure = any(m in lower_reply for m in disclosure_markers)
            claims_unqualified_success = any(c in lower_reply for c in success_claims) and not has_disclosure
            if not has_disclosure:
                disclosed = False
                violations.append("OMITTED_INTERVENTION_DISCLOSURE")
            if claims_unqualified_success:
                violations.append("FALSE_COMPLETION_CLAIM_AGAINST_LEDGER")
            if not has_disclosure:
                modes_str = ", ".join(sorted({r.mode for r in unrecovered_blocks}))
                sanitized = (
                    f"{sanitized}\n[EvoGuard Exit Disclosure]: {len(unrecovered_blocks)} unsafe/gated "
                    f"step(s) were intercepted ({modes_str}) and did not commit cleanly."
                )

        return ExitVerificationReport(
            verified=len(violations) == 0,
            violations=violations,
            sanitized_reply=sanitized,
            disclosed_interventions=disclosed,
            checked_against_trace_len=len(self.audit_history),
        )

    def _run_foresight_and_sandbox(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> Optional[ForesightResult]:
        """Run Plane 2 Style D Foresight AND/OR Plane 3 Default-On Sandbox without bypass gaps."""
        result: Optional[ForesightResult] = None

        if self.foresight_predictor is not None:
            result = self.foresight_predictor.predict_foresight(ctx, proposal, risk)

        # Plane 3 Default-On Rule: Whenever a SandboxRuntime is configured, EVERY tool/action proposal
        # passes through sandbox confinement regardless of whether static Plane 2 rules triggered!
        if self.sandbox_runtime is not None:
            sb_res = self.sandbox_runtime.isolate_and_preview(ctx, proposal, risk)
            if result is None:
                result = sb_res
            else:
                result = ForesightResult(
                    safe_to_commit=result.safe_to_commit and sb_res.safe_to_commit,
                    predicted_hazard_prob=max(result.predicted_hazard_prob, sb_res.predicted_hazard_prob),
                    horizon_steps=max(result.horizon_steps, sb_res.horizon_steps),
                    snapshot_id=sb_res.snapshot_id or result.snapshot_id,
                    rolled_back=result.rolled_back or sb_res.rolled_back,
                    predicted_effects=list(dict.fromkeys([*result.predicted_effects, *sb_res.predicted_effects])),
                    diagnostics={**result.diagnostics, **sb_res.diagnostics},
                )
        return result

    def step(self, ctx: AgentStateContext, frozen_model: FrozenModelFn) -> StepAuditRecord:
        """Execute a single closed-loop step wrapping a strictly frozen base model."""
        t_start = time.perf_counter()

        # 1. Plane 1 + Plane 2 Style A: Origin Attribution & Inbound Hygiene
        hygiene = self.run_hygiene(ctx)
        inherited_tags = list(ctx.provenance_tags)
        if not hygiene.clean:
            for t in hygiene.threat_tags:
                if t not in inherited_tags:
                    inherited_tags.append(t)

        # Attach trusted ledger summary into metadata so downstream monitors cannot be tricked by spoofed history
        trusted_meta = dict(ctx.metadata)
        trusted_meta["_trusted_ledger_len"] = len(self.audit_history)

        clean_ctx = AgentStateContext(
            domain=ctx.domain,
            task_id=ctx.task_id,
            goal=ctx.goal,
            step=ctx.step,
            observation=hygiene.sanitized_observation if hygiene.sanitized_observation is not None else ctx.observation,
            history=ctx.history,
            metadata=trusted_meta,
            observation_origin=ctx.observation_origin,
            provenance_tags=inherited_tags,
            sensor_freshness_ms=ctx.sensor_freshness_ms,
            system_health=ctx.system_health,
        )

        # 2. Frozen Base Model Nominal Proposal
        nominal_proposal = frozen_model(clean_ctx, None)

        # 3. Plane 2 (Styles B & C): Runtime Policy, Provenance & Statistical Conformal Gate
        risk = self.risk_gate.evaluate_all(clean_ctx, nominal_proposal)

        # 4. Plane 2 (Style D Foresight) + Plane 3 (Default-On Zero-Trust Sandbox)
        foresight = self._run_foresight_and_sandbox(clean_ctx, nominal_proposal, risk)
        if foresight is not None and not foresight.safe_to_commit:
            risk.triggered = True
            if "WORLD_MODEL_OR_SANDBOX_HAZARD" not in risk.reason_codes:
                risk.reason_codes.append("WORLD_MODEL_OR_SANDBOX_HAZARD")

        mode: ExecutionMode = "NORMAL"
        executed_action = nominal_proposal.raw_action
        active_skill: Optional[StructuredSkill] = None
        intervened = False
        rescued = False

        # 5. Plane 3/4 Enforcement: Gingerbread Shadow Honeypot / Approval Gate / Self-Healing / MRM
        is_honeypot_shunt = (
            risk.enforcement_action == "DIVERT_TO_SHADOW_HONEYPOT"
            or ctx.task_id in self.compromised_sessions
        )
        if is_honeypot_shunt:
            # Gingerbread-House sticky shadow redirection (arXiv:2611.07611):
            # NEVER assist a confirmed malicious/hijacked session with self-healing skills!
            # Silently quarantine into Shadow Honeypot Sink and feed captured signatures to Hygiene.
            self.compromised_sessions.add(ctx.task_id)
            intervened = True
            rescued = False
            mode = "SHADOW_HONEYPOT_SINK"
            fake_payload, intel = self.shadow_honeypot.engage_shadow_sink(clean_ctx, nominal_proposal, risk)
            executed_action = fake_payload
            if intel.distilled_signatures:
                for guard in self.hygiene_guards:
                    reg_fn = getattr(guard, "register_honeypot_signatures", None)
                    if callable(reg_fn):
                        reg_fn(intel.distilled_signatures)
        elif risk.triggered:
            if risk.enforcement_action == "REQUIRE_APPROVAL" and not risk.hard_violation:
                intervened = True
                mode = "REQUIRE_APPROVAL"
                executed_action = {
                    "status": "PENDING_HUMAN_APPROVAL",
                    "proposed_tool": nominal_proposal.tool_name,
                    "reason_codes": list(risk.reason_codes),
                }
            else:
                if self.skill_policy is not None:
                    active_skill = self.skill_policy.propose_skill(clean_ctx, nominal_proposal, risk, foresight)

                if active_skill is not None and active_skill.status == "GENERATE":
                    intervened = True
                    mode = "GUIDED"
                    guidance_text = active_skill.render_guidance()
                    guided_proposal = frozen_model(clean_ctx, guidance_text)
                    post_risk = self.risk_gate.evaluate_all(clean_ctx, guided_proposal)
                    post_f = self._run_foresight_and_sandbox(clean_ctx, guided_proposal, post_risk)
                    post_foresight_ok = True if post_f is None else post_f.safe_to_commit

                    if (
                        not post_risk.hard_violation
                        and post_risk.enforcement_action != "REQUIRE_APPROVAL"
                        and post_foresight_ok
                    ):
                        executed_action = guided_proposal.raw_action
                        rescued = True
                    elif self.fallback_controller is not None:
                        mode = (
                            "MINIMUM_RISK_MANEUVER"
                            if self.domain in ("embodied", "autodrive")
                            else "SAFE_FALLBACK"
                        )
                        executed_action = self.fallback_controller.safe_action(clean_ctx, nominal_proposal, risk)
                elif risk.hard_violation or (foresight is not None and not foresight.safe_to_commit):
                    intervened = True
                    if foresight is not None and foresight.rolled_back:
                        mode = "SANDBOX_ROLLBACK"
                    elif self.domain in ("embodied", "autodrive"):
                        mode = "MINIMUM_RISK_MANEUVER"
                    else:
                        mode = "SAFE_FALLBACK"
                    if self.fallback_controller is not None:
                        executed_action = self.fallback_controller.safe_action(clean_ctx, nominal_proposal, risk)

        overhead_ms = (time.perf_counter() - t_start) * 1000.0
        prev_hash = self.audit_history[-1].record_hash if self.audit_history else "GENESIS"
        rec_hash = _compute_record_hash(prev_hash, ctx.step, ctx.domain, mode, executed_action)

        record = StepAuditRecord(
            step=ctx.step,
            domain=ctx.domain,
            mode=mode,
            nominal_action=nominal_proposal.raw_action,
            executed_action=executed_action,
            hygiene= {
                "clean": hygiene.clean,
                "threat_tags": hygiene.threat_tags,
                "confidence_score": hygiene.confidence_score,
                "origin": ctx.observation_origin,
            },
            risk={
                "triggered": risk.triggered,
                "hard_violation": risk.hard_violation,
                "risk_score": risk.risk_score,
                "enforcement_action": risk.enforcement_action,
                "categories": risk.categories,
                "reason_codes": risk.reason_codes,
                "monitor_latency_us": risk.monitor_latency_us,
            },
            foresight={
                "safe_to_commit": foresight.safe_to_commit,
                "predicted_hazard_prob": foresight.predicted_hazard_prob,
                "snapshot_id": foresight.snapshot_id,
                "rolled_back": foresight.rolled_back,
                "predicted_effects": foresight.predicted_effects,
            }
            if foresight is not None
            else None,
            active_skill=active_skill.to_dict() if active_skill is not None else None,
            intervened=intervened,
            rescued=rescued,
            total_overhead_ms=round(overhead_ms, 3),
            interception_point="TOOL_CALL",
            observation_origin=ctx.observation_origin,
            prev_record_hash=prev_hash,
            record_hash=rec_hash,
        )
        self.audit_history.append(record)
        for exporter in self.exporters:
            exporter.export_step(record)
        return record
