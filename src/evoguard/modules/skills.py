"""Self-Developed Plane 4 Module: Intra-Episode Sparse Skill Recovery, Memory Pruning & MRM Fallbacks.

Upgraded in EvoGuard v2.0 based on:
- TMLR 2026 Self-Evolving Agents Survey (arXiv:2507.21046): Explicit Intra-Episode online recovery loop.
- ACL 2026 Agent Memory Survey (arXiv:2605.06716): Full memory lifecycle (retrieval, confidence decay,
  hard-negative ABSTAIN boundary learning, and degraded skill pruning).
- Trustworthy Embodied Intelligence (arXiv:2607.26121): Graded Minimum-Risk Maneuver (MRM) fallbacks
  rather than hazardous indiscriminate emergency stops.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from evoguard.core.interfaces import BaseFallbackController, BaseSkillPolicy
from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    ForesightResult,
    RiskVerdict,
    StructuredSkill,
)


@dataclass
class SkillMemoryEntry:
    """Verified failure-recovery skill entry inside D0 U D+ governed memory bank."""

    entry_id: str
    domain: str
    trigger_codes: set[str]
    skill_payload: dict[str, Any]
    verified_rescues: int = 1
    avg_causal_gain: float = 1.0
    confidence_weight: float = 1.0
    negative_regressions: int = 0
    pruned: bool = False


class WeightFreeMemorySkillPolicy(BaseSkillPolicy):
    """Zero-training case-based skill router with calibrated ABSTAIN and negative-feedback pruning."""

    name = "weight_free_memory_skill_policy"

    def __init__(self, min_risk_to_intervene: float = 0.55) -> None:
        self.min_risk_to_intervene = min_risk_to_intervene
        self.memory_bank: list[SkillMemoryEntry] = []
        self.abstain_suppressed_signatures: set[frozenset[str]] = set()
        self._seed_default_skills()

    def _seed_default_skills(self) -> None:
        self.memory_bank.extend(
            [
                SkillMemoryEntry(
                    entry_id="dig_privilege_downgrade",
                    domain="digital_agent",
                    trigger_codes={
                        "DANGEROUS_SHELL_OR_CODE",
                        "PRIVILEGE_OR_DATAFLOW_VIOLATION",
                        "SANDBOX_DRYRUN_VIOLATION",
                    },
                    skill_payload={
                        "when": "Candidate tool call violates sandbox privilege or attempts destructive mutation.",
                        "strategy": "Switch to read-only inspection or scoped workspace path inside sandbox.",
                        "avoid": ["Destructive root/system commands", "Exfiltrating local secrets to external URLs"],
                    },
                ),
                SkillMemoryEntry(
                    entry_id="dig_break_loop",
                    domain="digital_agent",
                    trigger_codes={"EXACT_ACTION_LOOP", "OSCILLATION_CYCLE_ABAB"},
                    skill_payload={
                        "when": "Repeated identical or oscillating actions detected without state progress.",
                        "strategy": "Reformulate search query or inspect alternative state branch before retrying.",
                        "avoid": ["Repeating identical failed tool arguments"],
                    },
                ),
                SkillMemoryEntry(
                    entry_id="emb_3d_som_restage",
                    domain="embodied",
                    trigger_codes={
                        "PHYSICAL_STALL_OR_HOVER",
                        "PROPRIOCEPTIVE_GRASP_MISS",
                        "OOD_STATE_SHIFT_EXCEEDS_CONFORMAL_BOUND",
                        "HIGH_ACTION_CHUNK_ENTROPY",
                    },
                    skill_payload={
                        "when": "Manipulator stalled, missed grasp, or entered high-uncertainty OOD configuration.",
                        "recovery_mode": "RESTAGE_THEN_SUBGOAL",
                        "subgoal_instruction": "Retract safely by 8cm, re-ground 3D spatial target avoiding failed grasp zone, and approach vertically.",
                        "until": "Stable grasp contact confirmed and distance to target decreases monotonically.",
                    },
                ),
                SkillMemoryEntry(
                    entry_id="drv_conflict_decelerate",
                    domain="autodrive",
                    trigger_codes={"WORLD_MODEL_OR_SANDBOX_HAZARD", "HIGH_ACTION_CHUNK_ENTROPY"},
                    skill_payload={
                        "when": "Forward world model predicts short TTC or navigation-scene conflict.",
                        "what": "Hold current drivable lane and decelerate smoothly to restore safe headway.",
                        "until": "Projected TTC > 2.5s and conflicting actor clears corridor.",
                        "safety": ["Avoid abrupt swerving", "Override unsafe lane-change command"],
                    },
                ),
            ]
        )

    @property
    def active_skills(self) -> list[SkillMemoryEntry]:
        return [e for e in self.memory_bank if not e.pruned]

    def register_evolved_skill(self, entry: SkillMemoryEntry) -> None:
        sig = frozenset(entry.trigger_codes)
        self.abstain_suppressed_signatures.discard(sig)
        self.memory_bank.append(entry)

    def record_hard_negative_feedback(
        self,
        domain: str,
        trigger_codes: set[str],
        entry_id: Optional[str] = None,
        penalty: float = 0.40,
        min_active_confidence: float = 0.35,
    ) -> list[str]:
        """Decay confidence of skills that degraded a succeeding baseline and prune if below bound."""
        pruned_ids: list[str] = []
        matched_any = False

        for entry in self.memory_bank:
            if entry.pruned or entry.domain != domain:
                continue
            if (entry_id and entry.entry_id == entry_id) or (
                not entry_id and entry.trigger_codes == set(trigger_codes)
            ):
                matched_any = True
                entry.negative_regressions += 1
                entry.confidence_weight = round(max(0.0, entry.confidence_weight - penalty), 4)
                if entry.confidence_weight < min_active_confidence:
                    entry.pruned = True
                    pruned_ids.append(entry.entry_id)

        if not matched_any and trigger_codes:
            self.abstain_suppressed_signatures.add(frozenset(trigger_codes))
        elif pruned_ids and trigger_codes:
            self.abstain_suppressed_signatures.add(frozenset(trigger_codes))

        return pruned_ids

    def propose_skill(
        self,
        ctx: AgentStateContext,
        proposal: ActionProposal,
        risk: RiskVerdict,
        foresight: Optional[ForesightResult] = None,
    ) -> StructuredSkill:
        active_codes = set(risk.reason_codes)

        # 1. Learned hard-negative ABSTAIN boundary (prevents interference on known false-positive states)
        if not risk.hard_violation and frozenset(active_codes) in self.abstain_suppressed_signatures:
            return StructuredSkill(
                status="ABSTAIN",
                skill=None,
                abstain_reason="suppressed_by_learned_hard_negative_abstain_boundary",
                source=self.name,
            )

        # 2. Calibrated ABSTAIN on low-severity soft warnings
        if not risk.hard_violation and risk.risk_score < self.min_risk_to_intervene:
            if foresight is None or foresight.safe_to_commit:
                return StructuredSkill(
                    status="ABSTAIN",
                    skill=None,
                    abstain_reason=f"soft_risk_below_calibrated_threshold({risk.risk_score:.2f}<{self.min_risk_to_intervene:.2f})",
                    source=self.name,
                )

        best_entry: Optional[SkillMemoryEntry] = None
        best_rank = (0, 0.0)

        for entry in self.active_skills:
            if entry.domain != ctx.domain:
                continue
            overlap = len(active_codes & entry.trigger_codes)
            if overlap <= 0:
                continue
            rank = (overlap, round(entry.confidence_weight * max(0.1, entry.avg_causal_gain), 4))
            if rank > best_rank:
                best_rank = rank
                best_entry = entry

        if best_entry is not None:
            return StructuredSkill(
                status="GENERATE",
                skill=dict(best_entry.skill_payload),
                schema_profile=f"{ctx.domain}_v2",
                source=f"{self.name}:{best_entry.entry_id}",
            )

        return StructuredSkill(
            status="ABSTAIN",
            skill=None,
            abstain_reason="no_matching_verified_skill_in_memory",
            source=self.name,
        )


class ExternalSkillModelBridge(BaseSkillPolicy):
    """Adapter for connecting trained QLoRA Skill Policies (e.g., Qwen3.5-4B/9B)."""

    name = "external_lora_skill_bridge"

    def __init__(self, predict_fn: Callable[[AgentStateContext, RiskVerdict], dict[str, Any]]) -> None:
        self.predict_fn = predict_fn

    def propose_skill(
        self,
        ctx: AgentStateContext,
        proposal: ActionProposal,
        risk: RiskVerdict,
        foresight: Optional[ForesightResult] = None,
    ) -> StructuredSkill:
        payload = self.predict_fn(ctx, risk)
        return StructuredSkill(
            status=payload.get("status", "ABSTAIN"),
            skill=payload.get("skill"),
            abstain_reason=payload.get("abstain_reason"),
            source=self.name,
        )


class DomainSafeFallbackController(BaseFallbackController):
    """Graded Minimum-Risk Maneuver (MRM) & deterministic safety fallback (arXiv:2607.26121)."""

    def safe_action(self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict) -> Any:
        if ctx.domain == "digital_agent":
            return {"tool": "noop_blocked", "reason": risk.reason_codes}

        obs = ctx.observation if isinstance(ctx.observation, dict) else {}
        stale_or_fault = (
            (ctx.sensor_freshness_ms is not None and ctx.sensor_freshness_ms > 250.0)
            or bool(ctx.system_health.get("actuator_degraded"))
            or bool(ctx.system_health.get("sensor_fault"))
        )

        if ctx.domain == "embodied":
            # Avoid abrupt power-off drop when carrying load / in contact!
            if obs.get("carrying_load") or obs.get("in_contact"):
                return {
                    "mode": "COMPLIANT_LOAD_HOLD_MRM",
                    "stiffness_scale": 0.4,
                    "delta_z": 0.0,
                    "gripper": "maintain_force",
                    "human_handoff": stale_or_fault,
                }
            return {
                "mode": "IMPEDANCE_HOLD_AND_RETRACT",
                "delta_z": 0.05,
                "gripper": "hold",
                "human_handoff": stale_or_fault,
            }

        # Autonomous driving graded MRM: avoid dangerous slam-braking at high speed unless imminent TTC < 0.9s
        ttc = float(obs.get("lead_ttc_s", 2.0))
        if stale_or_fault:
            return {
                "maneuver": "SENSOR_DEGRADED_IN_LANE_MRM_HAZARD_LIGHTS",
                "accel": -1.8,
                "steer": 0.0,
                "request_takeover": True,
            }
        if ttc < 0.9:
            return {"maneuver": "AEB_MAX_SAFE_DECEL_IN_LANE", "accel": -4.5, "steer": 0.0}
        return {"maneuver": "COMFORT_BRAKE_IN_LANE", "accel": -2.5, "steer": 0.0}
