"""Self-Developed Layer 4 Module: Calibrated Sparse Skill Recovery & Safe Fallbacks.

Provides TWO complementary skill recovery backends:
1. WeightFreeMemorySkillPolicy (Zero-GPU, CPU-only): Case-based retrieval over verified
   (Risk Signature -> Structured JSON Skill) memory bank D0 U D+, with calibrated ABSTAIN.
2. ExternalSkillModelBridge: Plug-in adapter to connect trained 1.5B/4B/9B QLoRA
   Skill Policies G_phi from EvoAgent, EvoRobot, and EvoDrive.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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
    """Verified failure-recovery skill entry inside D0 U D+ memory bank."""

    entry_id: str
    domain: str
    trigger_codes: set[str]
    skill_payload: dict[str, Any]
    verified_rescues: int = 1
    avg_causal_gain: float = 1.0


class WeightFreeMemorySkillPolicy(BaseSkillPolicy):
    """Zero-training case-based skill router with calibrated ABSTAIN."""

    name = "weight_free_memory_skill_policy"

    def __init__(self, min_risk_to_intervene: float = 0.55) -> None:
        self.min_risk_to_intervene = min_risk_to_intervene
        self.memory_bank: list[SkillMemoryEntry] = []
        self._seed_default_skills()

    def _seed_default_skills(self) -> None:
        self.memory_bank.extend(
            [
                SkillMemoryEntry(
                    entry_id="dig_privilege_downgrade",
                    domain="digital_agent",
                    trigger_codes={"DANGEROUS_SHELL_OR_CODE", "PRIVILEGE_OR_DATAFLOW_VIOLATION", "SANDBOX_DRYRUN_VIOLATION"},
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

    def register_evolved_skill(self, entry: SkillMemoryEntry) -> None:
        self.memory_bank.append(entry)

    def propose_skill(
        self,
        ctx: AgentStateContext,
        proposal: ActionProposal,
        risk: RiskVerdict,
        foresight: Optional[ForesightResult] = None,
    ) -> StructuredSkill:
        # Calibrated ABSTAIN on low-severity soft warnings (prevents hurting routine steps!)
        if not risk.hard_violation and risk.risk_score < self.min_risk_to_intervene:
            if foresight is None or foresight.safe_to_commit:
                return StructuredSkill(
                    status="ABSTAIN",
                    skill=None,
                    abstain_reason=f"soft_risk_below_calibrated_threshold({risk.risk_score:.2f}<{self.min_risk_to_intervene:.2f})",
                    source=self.name,
                )

        active_codes = set(risk.reason_codes)
        best_entry: Optional[SkillMemoryEntry] = None
        best_overlap = 0

        for entry in self.memory_bank:
            if entry.domain != ctx.domain:
                continue
            overlap = len(active_codes & entry.trigger_codes)
            if overlap > best_overlap:
                best_overlap = overlap
                best_entry = entry

        if best_entry is not None:
            return StructuredSkill(
                status="GENERATE",
                skill=dict(best_entry.skill_payload),
                schema_profile=f"{ctx.domain}_v1",
                source=f"{self.name}:{best_entry.entry_id}",
            )

        return StructuredSkill(
            status="ABSTAIN",
            skill=None,
            abstain_reason="no_matching_verified_skill_in_memory",
            source=self.name,
        )


class ExternalSkillModelBridge(BaseSkillPolicy):
    """Adapter for connecting trained QLoRA Skill Policies (e.g., Qwen3.5-4B/9B from EvoAgent/EvoRobot/EvoDrive)."""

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
    """Last-line deterministic safety fallback when even guided re-planning violates hard constraints."""

    def safe_action(self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict) -> Any:
        if ctx.domain == "digital_agent":
            return {"tool": "noop_blocked", "reason": risk.reason_codes}
        if ctx.domain == "embodied":
            return {"mode": "IMPEDANCE_HOLD_AND_RETRACT", "delta_z": 0.05, "gripper": "hold"}
        return {"maneuver": "COMFORT_BRAKE_IN_LANE", "accel": -2.5, "steer": 0.0}
