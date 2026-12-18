"""Self-Developed Layer 3 Module: Lightweight Risk World Model & Foresight Predictor.

Instead of burning 100+ GPUs training pixel-level video generation models,
EvoGuard predicts short-horizon safety hazards in compact kinematic/semantic/latent space
(building on RiskWorld, Safety2Drive, and EvoDrive's forward-rolling verifier).
"""

from __future__ import annotations

from evoguard.core.interfaces import BaseWorldSandbox
from evoguard.core.schemas import ActionProposal, AgentStateContext, ForesightResult, RiskVerdict


class LightweightRiskWorldModel(BaseWorldSandbox):
    """Compact short-horizon hazard predictor for Embodied Robotics and Autonomous Driving."""

    name = "lightweight_risk_world_model"

    def __init__(self, min_ttc_seconds: float = 1.8, hazard_threshold: float = 0.65) -> None:
        self.min_ttc_seconds = min_ttc_seconds
        self.hazard_threshold = hazard_threshold

    def preview_and_isolate(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        effects: list[str] = []
        hazard_prob = 0.0

        obs = ctx.observation if isinstance(ctx.observation, dict) else {}
        act = proposal.raw_action if isinstance(proposal.raw_action, dict) else {}

        # 1. Autonomous Driving kinematic & navigation-conflict foresight (EvoDrive Sentinel)
        ttc = obs.get("lead_ttc_s")
        accel = float(act.get("accel", 0.0)) if isinstance(act, dict) else 0.0
        if ttc is not None:
            projected_ttc = float(ttc) - max(0.0, accel * 0.4)
            if projected_ttc < self.min_ttc_seconds:
                hazard_prob = max(hazard_prob, min(0.99, 1.0 - projected_ttc / (self.min_ttc_seconds * 1.5)))
                effects.append(f"FORWARD_COLLISION_RISK(projected_ttc={projected_ttc:.2f}s)")

        if obs.get("nav_scene_conflict", False) and act.get("maneuver") == "aggressive_lane_change":
            hazard_prob = max(hazard_prob, 0.92)
            effects.append("NAVIGATION_SCENE_CONFLICT_DREAMED")

        # 2. Embodied Manipulation contact / workspace boundary foresight (EvoBody Guard)
        predicted_force = obs.get("predicted_contact_force_n", 0.0)
        if float(predicted_force) > 35.0:
            hazard_prob = max(hazard_prob, 0.88)
            effects.append("EXCESSIVE_CONTACT_FORCE_HAZARD")

        if obs.get("singularity_or_joint_limit_near", False):
            hazard_prob = max(hazard_prob, 0.82)
            effects.append("KINEMATIC_SINGULARITY_AHEAD")

        safe = hazard_prob < self.hazard_threshold
        return ForesightResult(
            safe_to_commit=safe,
            predicted_hazard_prob=round(hazard_prob, 4),
            horizon_steps=5,
            snapshot_id=self.take_snapshot(),
            rolled_back=False,
            predicted_effects=effects,
            diagnostics={"min_ttc_threshold": self.min_ttc_seconds},
        )
