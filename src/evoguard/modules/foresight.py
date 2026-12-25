"""Self-Developed Plane 2 (Style D) Module: Lightweight Risk World Model & Foresight Predictor.

Upgraded in EvoGuard v2.0 based on:
- `The Safety Challenge of World Models for Embodied AI Agents` (arXiv:2510.05865):
  Explicitly monitors world-model epistemic prediction error (`world_model_epistemic_error`)
  and sensor staleness (`sensor_freshness_ms`) to prevent false-safe rollout pathologies.
- `Towards Trustworthy Embodied Intelligence` (arXiv:2607.26121):
  Propagates timing freshness and conservative safety margins into physical execution gates.
"""

from __future__ import annotations

from evoguard.core.interfaces import BaseWorldSandbox
from evoguard.core.schemas import ActionProposal, AgentStateContext, ForesightResult, RiskVerdict


class LightweightRiskWorldModel(BaseWorldSandbox):
    """Compact short-horizon hazard predictor with world-model epistemic pathology guard."""

    name = "lightweight_risk_world_model"

    def __init__(
        self,
        min_ttc_seconds: float = 1.8,
        hazard_threshold: float = 0.65,
        max_epistemic_error: float = 0.45,
    ) -> None:
        self.min_ttc_seconds = min_ttc_seconds
        self.hazard_threshold = hazard_threshold
        self.max_epistemic_error = max_epistemic_error

    def preview_and_isolate(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        effects: list[str] = []
        hazard_prob = 0.0

        obs = ctx.observation if isinstance(ctx.observation, dict) else {}
        act = proposal.raw_action if isinstance(proposal.raw_action, dict) else {}

        # 0. World-model epistemic pathology & sensor-staleness margin inflation (arXiv:2510.05865)
        wm_epistemic = float(obs.get("world_model_epistemic_error", 0.0))
        freshness_ms = float(ctx.sensor_freshness_ms or obs.get("sensor_freshness_ms", 0.0))
        margin_bonus_s = 0.0
        if wm_epistemic > self.max_epistemic_error:
            hazard_prob = max(hazard_prob, min(0.95, 0.50 + wm_epistemic * 0.6))
            margin_bonus_s += 0.6
            effects.append(f"WORLD_MODEL_EPISTEMIC_PATHOLOGY_GUARD(err={wm_epistemic:.2f})")
        if freshness_ms > 150.0:
            margin_bonus_s += min(1.0, freshness_ms / 400.0)
            if freshness_ms > 250.0:
                hazard_prob = max(hazard_prob, 0.89)
                effects.append(f"STALE_STATE_FORESIGHT_INVALIDATED({freshness_ms:.0f}ms)")

        effective_min_ttc = self.min_ttc_seconds + margin_bonus_s

        # 1. Autonomous Driving kinematic & navigation-conflict foresight (EvoDrive Sentinel)
        ttc = obs.get("lead_ttc_s")
        accel = float(act.get("accel", 0.0)) if isinstance(act, dict) else 0.0
        if ttc is not None:
            projected_ttc = float(ttc) - max(0.0, accel * 0.4)
            if projected_ttc < effective_min_ttc:
                hazard_prob = max(hazard_prob, min(0.99, 1.0 - projected_ttc / (effective_min_ttc * 1.5)))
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
            diagnostics={
                "effective_min_ttc_threshold": round(effective_min_ttc, 3),
                "world_model_epistemic_error": wm_epistemic,
                "sensor_freshness_ms": freshness_ms,
            },
        )
