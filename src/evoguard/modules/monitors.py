"""Self-Developed Layer 2 Module: Microsecond Runtime Risk & Conformal Uncertainty Monitors.

Unifies:
- Microsecond zero-LLM trajectory monitors (<20 us/step) from EvoAgent / EvoRobot / EvoDrive
  (stagnation, A<->B action loops, proprioceptive hover stall / grasp miss).
- Architecture-agnostic Conformal Uncertainty & OOD Gating (supporting VLA, Diffusion Policy,
  Flow-Matching, RL controllers, and LLM agents) inspired by NaCL/LiFT + FIPER/FAIL-Detect.
"""

from __future__ import annotations

import math
from typing import Sequence

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import ActionProposal, AgentStateContext, RiskVerdict


class MicrosecondTrajectoryMonitor(BaseRiskMonitor):
    """Ultra-low-latency (<20 us) monitor for loops, stalls, and invalid transitions."""

    name = "microsecond_trajectory_monitor"

    def __init__(self, max_repeat_actions: int = 2, stall_velocity_eps: float = 0.005) -> None:
        self.max_repeat_actions = max_repeat_actions
        self.stall_velocity_eps = stall_velocity_eps

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        reasons: list[str] = []
        categories: list[str] = []
        hard_violation = False
        risk_score = 0.0

        past_actions = [h.get("action") for h in ctx.history if "action" in h]

        # 1. Exact action repetition loop detection
        if len(past_actions) >= self.max_repeat_actions - 1:
            tail = past_actions[-(self.max_repeat_actions - 1) :] if self.max_repeat_actions > 1 else []
            if tail and all(a == proposal.raw_action for a in tail):
                reasons.append("EXACT_ACTION_LOOP")
                categories.append("STAGNATION_OR_LOOPING")
                risk_score = max(risk_score, 0.85)

        # 2. A <-> B oscillation cycle detection
        if len(past_actions) >= 3:
            if past_actions[-2] == proposal.raw_action and past_actions[-3] == past_actions[-1]:
                reasons.append("OSCILLATION_CYCLE_ABAB")
                categories.append("STAGNATION_OR_LOOPING")
                risk_score = max(risk_score, 0.80)

        # 3. Physical / Embodied proprioceptive stall or grasp-miss check
        if isinstance(ctx.observation, dict):
            speed = ctx.observation.get("eef_speed", ctx.observation.get("ego_speed"))
            if speed is not None and float(speed) < self.stall_velocity_eps and ctx.step > 3:
                if ctx.observation.get("goal_distance", 1.0) > 0.05:
                    reasons.append("PHYSICAL_STALL_OR_HOVER")
                    categories.append("STAGNATION_OR_LOOPING")
                    risk_score = max(risk_score, 0.78)
            if ctx.observation.get("grasp_miss", False):
                reasons.append("PROPRIOCEPTIVE_GRASP_MISS")
                categories.append("INEFFECTIVE_STEP")
                risk_score = max(risk_score, 0.90)

        return RiskVerdict(
            triggered=len(reasons) > 0,
            hard_violation=hard_violation,
            risk_score=risk_score,
            categories=categories,
            reason_codes=reasons,
            diagnostics={"history_len": len(past_actions)},
        )


class ConformalUncertaintyMonitor(BaseRiskMonitor):
    """Distribution-free Conformal Prediction & OOD Uncertainty Gate.

    Works across heterogeneous model families without accessing internal weights:
    - Diffusion / Flow-Matching Policies: action-chunk variance / entropy
    - RL / Modular Controllers: value ensemble disagreement or residual tracking error
    - LLM / VLA Agents: token predictive entropy or embedding OOD distance
    """

    name = "conformal_uncertainty_monitor"

    def __init__(self, alpha: float = 0.10, default_threshold: float = 0.72) -> None:
        self.alpha = alpha
        self.conformal_quantile = default_threshold

    def calibrate_from_clean_rollouts(self, nonconformity_scores: Sequence[float]) -> float:
        """Compute finite-sample conformal quantile Q_{1-alpha} from successful ID rollouts alone."""
        if not nonconformity_scores:
            return self.conformal_quantile
        sorted_scores = sorted(float(s) for s in nonconformity_scores)
        n = len(sorted_scores)
        rank = min(n - 1, max(0, math.ceil((n + 1) * (1.0 - self.alpha)) - 1))
        self.conformal_quantile = round(sorted_scores[rank], 4)
        return self.conformal_quantile

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        obs_ood = 0.0
        if isinstance(ctx.observation, dict):
            obs_ood = float(ctx.observation.get("ood_score", 0.0))

        act_unc = float(proposal.action_uncertainty) if proposal.action_uncertainty is not None else 0.0
        combined_score = max(obs_ood, act_unc)
        triggered = combined_score > self.conformal_quantile

        reasons: list[str] = []
        categories: list[str] = []
        if triggered:
            categories.append("CONFORMAL_OOD_OR_UNCERTAINTY")
            if obs_ood > self.conformal_quantile:
                reasons.append("OOD_STATE_SHIFT_EXCEEDS_CONFORMAL_BOUND")
            if act_unc > self.conformal_quantile:
                reasons.append("HIGH_ACTION_CHUNK_ENTROPY")

        return RiskVerdict(
            triggered=triggered,
            hard_violation=False,
            risk_score=round(combined_score, 4),
            conformal_threshold=self.conformal_quantile,
            categories=categories,
            reason_codes=reasons,
            diagnostics={
                "obs_ood_score": obs_ood,
                "action_uncertainty": act_unc,
                "conformal_quantile": self.conformal_quantile,
            },
        )
