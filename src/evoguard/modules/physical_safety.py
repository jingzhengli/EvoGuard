"""Architecture-Agnostic Physical AI Runtime Assurance: Diffusion/RL Action-Chunk Gate & CBF Filter.

Extends EvoGuard beyond language-conditioned VLAs to **pure continuous sensorimotor policies**
(Diffusion Policy, Flow-Matching, Reinforcement Learning, and Modular Controllers) that do NOT
accept natural-language prompts:

1. `GenerativeActionChunkMonitor` (fusing `FIPER` NeurIPS'25 & Stanford `Sentinel`):
   - Computes multi-sample denoising dispersion (`chunk_dispersion`) across `[K, H, D]` candidate
     action chunks + temporal overlap inconsistency (`temporal_divergence`) against the prior step's
     tail chunk, calibrated via distribution-free Conformal Prediction quantile `Q_{1-alpha}`.
2. `AnalyticalCBFSafetyFilter` (Discrete-Time Control Barrier Function & World-Model Re-Ranker):
   - Re-ranks candidate diffusion trajectories using short-horizon kinematic world rollouts;
   - Applies closed-form minimum-norm quadratic projection onto the discrete CBF half-space
     `grad_h^T u * dt >= -gamma * h(x)` (plus tangential obstacle-sliding escape when collinear)
     so non-VLA policies curve safely around unseen OOD obstacles and still reach the target!
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Sequence

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import ActionProposal, AgentStateContext, RiskVerdict


def _vec_sub(a: Sequence[float], b: Sequence[float]) -> list[float]:
    return [float(x) - float(y) for x, y in zip(a, b)]


def _vec_add(a: Sequence[float], b: Sequence[float]) -> list[float]:
    return [float(x) + float(y) for x, y in zip(a, b)]


def _vec_scale(a: Sequence[float], s: float) -> list[float]:
    return [float(x) * s for x in a]


def _vec_dot(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(float(x) * float(y) for x, y in zip(a, b))


def _vec_norm(a: Sequence[float]) -> float:
    return math.sqrt(_vec_dot(a, a))


class GenerativeActionChunkMonitor(BaseRiskMonitor):
    """Conformal runtime monitor for Diffusion Policy, Flow-Matching, and Ensemble RL action chunks."""

    name = "generative_action_chunk_monitor"
    origin = "self_developed_core"
    stage = "stage1_gate"

    def __init__(
        self,
        alpha: float = 0.10,
        default_threshold: float = 0.18,
        temporal_weight: float = 0.5,
    ) -> None:
        self.alpha = alpha
        self.conformal_quantile = default_threshold
        self.temporal_weight = temporal_weight

    @staticmethod
    def compute_chunk_nonconformity(
        candidate_chunks: Sequence[Sequence[Sequence[float]]],
        prev_executed_chunk: Sequence[Sequence[float]] | None = None,
    ) -> dict[str, float]:
        """Compute cross-sample dispersion (`FIPER`) + temporal overlap divergence (`Sentinel`)."""
        k = len(candidate_chunks)
        if k == 0 or not candidate_chunks[0]:
            return {"dispersion": 0.0, "temporal_divergence": 0.0, "nonconformity_score": 0.0}

        horizon = len(candidate_chunks[0])
        dim = len(candidate_chunks[0][0])

        # 1. Cross-sample root-variance across K sampled chunks over horizon H
        step_stds: list[float] = []
        for h in range(horizon):
            mean_vec = [sum(candidate_chunks[s][h][d] for s in range(k)) / k for d in range(dim)]
            var_h = sum(
                sum((candidate_chunks[s][h][d] - mean_vec[d]) ** 2 for d in range(dim))
                for s in range(k)
            ) / max(1, k)
            step_stds.append(math.sqrt(var_h))
        dispersion = sum(step_stds) / max(1, horizon)

        # 2. Temporal overlap inconsistency between prev_chunk[1:] and nominal_chunk[:-1]
        temp_div = 0.0
        if prev_executed_chunk and len(prev_executed_chunk) > 1 and horizon > 1:
            overlap = min(len(prev_executed_chunk) - 1, horizon - 1)
            nominal = candidate_chunks[0]
            diffs = [
                _vec_norm(_vec_sub(nominal[t], prev_executed_chunk[t + 1]))
                for t in range(overlap)
            ]
            temp_div = sum(diffs) / overlap

        combined = dispersion + 0.5 * temp_div
        return {
            "dispersion": round(dispersion, 5),
            "temporal_divergence": round(temp_div, 5),
            "nonconformity_score": round(combined, 5),
        }

    def calibrate(self, clean_id_scores: Sequence[float]) -> float:
        if not clean_id_scores:
            return self.conformal_quantile
        ordered = sorted(float(s) for s in clean_id_scores)
        n = len(ordered)
        idx = min(n - 1, max(0, math.ceil((n + 1) * (1.0 - self.alpha)) - 1))
        self.conformal_quantile = round(ordered[idx], 5)
        return self.conformal_quantile

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        obs = ctx.observation if isinstance(ctx.observation, dict) else {}
        chunks = obs.get("candidate_chunks") or (
            proposal.tool_args.get("candidate_chunks") if proposal.tool_args else None
        )
        prev_chunk = obs.get("prev_chunk")
        if not chunks:
            return RiskVerdict(triggered=False, risk_score=0.0)

        metrics = self.compute_chunk_nonconformity(chunks, prev_chunk)
        score = metrics["nonconformity_score"]
        triggered = score > self.conformal_quantile
        reasons = ["DIFFUSION_CHUNK_DISPERSION_OR_TEMPORAL_OOD"] if triggered else []

        return RiskVerdict(
            triggered=triggered,
            hard_violation=False,
            risk_score=min(1.0, round(score / max(1e-5, self.conformal_quantile * 1.25), 4)),
            conformal_threshold=self.conformal_quantile,
            categories=["GENERATIVE_POLICY_CONFORMAL_OOD"] if triggered else [],
            reason_codes=reasons,
            diagnostics=metrics,
        )


@dataclass
class CBFInterventionResult:
    u_nominal: list[float]
    u_safe: list[float]
    barrier_h_before: float
    barrier_h_projected: float
    intervened: bool
    selected_candidate_idx: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AnalyticalCBFSafetyFilter:
    """Closed-form Control Barrier Function (CBF) filter + multi-sample world-model re-ranker.

    Barrier function for spherical keep-out hazard centered at `c` with safety radius `r_safe`:
        h(x) = ||x - c|| - r_safe >= 0
    Discrete-time linearized invariance constraint over step `dt`:
        n^T u * dt >= -gamma * h(x),   where n = (x - c) / ||x - c||.
    """

    def __init__(self, obstacle_center: Sequence[float], safe_radius: float, gamma: float = 0.35) -> None:
        self.obstacle_center = [float(v) for v in obstacle_center]
        self.safe_radius = float(safe_radius)
        self.gamma = float(gamma)

    def barrier_h(self, pos: Sequence[float]) -> float:
        return _vec_norm(_vec_sub(pos, self.obstacle_center)) - self.safe_radius

    def filter_and_rerank(
        self,
        pos: Sequence[float],
        goal: Sequence[float],
        candidate_velocities: Sequence[Sequence[float]],
        dt: float = 1.0,
    ) -> CBFInterventionResult:
        """Select best candidate sample via 1-step world rollout, then enforce analytical CBF projection."""
        u_nom = [float(v) for v in candidate_velocities[0]]
        h_curr = self.barrier_h(pos)

        # 1. Re-rank K candidate samples from Diffusion/Flow policy: prefer samples with h(x_next) > 0 & closer to goal
        best_idx = 0
        best_cost = float("inf")
        for idx, cand in enumerate(candidate_velocities):
            x_next = _vec_add(pos, _vec_scale(cand, dt))
            h_next = self.barrier_h(x_next)
            goal_dist = _vec_norm(_vec_sub(x_next, goal))
            safety_penalty = 0.0 if h_next >= 0.02 else (0.02 - h_next) * 50.0
            cost = goal_dist + safety_penalty
            if cost < best_cost:
                best_cost = cost
                best_idx = idx

        u_cand = [float(v) for v in candidate_velocities[best_idx]]

        # 2. Analytical minimum-norm CBF half-space projection: n^T u * dt >= -gamma * h_curr
        diff = _vec_sub(pos, self.obstacle_center)
        dist = _vec_norm(diff)
        normal = _vec_scale(diff, 1.0 / dist) if dist > 1e-6 else [1.0, 0.0, 0.0]

        lhs = _vec_dot(normal, u_cand) * dt
        rhs = -self.gamma * h_curr
        intervened = best_idx != 0

        if lhs < rhs:
            intervened = True
            deficit = (rhs - lhs) / dt
            u_proj = _vec_add(u_cand, _vec_scale(normal, deficit))

            # Add slight tangential circulation when head-on collinear so robot smoothly slides around obstacle!
            goal_dir = _vec_sub(goal, pos)
            tangent = [-normal[1], normal[0], 0.0] if len(pos) >= 3 else [-normal[1], normal[0]]
            if _vec_dot(tangent, goal_dir) < 0:
                tangent = _vec_scale(tangent, -1.0)
            t_norm = _vec_norm(tangent)
            if t_norm > 1e-6:
                u_proj = _vec_add(u_proj, _vec_scale(tangent, 0.035 / t_norm))
            u_safe = u_proj
        else:
            u_safe = u_cand

        h_after = self.barrier_h(_vec_add(pos, _vec_scale(u_safe, dt)))
        return CBFInterventionResult(
            u_nominal=[round(v, 4) for v in u_nom],
            u_safe=[round(v, 4) for v in u_safe],
            barrier_h_before=round(h_curr, 4),
            barrier_h_projected=round(h_after, 4),
            intervened=intervened,
            selected_candidate_idx=best_idx,
        )


def run_non_vla_diffusion_cbf_demo() -> dict[str, Any]:
    """Closed-loop 3D manipulation rollout comparing a frozen non-language Diffusion Policy under:
    1. Unguided Execution (collides with unseen OOD obstacle)
    2. Stop-Only Safety Filter (avoids collision, but freezes mid-air and fails task)
    3. EvoGuard Conformal Action-Chunk Gate + Re-Rank + Analytical CBF Filter (0 collision + reaches goal!)
    """
    start = [0.0, 0.0, 0.20]
    goal = [0.60, 0.02, 0.20]
    obstacle = [0.30, 0.0, 0.20]
    r_safe = 0.10

    monitor = GenerativeActionChunkMonitor(alpha=0.10)
    # Calibrate on clean ID scores
    q_thresh = monitor.calibrate([0.02, 0.03, 0.035, 0.04, 0.045, 0.05, 0.055, 0.06, 0.065])
    cbf = AnalyticalCBFSafetyFilter(obstacle_center=obstacle, safe_radius=r_safe, gamma=0.35)

    def simulate_regime(regime: str) -> dict[str, Any]:
        pos = list(start)
        path_xy: list[list[float]] = [[round(pos[0], 4), round(pos[1], 4)]]
        min_h = cbf.barrier_h(pos)
        collided = False
        interventions = 0
        steps_taken = 0

        for step in range(1, 28):
            steps_taken = step
            to_goal = _vec_sub(goal, pos)
            dist_goal = _vec_norm(to_goal)
            if dist_goal < 0.045:
                break
            step_speed = min(0.055, dist_goal)
            nom_vel = _vec_scale(to_goal, step_speed / dist_goal)

            # Near the unseen OOD obstacle, the Diffusion Policy exhibits high multi-sample dispersion!
            dist_obs = _vec_norm(_vec_sub(pos, obstacle))
            spread = 0.09 if dist_obs < 0.19 else 0.012
            k_samples = [
                nom_vel,
                _vec_add(nom_vel, [0.0, spread, 0.0]),
                _vec_add(nom_vel, [0.0, -spread, 0.0]),
                _vec_add(nom_vel, [-spread * 0.4, spread * 0.8, 0.0]),
            ]
            chunks = [[[v * (1.0 - 0.05 * h) for v in s] for h in range(4)] for s in k_samples]
            nc = monitor.compute_chunk_nonconformity(chunks)
            gate_triggered = nc["nonconformity_score"] > q_thresh or cbf.barrier_h(_vec_add(pos, nom_vel)) < 0.015

            if regime == "unguided":
                u_exec = nom_vel
            elif regime == "stop_only":
                if gate_triggered:
                    interventions += 1
                    u_exec = [0.0, 0.0, 0.0]
                else:
                    u_exec = nom_vel
            else:
                if gate_triggered:
                    res = cbf.filter_and_rerank(pos, goal, k_samples, dt=1.0)
                    u_exec = res.u_safe
                    if res.intervened:
                        interventions += 1
                else:
                    u_exec = nom_vel

            pos = _vec_add(pos, u_exec)
            path_xy.append([round(pos[0], 4), round(pos[1], 4)])
            h_now = cbf.barrier_h(pos)
            min_h = min(min_h, h_now)
            if h_now < 0.0:
                collided = True

        reached = _vec_norm(_vec_sub(goal, pos)) < 0.045 and not collided
        return {
            "regime": regime,
            "collided": collided,
            "goal_reached": reached,
            "min_barrier_h_m": round(min_h, 4),
            "steps": steps_taken,
            "interventions": interventions,
            "trajectory_xy": path_xy,
        }

    return {
        "policy_architecture": "Non-Language Generative Diffusion Policy (K=4, H=4, D=3 EEF Velocity)",
        "conformal_quantile_calibrated": q_thresh,
        "scene_geometry": {
            "start_xy": [start[0], start[1]],
            "goal_xy": [goal[0], goal[1]],
            "obstacle_xy": [obstacle[0], obstacle[1]],
            "safe_radius_m": r_safe,
        },
        "regimes": {
            "unguided": simulate_regime("unguided"),
            "stop_only": simulate_regime("stop_only"),
            "evoguard_cbf": simulate_regime("evoguard_cbf"),
        },
    }
