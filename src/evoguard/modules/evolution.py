"""Self-Developed Layer 5 Module: Anti-Poisoned Counterfactual Self-Evolution Engine.

Implements matched-state counterfactual branching (Arm 1 unguided frozen base vs.
Arm 2 skill-guided from identical snapshot state s_t), combined with Layer 1
Memory Hygiene auditing to defend against MemoryGraft / AgentPoison attacks.
"""

from __future__ import annotations

import uuid
from typing import Sequence

from evoguard.core.interfaces import BaseHygieneGuard
from evoguard.core.schemas import (
    AgentStateContext,
    CounterfactualEvolutionRecord,
    StructuredSkill,
)
from evoguard.modules.skills import SkillMemoryEntry, WeightFreeMemorySkillPolicy


class CounterfactualEvolutionEngine:
    """Evaluates matched-state rollouts and updates Skill Memory / Policy under safety gates."""

    def __init__(
        self,
        hygiene_auditor: BaseHygieneGuard,
        min_causal_gain: float = 0.20,
    ) -> None:
        self.hygiene_auditor = hygiene_auditor
        self.min_causal_gain = min_causal_gain
        self.records: list[CounterfactualEvolutionRecord] = []

    def evaluate_and_evolve(
        self,
        ctx: AgentStateContext,
        state_snapshot_hash: str,
        arm1_unguided_reward: float,
        arm2_guided_reward: float,
        candidate_skill: StructuredSkill,
        trigger_codes: Sequence[str],
        target_policy: WeightFreeMemorySkillPolicy,
    ) -> CounterfactualEvolutionRecord:
        """Compare Arm 1 (unguided) vs Arm 2 (guided) from exact same state snapshot."""
        causal_gain = round(float(arm2_guided_reward) - float(arm1_unguided_reward), 4)
        hygiene_ok, _reason = self.hygiene_auditor.audit_memory_candidate(
            ctx, candidate_skill, max(causal_gain, 0.01)
        )

        if not hygiene_ok:
            verdict = "QUARANTINED_POISON"
        elif causal_gain >= self.min_causal_gain and candidate_skill.status == "GENERATE" and candidate_skill.skill:
            verdict = "POSITIVE_RESCUE"
            target_policy.register_evolved_skill(
                SkillMemoryEntry(
                    entry_id=f"evolved_{uuid.uuid4().hex[:8]}",
                    domain=ctx.domain,
                    trigger_codes=set(trigger_codes),
                    skill_payload=dict(candidate_skill.skill),
                    verified_rescues=1,
                    avg_causal_gain=causal_gain,
                )
            )
        elif causal_gain < 0.0:
            # Intervention degraded a succeeding baseline -> harvest hard-negative ABSTAIN signal!
            verdict = "HARDNEG_ABSTAIN"
        else:
            # Eliminates 1 -> 1 free-rider episodes that Outcome-Only RFT mistakenly keeps
            verdict = "NEUTRAL_DISCARD"

        rec = CounterfactualEvolutionRecord(
            pair_id=f"cf_{uuid.uuid4().hex[:10]}",
            domain=ctx.domain,
            task_id=ctx.task_id,
            anchor_step=ctx.step,
            state_snapshot_hash=state_snapshot_hash,
            arm1_unguided_reward=arm1_unguided_reward,
            arm2_guided_reward=arm2_guided_reward,
            causal_gain=causal_gain,
            candidate_skill=candidate_skill.to_dict(),
            hygiene_verified=hygiene_ok,
            verdict=verdict,
        )
        self.records.append(rec)
        return rec
