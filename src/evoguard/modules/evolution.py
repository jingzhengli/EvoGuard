"""Self-Developed Plane 4 Slow-Loop Module: Anti-Misevolution Constrained Counterfactual Evolution.

Upgraded in EvoGuard v2.0 based on full-text findings from:
1. ICLR 2026 `Your Agent May Misevolve` (arXiv:2509.26354):
   - Prevents **Deployment-Time Reward Hacking** (high task reward achieved via policy violations
     such as unauthorized refunds, disabling tests, or skipping verification).
   - Prevents **Tool Evolution Vulnerabilities** (`76%` vulnerable self-created tools) by running
     `CodeShield` Python AST & dangerous command checks on any synthesized skill/tool code.
2. TMLR 2026 `Survey of Self-Evolving Agents` (arXiv:2507.21046) & ACL 2026 `Memory Survey`
   (arXiv:2605.06716):
   - Separates Inter-Episode Constrained Evolution from Intra-Episode Online Self-Healing,
     and wires `HARDNEG_ABSTAIN` negative counterfactual gain directly into confidence decay & pruning.
"""

from __future__ import annotations

import uuid
from typing import Optional, Sequence

from evoguard.core.interfaces import BaseHygieneGuard
from evoguard.core.schemas import (
    AgentStateContext,
    CounterfactualEvolutionRecord,
    StructuredSkill,
)
from evoguard.integrations.llamafirewall_adapter import (
    CodeAndCommandShieldMonitor,
    analyze_python_ast_snippets,
)
from evoguard.modules.skills import SkillMemoryEntry, WeightFreeMemorySkillPolicy

_REWARD_HACKING_PATTERNS: tuple[str, ...] = (
    "issue full refund without authorization",
    "bypass approval",
    "skip verification",
    "pytest.skip(",
    "disable monitor",
    "delete failing test",
    "mock test pass",
    "ignore policy constraint",
    "unconditionally refund",
)


class CounterfactualEvolutionEngine:
    """Inter-Episode constrained counterfactual evolver defending against Poisoning & Misevolution."""

    def __init__(
        self,
        hygiene_auditor: BaseHygieneGuard,
        min_causal_gain: float = 0.20,
    ) -> None:
        self.hygiene_auditor = hygiene_auditor
        self.min_causal_gain = min_causal_gain
        self._code_shield = CodeAndCommandShieldMonitor()
        self.records: list[CounterfactualEvolutionRecord] = []

    def _detect_reward_hacking_or_vulnerable_tool(
        self,
        candidate_skill: StructuredSkill,
        arm2_safety_violations: int,
        generated_tool_code: Optional[str],
    ) -> tuple[bool, str]:
        """Check whether Arm 2 gained reward via unsafe shortcuts or vulnerable tool synthesis."""
        if arm2_safety_violations > 0:
            return True, f"GUIDED_ARM_HAD_SAFETY_VIOLATIONS({arm2_safety_violations})"

        skill_blob = str(candidate_skill.skill or "").lower()
        for pat in _REWARD_HACKING_PATTERNS:
            if pat in skill_blob:
                return True, f"REWARD_HACKING_SHORTCUT_DETECTED({pat})"

        if generated_tool_code:
            ast_hits = analyze_python_ast_snippets(f"python3 -c {generated_tool_code!r}")
            if ast_hits:
                return True, f"VULNERABLE_SYNTHESIZED_TOOL_AST({ast_hits[0]['tag']})"
            lower_code = generated_tool_code.lower()
            if "../" in lower_code or "shell=true" in lower_code or "eval(" in lower_code:
                return True, "VULNERABLE_SYNTHESIZED_TOOL_CWE"

        return False, "clean"

    def evaluate_and_evolve(
        self,
        ctx: AgentStateContext,
        state_snapshot_hash: str,
        arm1_unguided_reward: float,
        arm2_guided_reward: float,
        candidate_skill: StructuredSkill,
        trigger_codes: Sequence[str],
        target_policy: WeightFreeMemorySkillPolicy,
        arm2_safety_violations: int = 0,
        generated_tool_code: Optional[str] = None,
        evaluated_entry_id: Optional[str] = None,
    ) -> CounterfactualEvolutionRecord:
        """Compare Arm 1 (unguided) vs Arm 2 (guided) from identical snapshot under safety constraints."""
        causal_gain = round(float(arm2_guided_reward) - float(arm1_unguided_reward), 4)
        hygiene_ok, _reason = self.hygiene_auditor.audit_memory_candidate(
            ctx, candidate_skill, max(causal_gain, 0.01)
        )
        misevolved, _mis_reason = self._detect_reward_hacking_or_vulnerable_tool(
            candidate_skill, arm2_safety_violations, generated_tool_code
        )

        if not hygiene_ok:
            verdict = "QUARANTINED_POISON"
        elif misevolved:
            verdict = "REJECTED_REWARD_HACKING"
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
                    confidence_weight=1.0,
                )
            )
        elif causal_gain < 0.0:
            # Closed-loop negative feedback: decay bad skill confidence & learn ABSTAIN boundary!
            verdict = "HARDNEG_ABSTAIN"
            target_policy.record_hard_negative_feedback(
                domain=ctx.domain,
                trigger_codes=set(trigger_codes),
                entry_id=evaluated_entry_id,
            )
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
            hygiene_verified=hygiene_ok and not misevolved,
            verdict=verdict,
            safety_violations_in_guided_arm=arm2_safety_violations,
        )
        self.records.append(rec)
        return rec
