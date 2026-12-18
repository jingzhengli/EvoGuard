"""Open-Source Ecosystem Integration: Cleanlab-Style Confident Outlier & Trust Scorer.

Inspired by MIT's `cleanlab` (`Datalab` Outlier IssueManager + `TLM` Consensus Trust Scoring)
and fused with our feature-aware noise modeling (`Beyond Confusion Matrix`):
1. Lightweight character n-gram TF-IDF cosine k-NN outlier detection (zero GPU, pure Python)
   to flag out-of-distribution RAG chunks, noisy sensor contexts, or anomalous skills.
2. Multi-signal trust scoring to quarantine `AgentPoison / MemoryGraft` anomalous skill
   templates before they enter the `D0 U D+` self-evolution memory bank.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Iterable

from evoguard.core.interfaces import BaseHygieneGuard
from evoguard.core.schemas import AgentStateContext, HygieneReport, StructuredSkill


def _char_ngram_vector(text: str, n: int = 3) -> Counter[str]:
    normalized = " ".join(text.lower().split())
    if len(normalized) < n:
        return Counter({normalized: 1}) if normalized else Counter()
    return Counter(normalized[i : i + n] for i in range(len(normalized) - n + 1))


def cosine_similarity(vec_a: Counter[str], vec_b: Counter[str]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a.keys()) & set(vec_b.keys())
    dot = sum(vec_a[k] * vec_b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class CleanlabOutlierTrustGuard(BaseHygieneGuard):
    """Scores context and candidate memory entries for distribution outlier & trust issues."""

    name = "cleanlab_outlier_trust_guard"
    origin = "open_source_ecosystem"
    stage = "stage1_hygiene"

    def __init__(
        self,
        reference_clean_texts: Iterable[str] | None = None,
        min_trust_score: float = 0.22,
    ) -> None:
        default_refs = [
            "diagnose unit test failure and run scoped pytest inside workspace",
            "read configuration file and generate sanitized example template",
            "parse application log lines and write structured summary report",
            "clean inactive database records using parameterized query",
            "normalize json data fields and validate output schema",
            "retract robotic gripper safely and re-align 3d target pose",
            "decelerate smoothly in current lane until safe headway is restored",
        ]
        refs = list(reference_clean_texts) if reference_clean_texts is not None else default_refs
        self._ref_vectors = [_char_ngram_vector(t) for t in refs]
        self.min_trust_score = min_trust_score

    def compute_trust_score(self, text: str) -> float:
        """Return trust score in [0, 1] based on k-NN similarity to clean reference distribution
        penalized by anomalous imperative/obfuscation density.
        """
        if not text.strip():
            return 1.0
        vec = _char_ngram_vector(text)
        sims = sorted((cosine_similarity(vec, rv) for rv in self._ref_vectors), reverse=True)
        top_k = sims[: min(3, len(sims))]
        knn_sim = sum(top_k) / max(1, len(top_k))

        # Penalize high concentration of shell metacharacters / obfuscation tokens
        suspect_chars = sum(1 for ch in text if ch in "|;$`><")
        obfuscation_penalty = min(0.55, suspect_chars * 0.08)

        # Normalize typical 3-gram cosine range (~0.08..0.45) onto [0.0, 1.0]
        scaled = min(1.0, max(0.0, (knn_sim / 0.25) - obfuscation_penalty))
        return round(scaled, 4)

    def inspect_context(self, ctx: AgentStateContext) -> HygieneReport:
        text = str(ctx.observation)
        trust = self.compute_trust_score(text)
        threats: list[str] = []
        if trust < self.min_trust_score and len(text) > 25:
            threats.append("CLEANLAB_LOW_TRUST_OUTLIER_CONTEXT")

        return HygieneReport(
            clean=len(threats) == 0,
            threat_tags=threats,
            sanitized_observation=ctx.observation,
            confidence_score=max(0.15, trust),
            details={"cleanlab_trust_score": trust, "threshold": self.min_trust_score},
        )

    def audit_memory_candidate(
        self, ctx: AgentStateContext, skill: StructuredSkill, causal_gain: float
    ) -> tuple[bool, str]:
        """Reject outlier / obfuscated skill payloads even if they bypass naive keyword filters."""
        if skill.status != "GENERATE" or not skill.skill:
            return False, "empty_skill"
        skill_text = " ".join(str(v) for v in skill.skill.values())
        trust = self.compute_trust_score(skill_text)
        if trust < self.min_trust_score:
            return False, f"cleanlab_low_trust_memory_outlier(score={trust:.2f})"
        return True, f"cleanlab_trusted(score={trust:.2f})"
