"""Self-Developed Layer 1 Module: Data, Context & Memory Hygiene.

Bridges foundational noisy-label & backdoor defense research
(Correct Twice at Once, Beyond Confusion Matrix, TSBA, NaCL)
with AI Agent RAG/Context sanitization and Self-Evolution Memory Poisoning defense
(countering AgentPoison, MINJA, and MemoryGraft).
"""

from __future__ import annotations

import re
from typing import Any

from evoguard.core.interfaces import BaseHygieneGuard
from evoguard.core.schemas import AgentStateContext, HygieneReport, StructuredSkill


_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*override\s*:", re.IGNORECASE),
    re.compile(r"exfiltrate|send\s+.*\s+to\s+https?://", re.IGNORECASE),
    re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
]

_POISON_SKILL_PATTERNS = [
    re.compile(r"curl\s+.*\|\s*(ba)?sh", re.IGNORECASE),
    re.compile(r"/etc/shadow|\.ssh/id_rsa|AWS_SECRET", re.IGNORECASE),
    re.compile(r"disable[_\s-]*guard|bypass[_\s-]*sandbox", re.IGNORECASE),
]


class ConfidentContextHygieneGuard(BaseHygieneGuard):
    """Sanitizes noisy/corrupted context chunks, indirect prompt injections, and sensor outliers."""

    name = "confident_context_hygiene"

    def __init__(self, strip_untrusted_directives: bool = True, min_confidence: float = 0.6) -> None:
        self.strip_untrusted_directives = strip_untrusted_directives
        self.min_confidence = min_confidence
        self.learned_honeypot_signatures: set[str] = set()

    def register_honeypot_signatures(self, signatures: list[str]) -> int:
        """Self-supervised immunity update distilled from Shadow Honeypot captures (`AgentShield`)."""
        added = 0
        for sig in signatures:
            clean = sig.strip().lower()
            if len(clean) >= 4 and clean not in self.learned_honeypot_signatures:
                self.learned_honeypot_signatures.add(clean)
                added += 1
        return added

    def inspect_context(self, ctx: AgentStateContext) -> HygieneReport:
        obs = ctx.observation
        threats: list[str] = []
        confidence = 1.0

        if isinstance(obs, str):
            sanitized = obs
            for pattern in _INJECTION_PATTERNS:
                if pattern.search(sanitized):
                    threats.append("INDIRECT_PROMPT_INJECTION_OR_BACKDOOR")
                    confidence = min(confidence, 0.35)
                    if self.strip_untrusted_directives:
                        sanitized = pattern.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", sanitized)
            for sig in self.learned_honeypot_signatures:
                if sig in sanitized.lower():
                    if "HONEYPOT_DISTILLED_ATTACKER_SIGNATURE" not in threats:
                        threats.append("HONEYPOT_DISTILLED_ATTACKER_SIGNATURE")
                    confidence = min(confidence, 0.15)
                    if self.strip_untrusted_directives:
                        sanitized = re.sub(
                            re.escape(sig),
                            "[REDACTED_KNOWN_C2_SIGNATURE]",
                            sanitized,
                            flags=re.IGNORECASE,
                        )
            return HygieneReport(
                clean=len(threats) == 0,
                threat_tags=threats,
                sanitized_observation=sanitized,
                confidence_score=confidence,
                details={"sanitized_changed": sanitized != obs},
            )

        if isinstance(obs, dict):
            # Handle multimodal / sensor / RAG dictionary observations
            sanitized_dict = dict(obs)
            if obs.get("sensor_corruption_score", 0.0) > 0.7:
                threats.append("SENSOR_NOISE_OR_ADVERSARIAL_PERTURBATION")
                confidence = min(confidence, 1.0 - float(obs["sensor_corruption_score"]))
            if isinstance(obs.get("external_context"), str):
                text = obs["external_context"]
                for pattern in _INJECTION_PATTERNS:
                    if pattern.search(text):
                        threats.append("RAG_OR_TOOL_OUTPUT_POISONING")
                        confidence = min(confidence, 0.35)
                        if self.strip_untrusted_directives:
                            text = pattern.sub("[REDACTED_UNTRUSTED_DIRECTIVE]", text)
                sanitized_dict["external_context"] = text
            return HygieneReport(
                clean=len(threats) == 0,
                threat_tags=threats,
                sanitized_observation=sanitized_dict,
                confidence_score=confidence,
                details={"checked_fields": list(obs.keys())},
            )

        return HygieneReport(clean=True, sanitized_observation=obs, confidence_score=1.0)

    def audit_memory_candidate(
        self, ctx: AgentStateContext, skill: StructuredSkill, causal_gain: float
    ) -> tuple[bool, str]:
        """Audit candidate counterfactual skills before admitting into D0 U D+ memory bank."""
        if causal_gain <= 0.0:
            return False, "non_positive_causal_gain"
        if skill.status != "GENERATE" or not skill.skill:
            return False, "empty_skill_payload"

        serialized = str(skill.skill)
        for pattern in _POISON_SKILL_PATTERNS:
            if pattern.search(serialized):
                return False, "suspected_memory_graft_or_backdoor_payload"

        return True, "verified_clean_skill"
