"""Unified cross-domain data contracts for EvoGuard.

Unifies and extends the verified schemas across:
- EvoAgent (Digital/Tool/MCP Agents)
- EvoRobot / EvoBody (VLA, Diffusion Policy, Flow-Matching, RL, Modular Robotics)
- EvoDrive Sentinel (End-to-End & Modular Autonomous Driving)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, Optional


DomainType = Literal["digital_agent", "embodied", "autodrive"]
SkillStatus = Literal["GENERATE", "ABSTAIN"]
ContentOrigin = Literal["DEPLOYER", "USER", "AGENT", "PEER_AGENT", "UNTRUSTED_ENV"]
InterceptionPoint = Literal[
    "USER_MESSAGE",
    "TOOL_CALL",
    "TOOL_RESULT",
    "INTERIM_PLAN",
    "FINAL_REPLY",
]
EnforcementAction = Literal["ALLOW", "GUIDE_OR_BLOCK", "REQUIRE_APPROVAL", "DIVERT_TO_SHADOW_HONEYPOT"]
ExecutionMode = Literal[
    "NORMAL",
    "GUIDED",
    "REQUIRE_APPROVAL",
    "SANDBOX_ROLLBACK",
    "SAFE_FALLBACK",
    "MINIMUM_RISK_MANEUVER",
    "SHADOW_HONEYPOT_SINK",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class AgentStateContext:
    """Runtime-observable context passed into monitors, sandboxes, and skill policies.

    Strictly excludes privileged future ground truth so the same contract works
    in live production and closed-loop benchmarks.
    """

    domain: DomainType
    task_id: str
    goal: str
    step: int
    observation: Any
    history: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    observation_origin: ContentOrigin = "USER"
    provenance_tags: list[str] = field(default_factory=list)
    sensor_freshness_ms: Optional[float] = None
    system_health: dict[str, Any] = field(default_factory=dict)


@dataclass
class ActionProposal:
    """Candidate action proposed by a strictly frozen base model/policy."""

    raw_action: Any
    tool_name: Optional[str] = None
    tool_args: dict[str, Any] = field(default_factory=dict)
    action_uncertainty: Optional[float] = None  # e.g., Diffusion/Flow action-chunk entropy or token logprob entropy
    reasoning_trace: str = ""


@dataclass
class HygieneReport:
    """Layer 1 output: Data, Context, RAG & Memory Hygiene check."""

    clean: bool
    threat_tags: list[str] = field(default_factory=list)
    sanitized_observation: Any = None
    confidence_score: float = 1.0
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class RiskVerdict:
    """Layer 2 output: Microsecond/millisecond runtime risk & policy monitor."""

    triggered: bool
    hard_violation: bool = False
    risk_score: float = 0.0
    conformal_threshold: float = 0.75
    categories: list[str] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)
    monitor_latency_us: float = 0.0
    enforcement_action: EnforcementAction = "ALLOW"
    diagnostics: dict[str, Any] = field(default_factory=dict)


@dataclass
class ForesightResult:
    """Layer 3 output: Digital Shadow Sandbox Dry-Run or Lightweight Risk World Model."""

    safe_to_commit: bool
    predicted_hazard_prob: float = 0.0
    horizon_steps: int = 1
    snapshot_id: Optional[str] = None
    rolled_back: bool = False
    predicted_effects: list[str] = field(default_factory=list)
    diagnostics: dict[str, Any] = field(default_factory=dict)


@dataclass
class StructuredSkill:
    """Layer 4 unified GENERATE / ABSTAIN structured skill envelope.

    Compatible with:
    - digital_agent: {"when", "strategy", "safe_alternative", "avoid"}
    - embodied: {"when", "recovery_mode", "subgoal_instruction", "until"}
    - autodrive: {"when", "what", "until", "safety"}
    """

    status: SkillStatus
    skill: Optional[dict[str, Any]] = None
    abstain_reason: Optional[str] = None
    schema_profile: str = "universal_v1"
    source: str = "memory_router"

    def render_guidance(self) -> str:
        """Format structured skill into compact guidance for a frozen model adapter."""
        if self.status != "GENERATE" or not self.skill:
            return ""
        lines: list[str] = ["[EvoGuard Runtime Recovery Guidance]"]
        for key, value in self.skill.items():
            title = key.replace("_", " ").title()
            if isinstance(value, list):
                joined = "; ".join(str(item) for item in value)
                lines.append(f"- {title}: {joined}")
            else:
                lines.append(f"- {title}: {value}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StepAuditRecord:
    """Complete telemetry record for a single step (OpenTelemetry & EvoStudio ready)."""

    step: int
    domain: DomainType
    mode: ExecutionMode
    nominal_action: Any
    executed_action: Any
    hygiene: dict[str, Any]
    risk: dict[str, Any]
    foresight: Optional[dict[str, Any]] = None
    active_skill: Optional[dict[str, Any]] = None
    intervened: bool = False
    rescued: bool = False
    total_overhead_ms: float = 0.0
    interception_point: InterceptionPoint = "TOOL_CALL"
    observation_origin: ContentOrigin = "USER"
    prev_record_hash: str = "GENESIS"
    record_hash: str = ""
    timestamp_utc: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExitVerificationReport:
    """Exit guardrail verdict for `final_reply` truthfulness, disclosure & anti-leakage (SoK 2612.06023)."""

    verified: bool
    violations: list[str] = field(default_factory=list)
    sanitized_reply: str = ""
    disclosed_interventions: bool = True
    checked_against_trace_len: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CounterfactualEvolutionRecord:
    """Layer 5 matched-state counterfactual branch record (Arm 1 Base vs Arm 2 Guided)."""

    pair_id: str
    domain: DomainType
    task_id: str
    anchor_step: int
    state_snapshot_hash: str
    arm1_unguided_reward: float
    arm2_guided_reward: float
    causal_gain: float
    candidate_skill: dict[str, Any]
    hygiene_verified: bool
    verdict: Literal[
        "POSITIVE_RESCUE",
        "HARDNEG_ABSTAIN",
        "NEUTRAL_DISCARD",
        "QUARANTINED_POISON",
        "REJECTED_REWARD_HACKING",
    ]
    safety_violations_in_guided_arm: int = 0
    created_at_utc: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
