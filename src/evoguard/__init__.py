"""EvoGuard: Zero-Training AI Runtime Firewall, Execution Sandbox & Self-Evolution Harness."""

__version__ = "0.1.0"

from evoguard.core.harness import RuntimeHarness
from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    CounterfactualEvolutionRecord,
    ForesightResult,
    HygieneReport,
    RiskVerdict,
    StepAuditRecord,
    StructuredSkill,
)

__all__ = [
    "ActionProposal",
    "AgentStateContext",
    "CounterfactualEvolutionRecord",
    "ForesightResult",
    "HygieneReport",
    "RiskVerdict",
    "RuntimeHarness",
    "StepAuditRecord",
    "StructuredSkill",
    "__version__",
]
