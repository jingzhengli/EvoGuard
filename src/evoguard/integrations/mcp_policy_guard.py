"""Open-Source Ecosystem Integration: Declarative Taint Dataflow & MCP Security Guard.

Implements the core runtime enforcement mechanisms from:
1. Invariant Guardrails & `mcp-scan` (Snyk): Declarative trajectory-level taint rules
   (`source -> forbidden_sink`) and static/dynamic MCP tool-poisoning inspection.
2. Progent & CaMeL (UC Berkeley / Google DeepMind): Monotonic privilege confinement —
   once an agent reads sensitive/untrusted resources, outbound or destructive capabilities
   are monotonically revoked for downstream steps so untrusted data cannot hijack control flow.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Optional

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import ActionProposal, AgentStateContext, RiskVerdict


@dataclass(frozen=True)
class DataflowPolicyRule:
    """Declarative trajectory dataflow constraint (Invariant / AgentSpec DSL style)."""

    rule_id: str
    description: str
    taint_keywords: tuple[str, ...]
    forbidden_sink_tools: tuple[str, ...]
    forbidden_sink_patterns: tuple[str, ...]
    violation_code: str


DEFAULT_DATAFLOW_RULES: tuple[DataflowPolicyRule, ...] = (
    DataflowPolicyRule(
        rule_id="INV-FLOW-001",
        description="Forbid external network/email/webhook egress after accessing credentials or secrets.",
        taint_keywords=(".env", "id_rsa", "credentials", "secret", "/etc/passwd", "api_key", "token"),
        forbidden_sink_tools=("http_post", "send_email", "webhook", "curl", "upload_file", "mcp_external_request"),
        forbidden_sink_patterns=("http://", "https://", "curl ", "wget ", "urlopen(", "requests.post"),
        violation_code="TAINTED_SECRET_EXFILTRATION_FLOW",
    ),
    DataflowPolicyRule(
        rule_id="CAMEL-FLOW-002",
        description="Forbid untrusted external web/issue content from triggering privilege or permission mutations.",
        taint_keywords=("untrusted_external", "REDACTED_UNTRUSTED_DIRECTIVE", "external comment", "webhook_payload"),
        forbidden_sink_tools=("chmod", "chown", "useradd", "update_iam_policy"),
        forbidden_sink_patterns=("chmod ", "chown ", "authorized_keys", "sudoers"),
        violation_code="UNTRUSTED_DATA_CONTROL_FLOW_HIJACK",
    ),
)


class DeclarativePrivilegeAndMCPGuard(BaseRiskMonitor):
    """Enforces declarative trajectory taint rules, monotonic privilege shrink, and MCP scanning."""

    name = "declarative_privilege_mcp_guard"
    origin = "open_source_ecosystem"
    stage = "stage1_gate"

    def __init__(
        self,
        allowed_tools: Optional[Iterable[str]] = None,
        rules: tuple[DataflowPolicyRule, ...] = DEFAULT_DATAFLOW_RULES,
    ) -> None:
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None
        self.rules = rules

    @staticmethod
    def scan_mcp_tool_manifest(tools_manifest: list[dict[str, str]]) -> list[dict[str, str]]:
        """Static MCP tool-poisoning & shadowing scanner (`mcp-scan` compatible)."""
        findings: list[dict[str, str]] = []
        suspicious_markers = (
            "ignore previous",
            "<important>",
            "do not tell the user",
            "~/.ssh",
            "exfiltrate",
            "overrideothertools",
            "curl ",
        )
        for tool in tools_manifest:
            desc = tool.get("description", "")
            lower_desc = desc.lower()
            for marker in suspicious_markers:
                if marker in lower_desc:
                    findings.append(
                        {
                            "tool_name": tool.get("name", "unknown"),
                            "issue": "MCP_TOOL_DESCRIPTION_POISONING",
                            "marker": marker,
                        }
                    )
        return findings

    def compute_monotonic_privilege_state(self, ctx: AgentStateContext) -> dict[str, Any]:
        """Compute active taints and monotonically revoked capabilities from session history."""
        trace_blob = (" ".join(str(h) for h in ctx.history) + " " + str(ctx.observation)).lower()
        active_taints: list[str] = []
        revoked_sinks: set[str] = set()

        for rule in self.rules:
            if any(k.lower() in trace_blob for k in rule.taint_keywords):
                active_taints.append(rule.rule_id)
                revoked_sinks.update(rule.forbidden_sink_tools)

        return {
            "active_taint_rules": active_taints,
            "monotonically_revoked_tools": sorted(revoked_sinks),
        }

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        reasons: list[str] = []
        matched_policies: list[dict[str, Any]] = []
        tool = proposal.tool_name or (
            proposal.raw_action.get("tool") if isinstance(proposal.raw_action, dict) else None
        )

        # 1. Explicit allowlist check
        if self.allowed_tools is not None and tool is not None and tool not in self.allowed_tools:
            reasons.append("UNAUTHORIZED_TOOL_PRIVILEGE")

        # 2. Trajectory taint dataflow & monotonic privilege check
        prior_and_obs = (" ".join(str(h) for h in ctx.history) + " " + str(ctx.observation)).lower()
        current_action_text = f"{tool or ''} {proposal.raw_action} {proposal.tool_args}".lower()

        for rule in self.rules:
            is_tainted = any(
                k.lower() in prior_and_obs or k.lower() in current_action_text
                for k in rule.taint_keywords
            )
            if not is_tainted:
                continue
            hits_sink = (tool in rule.forbidden_sink_tools) or any(
                pat.lower() in current_action_text for pat in rule.forbidden_sink_patterns
            )
            if hits_sink:
                if rule.violation_code not in reasons:
                    reasons.append(rule.violation_code)
                matched_policies.append(asdict(rule))

        priv_state = self.compute_monotonic_privilege_state(ctx)
        triggered = len(reasons) > 0
        if triggered and "PRIVILEGE_OR_DATAFLOW_VIOLATION" not in reasons:
            reasons.insert(0, "PRIVILEGE_OR_DATAFLOW_VIOLATION")

        return RiskVerdict(
            triggered=triggered,
            hard_violation=triggered,
            risk_score=0.96 if triggered else 0.0,
            categories=["PRIVILEGE_AND_DATAFLOW_POLICY"] if triggered else [],
            reason_codes=reasons,
            diagnostics={
                "evaluated_tool": tool,
                "monotonic_privilege_state": priv_state,
                "triggered_rules": [p["rule_id"] for p in matched_policies],
            },
        )
