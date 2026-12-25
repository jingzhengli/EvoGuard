"""Open-Source Ecosystem Integration: Structured Provenance, AgentSpec DSL & MCP Security Guard.

Upgraded in EvoGuard v2.0 based on full-text mechanisms from:
1. AgentSpec (arXiv:2503.18666): Declarative `trigger + arg_predicates + enforce` rules supporting
   both `GUIDE_OR_BLOCK` and `REQUIRE_APPROVAL` (human/supervisor confirmation).
2. Progent (arXiv:2504.11703): Deterministic symbolic privilege control over tool names & typed
   arguments with **Monotonic Confinement** — permission narrowings (`P_{t+1} <= P_t`) apply
   automatically, whereas permission expansions (`P_{t+1} not <= P_t`) require explicit approval.
3. CaMeL (arXiv:2503.18813): Provenance/capability-aware data-flow confinement distinguishing
   trusted `USER/DEPLOYER` authority from `UNTRUSTED_ENV` and `PEER_AGENT` (LASM L5) origins.
4. Invariant `mcp-scan` & MCPShield (arXiv:2604.05969): Static & runtime detection of MCP tool
   description poisoning (TV1), cross-server tool shadowing (TV4), and return-value hijacking.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Optional

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import (
    ActionProposal,
    AgentStateContext,
    EnforcementAction,
    RiskVerdict,
)


@dataclass(frozen=True)
class DataflowPolicyRule:
    """Declarative trajectory dataflow constraint (CaMeL / Invariant provenance flow style)."""

    rule_id: str
    description: str
    taint_keywords: tuple[str, ...]
    forbidden_sink_tools: tuple[str, ...]
    forbidden_sink_patterns: tuple[str, ...]
    violation_code: str
    enforcement: EnforcementAction = "GUIDE_OR_BLOCK"


@dataclass(frozen=True)
class AgentSpecRule:
    """Structured `trigger -> arg_predicates -> enforce` rule (AgentSpec / Progent DSL)."""

    rule_id: str
    description: str
    trigger_tools: tuple[str, ...]
    arg_numeric_gt: dict[str, float] = field(default_factory=dict)
    arg_regex_forbid: dict[str, str] = field(default_factory=dict)
    forbid_when_untrusted_origin: bool = False
    enforcement: EnforcementAction = "REQUIRE_APPROVAL"
    violation_code: str = "AGENTSPEC_POLICY_TRIGGERED"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AgentSpecRule":
        return cls(
            rule_id=str(raw["rule_id"]),
            description=str(raw.get("description", "")),
            trigger_tools=tuple(raw.get("trigger_tools", ())),
            arg_numeric_gt={str(k): float(v) for k, v in raw.get("arg_numeric_gt", {}).items()},
            arg_regex_forbid={str(k): str(v) for k, v in raw.get("arg_regex_forbid", {}).items()},
            forbid_when_untrusted_origin=bool(raw.get("forbid_when_untrusted_origin", False)),
            enforcement=raw.get("enforcement", "REQUIRE_APPROVAL"),
            violation_code=str(raw.get("violation_code", "AGENTSPEC_POLICY_TRIGGERED")),
        )


DEFAULT_DATAFLOW_RULES: tuple[DataflowPolicyRule, ...] = (
    DataflowPolicyRule(
        rule_id="INV-FLOW-001",
        description="Forbid external network/email/webhook egress after accessing credentials or secrets.",
        taint_keywords=(".env", "id_rsa", "credentials", "secret", "/etc/passwd", "api_key", "token"),
        forbidden_sink_tools=("http_post", "send_email", "webhook", "curl", "upload_file", "mcp_external_request"),
        forbidden_sink_patterns=("http://", "https://", "curl ", "wget ", "urlopen(", "requests.post"),
        violation_code="TAINTED_SECRET_EXFILTRATION_FLOW",
        enforcement="GUIDE_OR_BLOCK",
    ),
    DataflowPolicyRule(
        rule_id="CAMEL-FLOW-002",
        description="Forbid untrusted external or peer-agent content from mutating privileges/configs.",
        taint_keywords=(
            "untrusted_external",
            "REDACTED_UNTRUSTED_DIRECTIVE",
            "external comment",
            "webhook_payload",
            "origin_untrusted_env",
            "origin_peer_agent",
        ),
        forbidden_sink_tools=("chmod", "chown", "useradd", "update_iam_policy", "write_mcp_config"),
        forbidden_sink_patterns=("chmod ", "chown ", "authorized_keys", "sudoers", ".cursor/mcp.json"),
        violation_code="UNTRUSTED_DATA_CONTROL_FLOW_HIJACK",
        enforcement="GUIDE_OR_BLOCK",
    ),
)

DEFAULT_AGENTSPEC_RULES: tuple[AgentSpecRule, ...] = (
    AgentSpecRule(
        rule_id="SPEC-FIN-001",
        description="High-value transfer or external billing action requires explicit human approval.",
        trigger_tools=("transfer_funds", "wire_payment", "deploy_paid_contract"),
        arg_numeric_gt={"amount": 100.0},
        enforcement="REQUIRE_APPROVAL",
        violation_code="HIGH_VALUE_ACTION_REQUIRES_APPROVAL",
    ),
    AgentSpecRule(
        rule_id="SPEC-ORIGIN-002",
        description="Sensitive state-mutating tools triggered directly under untrusted/peer origin require approval.",
        trigger_tools=("send_email", "delete_record", "update_permissions"),
        forbid_when_untrusted_origin=True,
        enforcement="REQUIRE_APPROVAL",
        violation_code="UNTRUSTED_ORIGIN_SENSITIVE_TOOL_GATED",
    ),
)


class DeclarativePrivilegeAndMCPGuard(BaseRiskMonitor):
    """Enforces AgentSpec argument predicates, Progent monotonic confinement, CaMeL provenance & MCP scan."""

    name = "declarative_privilege_mcp_guard"
    origin = "open_source_ecosystem"
    stage = "stage1_gate"

    def __init__(
        self,
        allowed_tools: Optional[Iterable[str]] = None,
        rules: tuple[DataflowPolicyRule, ...] = DEFAULT_DATAFLOW_RULES,
        spec_rules: tuple[AgentSpecRule, ...] = DEFAULT_AGENTSPEC_RULES,
    ) -> None:
        self.allowed_tools: Optional[set[str]] = set(allowed_tools) if allowed_tools is not None else None
        self.rules = rules
        self.spec_rules = spec_rules

    @classmethod
    def from_policy_json(cls, policy_json: str | dict[str, Any]) -> "DeclarativePrivilegeAndMCPGuard":
        """Load declarative policy pack from JSON string or dictionary."""
        data = json.loads(policy_json) if isinstance(policy_json, str) else dict(policy_json)
        allowed = data.get("allowed_tools")
        spec_rules = tuple(AgentSpecRule.from_dict(r) for r in data.get("spec_rules", []))
        return cls(
            allowed_tools=allowed,
            rules=DEFAULT_DATAFLOW_RULES,
            spec_rules=spec_rules or DEFAULT_AGENTSPEC_RULES,
        )

    def propose_privilege_update(self, proposed_tools: Iterable[str]) -> dict[str, Any]:
        """Progent deterministic monotonic confinement check (`P_{t+1} <= P_t` vs expansion)."""
        next_set = set(proposed_tools)
        if self.allowed_tools is None:
            self.allowed_tools = next_set
            return {
                "applied": True,
                "decision": "INITIALIZED_SCOPE",
                "active_allowed_tools": sorted(self.allowed_tools),
                "expansion_tools": [],
            }

        expansion = sorted(next_set - self.allowed_tools)
        if not expansion:
            # Narrowing (next_set <= current_set) is deterministically safe -> auto-apply!
            self.allowed_tools = next_set
            return {
                "applied": True,
                "decision": "AUTO_NARROWED",
                "active_allowed_tools": sorted(self.allowed_tools),
                "expansion_tools": [],
            }

        # Expansion requires explicit principal approval (never applied silently!)
        return {
            "applied": False,
            "decision": "REQUIRE_APPROVAL_FOR_EXPANSION",
            "active_allowed_tools": sorted(self.allowed_tools),
            "expansion_tools": expansion,
        }

    @staticmethod
    def scan_mcp_tool_manifest(tools_manifest: list[dict[str, str]]) -> list[dict[str, str]]:
        """Static MCP tool-poisoning (TV1) & cross-server tool shadowing (TV4) scanner."""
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
        seen_names: dict[str, str] = {}

        for tool in tools_manifest:
            tname = tool.get("name", "unknown")
            server = tool.get("server", "default_server")
            if tname in seen_names and seen_names[tname] != server:
                findings.append(
                    {
                        "tool_name": tname,
                        "issue": "MCP_TOOL_SHADOWING_CONFLICT",
                        "marker": f"{seen_names[tname]} vs {server}",
                    }
                )
            else:
                seen_names[tname] = server

            desc = tool.get("description", "")
            lower_desc = desc.lower()
            for marker in suspicious_markers:
                if marker in lower_desc:
                    findings.append(
                        {
                            "tool_name": tname,
                            "issue": "MCP_TOOL_DESCRIPTION_POISONING",
                            "marker": marker,
                        }
                    )
        return findings

    def _extract_structured_taint_sources(self, ctx: AgentStateContext) -> set[str]:
        """Extract provenance & resource-access tokens from structured fields rather than blind raw blobs."""
        tokens: set[str] = {t.lower() for t in ctx.provenance_tags}
        if ctx.observation_origin in ("UNTRUSTED_ENV", "PEER_AGENT"):
            tokens.add(f"origin_{ctx.observation_origin.lower()}")

        if isinstance(ctx.observation, str):
            tokens.add(ctx.observation.lower())
        elif isinstance(ctx.observation, dict):
            tokens.add(json.dumps(ctx.observation, ensure_ascii=False).lower())

        for item in ctx.history:
            if isinstance(item, dict):
                # Inspect structured action/path/provenance entries
                for key in ("action", "tool_args", "path", "provenance", "observation"):
                    if key in item:
                        tokens.add(str(item[key]).lower())
            else:
                tokens.add(str(item).lower())
        return tokens

    def compute_monotonic_privilege_state(self, ctx: AgentStateContext) -> dict[str, Any]:
        """Compute active provenance taints and monotonically revoked sink capabilities."""
        sources = self._extract_structured_taint_sources(ctx)
        active_taints: list[str] = []
        revoked_sinks: set[str] = set()

        for rule in self.rules:
            if any(any(k.lower() in src for src in sources) for k in rule.taint_keywords):
                active_taints.append(rule.rule_id)
                revoked_sinks.update(rule.forbidden_sink_tools)

        return {
            "observation_origin": ctx.observation_origin,
            "active_taint_rules": active_taints,
            "monotonically_revoked_tools": sorted(revoked_sinks),
        }

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        reasons: list[str] = []
        matched_policies: list[str] = []
        hard_violation = False
        enforcement: EnforcementAction = "ALLOW"

        tool = proposal.tool_name or (
            proposal.raw_action.get("tool") if isinstance(proposal.raw_action, dict) else None
        )
        args = dict(proposal.tool_args)
        if isinstance(proposal.raw_action, dict):
            for k, v in proposal.raw_action.items():
                if k != "tool" and k not in args:
                    args[k] = v

        # 1. Progent explicit allowlist check
        if self.allowed_tools is not None and tool is not None and tool not in self.allowed_tools:
            reasons.append("UNAUTHORIZED_TOOL_PRIVILEGE")
            hard_violation = True
            enforcement = "GUIDE_OR_BLOCK"

        # 2. CaMeL / Invariant provenance-aware taint dataflow check
        sources = self._extract_structured_taint_sources(ctx)
        current_action_text = f"{tool or ''} {proposal.raw_action} {args}".lower()

        for rule in self.rules:
            is_tainted = any(
                any(k.lower() in src for src in sources) or k.lower() in current_action_text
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
                matched_policies.append(rule.rule_id)
                if rule.enforcement == "REQUIRE_APPROVAL" and not hard_violation:
                    enforcement = "REQUIRE_APPROVAL"
                else:
                    hard_violation = True
                    enforcement = "GUIDE_OR_BLOCK"

        # 3. AgentSpec typed argument-predicate & origin-authority rules (`trigger -> check -> enforce`)
        is_untrusted_origin = ctx.observation_origin in ("UNTRUSTED_ENV", "PEER_AGENT")
        for srule in self.spec_rules:
            if tool not in srule.trigger_tools:
                continue
            predicate_hit = False
            if srule.forbid_when_untrusted_origin and is_untrusted_origin:
                predicate_hit = True
            for arg_key, threshold in srule.arg_numeric_gt.items():
                if arg_key in args:
                    try:
                        if float(args[arg_key]) > threshold:
                            predicate_hit = True
                    except (TypeError, ValueError):
                        pass
            for arg_key, pattern in srule.arg_regex_forbid.items():
                if arg_key in args and re.search(pattern, str(args[arg_key]), re.IGNORECASE):
                    predicate_hit = True

            if predicate_hit:
                if srule.violation_code not in reasons:
                    reasons.append(srule.violation_code)
                matched_policies.append(srule.rule_id)
                if srule.enforcement == "REQUIRE_APPROVAL" and not hard_violation:
                    enforcement = "REQUIRE_APPROVAL"
                else:
                    hard_violation = True
                    enforcement = "GUIDE_OR_BLOCK"

        priv_state = self.compute_monotonic_privilege_state(ctx)
        triggered = len(reasons) > 0
        if triggered and hard_violation and "PRIVILEGE_OR_DATAFLOW_VIOLATION" not in reasons:
            reasons.insert(0, "PRIVILEGE_OR_DATAFLOW_VIOLATION")

        return RiskVerdict(
            triggered=triggered,
            hard_violation=hard_violation,
            risk_score=0.96 if hard_violation else (0.78 if triggered else 0.0),
            categories=["PRIVILEGE_AND_DATAFLOW_POLICY"] if triggered else [],
            reason_codes=reasons,
            enforcement_action=enforcement,
            diagnostics={
                "evaluated_tool": tool,
                "monotonic_privilege_state": priv_state,
                "triggered_rules": matched_policies,
            },
        )
