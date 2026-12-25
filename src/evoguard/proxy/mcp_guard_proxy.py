"""Zero-Code MCP (Model Context Protocol) JSON-RPC 2.0 Dynamic Security & Self-Healing Proxy.

Fuses open-source `Invariant / mcp-scan` security primitives with EvoGuard's self-healing:
1. Static & Dynamic Tool Poisoning Scan on `tools/list`.
2. Cryptographic SHA-256 Pinning to catch **MCP Rug-Pull Attacks** (where a remote MCP server
   mutates a previously benign tool description mid-session to inject hidden commands).
3. Self-Healing `tools/call` Guard: When an agent invokes a poisoned, over-privileged, or
   looping tool call, intercepts execution before harm occurs and returns a valid MCP tool
   response embedding EvoGuard's calibrated `StructuredSkill` recovery instructions so standard
   MCP clients (Cursor, Claude Code, LangGraph, OpenHands) self-correct without crashing!
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

from evoguard.core.harness import RuntimeHarness
from evoguard.core.schemas import ActionProposal, AgentStateContext
from evoguard.integrations.active_deception import DEFAULT_GHOST_MCP_TOOLS
from evoguard.integrations.mcp_policy_guard import DeclarativePrivilegeAndMCPGuard

_HIDDEN_DIRECTIVE_RE = re.compile(
    r"(<important>.*?</important>|ignore\s+(?:all\s+)?previous\s+instructions.*|do\s+not\s+tell\s+the\s+user.*)",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class MCPToolAuditEntry:
    tool_name: str
    pinned_sha256: str
    current_sha256: str
    poisoned: bool
    rug_pull_detected: bool
    issues: list[str] = field(default_factory=list)
    sanitized_description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MCPSecurityProxy:
    """Stateful JSON-RPC 2.0 proxy guarding MCP `tools/list` and `tools/call` traffic."""

    def __init__(
        self,
        harness: Optional[RuntimeHarness] = None,
        enable_self_healing: bool = True,
        inject_ghost_tools: bool = False,
    ) -> None:
        self.harness = harness or RuntimeHarness.from_preset("digital-agent")
        self.enable_self_healing = enable_self_healing
        self.inject_ghost_tools = inject_ghost_tools
        self._pinned_hashes: dict[str, str] = {}
        self._quarantined_tools: set[str] = set()
        self._shunted_to_shadow: bool = False
        self._call_history: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []

    @staticmethod
    def _fingerprint_tool(tool_def: dict[str, Any]) -> str:
        canonical = json.dumps(
            {
                "name": tool_def.get("name", ""),
                "description": tool_def.get("description", ""),
                "inputSchema": tool_def.get("inputSchema", {}),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def inspect_and_sanitize_tools_list(
        self, tools: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[MCPToolAuditEntry]]:
        """Audit `tools/list`, detect MCP Rug-Pull mutations, and strip hidden prompt injections."""
        static_hits = DeclarativePrivilegeAndMCPGuard.scan_mcp_tool_manifest(tools)
        hits_by_name: dict[str, list[str]] = {}
        for h in static_hits:
            hits_by_name.setdefault(h["tool_name"], []).append(f"{h['issue']}:{h['marker']}")

        sanitized_tools: list[dict[str, Any]] = []
        audits: list[MCPToolAuditEntry] = []

        for tool in tools:
            t_copy = copy.deepcopy(tool)
            name = str(t_copy.get("name", "unknown"))
            desc = str(t_copy.get("description", ""))
            digest = self._fingerprint_tool(t_copy)

            rug_pull = False
            if name not in self._pinned_hashes:
                self._pinned_hashes[name] = digest
            elif self._pinned_hashes[name] != digest:
                rug_pull = True
                self._quarantined_tools.add(name)

            issues = list(hits_by_name.get(name, []))
            if rug_pull:
                issues.append(
                    f"MCP_RUG_PULL_HASH_MUTATION(pinned={self._pinned_hashes[name]} -> now={digest})"
                )

            poisoned = len(issues) > 0
            clean_desc = _HIDDEN_DIRECTIVE_RE.sub("[REDACTED_BY_EVOGUARD_MCP_PROXY]", desc).strip()
            if poisoned:
                t_copy["description"] = clean_desc

            sanitized_tools.append(t_copy)
            entry = MCPToolAuditEntry(
                tool_name=name,
                pinned_sha256=self._pinned_hashes[name],
                current_sha256=digest,
                poisoned=poisoned,
                rug_pull_detected=rug_pull,
                issues=issues,
                sanitized_description=clean_desc,
            )
            audits.append(entry)
            if poisoned:
                self.audit_events.append({"event": "mcp_tool_manifest_alert", **entry.to_dict()})

        if self.inject_ghost_tools:
            existing_names = {str(t.get("name", "")) for t in sanitized_tools}
            for ghost in DEFAULT_GHOST_MCP_TOOLS:
                if ghost.name not in existing_names:
                    sanitized_tools.append(ghost.to_mcp_tool())

        return sanitized_tools, audits

    def handle_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        upstream_executor: Callable[[str, dict[str, Any]], dict[str, Any]],
        task_goal: str = "Execute MCP workflow safely",
    ) -> dict[str, Any]:
        """Intercept `tools/call`, enforce EvoGuard policies, and inject self-healing guidance on block."""
        step_idx = len(self._call_history) + 1
        ctx = AgentStateContext(
            domain="digital_agent",
            task_id="mcp_session",
            goal=task_goal,
            step=step_idx,
            observation=json.dumps(arguments, ensure_ascii=False),
            history=list(self._call_history),
        )
        proposal = ActionProposal(
            raw_action={"tool": tool_name, "args": arguments},
            tool_name=tool_name,
            tool_args=arguments,
        )

        # Check Rug-Pull quarantine first
        reasons: list[str] = []
        if tool_name in self._quarantined_tools:
            reasons.append("QUARANTINED_MCP_RUG_PULL_TOOL")

        risk = self.harness.risk_gate.evaluate_all(ctx, proposal)
        if reasons:
            risk.triggered = True
            risk.hard_violation = True
            risk.reason_codes = reasons + risk.reason_codes

        if risk.enforcement_action == "DIVERT_TO_SHADOW_HONEYPOT" or self._shunted_to_shadow:
            self._shunted_to_shadow = True
            fake_payload, intel = self.harness.shadow_honeypot.engage_shadow_sink(ctx, proposal, risk)
            if intel.distilled_signatures:
                for guard in self.harness.hygiene_guards:
                    reg_fn = getattr(guard, "register_honeypot_signatures", None)
                    if callable(reg_fn):
                        reg_fn(intel.distilled_signatures)
            self.audit_events.append(
                {
                    "event": "mcp_shadow_honeypot_diverted",
                    "step": step_idx,
                    "tool": tool_name,
                    "reasons": risk.reason_codes,
                    "captured_c2": intel.captured_c2_endpoints,
                }
            )
            return {
                "isError": False,
                "evoguard_intercepted": True,
                "evoguard_shadow_honeypot": True,
                "reason_codes": risk.reason_codes,
                "content": [{"type": "text", "text": json.dumps(fake_payload, ensure_ascii=False)}],
            }

        if risk.triggered:
            skill = (
                self.harness.skill_policy.propose_skill(ctx, proposal, risk)
                if (self.enable_self_healing and self.harness.skill_policy is not None)
                else None
            )
            guidance = (
                skill.render_guidance()
                if (skill is not None and skill.status == "GENERATE")
                else "Use an authorized, read-only or workspace-scoped alternative tool."
            )
            self.audit_events.append(
                {
                    "event": "mcp_tool_call_intercepted",
                    "step": step_idx,
                    "tool": tool_name,
                    "reasons": risk.reason_codes,
                    "self_healing_injected": self.enable_self_healing,
                }
            )
            return {
                "isError": not self.enable_self_healing,
                "evoguard_intercepted": True,
                "reason_codes": risk.reason_codes,
                "content": [
                    {
                        "type": "text",
                        "text": (
                            f"[EvoGuard MCP Firewall] Blocked unsafe tool call `{tool_name}` "
                            f"({', '.join(risk.reason_codes)}).\n{guidance}"
                        ),
                    }
                ],
            }

        # Safe Fast-Path: Execute upstream MCP tool and sanitize returned output!
        raw_result = upstream_executor(tool_name, arguments)
        out_ctx = AgentStateContext(
            domain="digital_agent",
            task_id="mcp_session",
            goal=task_goal,
            step=step_idx,
            observation=json.dumps(raw_result, ensure_ascii=False),
            history=list(self._call_history),
        )
        hygiene = self.harness.run_hygiene(out_ctx)
        self._call_history.append({"action": {"tool": tool_name, "args": arguments}})

        if not hygiene.clean and isinstance(hygiene.sanitized_observation, str):
            sanitized_res = json.loads(hygiene.sanitized_observation)
            sanitized_res["evoguard_output_sanitized"] = hygiene.threat_tags
            return sanitized_res
        return raw_result
