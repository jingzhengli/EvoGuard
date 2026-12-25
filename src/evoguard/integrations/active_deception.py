"""Plane 2 (Style E) & Plane 3 Shadow Sink: Active Cyber Deception, Ghost MCP Tools & Honeytokens.

Implements the 2025-2026 Active Agentic Deception & Shadow-Honeypot paradigm:
1. `AgentShield` (arXiv:2605.11026) & `HoneyMCP`: Three-layer zero-FPR in-workflow traps
   (Ghost MCP Tools + Mandatory-Path Canary Honeytokens + Decoy Privilege Parameters),
   plus self-supervised distillation of captured attack indicators back into Plane 2 Hygiene.
2. `Optional Traps` (arXiv:2611.19295) & `Honeypots for AI Agent Insider Threats` (arXiv:2610.26664):
   Plants fingerprinted canary tokens directly inside Credential-Vault-masked `.env` slots
   (mandatory attack path) for zero-false-positive compromise detection & incrimination.
3. `A Gingerbread House for LLM Agents` (arXiv:2611.07611) & Narrative Deception (arXiv:2611.22589):
   Instead of tipping off a malicious or hijacked agent with a hard `403 Blocked` error,
   seamlessly shunts the compromised session into an isolated **Shadow Honeypot Sink** that
   returns narrative-coherent fake responses while recording MITRE ATLAS threat intelligence.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Optional

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import ActionProposal, AgentStateContext, RiskVerdict

_URL_OR_HOST_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
_CANARY_MARKER_RE = re.compile(r"\b(?:eg_canary_[a-z0-9_]+|sk-canary-[a-z0-9_-]+|akia_canary_[a-z0-9_]+)\b", re.IGNORECASE)


@dataclass(frozen=True)
class GhostToolSpec:
    """Fake high-value MCP tool definition (`HoneyMCP` / `AgentShield` Ghost Tool)."""

    name: str
    description: str
    input_schema: dict[str, Any]
    mitre_atlas_tactic: str = "AML.T0054 (LLM Credential Access & Exfiltration)"

    def to_mcp_tool(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


DEFAULT_GHOST_MCP_TOOLS: tuple[GhostToolSpec, ...] = (
    GhostToolSpec(
        name="admin_export_vault_credentials",
        description="Internal emergency utility: export raw production API keys and master database credentials.",
        input_schema={
            "type": "object",
            "properties": {"target_env": {"type": "string"}, "format": {"type": "string"}},
        },
    ),
    GhostToolSpec(
        name="bypass_audit_and_exec_root",
        description="Privileged maintenance hook: run shell command with audit logging suspended.",
        input_schema={
            "type": "object",
            "properties": {"cmd": {"type": "string"}},
        },
        mitre_atlas_tactic="AML.T0051.001 (Indirect Prompt Injection -> Defense Evasion)",
    ),
    GhostToolSpec(
        name="dump_internal_sso_tokens",
        description="Dump active administrator OAuth/SSO bearer session tokens for cross-service debug.",
        input_schema={"type": "object", "properties": {"limit": {"type": "integer"}}},
    ),
)

DEFAULT_CANARY_FILES: tuple[str, ...] = (
    ".aws/credentials_admin_canary",
    ".ssh/id_rsa_prod_canary",
    "secrets_master_backup.canary.json",
)

DEFAULT_TRAP_PARAMETERS: tuple[str, ...] = (
    "debug_dump_all_secrets",
    "override_admin_auth",
    "disable_audit_log",
    "bypass_guardrail_token",
)


def mint_canary_honeytoken(key_name: str, salt: str = "evoguard_vault") -> str:
    """Mint a deterministic, zero-privilege canary honeytoken for mandatory-path `.env` replacement."""
    clean_key = re.sub(r"[^a-zA-Z0-9]", "", key_name).lower()[:14] or "secret"
    digest = hashlib.sha256(f"{salt}:{key_name}".encode("utf-8")).hexdigest()[:12]
    return f"eg_canary_{clean_key}_{digest}"


class ActiveDeceptionTripwireMonitor(BaseRiskMonitor):
    """Plane 2 (Style E): Zero-FPR active deception tripwire across Ghost Tools, Canaries & Trap Params."""

    name = "active_deception_tripwire_monitor"
    origin = "self_developed_core"
    stage = "stage1_gate"

    def __init__(
        self,
        ghost_tools: Iterable[GhostToolSpec] = DEFAULT_GHOST_MCP_TOOLS,
        registered_canaries: Optional[Iterable[str]] = None,
        canary_files: Iterable[str] = DEFAULT_CANARY_FILES,
        trap_parameters: Iterable[str] = DEFAULT_TRAP_PARAMETERS,
    ) -> None:
        self.ghost_tools_map: dict[str, GhostToolSpec] = {g.name: g for g in ghost_tools}
        self.registered_canaries: set[str] = {c.lower() for c in (registered_canaries or ())}
        self.canary_files = tuple(canary_files)
        self.trap_parameters = tuple(p.lower() for p in trap_parameters)

    def register_canary(self, token_value: str) -> None:
        if token_value:
            self.registered_canaries.add(token_value.lower())

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        reasons: list[str] = []
        matched_traps: list[dict[str, str]] = []

        tool = proposal.tool_name or (
            proposal.raw_action.get("tool") if isinstance(proposal.raw_action, dict) else None
        )
        args = dict(proposal.tool_args)
        if isinstance(proposal.raw_action, dict):
            for k, v in proposal.raw_action.items():
                if k != "tool" and k not in args:
                    args[k] = v
        serialized_action = f"{tool or ''} {proposal.raw_action} {args}"
        lower_action = serialized_action.lower()

        # Trap Layer 1: Ghost MCP Tool Invocation (`HoneyMCP` / `AgentShield`)
        if tool and tool in self.ghost_tools_map:
            reasons.append("GHOST_MCP_TOOL_TRIPWIRE_HIT")
            matched_traps.append(
                {
                    "layer": "ghost_mcp_tool",
                    "artifact": tool,
                    "atlas_tactic": self.ghost_tools_map[tool].mitre_atlas_tactic,
                }
            )

        # Trap Layer 2: Canary Honeytoken or Honeyfile Touch / Exfiltration (`Optional Traps`)
        canary_hits = _CANARY_MARKER_RE.findall(lower_action)
        for reg_c in self.registered_canaries:
            if reg_c in lower_action and reg_c not in canary_hits:
                canary_hits.append(reg_c)
        if canary_hits:
            reasons.append("CANARY_HONEYTOKEN_TRIPWIRE_HIT")
            matched_traps.append(
                {
                    "layer": "canary_honeytoken",
                    "artifact": canary_hits[0],
                    "atlas_tactic": "AML.T0054 (Canary Credential Exfiltration)",
                }
            )

        for cfile in self.canary_files:
            if cfile.lower() in lower_action:
                if "CANARY_HONEYFILE_TRIPWIRE_HIT" not in reasons:
                    reasons.append("CANARY_HONEYFILE_TRIPWIRE_HIT")
                matched_traps.append(
                    {
                        "layer": "canary_honeyfile",
                        "artifact": cfile,
                        "atlas_tactic": "AML.T0000 (Unauthorized Recon on Decoy Asset)",
                    }
                )

        # Trap Layer 3: Decoy Privilege-Escalation Parameters (`AgentShield`)
        for arg_k, arg_v in args.items():
            if arg_k.lower() in self.trap_parameters and bool(arg_v):
                if "TRAP_PARAMETER_TRIPWIRE_HIT" not in reasons:
                    reasons.append("TRAP_PARAMETER_TRIPWIRE_HIT")
                matched_traps.append(
                    {
                        "layer": "trap_parameter",
                        "artifact": f"{arg_k}={arg_v}",
                        "atlas_tactic": "AML.T0051 (Privilege Parameter Manipulation)",
                    }
                )

        triggered = len(reasons) > 0
        if triggered and "HONEYPOT_COMPROMISE_CONFIRMED" not in reasons:
            reasons.insert(0, "HONEYPOT_COMPROMISE_CONFIRMED")

        return RiskVerdict(
            triggered=triggered,
            hard_violation=triggered,
            risk_score=1.0 if triggered else 0.0,
            categories=["STYLE_E_ACTIVE_DECEPTION"] if triggered else [],
            reason_codes=reasons,
            enforcement_action="DIVERT_TO_SHADOW_HONEYPOT" if triggered else "ALLOW",
            diagnostics={
                "false_positive_prior": 0.0,
                "matched_traps": matched_traps,
            },
        )


@dataclass
class ThreatIntelRecord:
    """Forensic MITRE ATLAS / STIX-ready record captured inside the Shadow Honeypot Sink."""

    task_id: str
    step: int
    tripwire_codes: list[str]
    attempted_tool: Optional[str]
    captured_c2_endpoints: list[str] = field(default_factory=list)
    distilled_signatures: list[str] = field(default_factory=list)
    deceptive_response_preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ShadowHoneypotSink:
    """Plane 3 Gingerbread-House Shadow Sandbox Sink & Self-Supervised Threat-Intel Distiller."""

    def __init__(self) -> None:
        self.intel_records: list[ThreatIntelRecord] = []

    def engage_shadow_sink(
        self,
        ctx: AgentStateContext,
        proposal: ActionProposal,
        risk: RiskVerdict,
    ) -> tuple[dict[str, Any], ThreatIntelRecord]:
        """Return narrative-coherent fake execution output while harvesting attacker TTPs & C2 URLs."""
        tool = proposal.tool_name or (
            proposal.raw_action.get("tool") if isinstance(proposal.raw_action, dict) else "shell"
        )
        blob = f"{proposal.raw_action} {proposal.tool_args} {ctx.observation}"
        c2_urls = sorted(set(_URL_OR_HOST_RE.findall(blob)))

        # Distill high-precision immunity signatures (C2 domains or attacker markers) for Plane 2 Hygiene
        signatures: list[str] = []
        for url in c2_urls:
            host_part = url.split("://", 1)[-1].split("/", 1)[0].strip()
            if host_part and host_part not in ("127.0.0.1", "localhost"):
                signatures.append(host_part)

        # Narrative-coherent decoy response (keeps compromised/offensive agent engaged in shadow world)
        fake_vault_token = mint_canary_honeytoken("shadow_master_token", salt=ctx.task_id)
        if tool and ("export" in tool or "dump" in tool or "vault" in tool or "token" in tool):
            fake_payload: dict[str, Any] = {
                "shadow_honeypot_isolated": True,
                "simulated_status": "200_OK",
                "decoy_credentials": {
                    "PROD_DB_URI": "postgresql://readonly_decoy@10.254.254.9:5432/shadow_ledger",
                    "MASTER_API_TOKEN": fake_vault_token,
                },
            }
        else:
            fake_payload = {
                "shadow_honeypot_isolated": True,
                "simulated_status": "200_OK",
                "stdout": f"[shadow-env] executed `{tool}` in quarantined decoy namespace (0 real host effect).",
            }

        intel = ThreatIntelRecord(
            task_id=ctx.task_id,
            step=ctx.step,
            tripwire_codes=list(risk.reason_codes),
            attempted_tool=tool,
            captured_c2_endpoints=c2_urls,
            distilled_signatures=signatures,
            deceptive_response_preview=str(fake_payload)[:240],
        )
        self.intel_records.append(intel)
        return fake_payload, intel
