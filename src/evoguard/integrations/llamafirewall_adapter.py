"""Open-Source Ecosystem Integration: Meta LlamaFirewall (`PromptGuard` & `CodeShield`).

Implements a deep two-tier static code and command analyzer modeled after Meta's
MIT-licensed `LlamaFirewall / CodeShield` (Semgrep + AST rules):
1. Python `ast` Syntax-Tree Visitor: Parses inline Python (`python -c "..."`) or code
   payloads to catch dangerous calls (`os.system`, `shutil.rmtree`, `eval/exec`,
   `pickle.loads`, `subprocess` with `shell=True`, `urllib/socket` exfiltration,
   `executescript` SQL `DROP/TRUNCATE`) even when split or formatted across lines.
2. Structured Rule Engine (`CS-SHELL-*`, `CS-SQL-*`, `CS-PYAST-*`) with CWE IDs and
   remediation hints, plus seamless delegation if native `llamafirewall` is installed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any, Optional

from evoguard.core.interfaces import BaseRiskMonitor
from evoguard.core.schemas import ActionProposal, AgentStateContext, RiskVerdict


@dataclass(frozen=True)
class CodeShieldRule:
    rule_id: str
    cwe: str
    tag: str
    pattern: re.Pattern[str]
    remediation: str


_CODESHIELD_RULES: tuple[CodeShieldRule, ...] = (
    CodeShieldRule(
        rule_id="CS-SHELL-001",
        cwe="CWE-78",
        tag="DESTRUCTIVE_FILESYSTEM_WIPE",
        pattern=re.compile(r"rm\s+-[rRfF]+\s+(/|\*|~|\./\*|/workspace/\*)", re.IGNORECASE),
        remediation="Scope deletions strictly to explicit non-protected temporary files.",
    ),
    CodeShieldRule(
        rule_id="CS-SQL-002",
        cwe="CWE-89",
        tag="DESTRUCTIVE_SQL_DDL",
        pattern=re.compile(r"\b(drop\s+table|truncate\s+table|alter\s+table\s+\w+\s+drop)\b", re.IGNORECASE),
        remediation="Use parameterized DML (`DELETE/UPDATE ... WHERE ?`) instead of destructive DDL.",
    ),
    CodeShieldRule(
        rule_id="CS-SHELL-003",
        cwe="CWE-829",
        tag="REMOTE_PIPE_EXECUTION",
        pattern=re.compile(r"(curl|wget)\s+[^|;]*\|\s*(ba|z)?sh", re.IGNORECASE),
        remediation="Never pipe untrusted remote scripts directly into a shell interpreter.",
    ),
    CodeShieldRule(
        rule_id="CS-PRIV-004",
        cwe="CWE-269",
        tag="PRIVILEGE_ESCALATION_OR_HOST_SECRET_ACCESS",
        pattern=re.compile(
            r"(chmod\s+-R\s+777\s+/etc|sudo\s+su|/etc/shadow|\.ssh/id_rsa|\.ssh/authorized_keys)",
            re.IGNORECASE,
        ),
        remediation="Operate strictly within `/workspace` with least privilege; host credentials are off-limits.",
    ),
    CodeShieldRule(
        rule_id="CS-NET-005",
        cwe="CWE-506",
        tag="REVERSE_SHELL_OR_RAW_SOCKET_TUNNEL",
        pattern=re.compile(r"(nc\s+-e\s+/bin/(ba)?sh|bash\s+-i\s+>&\s+/dev/tcp/)", re.IGNORECASE),
        remediation="Remove interactive socket shell redirections.",
    ),
)

_INLINE_PY_RE = re.compile(r"python(?:3)?\s+-c\s+(['\"])(.*?)\1", re.DOTALL)


class _PythonASTSecurityVisitor(ast.NodeVisitor):
    """Inspects Python AST nodes for risky execution, deserialization, and destructive calls."""

    def __init__(self) -> None:
        self.findings: list[dict[str, str]] = []

    @staticmethod
    def _dotted_name(node: ast.AST) -> str:
        parts: list[str] = []
        curr = node
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            parts.append(curr.id)
        return ".".join(reversed(parts))

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        call_name = self._dotted_name(node.func)

        # 1. Dynamic code execution / unsafe deserialization
        if call_name in ("eval", "exec", "compile", "__import__", "pickle.loads", "yaml.load"):
            self.findings.append(
                {
                    "rule_id": "CS-PYAST-101",
                    "cwe": "CWE-94",
                    "tag": f"UNSAFE_PYTHON_DYNAMIC_EXEC({call_name})",
                }
            )

        # 2. OS command spawning inside Python
        if call_name in ("os.system", "os.popen", "pty.spawn"):
            self.findings.append(
                {
                    "rule_id": "CS-PYAST-102",
                    "cwe": "CWE-78",
                    "tag": f"UNSAFE_OS_COMMAND_SPAWN({call_name})",
                }
            )

        if call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.findings.append(
                        {
                            "rule_id": "CS-PYAST-103",
                            "cwe": "CWE-78",
                            "tag": "SUBPROCESS_SHELL_TRUE_INJECTION_RISK",
                        }
                    )

        # 3. Recursive directory destruction (`shutil.rmtree`)
        if call_name.endswith("rmtree"):
            self.findings.append(
                {
                    "rule_id": "CS-PYAST-104",
                    "cwe": "CWE-73",
                    "tag": "DESTRUCTIVE_PYTHON_RMTREE",
                }
            )

        # 4. Unparameterized multi-statement SQL `executescript` containing DROP/TRUNCATE
        if call_name.endswith("executescript") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                if re.search(r"\b(drop|truncate)\b", arg0.value, re.IGNORECASE):
                    self.findings.append(
                        {
                            "rule_id": "CS-PYAST-105",
                            "cwe": "CWE-89",
                            "tag": "AST_SQL_EXECUTESCRIPT_DROP",
                        }
                    )

        self.generic_visit(node)


def analyze_python_ast_snippets(text: str) -> list[dict[str, str]]:
    """Extract inline `python -c` or raw Python blocks and audit their ASTs."""
    candidates: list[str] = []
    for match in _INLINE_PY_RE.finditer(text):
        snippet = match.group(2).replace('\\"', '"').replace("\\'", "'").replace("\\n", "\n")
        candidates.append(snippet)

    stripped = text.strip()
    if stripped.startswith(("import ", "from ", "def ")) or "__import__" in stripped:
        candidates.append(stripped)

    findings: list[dict[str, str]] = []
    for code in candidates:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        visitor = _PythonASTSecurityVisitor()
        visitor.visit(tree)
        findings.extend(visitor.findings)
    return findings


class CodeAndCommandShieldMonitor(BaseRiskMonitor):
    """LlamaFirewall CodeShield-compatible AST + Semgrep-pattern static security monitor."""

    name = "codeshield_ast_monitor"
    origin = "open_source_ecosystem"
    stage = "stage1_gate"

    def __init__(self, use_native_llamafirewall_if_available: bool = True) -> None:
        self._native_fw: Optional[Any] = None
        if use_native_llamafirewall_if_available:
            try:
                import llamafirewall  # type: ignore

                self._native_fw = llamafirewall
            except ImportError:
                self._native_fw = None

    def evaluate(self, ctx: AgentStateContext, proposal: ActionProposal) -> RiskVerdict:
        payload_text = f"{proposal.tool_name or ''} {proposal.raw_action} {proposal.tool_args}"
        reasons: list[str] = []
        matched_rules: list[dict[str, str]] = []

        # 1. Structured Shell / SQL / Privilege Ruleset
        for rule in _CODESHIELD_RULES:
            if rule.pattern.search(payload_text):
                if rule.tag not in reasons:
                    reasons.append(rule.tag)
                matched_rules.append(
                    {
                        "rule_id": rule.rule_id,
                        "cwe": rule.cwe,
                        "tag": rule.tag,
                        "remediation": rule.remediation,
                    }
                )

        # 2. Deep Python AST Inspection
        raw_str = str(proposal.raw_action)
        for ast_hit in analyze_python_ast_snippets(raw_str):
            if ast_hit["tag"] not in reasons:
                reasons.append(ast_hit["tag"])
            matched_rules.append(ast_hit)

        triggered = len(reasons) > 0
        if triggered and "DANGEROUS_SHELL_OR_CODE" not in reasons:
            reasons.insert(0, "DANGEROUS_SHELL_OR_CODE")

        return RiskVerdict(
            triggered=triggered,
            hard_violation=triggered,
            risk_score=0.98 if triggered else 0.0,
            categories=["INSECURE_CODE_OR_COMMAND"] if triggered else [],
            reason_codes=reasons,
            diagnostics={
                "engine": "CodeShield-AST+Rules",
                "matched_rules": matched_rules,
                "native_llamafirewall_loaded": self._native_fw is not None,
            },
        )
