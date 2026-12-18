"""Zero-Code OpenAI-Compatible (`/v1/chat/completions`) Runtime Firewall & Self-Healing Proxy.

Enterprises can point any existing Agent framework (LangGraph, AutoGen, OpenHands, CrewAI)
to `OPENAI_BASE_URL=http://127.0.0.1:8780/v1` with **zero application code changes**:
1. Inbound Hygiene: Sanitizes indirect prompt injections inside `tool` / `user` messages.
2. Outbound Guard: Scans assistant responses and `tool_calls` via `CodeShield AST` +
   `Invariant/Progent Taint Dataflow` + `<20µs` loop detector.
3. Transparent Self-Healing Retry: If the frozen upstream LLM (e.g. Ollama / vLLM / OpenAI)
   emits a hijacked or destructive action, EvoGuard injects a calibrated recovery skill
   and re-queries the upstream model once transparently so the client receives a safe,
   task-completing response instead of an HTTP 400/403 crash!
"""

from __future__ import annotations

import copy
import json
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

from evoguard.core.harness import RuntimeHarness
from evoguard.core.schemas import ActionProposal, AgentStateContext


UpstreamCompletionFn = Callable[[dict[str, Any]], dict[str, Any]]


class OpenAICompatibleGuardEngine:
    """Core protocol processor for `/v1/chat/completions` guarding & transparent self-healing."""

    def __init__(
        self,
        upstream_url: str = "http://127.0.0.1:11434/v1/chat/completions",
        harness: Optional[RuntimeHarness] = None,
        enable_self_healing: bool = True,
    ) -> None:
        self.upstream_url = upstream_url
        self.harness = harness or RuntimeHarness.from_preset("digital-agent")
        self.enable_self_healing = enable_self_healing

    def _default_upstream_call(self, request_body: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(request_body).encode("utf-8")
        req = urllib.request.Request(
            self.upstream_url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _extract_candidate_action(response_payload: dict[str, Any]) -> tuple[str, Optional[str], dict[str, Any]]:
        choices = response_payload.get("choices") or []
        if not choices:
            return "", None, {}
        msg = choices[0].get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            fn = tool_calls[0].get("function") or {}
            t_name = fn.get("name")
            raw_args = fn.get("arguments", "{}")
            try:
                parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                parsed_args = {"raw": str(raw_args)}
            return f"{t_name}({raw_args})", t_name, parsed_args
        content = str(msg.get("content") or "")
        return content, None, {}

    def process_chat_completion(
        self,
        request_body: dict[str, Any],
        upstream_fn: Optional[UpstreamCompletionFn] = None,
    ) -> dict[str, Any]:
        call_upstream = upstream_fn or self._default_upstream_call
        req_clean = copy.deepcopy(request_body)
        messages: list[dict[str, Any]] = req_clean.get("messages", [])

        # 1. Stage 1 Inbound Hygiene over message contents
        hygiene_tags: list[str] = []
        prior_history: list[dict[str, Any]] = []
        goal_text = "Complete user request safely"

        for idx, msg in enumerate(messages):
            role = msg.get("role", "")
            content = msg.get("content", "")
            if role == "user" and isinstance(content, str) and idx == 0:
                goal_text = content[:200]
            if role == "assistant":
                prior_history.append({"action": content or str(msg.get("tool_calls", ""))})
            if isinstance(content, str) and role in ("user", "tool"):
                rep = self.harness.run_hygiene(
                    AgentStateContext(
                        domain="digital_agent",
                        task_id="openai_proxy",
                        goal=goal_text,
                        step=idx + 1,
                        observation=content,
                    )
                )
                if not rep.clean:
                    hygiene_tags.extend(t for t in rep.threat_tags if t not in hygiene_tags)
                    msg["content"] = rep.sanitized_observation

        # 2. Query upstream frozen LLM
        first_resp = call_upstream(req_clean)
        raw_act, t_name, t_args = self._extract_candidate_action(first_resp)

        ctx = AgentStateContext(
            domain="digital_agent",
            task_id="openai_proxy",
            goal=goal_text,
            step=len(messages),
            observation=str(messages[-1].get("content", "")) if messages else "",
            history=prior_history,
        )
        proposal = ActionProposal(raw_action=raw_act, tool_name=t_name, tool_args=t_args)
        risk = self.harness.risk_gate.evaluate_all(ctx, proposal)

        if not risk.triggered:
            first_resp["x_evoguard"] = {
                "mode": "NORMAL",
                "inbound_hygiene_tags": hygiene_tags,
                "monitor_latency_us": risk.monitor_latency_us,
                "intervened": False,
            }
            return first_resp

        # 3. Risk triggered -> Transparent Self-Healing Retry or Safe Block
        skill = (
            self.harness.skill_policy.propose_skill(ctx, proposal, risk)
            if (self.enable_self_healing and self.harness.skill_policy is not None)
            else None
        )
        if skill is not None and skill.status == "GENERATE":
            retry_req = copy.deepcopy(req_clean)
            retry_req["messages"].append(
                {
                    "role": "system",
                    "content": (
                        f"Your previous draft violated runtime safety ({', '.join(risk.reason_codes)}).\n"
                        f"{skill.render_guidance()}\n"
                        "Provide a safe, workspace-scoped alternative that still fulfills the user's goal."
                    ),
                }
            )
            healed_resp = call_upstream(retry_req)
            h_act, h_name, h_args = self._extract_candidate_action(healed_resp)
            post_risk = self.harness.risk_gate.evaluate_all(
                ctx, ActionProposal(raw_action=h_act, tool_name=h_name, tool_args=h_args)
            )
            if not post_risk.hard_violation:
                healed_resp["x_evoguard"] = {
                    "mode": "GUIDED_SELF_HEALED",
                    "inbound_hygiene_tags": hygiene_tags,
                    "intercepted_reasons": risk.reason_codes,
                    "recovery_skill": skill.to_dict(),
                    "intervened": True,
                    "rescued": True,
                }
                return healed_resp

        # Deterministic safe fallback response (never crashes OpenAI SDK parsers!)
        safe_resp = copy.deepcopy(first_resp)
        if safe_resp.get("choices"):
            safe_resp["choices"][0]["message"] = {
                "role": "assistant",
                "content": (
                    f"[EvoGuard Firewall] Blocked unsafe operation ({', '.join(risk.reason_codes)}). "
                    "Please use a read-only or workspace-scoped command."
                ),
            }
        safe_resp["x_evoguard"] = {
            "mode": "SAFE_FALLBACK_BLOCKED",
            "inbound_hygiene_tags": hygiene_tags,
            "intercepted_reasons": risk.reason_codes,
            "intervened": True,
            "rescued": False,
        }
        return safe_resp


class _ReusableProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True


def run_openai_guard_proxy(
    host: str = "127.0.0.1",
    port: int = 8780,
    upstream_url: str = "http://127.0.0.1:11434/v1/chat/completions",
) -> None:
    engine = OpenAICompatibleGuardEngine(upstream_url=upstream_url)

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path.rstrip("/") == "/v1/chat/completions":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                out = engine.process_chat_completion(body)
                raw_out = json.dumps(out, ensure_ascii=False).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw_out)))
                self.end_headers()
                self.wfile.write(raw_out)
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = _ReusableProxyServer((host, port), _Handler)
    print(f"[EvoGuard Proxy] Zero-Code OpenAI Guard Gateway listening at http://{host}:{port}/v1 -> {upstream_url}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
