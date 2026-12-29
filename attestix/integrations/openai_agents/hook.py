"""OpenAI Agents SDK audit hook for Attestix.

Unlike LangChain (which exposes a callback class) the OpenAI Agents SDK
already speaks MCP natively. The hook below is a small helper that wraps
the common pattern of "log every guardrail decision to the Attestix audit
chain" so callers do not have to re-implement it.

The hook deliberately does NOT import the ``agents`` SDK at module import
time so that ``import attestix.integrations.openai_agents`` is cheap and
the optional SDK is only needed when an Agent actually invokes the hook.
"""

from __future__ import annotations

import functools
import inspect
from typing import Any, Dict, Optional

from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService


class AttestixAuditHook:
    """Log Agent guardrail / tool decisions to the Attestix audit chain.

    Args:
        agent_id: Existing Attestix agent_id. If ``None`` a fresh identity
            is created with ``display_name`` / ``issuer_name``.
        display_name: Display name for auto-created identity.
        issuer_name: Issuer name for auto-created identity.
    """

    def __init__(
        self,
        agent_id: Optional[str] = None,
        *,
        display_name: str = "OpenAIAgent",
        issuer_name: str = "self",
        guard=None,
        delegation: Optional[str] = None,
        session_id: Optional[str] = None,
        append_notice: bool = False,
    ) -> None:
        # session_id groups this run's calls for alerts and `attestix decisions summary`;
        # append_notice (off by default) makes finalize() add a fixed, non-model notice.
        self._guard, self._delegation = guard, delegation
        self.session_id, self.append_notice = session_id, append_notice
        self._identity_svc = IdentityService()
        self._provenance_svc = ProvenanceService()

        if agent_id is None:
            agent = self._identity_svc.create_identity(
                display_name=display_name,
                source_protocol="manual",
                capabilities=["openai_agent"],
                issuer_name=issuer_name,
            )
            agent_id = agent["agent_id"]
        self.agent_id = agent_id

    def log_guardrail_decision(
        self,
        *,
        allowed: bool,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> dict:
        """Log a guardrail decision (allow/block) to the audit chain."""
        return self._provenance_svc.log_action(
            agent_id=self.agent_id,
            action_type="delegation",
            input_summary=f"guardrail.decision: {'ALLOW' if allowed else 'BLOCK'}",
            output_summary=reason,
            decision_rationale=str(details or {}),
        )

    def log_tool_call(
        self,
        *,
        tool_name: str,
        input_summary: str = "",
        output_summary: str = "",
    ) -> dict:
        """Log a tool invocation to the audit chain."""
        return self._provenance_svc.log_action(
            agent_id=self.agent_id,
            action_type="external_call",
            input_summary=f"Tool: {tool_name} | {input_summary}",
            output_summary=output_summary,
        )

    def before_tool_call(self, tool_name: str, args: Dict[str, Any]):
        """Pre-action check; raises ActionDenied unless the call may run."""
        from attestix.services.policy_service import ActionDenied, tool_request
        decision = self._guard.before_action(
            tool_request(self.agent_id, tool_name, args, delegation=self._delegation, session_id=self.session_id))
        if not decision.allowed:
            raise ActionDenied(decision)
        return decision

    def after_tool_call(self, decision, output: Any = None, outcome: str = "committed") -> dict:
        return self._guard.after_action(decision, outcome, result=None if output is None else str(output))

    def finalize(self, output: Any) -> Any:
        """The agent's final output, plus a fixed notice of refused calls when
        append_notice is on (text from the signed log, not from the model)."""
        if not (self.append_notice and self._guard is not None and self.session_id):
            return output
        return f"{output}{self._guard.notice(self.session_id)}"

    def guarded(self, fn=None, *, on_refusal: str = "raise"):
        """Wrap a tool function so each call passes the pre-action check first.

        Use it under ``agents.function_tool``: ``function_tool(hook.guarded(fn))``.
        ``functools.wraps`` keeps the signature the SDK reads for the schema.
        ``on_refusal="return"`` gives the model the refusal as the tool result
        (the call is not run), so an agent can handle it instead of failing.
        """
        if fn is None:
            return functools.partial(self.guarded, on_refusal=on_refusal)
        from attestix.services.policy_service import ActionDenied, refusal_message
        sig = inspect.signature(fn)

        def check(a, k):
            try:
                return self.before_tool_call(fn.__name__, _args(a, k)), None
            except ActionDenied as denied:
                if on_refusal != "return":
                    raise
                return None, refusal_message(denied.decision)

        def _args(a, k):
            bound = sig.bind(*a, **k)
            bound.apply_defaults()
            return {n: v for n, v in bound.arguments.items() if n not in ("ctx", "context")}

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def run_async(*a, **k):
                decision, refused = check(a, k)
                if refused:
                    return refused
                try:
                    out = await fn(*a, **k)
                except BaseException:
                    self.after_tool_call(decision, outcome="unknown")
                    raise
                self.after_tool_call(decision, out)
                return out
            return run_async

        @functools.wraps(fn)
        def run(*a, **k):
            decision, refused = check(a, k)
            if refused:
                return refused
            try:
                out = fn(*a, **k)
            except BaseException:
                self.after_tool_call(decision, outcome="unknown")
                raise
            self.after_tool_call(decision, out)
            return out
        return run

    def get_audit_summary(self) -> dict:
        """Return audit trail entries for this hook's agent."""
        trail = self._provenance_svc.get_audit_trail(self.agent_id)
        return {
            "agent_id": self.agent_id,
            "audit_entries": len(trail),
            "trail": trail,
        }
