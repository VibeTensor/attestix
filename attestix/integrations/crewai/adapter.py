"""CrewAI adapter for the Attestix audit chain.

The adapter does not import CrewAI itself — the integration is purely a
log-emission helper that callers invoke from their own CrewAI
Task/Process callbacks. This keeps ``import
attestix.integrations.crewai`` cheap and free of an upstream version pin.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Optional

from attestix.services.identity_service import IdentityService
from attestix.services.provenance_service import ProvenanceService


class AttestixCrewAdapter:
    """Log CrewAI Task lifecycle events to the Attestix audit chain.

    Wire into a Crew::

        adapter = AttestixCrewAdapter(display_name="ResearchCrew")
        # In your CrewAI Task callback:
        adapter.log_task_start(task_name="research", agent_role="researcher")
        ...
        adapter.log_task_finish(task_name="research", output_summary="3 docs")
    """

    def __init__(
        self,
        agent_id: Optional[str] = None,
        *,
        display_name: str = "CrewAIAgent",
        issuer_name: str = "self",
        store_inputs: bool = False,
        guard=None,
        delegation: Optional[str] = None,
        session_id: Optional[str] = None,
        append_notice: bool = False,
    ) -> None:
        self._guard, self._delegation, self._open = guard, delegation, {}
        self.session_id, self.append_notice = session_id, append_notice
        # Task inputs can hold personal data; by default only their SHA-256 is recorded.
        self._store_inputs = store_inputs
        self._identity_svc = IdentityService()
        self._provenance_svc = ProvenanceService()

        if agent_id is None:
            agent = self._identity_svc.create_identity(
                display_name=display_name,
                source_protocol="manual",
                capabilities=["crewai_agent"],
                issuer_name=issuer_name,
            )
            agent_id = agent["agent_id"]
        self.agent_id = agent_id

    def log_task_start(
        self,
        *,
        task_name: str,
        agent_role: str = "",
        inputs: Optional[Dict[str, Any]] = None,
    ) -> dict:
        return self._provenance_svc.log_action(
            agent_id=self.agent_id,
            action_type="data_access",
            input_summary=f"crewai.task.start: {task_name} ({agent_role})",
            output_summary="pending",
            decision_rationale=self._inputs_record(inputs),
        )

    def _inputs_record(self, inputs: Optional[Dict[str, Any]]) -> str:
        if not inputs:
            return "no inputs"
        if self._store_inputs:
            return str(inputs)[:500]
        text = json.dumps(inputs, sort_keys=True, separators=(",", ":"), default=str)
        return "inputs sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

    def log_task_finish(
        self,
        *,
        task_name: str,
        output_summary: str = "",
    ) -> dict:
        return self._provenance_svc.log_action(
            agent_id=self.agent_id,
            action_type="data_access",
            input_summary=f"crewai.task.finish: {task_name}",
            output_summary=output_summary[:500],
        )

    def before_tool_call(self, context) -> Optional[bool]:
        """CrewAI before-tool-call hook: returns False (block) unless the
        pre-action check allows the call. ``context`` needs ``tool_name`` and
        ``tool_input``, as CrewAI's hook context has.

        Fails closed: CrewAI 1.x swallows every exception a hook raises (except
        HookAborted) and runs the tool, so any error here blocks by returning
        False instead of raising. When the tool has an ``args_schema``, the
        arguments are validated with it first and the validated values are the
        ones checked and written back to ``tool_input``, so the tool runs with
        exactly what the check saw.
        """
        try:
            from attestix.services.policy_service import tool_request
            args = self._validated_args(context)
            if args is None:
                return False
            decision = self._guard.before_action(
                tool_request(self.agent_id, context.tool_name, args, delegation=self._delegation,
                             session_id=self.session_id))
        except Exception:  # noqa: BLE001 - never let CrewAI fail open
            from attestix.services.policy_service import METRICS
            METRICS["hook_error_blocked"] += 1
            return False
        if not decision.allowed:
            return False
        # ponytail: keyed by tool name, first in first out; key by call id if
        # CrewAI exposes one for parallel calls of the same tool.
        self._open.setdefault(context.tool_name, []).append(decision)
        return None

    @staticmethod
    def _validated_args(context) -> Optional[dict]:
        """The arguments the tool will receive: validated by the tool's
        args_schema when it has one (written back to tool_input), else the raw
        dict. None (block) when they do not validate."""
        raw = context.tool_input if isinstance(context.tool_input, dict) else {"input": context.tool_input}
        schema = getattr(getattr(context, "tool", None), "args_schema", None)
        if schema is None or not hasattr(schema, "model_validate"):
            return raw
        try:
            model = schema.model_validate(raw)
        except Exception:  # noqa: BLE001 - arguments the tool would refuse are not run
            return None
        args = model.model_dump(mode="json")
        if isinstance(context.tool_input, dict):
            context.tool_input.clear()
            context.tool_input.update(args)
        return args

    def after_tool_call(self, context) -> None:
        """CrewAI after-tool-call hook: records the effect of the allowed call."""
        pending = self._open.get(context.tool_name) or []
        if pending:
            result = getattr(context, "tool_result", None)
            self._guard.after_action(pending.pop(0), "committed", result=None if result is None else str(result))
        return None

    def finalize(self, output: Any) -> Any:
        """The crew's final output, plus a fixed notice of refused calls when
        append_notice is on (text from the signed log, not from the model)."""
        if not (self.append_notice and self._guard is not None and self.session_id):
            return output
        return f"{output}{self._guard.notice(self.session_id)}"

    def get_audit_summary(self) -> dict:
        trail = self._provenance_svc.get_audit_trail(self.agent_id)
        return {
            "agent_id": self.agent_id,
            "audit_entries": len(trail),
            "trail": trail,
        }
