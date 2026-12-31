"""The guard hooks against the real framework packages (skipped when absent)."""

import inspect

import pytest

from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import ActionDenied, PolicyService

@pytest.fixture(autouse=True)
def _enforce(monkeypatch):
    # These tests check blocking, so they run with enforcement on (the instance switch).
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")


RULES = {"version": "live", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "lookup"}]}


def test_openai_agents_function_tool_keeps_the_schema_and_blocks():
    agents = pytest.importorskip("agents")
    from attestix.integrations.openai_agents import AttestixAuditHook
    guard = PolicyService(RuleEngine(RULES))
    hook = AttestixAuditHook(agent_id="agent-live", guard=guard)

    def lookup(city: str) -> str:
        """Weather for a city."""
        return "sunny"

    def wire(amount: int) -> str:
        """Send money."""
        return "sent"
    t_ok, t_bad = agents.function_tool(hook.guarded(lookup)), agents.function_tool(hook.guarded(wire))
    assert t_ok.name == "lookup" and "city" in t_ok.params_json_schema["properties"]
    assert hook.guarded(lookup)("Pune") == "sunny"
    with pytest.raises(ActionDenied):
        hook.guarded(wire)(1)
    assert t_bad.name == "wire"


def test_crewai_hook_context_has_the_fields_the_adapter_reads():
    pytest.importorskip("crewai")
    hooks = pytest.importorskip("crewai.hooks")
    ctx_cls = next((getattr(hooks, n) for n in dir(hooks) if n.endswith("ToolCallHookContext")), None)
    assert ctx_cls is not None, dir(hooks)
    fields = set(getattr(ctx_cls, "model_fields", {}) or inspect.signature(ctx_cls).parameters)
    assert {"tool_name", "tool_input"} <= fields, fields
    assert hasattr(hooks, "register_before_tool_call_hook") or hasattr(hooks, "before_tool_call")
