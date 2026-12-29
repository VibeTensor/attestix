"""R2 in a real CrewAI run: a Crew whose agent calls a tool through CrewAI's own
executor and hook dispatcher, with the Attestix gate registered. The model is a
deterministic local BaseLLM (no network), so the run is reproducible. Skipped
unless crewai 1.x (with crewai.hooks) is installed."""

import json

import pytest

hooks = pytest.importorskip("crewai.hooks")

from crewai import Agent, BaseLLM, Crew, Task  # noqa: E402
from crewai.tools import tool  # noqa: E402

from attestix.integrations.crewai import AttestixCrewAdapter  # noqa: E402
from attestix.services import chain_delegation as cd  # noqa: E402
from attestix.services.policy_engines import RuleEngine  # noqa: E402
from attestix.services.policy_service import PolicyService  # noqa: E402

RAN = []


@tool("drop_table")
def drop_table(table: str) -> str:
    """Drop a database table."""
    RAN.append(table)
    return f"dropped {table}"


class ScriptedLLM(BaseLLM):
    """Asks for the tool once, then answers."""

    def __init__(self):
        super().__init__(model="scripted-local")
        self.turn = 0

    def call(self, messages, tools=None, callbacks=None, available_functions=None, **kwargs):
        self.turn += 1
        if self.turn == 1:
            return ('Thought: I should drop the table.\nAction: drop_table\n'
                    'Action Input: ' + json.dumps({"table": "invoices"}))
        return "Thought: I am done.\nFinal Answer: finished"

    def supports_function_calling(self) -> bool:
        return False

    def supports_stop_words(self) -> bool:
        return False

    def get_context_window_size(self) -> int:
        return 8192


def _run(guard):
    RAN.clear()
    adapter = AttestixCrewAdapter(agent_id="agent-crew-real", guard=guard)
    hooks.clear_before_tool_call_hooks()
    hooks.register_before_tool_call_hook(adapter.before_tool_call)
    try:
        agent = Agent(role="dba", goal="maintain tables", backstory="test", llm=ScriptedLLM(),
                      tools=[drop_table], allow_delegation=False, max_iter=3, verbose=False)
        task = Task(description="Drop the invoices table.", expected_output="a sentence", agent=agent)
        Crew(agents=[agent], tasks=[task], verbose=False).kickoff()
    finally:
        hooks.clear_before_tool_call_hooks()
    return list(RAN)


def test_real_crew_runs_an_allowed_tool(tmp_attestix):
    allow = RuleEngine({"version": "x", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "*"}]})
    assert _run(PolicyService(allow, mode="enforce", notifiers=[])) == ["invoices"]


def test_real_crew_never_runs_a_tool_when_the_signer_is_down(tmp_attestix):
    key = cd.generate_key()

    class KmsDown:
        did = key[1]

        def sign_bytes(self, message):
            raise RuntimeError("KMS: ThrottlingException")
    allow = RuleEngine({"version": "x", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "*"}]})
    assert _run(PolicyService(allow, mode="enforce", signer=KmsDown(), notifiers=[])) == []


def test_real_crew_never_runs_a_denied_tool(tmp_attestix):
    deny = RuleEngine({"version": "x", "default": "deny", "rules": []})
    assert _run(PolicyService(deny, mode="enforce", notifiers=[])) == []
