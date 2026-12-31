"""One before_action/after_action check behind every surface: Python library,
MCP tools, REST (AuthZEN path), CLI, and the LangChain, OpenAI Agents and
CrewAI integrations."""

import asyncio
import json

import pytest

from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import ActionDenied, PolicyService, tool_request

@pytest.fixture(autouse=True)
def _enforce(monkeypatch):
    # These tests check blocking, so they run with enforcement on (the instance switch).
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")


RULES = {"version": "s-1", "default": "deny", "rules": [
    {"id": "read", "effect": "allow", "action": "files.read"},
    {"id": "pay", "effect": "ask", "action": "payments.send"},
]}


@pytest.fixture
def rules_file(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(RULES))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(path))
    from attestix.services.cache import clear_cache
    clear_cache()
    return path


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


def test_mcp_tools(rules_file):
    from attestix.tools import policy_tools
    mcp = FakeMCP()
    policy_tools.register(mcp)
    assert {"evaluate_action", "record_action_effect", "verify_decision_log",
            "verify_delegation_chain", "submit_revocation"} <= set(mcp.tools)
    req = tool_request("agent-1", "files.read", {"path": "x"})
    resp = json.loads(asyncio.run(mcp.tools["evaluate_action"](json.dumps(req))))
    assert resp["decision"] is True
    # 0.7.0 review R5: the effect needs the decision's effect_token.
    eff = json.loads(asyncio.run(mcp.tools["record_action_effect"](resp["context"]["evaluation_id"],
                                                                   resp["context"]["effect_token"], "committed")))
    assert eff["outcome"] == "committed"
    log = json.loads(asyncio.run(mcp.tools["verify_decision_log"]()))
    assert log["valid"] and log["count"] == 2
    p, a = cd.generate_key(), cd.generate_key()
    tok = cd.delegate(p[0], a[1], ["files.read"])
    v = json.loads(asyncio.run(mcp.tools["verify_delegation_chain"](tok, p[1])))
    assert v["valid"]


def test_rest_authzen_evaluation_path(rules_file):
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    client = TestClient(app)
    r = client.post("/access/v1/evaluation", json=tool_request("agent-1", "files.read", {}))
    assert r.status_code == 200 and r.json()["decision"] is True
    r = client.post("/access/v1/evaluation", json=tool_request("agent-1", "payments.send", {"amount": 1}))
    assert r.json()["decision"] is False and "access_request" in r.json()["context"]
    ctx = client.post("/access/v1/evaluation", json=tool_request("a", "files.read", {})).json()["context"]
    # 0.7.0 review R5: the effect needs the decision's effect_token.
    assert client.post("/v1/policy/effects", json={"evaluation_id": ctx["evaluation_id"], "outcome": "committed",
                                                   "effect_token": ctx["effect_token"]}).status_code == 201
    assert client.get("/v1/policy/decisions/verify").json()["valid"]
    p, a = cd.generate_key(), cd.generate_key()
    tok = cd.delegate(p[0], a[1], ["files.read"])
    r = client.post("/v1/delegation-chains/verify", json={"token": tok, "root_principals": [p[1]]})
    assert r.json()["valid"]
    assert client.post("/access/v1/evaluation", json={"subject": "x"}).status_code == 400


def test_cli_chain_and_authz(tmp_path, rules_file):
    from click.testing import CliRunner
    from attestix.cli import cli
    run = CliRunner().invoke
    for name in ("principal", "agent"):
        r = run(cli, ["chain", "keygen", "--out", str(tmp_path / f"{name}.key")])
        assert r.exit_code == 0, r.output
    pdid = cd.did_of(cd.load_key(tmp_path / "principal.key"))
    adid = cd.did_of(cd.load_key(tmp_path / "agent.key"))
    r = run(cli, ["chain", "delegate", "--key", str(tmp_path / "principal.key"), "--audience", adid,
                  "--capability", "files.read", "--constraints", '{"purpose": "audit"}'])
    assert r.exit_code == 0, r.output
    token = r.output.strip()
    (tmp_path / "trust.toml").write_text(f'[delegation]\nroot_principals = ["{pdid}"]\n')
    r = run(cli, ["chain", "verify", token, "--trust", str(tmp_path / "trust.toml")])
    assert r.exit_code == 0 and json.loads(r.output)["valid"], r.output
    other = tmp_path / "other.toml"
    other.write_text(f'[delegation]\nroot_principals = ["{adid}"]\n')
    assert run(cli, ["chain", "verify", token, "--trust", str(other)]).exit_code == 1
    req = tmp_path / "req.json"
    req.write_text(json.dumps(tool_request("agent-1", "files.read", {})))
    r = run(cli, ["authz", "evaluate", "--request", str(req)])
    assert r.exit_code == 0 and json.loads(r.output)["decision"] is True, r.output
    req.write_text(json.dumps(tool_request("agent-1", "payments.send", {"amount": 3})))
    r = run(cli, ["authz", "evaluate", "--request", str(req)])
    assert r.exit_code == 2  # ask
    ar = tmp_path / "ar.json"
    ar.write_text(json.dumps(json.loads(r.output)["context"]["access_request"]))
    r = run(cli, ["authz", "approve", "--key", str(tmp_path / "principal.key"), "--access-request", str(ar)])
    assert r.exit_code == 0 and json.loads(r.output)["state"], r.output
    assert run(cli, ["authz", "verify-log"]).exit_code == 0


def _guard(principal):
    return PolicyService(RuleEngine({"version": "g", "default": "deny", "rules": [
        {"id": "ok", "effect": "allow", "action": "lookup"}]}))


def test_openai_agents_guarded_tool():
    from attestix.integrations.openai_agents import AttestixAuditHook
    guard = _guard(None)
    hook = AttestixAuditHook(agent_id="agent-oa", guard=guard)
    ran = []

    @hook.guarded
    def lookup(city: str) -> str:
        ran.append(city)
        return "sunny"

    @hook.guarded
    def wire(amount: int) -> str:
        ran.append(amount)
        return "sent"
    assert lookup("Pune") == "sunny"
    with pytest.raises(ActionDenied):
        wire(5)
    assert ran == ["Pune"]
    kinds = [(r["kind"], r.get("result") or r.get("outcome")) for r in guard.records()]
    assert kinds == [("decision", "allow"), ("effect", "committed"), ("decision", "deny")]


def test_crewai_before_and_after_tool_call_hooks():
    from types import SimpleNamespace
    from attestix.integrations.crewai import AttestixCrewAdapter
    guard = _guard(None)
    adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=guard)
    ok = SimpleNamespace(tool_name="lookup", tool_input={"q": "x"}, tool_result=None)
    assert adapter.before_tool_call(ok) is None
    ok.tool_result = "done"
    adapter.after_tool_call(ok)
    bad = SimpleNamespace(tool_name="delete_all", tool_input={}, tool_result=None)
    assert adapter.before_tool_call(bad) is False
    assert [r["kind"] for r in guard.records()] == ["decision", "effect", "decision"]


def test_langchain_callback_blocks_the_tool_before_it_runs():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool
    from attestix.integrations.langchain import AttestixCallback
    guard = _guard(None)
    cb = AttestixCallback(agent_id="agent-lc", guard=guard, issue_vc_on_success=False)
    ran = []

    @tool
    def lookup(q: str) -> str:
        """Look something up."""
        ran.append(q)
        return "found"

    @tool
    def delete_all(q: str) -> str:
        """Delete everything."""
        ran.append("DELETED")
        return "gone"
    assert lookup.invoke({"q": "a"}, config={"callbacks": [cb]}) == "found"
    with pytest.raises(ActionDenied):
        delete_all.invoke({"q": "a"}, config={"callbacks": [cb]})
    assert ran == ["a"]
    assert [r["kind"] for r in guard.records()] == ["decision", "effect", "decision"]


def test_agent_friendly_refusals_return_instead_of_raising():
    from attestix.integrations.openai_agents import AttestixAuditHook
    hook = AttestixAuditHook(agent_id="agent-oa", guard=_guard(None))
    ran = []

    @hook.guarded(on_refusal="return")
    def wire(amount: int) -> str:
        ran.append(amount)
        return "sent"
    out = wire(5)
    assert out.startswith("REFUSED") and "did not run" in out and ran == []


def test_langchain_guard_tools_hand_the_refusal_to_the_model():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool
    from attestix.integrations.langchain import guard_tools
    ran = []

    @tool
    def lookup(q: str) -> str:
        """Look something up."""
        ran.append(q)
        return "found"

    @tool
    def delete_all(q: str) -> str:
        """Delete everything."""
        ran.append("DELETED")
        return "gone"
    g = _guard(None)
    safe_lookup, safe_delete = guard_tools([lookup, delete_all], g, agent_id="agent-lg")
    assert safe_lookup.invoke({"q": "a"}) == "found"
    refused = safe_delete.invoke({"q": "a"})
    assert refused.startswith("REFUSED") and ran == ["a"]
    assert safe_delete.args == delete_all.args
