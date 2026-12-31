"""Runtime enforcement end to end, in enforce mode, through every surface.

Each surface runs the same three cases against the one pre-action engine:
1. a blocked call is refused and does not run;
2. an ask is refused until a principal approves, then the same call runs once;
3. the approval replayed on the same call is refused (approval_used).
"""

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from attestix.services import chain_delegation as cd
from attestix.services.policy_service import ActionDenied, PolicyService, approve, tool_request

HERE = Path(__file__).parent
POLICY = {"version": "e2e-surfaces", "default": "deny", "mode": "enforce", "rules": [
    {"id": "block", "effect": "deny", "action": "danger_drop"},
    {"id": "block-mcp-rest", "effect": "deny", "action": "list_delegations"},
    {"id": "block-cli", "effect": "deny", "action": "cli.list"},
    {"id": "ask", "effect": "ask", "action": "pay"},
    {"id": "ask-mcp-rest", "effect": "ask", "action": "create_did_key"},
    {"id": "ask-cli", "effect": "ask", "action": "cli.verify"},
    {"id": "rest", "effect": "allow"},
]}
PRINCIPAL = cd.generate_key()


@pytest.fixture
def env(tmp_path, monkeypatch):
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    (tmp_path / "trust.toml").write_text(f'[delegation]\napprovers = ["{PRINCIPAL[1]}"]\n')
    for k, v in {"ATTESTIX_POLICY_FILE": tmp_path / "policy.json", "ATTESTIX_TRUST_FILE": tmp_path / "trust.toml",
                 "ATTESTIX_POLICY_MODE": "enforce"}.items():
        monkeypatch.setenv(k, str(v))
    from attestix.services.cache import clear_cache
    clear_cache()
    return tmp_path


def _guard():
    from attestix.services.cache import get_service
    return get_service(PolicyService)


def _approval(response):
    return approve(PRINCIPAL[0], response["context"]["access_request"])


def _log_ok():
    v = _guard().verify_log()
    assert v["valid"], v
    return v


RESULTS = {}


def _report(surface, blocked, approved, replay):
    RESULTS[surface] = {"blocked": blocked, "ask_then_approve": approved, "replay_refused": replay}
    assert (blocked, approved, replay) == (True, True, True), RESULTS[surface]


# --- Python library ------------------------------------------------------------

def test_python_library(env):
    g = _guard()
    assert g.mode == "enforce"
    blocked = g.before_action(tool_request("agent-py", "danger_drop", {"table": "t"})).reason_code == "rule:block"
    ask = g.before_action(tool_request("agent-py", "pay", {"amount": 5}))
    g.add_approval(_approval(ask.response))
    ok = g.before_action(tool_request("agent-py", "pay", {"amount": 5}))
    g.after_action(ok, "committed")
    replay = g.before_action(tool_request("agent-py", "pay", {"amount": 5}))
    _report("python", blocked, ask.outcome == "ask" and ok.allowed, replay.reason_code == "approval_used")
    _log_ok()


# --- MCP server (the Attestix server itself, over stdio) --------------------------

async def _mcp_session(command, envvars, steps):
    from mcp.client.session import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    params = StdioServerParameters(command=command[0], args=command[1:], env=envvars)
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        return await steps(s)


def _run(coro):
    # asyncio.run leaves the thread without a loop; later suites call get_event_loop().
    try:
        return asyncio.run(coro)
    finally:
        asyncio.set_event_loop(asyncio.new_event_loop())


def _text(result):
    return "".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def _authzen(result):
    t = _text(result)
    return json.loads(t[t.index("{"):])


def _sub_env(env_dir):
    data = env_dir / "sub"
    data.mkdir(exist_ok=True)
    return {**os.environ, "ATTESTIX_DATA_DIR": str(data), "ATTESTIX_GUARD_SUBJECT": "agent-mcp"}, data


def _sub_log_ok(data):
    import attestix_core
    text = (data / "decisions.jsonl").read_text()
    op = json.loads(text.split("\n")[0])["signed_by"]["did"]
    v = json.loads(attestix_core.decision_log_verify(text, [op]))
    assert v["valid"], v
    return v


def test_mcp_server(env):
    envvars, data = _sub_env(env)

    async def steps(s):
        blocked = await s.call_tool("list_delegations", {})
        ask = await s.call_tool("create_did_key", {})
        assert ask.isError and _authzen(ask)["context"]["outcome"] == "ask"
        stored = await s.call_tool("submit_approval", {"approval": json.dumps(_approval(_authzen(ask)))})
        assert not stored.isError, _text(stored)
        ok = await s.call_tool("create_did_key", {})
        replay = await s.call_tool("create_did_key", {})
        return blocked, ok, replay
    blocked, ok, replay = _run(_mcp_session([sys.executable, "-m", "attestix.main"], envvars, steps))
    _report("mcp_server", blocked.isError and _authzen(blocked)["context"]["reason"] == "rule:block-mcp-rest",
            not ok.isError and "did:key" in _text(ok),
            replay.isError and _authzen(replay)["context"]["reason"] == "approval_used")
    _sub_log_ok(data)


# --- MCP proxy in front of a third-party (FastMCP-generated) server ----------------

def test_mcp_guard_proxy(env):
    envvars, data = _sub_env(env)
    proxy = [sys.executable, "-m", "attestix.cli", "guard-proxy", "--subject", "agent-proxy", "--",
             sys.executable, str(HERE / "upstream_mcp_server.py")]

    async def steps(s):
        names = {t.name for t in (await s.list_tools()).tools}
        assert {"lookup", "pay", "danger_drop", "attestix_submit_approval"} <= names
        assert _text(await s.call_tool("lookup", {"city": "Pune"})) == "sunny in Pune"
        blocked = await s.call_tool("danger_drop", {"table": "users"})
        args = {"amount": 5, "payee": "acct:v1"}
        ask = await s.call_tool("pay", args)
        await s.call_tool("attestix_submit_approval", {"approval": json.dumps(_approval(_authzen(ask)))})
        ok = await s.call_tool("pay", args)
        replay = await s.call_tool("pay", args)
        return blocked, ask, ok, replay
    blocked, ask, ok, replay = _run(_mcp_session(proxy, envvars, steps))
    _report("mcp_proxy", blocked.isError and "dropped" not in _text(blocked),
            ask.isError and _text(ok) == "paid 5 to acct:v1",
            replay.isError and _authzen(replay)["context"]["reason"] == "approval_used")
    _sub_log_ok(data)


# --- REST ------------------------------------------------------------------------

def test_rest(env):
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    c = TestClient(app)
    blocked = c.get("/v1/delegations")
    ask = c.post("/v1/dids/key")
    assert ask.status_code == 403, ask.text
    resp = ask.json()["detail"]
    assert c.post("/v1/policy/approvals", json=_approval(resp)).status_code == 201
    ok = c.post("/v1/dids/key")
    replay = c.post("/v1/dids/key")
    _report("rest", blocked.status_code == 403 and blocked.json()["detail"]["context"]["reason"] == "rule:block-mcp-rest",
            resp["context"]["outcome"] == "ask" and ok.status_code == 201,
            replay.status_code == 403 and replay.json()["detail"]["context"]["reason"] == "approval_used")
    v = _log_ok()
    assert v["effects"] >= 1 and not v["pending"]


# --- CLI -------------------------------------------------------------------------

def test_cli(env):
    from click.testing import CliRunner
    from attestix.cli import cli
    run = CliRunner().invoke
    blocked = run(cli, ["list"])
    ask = run(cli, ["verify", "agent-x"])
    assert ask.exit_code == 4, ask.output
    resp = json.loads(ask.output[ask.output.index("{"):])
    f = env / "approval.json"
    f.write_text(json.dumps(_approval(resp)))
    assert run(cli, ["authz", "submit-approval", str(f)]).exit_code == 0
    ok = run(cli, ["verify", "agent-x"])
    replay = run(cli, ["verify", "agent-x"])
    _report("cli", blocked.exit_code == 3, ok.exit_code not in (3, 4), replay.exit_code == 3)
    _log_ok()


# --- LangChain -------------------------------------------------------------------

def test_langchain(env):
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool
    from attestix.integrations.langchain import AttestixCallback
    cb = AttestixCallback(agent_id="agent-lc", guard=_guard(), issue_vc_on_success=False)
    ran = []

    @tool
    def danger_drop(table: str) -> str:
        """Drop a table."""
        ran.append("drop")
        return "dropped"

    @tool
    def pay(amount: int) -> str:
        """Pay."""
        ran.append(amount)
        return "paid"
    cfg = {"callbacks": [cb]}
    with pytest.raises(ActionDenied):
        danger_drop.invoke({"table": "t"}, config=cfg)
    with pytest.raises(ActionDenied) as asked:
        pay.invoke({"amount": 5}, config=cfg)
    _guard().add_approval(_approval(asked.value.decision.response))
    ok = pay.invoke({"amount": 5}, config=cfg) == "paid"
    with pytest.raises(ActionDenied) as replay:
        pay.invoke({"amount": 5}, config=cfg)
    _report("langchain", "drop" not in ran, ok and ran == [5], replay.value.decision.reason_code == "approval_used")
    _log_ok()


# --- OpenAI Agents ---------------------------------------------------------------

def test_openai_agents(env):
    from attestix.integrations.openai_agents import AttestixAuditHook
    hook = AttestixAuditHook(agent_id="agent-oa", guard=_guard())
    ran = []

    @hook.guarded
    def danger_drop(table: str) -> str:
        ran.append("drop")
        return "dropped"

    @hook.guarded
    def pay(amount: int) -> str:
        ran.append(amount)
        return "paid"
    with pytest.raises(ActionDenied):
        danger_drop("t")
    with pytest.raises(ActionDenied) as asked:
        pay(5)
    _guard().add_approval(_approval(asked.value.decision.response))
    ok = pay(5) == "paid"
    with pytest.raises(ActionDenied) as replay:
        pay(5)
    try:
        import agents
        assert agents.function_tool(pay).name == "pay"
    except ImportError:
        pass
    _report("openai_agents", "drop" not in ran, ok and ran == [5], replay.value.decision.reason_code == "approval_used")
    _log_ok()


# --- CrewAI ----------------------------------------------------------------------

def test_crewai(env):
    from attestix.integrations.crewai import AttestixCrewAdapter
    adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=_guard())
    ctx = lambda name, args: SimpleNamespace(tool_name=name, tool_input=args, tool_result="done")  # noqa: E731
    blocked = adapter.before_tool_call(ctx("danger_drop", {"table": "t"})) is False
    first = adapter.before_tool_call(ctx("pay", {"amount": 5}))
    assert first is False
    ask = _guard().records()[-1]
    access_request = ask["access_request"]
    _guard().add_approval(approve(PRINCIPAL[0], access_request))
    call = ctx("pay", {"amount": 5})
    ok = adapter.before_tool_call(call) is None
    adapter.after_tool_call(call)
    replay = adapter.before_tool_call(ctx("pay", {"amount": 5})) is False
    _report("crewai", blocked, ok, replay and _guard().records()[-1]["reason_code"] == "approval_used")
    _log_ok()


def test_zz_coverage_report():
    """Prints the per-surface result table (the runs collect it for the results file)."""
    print("\nENFORCEMENT_COVERAGE " + json.dumps(RESULTS, sort_keys=True))
