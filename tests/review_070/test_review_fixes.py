"""Release/0.7.0 fixes for the independent review (R2, R3, R5, R6, R7), beyond the
reviewer's own attack tests in this folder. Each failed on b9ad34a."""

import json
import os
from types import SimpleNamespace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request

json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-2**53 + 1, 2**53 - 1) | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=8),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=4), inner, max_size=3),
    max_leaves=6)

DENY_FORCE = {"version": "f", "default": "deny", "rules": [
    {"id": "no-force", "effect": "deny", "action": "drop_table",
     "when": [{"path": "context.args.force", "op": "eq", "value": True}]},
    {"id": "drop", "effect": "allow", "action": "drop_table"}]}


# --- R3: strict JSON types in the rule engine (fuzz) ------------------------------

@settings(max_examples=300, deadline=None)
@given(json_values)
def test_a_deny_on_true_is_never_dodged_by_another_value(v):
    out, reason = RuleEngine(DENY_FORCE).evaluate(tool_request("a", "drop_table", {"table": "t", "force": v}))
    if v is False:
        assert (out, reason) == ("allow", "rule:drop")
    else:
        # True itself, and every value of another JSON type ("true", 1, [true], ...), is refused.
        assert out == "deny", (v, out, reason)


@settings(max_examples=300, deadline=None)
@given(json_values, st.sampled_from([("eq", "USD"), ("eq", 5), ("in", ["a", "b"]), ("lte", 1000),
                                     ("glob", "acct:*"), ("ne", "EUR")]))
def test_an_allow_holds_only_for_values_of_the_rule_type(v, op_value):
    op, value = op_value
    eng = RuleEngine({"version": "a", "default": "deny", "rules": [
        {"id": "ok", "effect": "allow", "action": "pay", "when": [{"path": "context.args.x", "op": op, "value": value}]}]})
    out, _ = eng.evaluate(tool_request("a", "pay", {"x": v}))
    if out == "allow":
        from attestix.services.policy_engines import _jtype
        want = "string" if op in ("in", "glob") else _jtype(value)
        assert _jtype(v) == want, (v, op, value)


def test_mcp_guard_refuses_arguments_that_do_not_match_the_schema():
    from attestix.guard import schema_problem
    schema = {"type": "object", "properties": {"table": {"type": "string"}, "force": {"type": "boolean"},
                                               "n": {"type": "integer"}}, "required": ["table"]}
    assert schema_problem(schema, {"table": "t", "force": True, "n": 3}) is None
    for bad in ({"table": "t", "force": "true"}, {"table": "t", "force": 1}, {"table": "t", "n": "3"},
                {"table": 7}, {"force": True}):
        assert schema_problem(schema, bad), bad


class _Schema:
    """A pydantic-like args_schema that turns "true" into True, as CrewAI tools do."""

    @staticmethod
    def model_validate(raw):
        force = raw.get("force", False)
        if isinstance(force, str):
            force = force.lower() in ("true", "1", "yes")
        return SimpleNamespace(model_dump=lambda mode=None: {"table": str(raw["table"]), "force": bool(force)})


def test_crewai_hook_checks_and_forwards_the_validated_arguments(tmp_attestix):
    from attestix.integrations.crewai import AttestixCrewAdapter
    guard = PolicyService(RuleEngine({**DENY_FORCE, "mode": "enforce"}), notifiers=[])
    adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=guard)
    ctx = SimpleNamespace(tool_name="drop_table", tool_input={"table": "t", "force": "true"},
                          tool=SimpleNamespace(args_schema=_Schema))
    assert adapter.before_tool_call(ctx) is False  # checked as force=True, the value the tool gets
    ok = SimpleNamespace(tool_name="drop_table", tool_input={"table": "t"}, tool=SimpleNamespace(args_schema=_Schema))
    assert adapter.before_tool_call(ok) is None and ok.tool_input == {"table": "t", "force": False}


def test_crewai_hook_blocks_on_a_storage_failure_too(tmp_attestix, monkeypatch):
    from attestix.integrations.crewai import AttestixCrewAdapter
    guard = PolicyService(RuleEngine({"version": "x", "default": "deny", "mode": "enforce",
                                      "rules": [{"id": "all", "effect": "allow", "action": "*"}]}), notifiers=[])
    monkeypatch.setattr(guard, "_sync", lambda: (_ for _ in ()).throw(RuntimeError("database is down")))
    adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=guard)
    ctx = SimpleNamespace(tool_name="lookup", tool_input={"q": 1}, tool=None)
    assert adapter.before_tool_call(ctx) is False


def test_a_signer_outage_refuses_on_every_surface(tmp_attestix):
    key = cd.generate_key()

    class KmsDown:
        did = key[1]

        def sign_bytes(self, message):
            raise RuntimeError("KMS: ThrottlingException")
    allow_all = RuleEngine({"version": "x", "default": "deny", "rules": [{"id": "all", "effect": "allow", "action": "*"}]})
    for mode in ("enforce", "record_only"):
        d = PolicyService(allow_all, mode=mode, signer=KmsDown(), notifiers=[]).before_action(
            tool_request("a", "lookup", {}))
        assert (d.allowed, d.reason_code) == (False, "record_write_failed"), mode


# --- R5: effects bound to the decision ----------------------------------------------

def test_effect_needs_the_token_of_the_decision(tmp_attestix):
    allow = RuleEngine({"version": "x", "default": "deny", "rules": [{"id": "all", "effect": "allow", "action": "*"}]})
    pep = PolicyService(allow, mode="enforce", notifiers=[])
    resp = pep.evaluate(tool_request("a", "lookup", {}))
    eid, token = resp["context"]["evaluation_id"], resp["context"]["effect_token"]
    other = PolicyService(allow, mode="enforce", notifiers=[])
    for bad in (None, "", "x" * 32, token[:-1] + ("A" if token[-1] != "A" else "B")):
        with pytest.raises(ValueError, match="effect_token"):
            other.after_action(eid, "not_run", effect_token=bad)
    # The token alone, from another instance (another process of the same PEP), is enough.
    assert other.after_action(eid, "committed", effect_token=token)["outcome"] == "committed"
    assert "effect_token" not in json.dumps(pep.records()) and token not in pep.log_path.read_text()


def test_rest_effects_need_the_token_and_verify_lists_counts(tmp_attestix, monkeypatch):
    pytest.importorskip("fastapi")
    policy = tmp_attestix / "policy.json"
    policy.write_text(json.dumps({"version": "x", "default": "deny", "mode": "enforce",
                                  "rules": [{"id": "all", "effect": "allow", "action": "*"}]}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(policy))
    monkeypatch.setenv("ATTESTIX_ALLOW_NO_AUTH", "1")
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    with TestClient(app) as c:
        req = tool_request("rest-pep", "payments.send", {"amount": 1})
        ev = c.post("/access/v1/evaluation", json=req).json()["context"]
        assert c.post("/v1/policy/effects", json={"evaluation_id": ev["evaluation_id"], "outcome": "not_run"}).status_code == 409
        listed = c.get("/v1/policy/decisions/verify").json()
        assert "pending" not in listed and listed.get("pending_count", 0) >= 1
        ok = c.post("/v1/policy/effects", json={"evaluation_id": ev["evaluation_id"], "outcome": "committed",
                                                "effect_token": ev["effect_token"]})
        assert ok.status_code == 201, ok.text


# --- R6: CLI help ------------------------------------------------------------------

def test_cli_real_help_still_prints_under_a_deny_all_policy(tmp_attestix, monkeypatch):
    from click.testing import CliRunner
    from attestix.cli import cli
    (tmp_attestix / "policy.json").write_text(json.dumps({"version": "x", "default": "deny", "rules": []}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(tmp_attestix / "policy.json"))
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")
    r = CliRunner().invoke(cli, ["init", "--help"])
    assert r.exit_code == 0 and "--name" in r.output
    r = CliRunner().invoke(cli, ["init", "--description", "x", "--name", "--help"])
    assert r.exit_code == 3, r.output


# --- R7: MCP Guard environment --------------------------------------------------------

def test_upstream_env_has_no_attestix_secrets(monkeypatch):
    pytest.importorskip("mcp")
    from attestix.guard import upstream_env
    monkeypatch.setenv("ATTESTIX_ALERT_TELEGRAM_TOKEN", "123:SECRET")
    monkeypatch.setenv("ATTESTIX_API_KEY", "k")
    monkeypatch.setenv("UPSTREAM_DB_URL", "sqlite:///x")
    env = upstream_env(["UPSTREAM_DB_URL"])
    assert env.get("UPSTREAM_DB_URL") == "sqlite:///x"
    assert not [k for k in env if k.upper().startswith("ATTESTIX")]
    assert "UPSTREAM_DB_URL" not in upstream_env()
    with pytest.raises(ValueError):
        upstream_env(["ATTESTIX_API_KEY"])
