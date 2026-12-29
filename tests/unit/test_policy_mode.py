"""Record-only is the default; enforcement is one setting, per instance or per policy."""

import json

import pytest

from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request

RULES = {"version": "m-1", "default": "deny", "rules": [
    {"id": "read", "effect": "allow", "action": "files.read"},
    {"id": "pay", "effect": "ask", "action": "payments.send"},
]}
DELETE = tool_request("agent-1", "files.delete", {})


@pytest.fixture(autouse=True)
def _no_mode_env(monkeypatch):
    monkeypatch.delenv("ATTESTIX_POLICY_MODE", raising=False)


def test_default_is_record_only_and_blocks_nothing():
    svc = PolicyService(RuleEngine(RULES))
    assert svc.mode == "record_only"
    for req, verdict in ((DELETE, "deny"), (tool_request("a", "payments.send", {"amount": 1}), "ask")):
        d = svc.before_action(req)
        assert d.allowed and not d.enforced and d.outcome == verdict
        assert d.response["decision"] is True
        assert d.response["context"]["outcome"] == verdict and d.response["context"]["mode"] == "record_only"
        rec = svc.records()[-1]
        assert rec["result"] == verdict and rec["mode"] == "record_only" and rec["sig"]
    eff = svc.after_action(svc.before_action(DELETE), "committed")
    assert eff["outcome"] == "committed"
    assert svc.verify_log()["valid"]


def test_record_only_does_not_block_when_the_record_cannot_be_written(tmp_path):
    blocked = tmp_path / "a_directory"
    blocked.mkdir()
    d = PolicyService(RuleEngine(RULES), log_path=blocked).before_action(DELETE)
    assert d.allowed and d.reason_code == "record_write_failed" and not d.enforced


def test_instance_switch_by_argument_or_environment(monkeypatch, tmp_path):
    assert not PolicyService(RuleEngine(RULES), mode="enforce").before_action(DELETE).allowed
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")
    svc = PolicyService(RuleEngine(RULES))
    d = svc.before_action(DELETE)
    assert svc.mode == "enforce" and not d.allowed and d.response["decision"] is False
    assert svc.records()[-1]["mode"] == "enforce"
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enfroce")
    with pytest.raises(ValueError):
        PolicyService(RuleEngine(RULES))


def test_policy_switch_enforces_that_policy_only():
    enforced = PolicyService(RuleEngine(dict(RULES, mode="enforce")))
    assert enforced.mode == "enforce" and not enforced.before_action(DELETE).allowed
    with pytest.raises(ValueError):
        RuleEngine(dict(RULES, mode="strict"))


def test_a_policy_cannot_switch_off_instance_enforcement():
    svc = PolicyService(RuleEngine(dict(RULES, mode="record_only")), mode="enforce")
    assert svc.mode == "enforce" and not svc.before_action(DELETE).allowed


def test_fail_closed_when_enforcing(tmp_path):
    blocked = tmp_path / "a_directory"
    blocked.mkdir()
    d = PolicyService(RuleEngine(RULES), mode="enforce", log_path=blocked).before_action(DELETE)
    assert not d.allowed and d.reason_code == "record_write_failed"


def test_rest_and_cli_follow_the_mode(tmp_path, monkeypatch):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(RULES))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(path))
    from attestix.services.cache import clear_cache
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    clear_cache()
    r = TestClient(app).post("/access/v1/evaluation", json=DELETE).json()
    assert r["decision"] is True and r["context"]["outcome"] == "deny"
    from click.testing import CliRunner
    from attestix.cli import cli
    req = tmp_path / "req.json"
    req.write_text(json.dumps(DELETE))
    assert CliRunner().invoke(cli, ["authz", "evaluate", "--request", str(req)]).exit_code == 0
    path.write_text(json.dumps(dict(RULES, mode="enforce")))
    clear_cache()
    assert CliRunner().invoke(cli, ["authz", "evaluate", "--request", str(req)]).exit_code == 1
