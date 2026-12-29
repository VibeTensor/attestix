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


def test_record_only_refuses_the_call_when_the_record_cannot_be_written(tmp_path, caplog):
    from attestix.services import policy_service
    blocked = tmp_path / "a_directory"
    blocked.mkdir()
    before = policy_service.metrics().get("record_write_failed", 0)
    with caplog.at_level("ERROR", logger="attestix.policy"):
        d = PolicyService(RuleEngine(RULES), log_path=blocked).before_action(tool_request("a", "files.read", {}))
    assert not d.allowed and d.reason_code == "record_write_failed" and not d.enforced
    assert d.response["decision"] is False and d.response["context"]["unrecorded"] is False
    assert "a_directory could not be written" in d.response["context"]["detail"]
    assert policy_service.metrics()["record_write_failed"] == before + 1
    assert any("refused" in r.getMessage() for r in caplog.records)


def test_opt_out_lets_record_only_run_unrecorded_but_never_enforce(tmp_path, monkeypatch):
    from attestix.services import policy_service
    blocked = tmp_path / "a_directory"
    blocked.mkdir()
    before = policy_service.metrics().get("unrecorded_calls_allowed", 0)
    d = PolicyService(RuleEngine(RULES), log_path=blocked, allow_unrecorded=True).before_action(DELETE)
    assert d.allowed and d.response["context"]["unrecorded"] is True
    assert policy_service.metrics()["unrecorded_calls_allowed"] == before + 1
    monkeypatch.setenv("ATTESTIX_POLICY_ALLOW_UNRECORDED", "1")
    assert PolicyService(RuleEngine(RULES), log_path=blocked).before_action(DELETE).allowed
    enforcing = PolicyService(RuleEngine(RULES), log_path=blocked, mode="enforce", allow_unrecorded=True)
    assert not enforcing.before_action(tool_request("a", "files.read", {})).allowed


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
