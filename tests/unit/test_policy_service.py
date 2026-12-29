"""Pre-action check: AuthZEN in and out, signed hash-chained decision records,
single-use approvals bound to the exact call, constraint and budget checks."""

import json
import threading
import time

import pytest

from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import PolicyEngine, RuleEngine
from attestix.services.policy_service import PolicyService, approve, tool_request

NOW = int(time.time())


@pytest.fixture(autouse=True)
def _enforce(monkeypatch):
    # These tests check blocking, so they run with enforcement on (the instance switch).
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")


RULES = {
    "version": "test-1",
    "default": "deny",
    "rules": [
        {"id": "small", "effect": "allow", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "lte", "value": 1000}]},
        {"id": "large", "effect": "ask", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "gt", "value": 1000}]},
        {"id": "no-delete", "effect": "deny", "action": "files.delete"},
        {"id": "read", "effect": "allow", "action": "files.read"},
    ],
}


@pytest.fixture
def principal():
    return cd.generate_key()


@pytest.fixture
def svc(principal):
    return PolicyService(RuleEngine(RULES), trust={"approvers": [principal[1]]})


def _pay(amount, payee="acct:v1", **kw):
    return tool_request("agent-c", "payments.send",
                        {"amount": amount, "currency": "USD", "payee": payee}, **kw)


def test_request_and_response_have_the_authzen_shape(svc):
    req = tool_request("agent-c", "files.read", {"path": "a.txt"})
    assert set(req) == {"subject", "action", "resource", "context"}
    assert req["subject"] == {"type": "agent", "id": "agent-c"}
    assert req["action"] == {"name": "files.read"}
    resp = svc.evaluate(req)
    assert resp["decision"] is True
    assert resp["context"]["outcome"] == "allow"
    assert resp["context"]["evaluation_id"]


def test_allow_deny_ask_and_default_deny(svc):
    assert svc.before_action(_pay(10)).outcome == "allow"
    assert svc.before_action(tool_request("agent-c", "files.delete", {})).outcome == "deny"
    assert svc.before_action(tool_request("agent-c", "shell.exec", {})).reason_code == "default"
    ask = svc.evaluate(_pay(5000))
    assert ask["decision"] is False and ask["context"]["reason"] == "approval_required"
    ar = ask["context"]["access_request"]
    assert ar["expires_at"] and ar["binding"]["act"] == "payments.send"


def test_every_decision_is_a_signed_hash_chained_record(svc):
    svc.before_action(_pay(10))
    svc.before_action(tool_request("agent-c", "files.delete", {}))
    recs = svc.records()
    assert [r["seq"] for r in recs] == [0, 1]
    assert recs[1]["prev"] == svc.record_hash(recs[0])
    r = recs[0]
    assert r["engine"]["name"] == "attestix-rules" and r["engine"]["version"] == "test-1"
    assert r["engine"]["policy_digest"].startswith("sha256:")
    assert r["input_digest"].startswith("sha256:") and r["args_digest"].startswith("sha256:")
    assert r["result"] == "allow" and isinstance(r["time"], int) and r["id"]
    assert r["signed_by"]["role"] == "operator"
    assert r["parties"]["agent"] == "agent-c" and r["parties"]["operator"] == r["signed_by"]["did"]
    assert svc.verify_log()["valid"]


def test_an_edited_record_breaks_the_log(svc, tmp_path):
    svc.before_action(_pay(10))
    svc.before_action(_pay(20))
    path = svc.log_path
    text = path.read_text().replace('"result":"allow"', '"result":"deny"', 1)
    path.write_text(text)
    v = svc.verify_log()
    assert not v["valid"] and v["problem"]["code"] == "bad_signature"


def test_effect_is_linked_to_the_decision_once(svc):
    d = svc.before_action(_pay(10))
    assert svc.verify_log()["pending"] == [d.evaluation_id]
    eff = svc.after_action(d, "committed", result={"tx": "T1"})
    assert eff["decision_id"] == d.evaluation_id and eff["outcome"] == "committed"
    assert eff["result_digest"].startswith("sha256:")
    with pytest.raises(ValueError, match="already"):
        svc.after_action(d, "committed")
    denied = svc.before_action(tool_request("agent-c", "files.delete", {}))
    with pytest.raises(ValueError):
        svc.after_action(denied, "committed")
    assert svc.verify_log()["pending"] == []


def test_call_is_refused_when_the_pending_record_cannot_be_written(principal, tmp_path):
    blocked = tmp_path / "dir_not_file"
    blocked.mkdir()
    svc = PolicyService(RuleEngine(RULES), log_path=blocked)
    d = svc.before_action(_pay(10))
    assert not d.allowed and d.reason_code == "record_write_failed"


class Boom(PolicyEngine):
    def describe(self):
        return {"name": "boom", "version": "1", "policy_digest": None}

    def evaluate(self, request):
        raise RuntimeError("engine down")


def test_engine_error_denies(principal):
    d = PolicyService(Boom()).before_action(_pay(10))
    assert not d.allowed and d.reason_code == "engine_error"


def test_rule_file_with_an_unknown_key_or_allow_default_is_refused():
    with pytest.raises(ValueError, match="unknown"):
        RuleEngine(dict(RULES, defualt="deny"))
    with pytest.raises(ValueError):
        RuleEngine(dict(RULES, default="allow"))
    with pytest.raises(ValueError, match="unknown"):
        RuleEngine(dict(RULES, rules=[{"id": "x", "effect": "allow", "actoin": "a"}]))


def test_missing_input_fails_closed_for_deny_rules():
    eng = RuleEngine({"version": "1", "default": "deny", "rules": [
        {"id": "ok", "effect": "allow", "action": "t"},
        {"id": "cap", "effect": "deny", "action": "t",
         "when": [{"path": "context.args.amount", "op": "gt", "value": 5}]},
    ]})
    assert eng.evaluate(tool_request("a", "t", {"amount": 1}))[0] == "allow"
    assert eng.evaluate(tool_request("a", "t", {}))[0] == "deny"
    assert eng.evaluate(tool_request("a", "t", {"amount": "lots"}))[0] == "deny"


def test_role_gating_is_a_rule_over_the_same_check():
    eng = RuleEngine({"version": "1", "default": "deny", "rules": [
        {"id": "hr", "effect": "allow", "action": "cv.score", "role": "hr-screener"},
    ]})
    req = tool_request("a", "cv.score", {}, subject_properties={"role": "hr-screener"})
    assert eng.evaluate(req)[0] == "allow"
    assert eng.evaluate(tool_request("a", "cv.score", {}))[0] == "deny"


def test_ask_then_approval_consumed_once_and_replay_refused(svc, principal):
    req = _pay(5000)
    ask = svc.evaluate(req)
    approval = approve(principal[0], ask["context"]["access_request"])
    assert approval["id"] and approval["approved_until"] and approval["state"]
    first = svc.before_action(_pay(5000, approval=approval))
    assert first.allowed and first.outcome == "allow", first.response
    replay = svc.before_action(_pay(5000, approval=approval))
    assert not replay.allowed and replay.reason_code == "approval_used"
    rec = svc.records()[-2]
    assert rec["approval"]["id"] == approval["id"] and rec["approval"]["approver"] == principal[1]
    assert svc.verify_log()["valid"]


def test_approval_refused_for_changed_arguments_or_other_approver(svc, principal):
    ask = svc.evaluate(_pay(5000))
    approval = approve(principal[0], ask["context"]["access_request"])
    for changed in (_pay(5001, approval=approval), _pay(5000, payee="acct:attacker", approval=approval)):
        d = svc.before_action(changed)
        assert not d.allowed and d.reason_code == "approval_arguments_changed"
    stranger = approve(cd.generate_key()[0], ask["context"]["access_request"])
    assert svc.before_action(_pay(5000, approval=stranger)).reason_code == "approval_untrusted_approver"
    swapped = dict(approval, id="some-other-approval-id")
    assert svc.before_action(_pay(5000, approval=swapped)).reason_code == "approval_id_mismatch"


def test_expired_approval_is_refused(principal):
    clock = [NOW]
    svc = PolicyService(RuleEngine(RULES), trust={"approvers": [principal[1]]}, clock=lambda: clock[0])
    ask = svc.evaluate(_pay(5000))
    approval = approve(principal[0], ask["context"]["access_request"], ttl_seconds=60, now=NOW)
    clock[0] = NOW + 61
    assert svc.before_action(_pay(5000, approval=approval)).reason_code == "approval_expired"


def test_parallel_use_of_one_approval_allows_exactly_one(svc, principal):
    approval = approve(principal[0], svc.evaluate(_pay(5000))["context"]["access_request"])
    results = []
    threads = [threading.Thread(target=lambda: results.append(svc.before_action(_pay(5000, approval=approval))))
               for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(d.allowed for d in results) == 1
    assert {d.reason_code for d in results if not d.allowed} == {"approval_used"}


def _paid_chain(principal, budget=1500):
    a, b, c = cd.generate_key(), cd.generate_key(), cd.generate_key()
    cst = {"max_amount": {"value": 1000, "currency": "USD"}, "payees": ["acct:v1"],
           "budget": {"id": "ops", "value": budget, "currency": "USD"}}
    t1 = cd.delegate(principal[0], a[1], ["payments.send"], constraints=cst)
    t2 = cd.delegate(a[0], b[1], ["payments.send"], parent=t1)
    t3 = cd.delegate(b[0], c[1], ["payments.send"], parent=t2)
    return (a, b, c), (t1, t2, t3)


def test_delegated_call_checked_against_constraints_and_budget(principal):
    (a, b, c), (t1, t2, t3) = _paid_chain(principal)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]})
    pay = lambda amt, payee="acct:v1": tool_request(c[1], "payments.send",  # noqa: E731
                                                     {"amount": amt, "currency": "USD", "payee": payee},
                                                     delegation=t3)
    first = svc.before_action(pay(900))
    assert first.allowed, first.response
    assert svc.records()[-1]["chain"]["root_principal"] == principal[1]
    assert svc.records()[-1]["parties"]["principal"] == principal[1]
    assert svc.before_action(pay(10, payee="acct:evil")).reason_code == "payee_not_allowed"
    over = svc.before_action(pay(700))
    assert not over.allowed and over.reason_code == "over_budget"
    # A call that did not run gives its budget back.
    svc.after_action(first, "not_run")
    assert svc.before_action(pay(700)).allowed
    # The token is bound to the leaf agent.
    stolen = tool_request(b[1], "payments.send", {"amount": 1, "currency": "USD", "payee": "acct:v1"},
                          delegation=t3)
    assert svc.before_action(stolen).reason_code == "audience_mismatch"


def test_revoked_hop_denies_the_downstream_call(principal):
    (a, b, c), (t1, t2, t3) = _paid_chain(principal)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]})
    svc.add_revocation(cd.revoke(a[0], cd.claims(t2)["jti"]))
    d = svc.before_action(tool_request(c[1], "payments.send",
                                       {"amount": 1, "currency": "USD", "payee": "acct:v1"}, delegation=t3))
    assert not d.allowed and d.reason_code == "revoked"
    assert svc.records()[-1]["revocation"]["result"] == "revoked"


def test_unknown_revocation_status_refuse_or_warn(principal, monkeypatch):
    (a, b, c), (t1, t2, t3) = _paid_chain(principal)
    req = tool_request(c[1], "payments.send", {"amount": 1, "currency": "USD", "payee": "acct:v1"},
                       delegation=t3)
    for mode, allowed in (("refuse", False), ("warn", True)):
        svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]}, on_unknown=mode)
        monkeypatch.setattr(svc, "_revocations", lambda: (_ for _ in ()).throw(OSError("store down")))
        d = svc.before_action(req)
        assert d.allowed is allowed, (mode, d.response)
        rec = svc.records()[-1]
        assert rec["revocation"]["result"] == "unknown" and rec["on_unknown"] == mode


def test_corrupt_revocation_store_is_unknown_not_fresh(principal):
    (a, b, c), (t1, t2, t3) = _paid_chain(principal)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]})
    svc._revocation_path.write_bytes(b"\xff\xfe not utf-8")
    d = svc.before_action(tool_request(c[1], "payments.send", {"amount": 1, "currency": "USD", "payee": "acct:v1"},
                                       delegation=t3))
    assert not d.allowed and d.reason_code == "revocation_status_unknown"


def test_junk_tokens_raise_value_error(principal):
    for junk in ("", "a.b", "x.!!!.y", 5):
        with pytest.raises(ValueError):
            cd.claims(junk)
    with pytest.raises(ValueError):
        PolicyService(RuleEngine(RULES)).add_revocation("a.b.c")


def test_require_delegation_denies_a_call_without_a_chain(principal):
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]}, require_delegation=True)
    assert svc.before_action(_pay(1)).reason_code == "delegation_required"


def test_invalid_request_is_denied_and_recorded(svc):
    d = svc.before_action({"subject": {"type": "agent"}, "action": {"name": "x"}})
    assert not d.allowed and d.reason_code == "invalid_request"
    assert svc.records()[-1]["result"] == "deny"


def test_ambiguous_arguments_are_refused(svc):
    d = svc.before_action(tool_request("agent-c", "files.read", {"n": 2 ** 60}))
    assert not d.allowed and d.reason_code == "invalid_request"


def test_log_file_is_owner_only(svc):
    import os
    import stat
    svc.before_action(_pay(1))
    if os.name == "posix":
        assert stat.S_IMODE(svc.log_path.stat().st_mode) == 0o600


def test_published_json_schema_matches_records(svc):
    jsonschema = pytest.importorskip("jsonschema")
    from pathlib import Path
    schema = json.loads((Path(__file__).parents[2] / "spec/decision/v1/decision-record.schema.json").read_text())
    d = svc.before_action(_pay(10))
    svc.after_action(d, "committed")
    svc.evaluate(_pay(5000))
    for rec in svc.records():
        jsonschema.validate(rec, schema)


def test_record_only_mode_records_the_verdict_but_does_not_block(principal):
    svc = PolicyService(RuleEngine(RULES), mode="record_only")
    d = svc.before_action(tool_request("agent-c", "files.delete", {}))
    assert d.allowed and d.outcome == "deny" and d.enforced is False
    assert svc.records()[-1]["result"] == "deny" and svc.records()[-1]["mode"] == "record_only"


def test_pro_style_tool_and_argument_globs_are_rules_of_the_same_engine():
    eng = RuleEngine({"version": "pro-1", "default": "deny", "rules": [
        {"id": "bash-ok", "effect": "allow", "resource": "tool:Bash"},
        {"id": "no-rm", "effect": "deny", "resource": "tool:Bash",
         "when": [{"path": "context.args.command", "op": "glob", "value": "rm -rf *"}]},
    ]})
    assert eng.evaluate(tool_request("a", "Bash", {"command": "ls"}))[0] == "allow"
    assert eng.evaluate(tool_request("a", "Bash", {"command": "rm -rf /"}))[0] == "deny"


def test_after_action_writes_an_action_log_entry_v2(principal):
    (a, b, c), (t1, t2, t3) = _paid_chain(principal)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]})
    d = svc.before_action(tool_request(c[1], "payments.send",
                                       {"amount": 5, "currency": "USD", "payee": "acct:v1"}, delegation=t3))
    eff = svc.after_action(d, "committed", result={"tx": "T9"})
    entry = eff["entry"]
    assert entry["entry_version"] == 2
    assert entry["grant"]["jti"] == cd.claims(t3)["jti"] and entry["grant"]["chain_digest"].startswith("sha256:")
    assert entry["principal"] == principal[1]
    assert entry["tool"] == {"name": "payments.send"}
    assert entry["decision"] == d.evaluation_id
    assert entry["args_digest"] == svc.records()[-2]["args_digest"]
    assert entry["result_digest"] == eff["result_digest"]
    from attestix.services.provenance_service import ProvenanceService
    trail = ProvenanceService().verify_audit_trail(c[1])
    assert trail["valid"], trail


def test_operator_may_sign_records_with_p256(principal):
    key, did = cd.generate_key("ES256")

    class P256Operator:
        def __init__(self):
            self.did = did

        def sign_bytes(self, message):
            return cd._signer(key)[2](message)
    svc = PolicyService(RuleEngine(RULES), signer=P256Operator())
    svc.before_action(_pay(10))
    assert svc.records()[-1]["signed_by"] == {"did": did, "role": "operator", "alg": "ES256"}
    assert svc.verify_log()["valid"]
