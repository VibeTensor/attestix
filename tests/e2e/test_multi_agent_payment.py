"""End-to-end: three agents under one principal, a payment-like constraint set,
one revoked hop, one over-budget call denied, and one approval consumed, then
replayed and refused. Everything is then checked offline by a verifier that
holds only the principal's and the operator's public keys.

Run as a script to print the scenario results as JSON (sandbox evidence):
    python tests/e2e/test_multi_agent_payment.py
"""

import json
import sys
import tempfile
from pathlib import Path


def scenario(data_dir: Path) -> dict:
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_engines import RuleEngine
    from attestix.services.policy_service import PolicyService, approve, tool_request

    out = {}
    principal = cd.generate_key()          # organisation that owns the money
    a = cd.generate_key()                  # procurement agent
    b = cd.generate_key("ES256")           # payments agent on a managed P-256 key
    c = cd.generate_key()                  # executor agent
    d = cd.generate_key()                  # second branch, revoked later
    send = ["payments.send"]
    root_cst = {"max_amount": {"value": 5000_00, "currency": "USD"},
                "payees": ["acct:vendor-1", "acct:vendor-2"], "purpose": "invoice-settlement",
                "budget": {"id": "q1-ops", "value": 8000_00, "currency": "USD"}}
    t_a = cd.delegate(principal[0], a[1], send, constraints=root_cst)
    t_b = cd.delegate(a[0], b[1], send, parent=t_a, constraints=dict(
        root_cst, max_amount={"value": 3000_00, "currency": "USD"}, payees=["acct:vendor-1"],
        budget={"id": "q1-ops-b", "value": 3500_00, "currency": "USD"}))
    t_c = cd.delegate(b[0], c[1], send, parent=t_b)
    t_d = cd.delegate(a[0], d[1], send, parent=t_a)
    out["chain_hop_signers"] = [cd.claims(t)["iss"] for t in (t_a, t_b, t_c)]
    out["chain_algs"] = [json.loads(cd._unb64(t.split("~")[-1].split(".")[0]))["alg"] for t in (t_a, t_b, t_c)]

    rules = {"version": "e2e-1", "default": "deny", "rules": [
        {"id": "small", "effect": "allow", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "lte", "value": 1000_00}]},
        {"id": "large", "effect": "ask", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "gt", "value": 1000_00}]},
    ]}
    guard = PolicyService(RuleEngine(rules), mode="enforce", log_path=data_dir / "decisions.jsonl",
                          trust={"root_principals": [principal[1]]})

    def pay(agent, token, amount, payee="acct:vendor-1", approval=None):
        return tool_request(agent[1], "payments.send",
                            {"amount": amount, "currency": "USD", "payee": payee,
                             "purpose": "invoice-settlement"},
                            delegation=token, approval=approval)

    d1 = guard.before_action(pay(c, t_c, 500_00))
    guard.after_action(d1, "committed", result={"tx": "T-1"})
    out["small_payment"] = d1.outcome

    ask = guard.evaluate(pay(c, t_c, 2500_00))
    out["large_payment_first"] = ask["context"]["outcome"]
    approval = approve(principal[0], ask["context"]["access_request"])
    d2 = guard.before_action(pay(c, t_c, 2500_00, approval=approval))
    guard.after_action(d2, "committed", result={"tx": "T-2"})
    out["approved_payment"] = d2.outcome
    out["approval_replay"] = guard.before_action(pay(c, t_c, 2500_00, approval=approval)).reason_code
    out["approval_changed_amount"] = guard.before_action(pay(c, t_c, 2600_00, approval=approval)).reason_code

    out["over_budget"] = guard.before_action(pay(c, t_c, 600_00)).reason_code
    out["payee_outside_constraints"] = guard.before_action(pay(c, t_c, 10_00, payee="acct:vendor-2")).reason_code
    out["over_per_call_limit_on_branch_d"] = guard.before_action(pay(d, t_d, 5001_00)).reason_code

    guard.add_revocation(cd.revoke(a[0], cd.claims(t_d)["jti"]))
    out["revoked_hop"] = guard.before_action(pay(d, t_d, 10_00)).reason_code
    d3 = guard.before_action(pay(c, t_c, 10_00))
    guard.after_action(d3, "committed", result={"tx": "T-3"})
    out["unrevoked_branch_still_works"] = d3.outcome

    # Offline verifier: only public keys in its trust file, no Attestix store.
    trust = data_dir / "verifier-trust.toml"
    trust.write_text(f'[delegation]\nroot_principals = ["{principal[1]}"]\noperators = ["{guard.operator_did}"]\n')
    t = cd.load_trust(trust)
    v = cd.verify_chain(t_c, t["root_principals"], revocations=guard.revocation_statements())
    out["offline_chain_valid"] = v["valid"]
    out["offline_chain_roles"] = [h["role"] for h in v["hops"]]
    out["offline_revoked_branch"] = cd.verify_chain(
        t_d, t["root_principals"], revocations=guard.revocation_statements())["reason_code"]
    log = guard.verify_log(t["operators"])
    out["offline_log"] = {k: log[k] for k in ("valid", "count", "decisions", "effects", "pending")}
    text = guard.log_path.read_text()
    guard.log_path.write_text(text.replace('"approval_used"', '"default"', 1))
    out["tampered_log"] = guard.verify_log(t["operators"])["problem"]["code"]
    guard.log_path.write_text(text)
    return out


EXPECTED = {
    "chain_algs": ["EdDSA", "EdDSA", "ES256"],
    "small_payment": "allow",
    "large_payment_first": "ask",
    "approved_payment": "allow",
    "approval_replay": "approval_used",
    "approval_changed_amount": "approval_arguments_changed",
    "over_budget": "over_budget",
    "payee_outside_constraints": "payee_not_allowed",
    "over_per_call_limit_on_branch_d": "over_limit",
    "revoked_hop": "revoked",
    "unrevoked_branch_still_works": "allow",
    "offline_chain_valid": True,
    "offline_chain_roles": ["principal", "agent", "agent"],
    "offline_revoked_branch": "revoked",
    "tampered_log": "bad_signature",
}


def check(out: dict) -> None:
    for k, want in EXPECTED.items():
        assert out[k] == want, (k, out[k], want)
    assert out["offline_log"]["valid"] and out["offline_log"]["pending"] == []


def test_multi_agent_payment(tmp_path):
    out = scenario(tmp_path)
    check(out)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        import os
        os.environ.setdefault("ATTESTIX_DATA_DIR", d)
        result = scenario(Path(d))
        try:
            check(result)
            result["verdict"] = "PASS"
        except AssertionError as e:
            result["verdict"] = f"FAIL {e}"
        print(json.dumps(result, indent=2))
        sys.exit(0 if result["verdict"] == "PASS" else 1)
