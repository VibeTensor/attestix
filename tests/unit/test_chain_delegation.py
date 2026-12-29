"""Delegation v2: agent to agent to agent, each hop signed by its delegator.

The verifier in these tests holds only the root principal's did:key.
"""

import base64
import json
import time

import pytest

from attestix.services import chain_delegation as cd

NOW = int(time.time())
PAY = {"max_amount": {"value": 50_000, "currency": "USD"}, "payees": ["acct:vendor-1", "acct:vendor-2"],
       "not_after": NOW + 3600, "purpose": "invoice-settlement",
       "budget": {"id": "q1-ops", "value": 100_000, "currency": "USD"}}


def _payload(token):
    part = token.split("~")[-1].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@pytest.fixture
def parties():
    return {name: cd.generate_key() for name in ("principal", "a", "b", "c")}


def _chain(p, cst_b=None, cst_c=None):
    t1 = cd.delegate(p["principal"][0], p["a"][1], ["payments.send"], constraints=PAY, now=NOW)
    t2 = cd.delegate(p["a"][0], p["b"][1], ["payments.send"], parent=t1, constraints=cst_b, now=NOW)
    t3 = cd.delegate(p["b"][0], p["c"][1], ["payments.send"], parent=t2, constraints=cst_c, now=NOW)
    return t1, t2, t3


def test_each_hop_is_signed_by_the_delegators_own_key(parties):
    _, t2, t3 = _chain(parties)
    assert _payload(t2)["iss"] == parties["a"][1]
    assert _payload(t3)["iss"] == parties["b"][1]
    assert _payload(t3)["sub"] == parties["principal"][1]


def test_offline_verify_with_only_the_root_principal_key(parties):
    *_, t3 = _chain(parties)
    v = cd.verify_chain(t3, [parties["principal"][1]], revocations=[], now=NOW)
    assert v["valid"], v
    assert v["root_principal"] == parties["principal"][1]
    assert [h["role"] for h in v["hops"]] == ["principal", "agent", "agent"]
    other = cd.generate_key()[1]
    assert cd.verify_chain(t3, [other], now=NOW)["reason_code"] == "untrusted_root"


def test_oauth_actor_chain_newest_actor_outermost(parties):
    *_, t3 = _chain(parties)
    # Each hop names its current actor; the verifier rebuilds the RFC 8693 nesting.
    assert _payload(t3)["act"] == {"sub": parties["c"][1]}
    act = cd.verify_chain(t3, [parties["principal"][1]], now=NOW)["act"]
    assert act == {"sub": parties["c"][1], "act": {"sub": parties["b"][1], "act": {"sub": parties["a"][1]}}}


def test_chain_is_a_flat_list_with_parent_digests(parties):
    import hashlib
    t1, t2, t3 = _chain(parties)
    assert t3.startswith(t2 + "~") and t2.startswith(t1 + "~") and len(cd.hops(t3)) == 3
    h = cd.hops(t3)
    assert _payload(h[2])["prv"] == "sha256:" + hashlib.sha256(h[1].encode()).hexdigest()
    assert "prv" not in _payload(h[0])
    cut = "~".join([h[0], h[2]])
    assert cd.verify_chain(cut, [parties["principal"][1]], now=NOW)["reason_code"] == "parent_mismatch"


def test_constraints_inherit_and_may_only_narrow(parties):
    narrower = dict(PAY, max_amount={"value": 10_000, "currency": "USD"}, payees=["acct:vendor-1"])
    *_, t3 = _chain(parties, cst_c=narrower)
    v = cd.verify_chain(t3, [parties["principal"][1]], now=NOW)
    assert v["valid"] and v["constraints"]["max_amount"]["value"] == 10_000
    assert cd.verify_chain(_chain(parties)[2], [parties["principal"][1]], now=NOW)["constraints"] == PAY
    with pytest.raises(ValueError, match="constraint_widened"):
        _chain(parties, cst_b=dict(PAY, max_amount={"value": 60_000, "currency": "USD"}))
    with pytest.raises(ValueError, match="constraint_dropped"):
        _chain(parties, cst_b={k: v for k, v in PAY.items() if k != "payees"})
    with pytest.raises(ValueError, match="capability"):
        t1 = cd.delegate(parties["principal"][0], parties["a"][1], ["payments.send"], now=NOW)
        cd.delegate(parties["a"][0], parties["b"][1], ["payments.refund"], parent=t1, now=NOW)


def test_only_the_parents_audience_can_extend_the_chain(parties):
    t1 = cd.delegate(parties["principal"][0], parties["a"][1], ["payments.send"], now=NOW)
    with pytest.raises(ValueError, match="audience"):
        cd.delegate(parties["b"][0], parties["c"][1], ["payments.send"], parent=t1, now=NOW)


def test_revoking_a_hop_propagates_to_its_children(parties):
    t1, t2, t3 = _chain(parties)
    jti2 = _payload(t2)["jti"]
    rev = cd.revoke(parties["a"][0], jti2, now=NOW)
    root = [parties["principal"][1]]
    assert cd.verify_chain(t1, root, revocations=[rev], now=NOW)["valid"]
    for token in (t2, t3):
        v = cd.verify_chain(token, root, revocations=[rev], now=NOW)
        assert (v["reason_code"], v["hop"]) == ("revoked", 1)
    # A downstream agent cannot revoke an upstream hop; its statement is ignored.
    forged = cd.revoke(parties["c"][0], jti2, now=NOW)
    v = cd.verify_chain(t3, root, revocations=[forged], now=NOW)
    assert v["valid"] and v["revocation"]["ignored_statements"] == 1


def test_downstream_check_of_a_structured_call(parties):
    *_, t3 = _chain(parties)
    root = [parties["principal"][1]]
    send = {"action": {"name": "payments.send"}, "resource": {"type": "tool", "id": "bank"}}
    ok = cd.check_call(t3, root, send,
                       {"amount": {"value": 49_999, "currency": "USD"}, "payee": "acct:vendor-1",
                        "purpose": "invoice-settlement"}, now=NOW, expected_audience=parties["c"][1])
    assert ok["call"]["allowed"], ok
    assert [b["value"] for b in ok["call"]["budgets"]] == [100_000, 100_000, 100_000]
    over = cd.check_call(t3, root, send,
                         {"amount": {"value": 50_001, "currency": "USD"}, "payee": "acct:vendor-1",
                          "purpose": "invoice-settlement"}, now=NOW)
    assert over["call"]["reason_code"] == "over_limit"
    stranger = cd.check_call(t3, root, send, {}, now=NOW, expected_audience=parties["b"][1])
    assert stranger["reason_code"] == "audience_mismatch"


def test_child_validity_stays_inside_the_parent(parties):
    t1 = cd.delegate(parties["principal"][0], parties["a"][1], ["x"], ttl_seconds=60, now=NOW)
    t2 = cd.delegate(parties["a"][0], parties["b"][1], ["x"], parent=t1, ttl_seconds=86400, now=NOW)
    assert _payload(t2)["exp"] == _payload(t1)["exp"]


def test_trust_file_holds_only_public_keys_and_refuses_unknown_keys(tmp_path, parties):
    good = tmp_path / "trust.toml"
    good.write_text(f'[delegation]\nroot_principals = ["{parties["principal"][1]}"]\n')
    assert cd.load_trust(good)["root_principals"] == [parties["principal"][1]]
    bad = tmp_path / "typo.toml"
    bad.write_text(f'[delegation]\nroot_principal = ["{parties["principal"][1]}"]\n')
    with pytest.raises(ValueError, match="unknown"):
        cd.load_trust(bad)
    with pytest.raises(ValueError):
        (tmp_path / "x.toml").write_text('[delegation]\nroot_principals = ["did:web:example.com"]\n')
        cd.load_trust(tmp_path / "x.toml")


def test_agent_key_file_is_owner_only(tmp_path, parties):
    import os
    import stat
    path = tmp_path / "agent.key"
    cd.save_key(parties["a"][0], path)
    assert cd.did_of(cd.load_key(path)) == parties["a"][1]
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_capabilities_are_structured_in_the_authzen_shape(parties):
    bank = {"action": {"name": "payments.send"}, "resource": {"type": "tool", "id": "bank"}}
    t1 = cd.delegate(parties["principal"][0], parties["a"][1], ["payments.send"], now=NOW)
    assert _payload(t1)["att"] == [{"action": {"name": "payments.send"}}]
    t2 = cd.delegate(parties["a"][0], parties["b"][1], [bank], parent=t1, now=NOW)
    root = [parties["principal"][1]]
    assert cd.verify_chain(t2, root, now=NOW)["capabilities"] == [bank]
    crypto = {"action": {"name": "payments.send"}, "resource": {"type": "tool", "id": "crypto"}}
    assert cd.check_call(t2, root, crypto, {}, now=NOW)["call"]["reason_code"] == "capability_missing"
    with pytest.raises(ValueError, match="capability"):
        cd.delegate(parties["b"][0], parties["c"][1], [crypto], parent=t2, now=NOW)


def test_p256_keys_sign_hops_for_managed_key_stores(parties):
    agent = cd.generate_key("ES256")
    assert agent[1].startswith("did:key:zDn")
    t1 = cd.delegate(parties["principal"][0], agent[1], ["x"], now=NOW)
    t2 = cd.delegate(agent[0], parties["c"][1], ["x"], parent=t1, now=NOW)
    assert t2.split("~")[-1].split(".")[0] == cd._b64(b'{"alg":"ES256","typ":"attestix-dlg+jwt"}')
    v = cd.verify_chain(t2, [parties["principal"][1]], now=NOW)
    assert v["valid"], v
    # Any object with .did and .sign_bytes (a Key Vault or KMS provider) can sign.
    class Provider:
        did = agent[1]

        def sign_bytes(self, message):
            return cd._signer(agent[0])[2](message)
    t3 = cd.delegate(Provider(), parties["c"][1], ["x"], parent=t1, now=NOW)
    assert cd.verify_chain(t3, [parties["principal"][1]], now=NOW)["valid"]


def test_old_v1_delegations_still_verify():
    from attestix.services.delegation_service import DelegationService
    import os
    os.environ["ATTESTIX_ALLOW_UNKNOWN_DELEGATORS"] = "1"
    try:
        svc = DelegationService()
        tok = svc.create_delegation("agent:a", "agent:b", ["read"])["token"]
        assert svc.verify_delegation(tok)["valid"]
    finally:
        os.environ.pop("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS")
