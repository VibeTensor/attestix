"""Regenerate spec/delegation/v2/chains.json (multi-hop delegation v2 vectors).

Keys come from fixed seeds and times are fixed, so Ed25519 hops are byte for
byte reproducible. ES256 signatures are randomised by the signing library, so
the P-256 hop's bytes change on regeneration; its verdict does not.

The expected verdicts below are written by hand (they are the spec). The
script refuses to write the file if the Rust core disagrees with any of them.

    python spec/delegation/v2/generate.py
"""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).parents[3]))
from attestix.services import chain_delegation as cd  # noqa: E402

NOW = 1_800_000_000
T0, T1 = NOW - 10_000, NOW + 90_000
SEND = [{"action": {"name": "payments.send"}}]
CST = {"max_amount": {"value": 500_000, "currency": "USD"}, "payees": ["acct:vendor-1", "acct:vendor-2"],
       "purpose": "invoice-settlement", "budget": {"id": "q1-ops", "value": 800_000, "currency": "USD"}}
CST_B = dict(CST, max_amount={"value": 300_000, "currency": "USD"}, payees=["acct:vendor-1"])


def ed(seed):
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return k, cd.did_of(k)


def p256(seed):
    k = ec.derive_private_key(int.from_bytes(bytes([seed]) * 32, "big"), ec.SECP256R1())
    return k, cd.did_of(k)


P, A, B, C, D = ed(1), ed(2), ed(3), ed(4), ed(5)
B256 = p256(6)


def hop(key, aud, *, parent=None, att=SEND, cst=None, jti, iat=T0, exp=T1, rol=None, sub=None, act=None, extra=None):
    pc = cd.claims(parent) if parent else None
    body = {"iss": cd.did_of(key), "aud": aud, "sub": sub or (pc["sub"] if pc else cd.did_of(key)),
            "act": act or {"sub": aud},
            "rol": rol or ("agent" if pc else "principal"), "jti": jti, "iat": iat, "nbf": iat, "exp": exp,
            "att": att}
    if parent:
        body["prv"] = "sha256:" + hashlib.sha256(cd.hops(parent)[-1].encode()).hexdigest()
    if cst is not None:
        body["cst"] = cst
    body.update(extra or {})
    new = cd.jws(key, cd.TYP, body)
    return f"{parent}~{new}" if parent else new


h1 = hop(P[0], A[1], cst=CST, jti="hop-1-principal-to-a")
h2 = hop(A[0], B[1], parent=h1, cst=CST_B, jti="hop-2-a-to-b")
h3 = hop(B[0], C[1], parent=h2, cst=CST_B, jti="hop-3-b-to-c")
h2p = hop(A[0], B256[1], parent=h1, cst=CST_B, jti="hop-2-a-to-b-p256")
h3p = hop(B256[0], C[1], parent=h2p, cst=CST_B, jti="hop-3-b-p256-to-c")
REQ = {"action": {"name": "payments.send"}, "resource": {"type": "tool", "id": "bank"}}


def call(value, payee="acct:vendor-1"):
    return {"amount": {"value": value, "currency": "USD"}, "payee": payee, "purpose": "invoice-settlement"}


def v(name, token, expect, *, roots=(P[1],), revocations=None, now=NOW, audience=None, request=None, call_=None):
    return {"name": name, "token": token, "roots": list(roots), "revocations": revocations, "now": now,
            "expected_audience": audience, "request": request, "call": call_, "expect": expect}


OK = {"valid": True, "reason_code": None}
VECTORS = [
    v("three_hop_valid", h3, OK, revocations=[]),
    v("p256_hop_valid", h3p, OK),
    v("audience_bound_valid", h3, OK, audience=C[1]),
    v("audience_mismatch", h3, {"valid": False, "reason_code": "audience_mismatch"}, audience=B[1]),
    v("revoked_middle_hop", h3, {"valid": False, "reason_code": "revoked", "hop": 1},
      revocations=[cd.revoke(A[0], "hop-2-a-to-b", now=NOW)]),
    v("revoked_by_principal", h3, {"valid": False, "reason_code": "revoked", "hop": 2},
      revocations=[cd.revoke(P[0], "hop-3-b-to-c", now=NOW)]),
    v("revocation_by_child_ignored", h3, OK, revocations=[cd.revoke(C[0], "hop-2-a-to-b", now=NOW)]),
    v("widened_amount", hop(A[0], B[1], parent=h1, jti="hop-2-widened",
                            cst=dict(CST, max_amount={"value": 600_000, "currency": "USD"})),
      {"valid": False, "reason_code": "constraint_widened", "hop": 1}),
    v("widened_payees", hop(A[0], B[1], parent=h1, jti="hop-2-payees",
                            cst=dict(CST, payees=["acct:vendor-1", "acct:attacker"])),
      {"valid": False, "reason_code": "constraint_widened", "hop": 1}),
    v("dropped_constraint", hop(A[0], B[1], parent=h1, jti="hop-2-dropped",
                                cst={k: x for k, x in CST.items() if k != "budget"}),
      {"valid": False, "reason_code": "constraint_dropped", "hop": 1}),
    v("currency_changed", hop(A[0], B[1], parent=h1, jti="hop-2-currency",
                              cst=dict(CST, max_amount={"value": 1, "currency": "EUR"})),
      {"valid": False, "reason_code": "constraint_widened", "hop": 1}),
    v("broken_link", hop(D[0], B[1], parent=h1, cst=CST, jti="hop-2-from-d"),
      {"valid": False, "reason_code": "broken_link", "hop": 1}),
    v("untrusted_root", h3, {"valid": False, "reason_code": "untrusted_root", "hop": 0}, roots=[A[1]]),
    v("actor_chain_swapped", hop(B[0], C[1], parent=h2, cst=CST_B, jti="hop-3-act",
                                 act={"sub": D[1]}),
      {"valid": False, "reason_code": "actor_chain_mismatch", "hop": 2}),
    v("removed_middle_hop", "~".join(cd.hops(h3)[0:1] + cd.hops(h3)[2:]),
      {"valid": False, "reason_code": "parent_mismatch", "hop": 1}),
    v("hops_reordered", "~".join([cd.hops(h3)[0], cd.hops(h3)[2], cd.hops(h3)[1]]),
      {"valid": False, "reason_code": "parent_mismatch", "hop": 1}),
    v("leaf_without_its_chain", cd.hops(h3)[-1], {"valid": False, "reason_code": "parent_mismatch", "hop": 0}),
    v("nested_act_refused", hop(P[0], A[1], cst=CST, jti="hop-1-nested-act",
                                act={"sub": A[1], "act": {"sub": P[1]}}),
      {"valid": False, "reason_code": "malformed"}),
    v("principal_swapped", hop(A[0], B[1], parent=h1, cst=CST, jti="hop-2-sub", sub=D[1]),
      {"valid": False, "reason_code": "principal_changed", "hop": 1}),
    v("agent_signs_as_principal", hop(A[0], B[1], parent=h1, cst=CST, jti="hop-2-rol", rol="principal"),
      {"valid": False, "reason_code": "role_mismatch", "hop": 1}),
    v("capability_widened", hop(A[0], B[1], parent=h1, cst=CST, jti="hop-2-att",
                                att=SEND + [{"action": {"name": "payments.refund"}}]),
      {"valid": False, "reason_code": "capability_widened", "hop": 1}),
    v("expired_hop", h3, {"valid": False, "reason_code": "expired", "hop": 0}, now=T1 + 1),
    v("not_yet_valid", h3, {"valid": False, "reason_code": "not_yet_valid", "hop": 0}, now=T0 - 61),
    v("child_outlives_parent", hop(A[0], B[1], parent=h1, cst=CST, jti="hop-2-exp", exp=T1 + 1),
      {"valid": False, "reason_code": "validity_widened", "hop": 1}),
    v("child_starts_before_parent", hop(A[0], B[1], parent=h1, cst=CST, jti="hop-2-iat", iat=T0 - 1),
      {"valid": False, "reason_code": "validity_widened", "hop": 1}),
    v("unknown_constraint", hop(P[0], A[1], cst=dict(CST, daily_cap=5), jti="hop-1-unknown"),
      {"valid": False, "reason_code": "unknown_constraint"}),
    v("string_capability_refused", hop(P[0], A[1], att=["payments.send"], jti="hop-1-string-att"),
      {"valid": False, "reason_code": "malformed"}),
    v("big_integer_refused", hop(P[0], A[1], cst={"max_amount": {"value": 2 ** 53, "currency": "USD"}},
                                 jti="hop-1-bigint"),
      {"valid": False, "reason_code": "malformed"}),
    v("call_allowed", h3, dict(OK, call_allowed=True, call_reason=None), request=REQ, call_=call(300_000)),
    v("over_limit_call", h3, dict(OK, call_allowed=False, call_reason="over_limit"), request=REQ,
      call_=call(300_001)),
    v("payee_not_allowed_call", h3, dict(OK, call_allowed=False, call_reason="payee_not_allowed"),
      request=REQ, call_=call(10, payee="acct:vendor-2")),
    v("purpose_mismatch_call", h3, dict(OK, call_allowed=False, call_reason="purpose_mismatch"), request=REQ,
      call_=dict(call(10), purpose="bonus")),
    v("missing_amount_call", h3, dict(OK, call_allowed=False, call_reason="constraint_field_missing"),
      request=REQ, call_={"payee": "acct:vendor-1", "purpose": "invoice-settlement"}),
    v("other_action_call", h3, dict(OK, call_allowed=False, call_reason="capability_missing"),
      request={"action": {"name": "payments.refund"}, "resource": REQ["resource"]}, call_=call(1)),
]


def main():
    import attestix_core
    bad = []
    for x in VECTORS:
        if x["request"] is not None:
            out = json.loads(attestix_core.chain_check_call(x["token"], x["roots"], x["revocations"], x["now"],
                                                            x["expected_audience"], json.dumps(x["request"]),
                                                            json.dumps(x["call"])))
            got = {"valid": out["valid"], "reason_code": out["reason_code"],
                   "call_allowed": out["call"]["allowed"], "call_reason": out["call"].get("reason_code")}
        else:
            out = json.loads(attestix_core.chain_verify(x["token"], x["roots"], x["revocations"], x["now"],
                                                        x["expected_audience"]))
            got = {"valid": out["valid"], "reason_code": out["reason_code"]}
            if "hop" in x["expect"]:
                got["hop"] = out["hop"]
        if got != x["expect"]:
            bad.append((x["name"], got, x["expect"]))
    if bad:
        for b in bad:
            print("MISMATCH", *b)
        sys.exit(1)
    out = {"description": "Attestix delegation v2 (attestix-dlg+jwt) multi-hop vectors. A chain is its hops, root "
                          "first, joined by `~`; each hop's `prv` is the sha256 of the hop before it. Verify each "
                          "with only `roots`; `revocations` null means not requested; times are Unix seconds.",
           "parties": {"principal": P[1], "a": A[1], "b": B[1], "b_p256": B256[1], "c": C[1], "d": D[1]},
           "vectors": VECTORS}
    Path(__file__).with_name("chains.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
