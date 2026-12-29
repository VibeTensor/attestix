#!/usr/bin/env python3
"""Generate the cross-SDK Ed25519 key and signature policy vectors.

Writes ``vectors.json`` next to this file. Expected verdicts come from the real
attestix crypto (``verify_ed25519``: strict RFC 8032, the attestix_core
ed25519-dalek ``verify_strict`` verdict plus the public key check), so a port
that reproduces them applies the same policy as the Python reference.

Raw vectors are a subset of ``tests/fixtures/ed25519_policy/vectors.json``
(Wycheproof, CCTV, ed25519-speccheck; see README.md), plus a few derived here
(marked ``"suite": "derived"``). Everything is deterministic.

Run:
    python spec/verify/ed25519-policy/generate_vectors.py
"""

import base64
import json
from pathlib import Path

import base58

from attestix.auth import crypto

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = HERE / "vectors.json"
POOL = json.loads(
    (ROOT / "tests" / "fixtures" / "ed25519_policy" / "vectors.json").read_text(encoding="utf-8")
)["vectors"]

# Same fixed issuer seed as spec/verify/v1.
SEED = bytes.fromhex("9d61b19deffdeaf3ee2cd05c0fc7d1bbf2b6c5e4e6b3d2c1a0f9e8d7c6b5a4f3")
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
NOW = "2026-06-01T00:00:00Z"

IDENTITY = bytes([1]) + bytes(31)
IDENTITY_NONCANONICAL = (P + 1).to_bytes(32, "little")  # y = p + 1, aliases the identity
FORGED_SIG = IDENTITY + bytes(32)  # R = identity, S = 0

# (suite, id) picked from the fixture pool, grouped by what they exercise.
PICKS = {
    "small_order_A": [("wycheproof", 152), ("wycheproof", 153), ("wycheproof", 154),
                      ("wycheproof", 156), ("speccheck", 1), ("speccheck", 10)],
    "small_order_A_and_R": [("speccheck", 0)],
    "small_order_R": [("speccheck", 2), ("speccheck", 8), ("speccheck", 9)],
    "non_canonical_A": [],  # filled from CCTV below
    "s_ge_L": [("speccheck", 6), ("speccheck", 7)],
    # Mixed-order A or R: the verdict can depend on cofactorless vs cofactored
    # verification. Honest signers never produce these; expected is cofactorless.
    "mixed_order": [("wycheproof", 160), ("wycheproof", 167), ("wycheproof", 174),
                    ("speccheck", 3), ("speccheck", 4), ("speccheck", 5)],
}


def _y(b: bytes) -> int:
    return int.from_bytes(b, "little") & ((1 << 255) - 1)


def _did(raw: bytes) -> str:
    return "did:key:z" + base58.b58encode(crypto.ED25519_MULTICODEC_PREFIX + raw).decode()


def _b64(sig: bytes) -> str:
    return base64.urlsafe_b64encode(sig).decode("ascii")


def _verdict(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return crypto.verify_ed25519(crypto.public_key_from_bytes(pk), sig, msg)


def raw_vector(category, suite, vid, pk, msg, sig, note=""):
    return {
        "id": f"ed25519-{suite}-{vid}",
        "kind": "ed25519_verify",
        "category": category,
        "source": {"suite": suite, "id": vid, "note": note},
        "input": {"pubkey_hex": pk.hex(), "msg_hex": msg.hex(), "sig_hex": sig.hex()},
        "expected": {"valid": _verdict(pk, msg, sig)},
    }


def credential(issuer, sig_b64, cred_id):
    did = issuer if isinstance(issuer, str) else issuer["id"]
    return {
        "@context": ["https://www.w3.org/2018/credentials/v1",
                     "https://w3id.org/security/suites/ed25519-2020/v1"],
        "id": cred_id,
        "type": ["VerifiableCredential", "AgentIdentityCredential"],
        "issuer": issuer,
        "issuanceDate": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": "did:example:subject-agent", "role": "admin"},
        "proof": {
            "type": "Ed25519Signature2020",
            "created": "2026-01-01T00:00:00Z",
            "verificationMethod": did + crypto.did_key_fragment(did),
            "proofPurpose": "assertionMethod",
            "proofValue": sig_b64,
        },
    }


def signature_valid(cred) -> bool:
    did = cred["issuer"] if isinstance(cred["issuer"], str) else cred["issuer"]["id"]
    payload = {k: v for k, v in cred.items() if k not in ("proof", "credentialStatus")}
    try:
        key = crypto.did_key_to_public_key(did)
    except ValueError:
        return False
    return crypto.verify_json_signature(key, payload, cred["proof"]["proofValue"])


def main() -> None:
    private = crypto.private_key_from_bytes(SEED)
    issuer_raw = crypto.public_key_to_bytes(private.public_key())
    issuer_did = crypto.public_key_to_did_key(private.public_key())
    vectors = []

    # (a) forged credentials, (c) honest credential.
    for vid, desc, cred in [
        ("vc-forged-identity-001",
         "issuer did:key is the identity point, proof R = identity, S = 0: anyone can make it",
         credential(_did(IDENTITY), _b64(FORGED_SIG), "urn:uuid:00000000-0000-4000-8000-000000000001")),
        ("vc-forged-noncanonical-002",
         "as 001 with the identity point encoded non-canonically (y = p + 1)",
         credential(_did(IDENTITY_NONCANONICAL), _b64(FORGED_SIG), "urn:uuid:00000000-0000-4000-8000-000000000002")),
    ]:
        vectors.append({"id": vid, "kind": "verify_credential", "description": desc, "input": cred,
                        "expected": {"signature_valid": signature_valid(cred), "verify": signature_valid(cred)}})
    honest = credential({"id": issuer_did}, "", "urn:uuid:00000000-0000-4000-8000-000000000003")
    honest["proof"]["proofValue"] = crypto.sign_json_payload(
        private, {k: v for k, v in honest.items() if k != "proof"})
    vectors.append({"id": "vc-honest-003", "kind": "verify_credential",
                    "description": "credential signed by the fixed issuer key",
                    "input": honest, "expected": {"signature_valid": signature_valid(honest),
                                                  "verify": signature_valid(honest)}})

    # (b) did:key strings refused at decode, (c) honest did:key.
    order8 = bytes.fromhex(next(v["pk"] for v in POOL if (v["suite"], v["id"]) == ("wycheproof", 153)))
    for vid, desc, raw in [
        ("didkey-identity-001", "identity point", IDENTITY),
        ("didkey-identity-signbit-002", "identity point with the x sign bit set", IDENTITY[:31] + b"\x80"),
        ("didkey-order8-003", "small-order point of order 8", order8),
        ("didkey-order2-004", "small-order point of order 2 (y = p - 1)", (P - 1).to_bytes(32, "little")),
        ("didkey-noncanonical-005", "non-canonical encoding y = p + 1", IDENTITY_NONCANONICAL),
    ]:
        reason = crypto.ed25519_public_key_problem(raw)
        assert reason, vid
        vectors.append({"id": vid, "kind": "did_key_refused", "description": desc,
                        "input": {"did": _did(raw)},
                        "expected": {"refused": True,
                                     "reason": "non-canonical" if "non-canonical" in reason else "small-order"}})
    assert crypto.public_key_to_bytes(crypto.did_key_to_public_key(issuer_did)) == issuer_raw
    vectors.append({"id": "didkey-honest-006", "kind": "did_key_decode", "description": "fixed issuer key",
                    "input": {"did": issuer_did}, "expected": {"pubkey_raw_hex": issuer_raw.hex()}})

    # (d) raw Ed25519 policy vectors.
    picks = dict(PICKS)
    picks["non_canonical_A"] = [(v["suite"], v["id"]) for v in POOL
                                if _y(bytes.fromhex(v["pk"])) >= P][:4]
    by_key = {(v["suite"], v["id"]): v for v in POOL}
    for category, keys in picks.items():
        for key in keys:
            v = by_key[key]
            vectors.append(raw_vector(category, v["suite"], v["id"], bytes.fromhex(v["pk"]),
                                      bytes.fromhex(v["msg"]), bytes.fromhex(v["sig"]), v["note"]))
    msg1 = b"attestix ed25519-policy honest 1"
    msg2 = b""
    sig1 = crypto.sign_message(private, msg1)
    s_plus_l = (int.from_bytes(sig1[32:], "little") + L).to_bytes(32, "little")
    derived = [
        ("non_canonical_R", "noncanonical-R-1", IDENTITY, b"any message", IDENTITY_NONCANONICAL + bytes(32),
         "A = identity, R = identity encoded y = p + 1, S = 0"),
        ("non_canonical_R", "noncanonical-R-2", IDENTITY_NONCANONICAL, b"any message",
         IDENTITY_NONCANONICAL + bytes(32), "A and R = identity encoded y = p + 1, S = 0"),
        ("small_order_A_and_R", "forged-identity", IDENTITY, b"any message", FORGED_SIG,
         "A = identity, R = identity, S = 0 (the forged credential signature)"),
        ("s_ge_L", "honest-S-plus-L", issuer_raw, msg1, sig1[:32] + s_plus_l,
         "honest-1 with S replaced by S + L"),
        ("honest", "honest-1", issuer_raw, msg1, sig1, "signed by the fixed issuer key"),
        ("honest", "honest-2", issuer_raw, msg2, crypto.sign_message(private, msg2),
         "empty message, fixed issuer key"),
    ]
    for category, vid, pk, msg, sig, note in derived:
        vectors.append(raw_vector(category, "derived", vid, pk, msg, sig, note))

    # The policy: anything with a small-order or non-canonical A or R, or S >= L, is invalid.
    for v in vectors:
        if v["kind"] == "ed25519_verify" and v["category"] not in ("mixed_order", "honest"):
            assert v["expected"]["valid"] is False, v["id"]
    assert all(v["expected"]["valid"] for v in vectors if v.get("category") == "honest")

    doc = {
        "spec": "attestix-ed25519-policy",
        "version": 1,
        "attestix_version": "0.6.1",
        "description": "Ed25519 key and signature policy vectors shared by every Attestix SDK. "
                       "Expected verdicts are strict RFC 8032 plus a public key check. See README.md.",
        "generator": "spec/verify/ed25519-policy/generate_vectors.py",
        "now_reference": NOW,
        "vector_count": len(vectors),
        "vectors": vectors,
    }
    OUT.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
