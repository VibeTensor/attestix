"""Every Python Ed25519 verify path uses the strict policy of attestix_core.

OpenSSL accepts small-order keys, small-order R and some non-canonical key
encodings. With it as a fallback, a did:key of the identity point verified any
credential with a fixed signature and no private key.
"""

import base64
import json
from pathlib import Path

import attestix_core
import base58
import pytest

from attestix.auth import crypto

ROOT = Path(__file__).parents[2]
VECTORS = json.loads(
    (ROOT / "tests" / "fixtures" / "ed25519_policy" / "vectors.json").read_text(encoding="utf-8")
)["vectors"]
SPEC = json.loads((ROOT / "spec" / "verify" / "v1" / "vectors.json").read_text(encoding="utf-8"))

IDENTITY = bytes([1]) + bytes(31)
FORGED = IDENTITY + bytes(32)  # R = identity, S = 0


def _did(raw: bytes) -> str:
    return "did:key:z" + base58.b58encode(crypto.ED25519_MULTICODEC_PREFIX + raw).decode()


IDENTITY_DID = _did(IDENTITY)


def test_identity_key_credential_is_invalid(credential_service):
    cred = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "type": ["VerifiableCredential", "AgentIdentityCredential"],
        "issuer": IDENTITY_DID,
        "issuanceDate": "2026-12-01T00:00:00Z",
        "credentialSubject": {"id": "did:example:victim-agent", "role": "admin"},
        "proof": {
            "type": "Ed25519Signature2020",
            "created": "2026-12-01T00:00:00Z",
            "verificationMethod": IDENTITY_DID + crypto.did_key_fragment(IDENTITY_DID),
            "proofPurpose": "assertionMethod",
            "proofValue": base64.urlsafe_b64encode(FORGED).decode(),
        },
    }
    result = credential_service.verify_credential_external(cred)
    assert result["valid"] is False
    assert result["checks"]["signature_valid"] is False


@pytest.mark.parametrize("raw, reason", [
    (IDENTITY, "small-order"),
    (IDENTITY[:31] + b"\x80", "small-order"),  # identity with the x sign bit set
    (bytes([0xEE]) + b"\xff" * 30 + b"\x7f", "non-canonical"),  # y = p + 1
])
def test_degenerate_did_key_refused_at_decode(raw, reason):
    with pytest.raises(ValueError, match=reason):
        crypto.did_key_to_public_key(_did(raw))


def test_identity_did_document_refused(did_service):
    assert "small-order" in did_service.resolve_did(IDENTITY_DID)["error"]


@pytest.mark.parametrize(
    "v", [v for v in VECTORS if v["suite"] == "wycheproof" and v["id"] <= 159], ids=lambda v: str(v["id"])
)
def test_torsion_point_did_keys_refused(v):
    with pytest.raises(ValueError):
        crypto.did_key_to_public_key(_did(bytes.fromhex(v["pk"])))


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: f"{v['suite']}-{v['id']}")
def test_python_verdict_equals_strict_rust(v):
    pk, msg, sig = (bytes.fromhex(v[k]) for k in ("pk", "msg", "sig"))
    strict = attestix_core.ed25519_verify(pk, msg, sig)
    key = crypto.public_key_from_bytes(pk)
    assert crypto.verify_ed25519(key, sig, msg) is strict
    assert crypto.verify_signature(key, sig, msg) is strict


def test_honest_vectors_still_verify():
    checked = 0
    for v in SPEC["vectors"]:
        if v["kind"] == "verify_credential":
            key = crypto.public_key_from_bytes(bytes.fromhex(v["pubkey_raw_hex"]))
            sig = base64.urlsafe_b64decode(v["signature_b64url"] + "=" * (-len(v["signature_b64url"]) % 4))
            msg = bytes.fromhex(v["canonical_bytes_hex"])
            assert crypto.verify_ed25519(key, sig, msg) is v["expected"]["signature_valid"], v["id"]
            checked += 1
        elif v["kind"] == "did_key_decode":
            key = crypto.did_key_to_public_key(v["input"]["did"])
            assert crypto.public_key_to_bytes(key).hex() == v["pubkey_raw_hex"]
            checked += 1
    links = json.loads((ROOT / "tests" / "fixtures" / "chain-links.json").read_text(encoding="utf-8"))
    assert crypto.public_key_to_bytes(crypto.did_key_to_public_key(links["issuer"])).hex() == links["pubkey_raw_hex"]
    private, public = crypto.generate_ed25519_keypair()
    assert crypto.verify_json_signature(public, {"a": 1}, crypto.sign_json_payload(private, {"a": 1}))
    assert checked == 4
