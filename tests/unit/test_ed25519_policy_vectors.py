"""The shared spec/verify/ed25519-policy vectors pass on the Python verifier.

Every Attestix SDK runs the same set; see spec/verify/ed25519-policy/README.md.
"""

import json
from pathlib import Path

import pytest

from attestix.auth import crypto

SUITE = json.loads(
    (Path(__file__).parents[2] / "spec" / "verify" / "ed25519-policy" / "vectors.json").read_text(encoding="utf-8")
)
VECTORS = SUITE["vectors"]


def test_suite_shape():
    assert SUITE["vector_count"] == len(VECTORS)
    kinds = {v["kind"] for v in VECTORS}
    assert kinds == {"verify_credential", "did_key_refused", "did_key_decode", "ed25519_verify"}


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["id"])
def test_vector(v, credential_service):
    i, want = v["input"], v["expected"]
    if v["kind"] == "ed25519_verify":
        key = crypto.public_key_from_bytes(bytes.fromhex(i["pubkey_hex"]))
        sig, msg = bytes.fromhex(i["sig_hex"]), bytes.fromhex(i["msg_hex"])
        assert crypto.verify_ed25519(key, sig, msg) is want["valid"]
        assert crypto.verify_signature(key, sig, msg) is want["valid"]
    elif v["kind"] == "did_key_refused":
        with pytest.raises(ValueError, match=want["reason"]):
            crypto.did_key_to_public_key(i["did"])
    elif v["kind"] == "did_key_decode":
        assert crypto.public_key_to_bytes(crypto.did_key_to_public_key(i["did"])).hex() == want["pubkey_raw_hex"]
    else:
        result = credential_service.verify_credential_external(i)
        assert result["checks"]["signature_valid"] is want["signature_valid"]
        assert result["valid"] is want["verify"]
