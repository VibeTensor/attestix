"""Algorithm identifiers (docs/keys.md): JOSE names for EdDSA, ES256 and
ML-DSA-65 (RFC 9964); Attestix-only labels for its hybrids, which are not the
IETF composite construction; the 0.7.0-dev hybrid names stay readable."""

import attestix_core
import pytest

ml = pytest.importorskip("dilithium_py.ml_dsa", reason="requires the [pqc] extra").ML_DSA_65

from attestix.auth import crypto  # noqa: E402

NEW = "attestix-hybrid-EdDSA+ML-DSA-65-v1"
OLD = "EdDSA+ML-DSA-65"


def _hybrid():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    ed = Ed25519PrivateKey.generate()
    vk, sk = ml.keygen()
    raw = ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) + vk
    return raw, (lambda m: ed.sign(m) + ml.sign(sk, m, ctx=b""))


def test_hybrid_labels_are_attestix_only():
    raw, sign = _hybrid()
    assert attestix_core.key_alg(raw) == NEW
    assert crypto.public_key_from_alg_bytes(NEW, raw).alg == NEW
    assert crypto.HYBRIDS == (NEW, "attestix-hybrid-ES256+ML-DSA-65-v1")
    assert attestix_core.verify_signature(NEW, raw, b"m", sign(b"m"))


def test_old_hybrid_labels_still_verify():
    raw, sign = _hybrid()
    assert crypto.canonical_alg(OLD) == NEW
    assert crypto.canonical_alg("ES256+ML-DSA-65") == "attestix-hybrid-ES256+ML-DSA-65-v1"
    key = crypto.public_key_from_alg_bytes(OLD, raw)
    assert crypto.signature_status(key, sign(b"m"), b"m") == "valid"
    assert attestix_core.verify_signature(OLD, raw, b"m", sign(b"m"))


def test_jose_names_unchanged():
    assert (crypto.EDDSA, crypto.ES256, crypto.MLDSA65) == ("EdDSA", "ES256", "ML-DSA-65")
    assert crypto.canonical_alg("EdDSA") == "EdDSA"
