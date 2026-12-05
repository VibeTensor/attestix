#!/usr/bin/env python3
"""Generate the v1.1 post-quantum verifier conformance vectors for Attestix.

v1.1 is ADDITIVE: it covers only the two suites from ``attestix.auth.pqc``
(``mldsa65-jcs-2026`` and ``hybrid-ed25519-mldsa65-jcs-2026``). The v1 file is
unchanged and still required; a v1.1-conformant port passes both files.

Determinism:
    * ML-DSA-65 keys come from ``ML_DSA_65.key_derive(xi)`` (FIPS 204
      ML-DSA.KeyGen_internal) with a FIXED 32-byte seed ``xi``.
    * ML-DSA-65 signatures use the FIPS 204 DETERMINISTIC variant
      (``rnd`` = 32 zero bytes). ``attestix.auth.pqc.mldsa_sign`` uses the
      hedged (randomized) variant, so the generator calls the same
      dilithium-py ``sign`` with ``deterministic=True``; verification is
      identical for both variants and every vector is self-checked through
      ``attestix.auth.pqc`` (the real verifier).
    * The Ed25519 key reuses the v1 issuer seed, so the Ed25519 did:key matches
      v1. Ed25519 is deterministic by construction.
    * No timestamps or library versions are read at runtime.

Run:
    python spec/verify/v1.1/generate_vectors.py
    # writes spec/verify/v1.1/vectors.json
"""

import base64
import copy
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from attestix.auth.crypto import (
    canonicalize_json,
    did_key_fragment,
    public_key_to_bytes,
    public_key_to_did_key,
    sign_json_payload,
)
from attestix.auth import pqc

HERE = Path(__file__).resolve().parent
OUT = HERE / "vectors.json"

# Same Ed25519 issuer seed as spec/verify/v1 (kept as a literal so v1 stays frozen).
ED25519_SEED_HEX = "9d61b19deffdeaf3ee2cd05c0fc7d1bbf2b6c5e4e6b3d2c1a0f9e8d7c6b5a4f3"
# FIPS 204 ML-DSA.KeyGen_internal seed xi (32 bytes).
MLDSA65_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

MUTABLE_FIELDS = {"proof", "credentialStatus"}  # same rule as v1 README 1.5
NOW_REFERENCE = "2026-06-01T00:00:00+00:00"


def _b64u_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _flip_first_byte(sig: bytes) -> bytes:
    return bytes([sig[0] ^ 0x01]) + sig[1:]


def _mldsa_sign_det(sk: bytes, payload: dict) -> str:
    return _b64u_nopad(pqc._ml_dsa().sign(sk, canonicalize_json(payload), deterministic=True))


def _credential(issuer_did: str, cred_id: str) -> dict:
    return {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": cred_id,
        "type": ["VerifiableCredential", "EUAIActComplianceCredential"],
        "issuer": {"id": issuer_did, "name": "VibeTensor"},
        "issuanceDate": "2026-01-01T00:00:00+00:00",
        "expirationDate": "2100-01-01T00:00:00+00:00",
        "credentialSubject": {
            "id": "did:key:zSubjectAgentPlaceholder",
            "riskTier": "high",
            "conformityAssessed": True,
        },
        "credentialStatus": {
            "id": cred_id + "#status",
            "type": "RevocationList2021Status",
            "revoked": False,
            "revocation_reason": None,
            "revoked_at": None,
        },
    }


def _signing_payload(cred: dict) -> dict:
    return {k: v for k, v in cred.items() if k not in MUTABLE_FIELDS}


def _with_proof(cred: dict, suite: str, vm: str, proof_value: str) -> dict:
    out = copy.deepcopy(cred)
    out["proof"] = {
        "type": "DataIntegrityProof",
        "cryptosuite": suite,
        "created": "2026-01-01T00:00:00+00:00",
        "verificationMethod": vm,
        "proofPurpose": "assertionMethod",
        "proofValue": proof_value,
    }
    return out


def _expected(sig_ok: bool) -> dict:
    return {"verify": sig_ok, "signature_valid": sig_ok, "not_expired": True, "not_revoked": True}


def build_doc() -> dict:
    ed_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ED25519_SEED_HEX))
    ed_pub = ed_priv.public_key()
    ed_raw = public_key_to_bytes(ed_pub)
    ed_did = public_key_to_did_key(ed_pub)
    ed_vm = f"{ed_did}{did_key_fragment(ed_did)}"

    pq_pub, pq_sec = pqc._ml_dsa().key_derive(bytes.fromhex(MLDSA65_SEED_HEX))
    pq_did = pqc.mldsa_public_key_to_did_key(pq_pub)
    pq_vm = f"{pq_did}{did_key_fragment(pq_did)}"
    assert len(pq_pub) == 1952

    vectors = []

    # --- did:key decode -----------------------------------------------------
    assert pqc.did_key_to_mldsa_public_key(pq_did) == pq_pub
    vectors.append({
        "id": "didkey-mldsa65-001",
        "kind": "did_key_decode_mldsa65",
        "description": (
            "did:key for ML-DSA-65. multibase = 'z' + base58btc(0x9124 || raw1952). "
            "0x91 0x24 is the unsigned-varint of multicodec 0x1211 (mldsa-65-pub). "
            "A port MUST decode to the raw 1952-byte public key and reject any "
            "other prefix (e.g. Ed25519 0xed01)."
        ),
        "input": {"did": pq_did},
        "expected": {
            "multicodec_prefix_hex": pqc.MLDSA65_MULTICODEC_PREFIX.hex(),
            "pubkey_raw_hex": pq_pub.hex(),
            "pubkey_length": len(pq_pub),
            "multibase_prefix": "z",
            "verification_method": pq_vm,
        },
        "pubkey_raw_hex": pq_pub.hex(),
    })

    # --- pure ML-DSA-65 ------------------------------------------------------
    cred = _credential(pq_did, "urn:uuid:a1a1a1a1-0000-4000-8000-000000000001")
    payload = _signing_payload(cred)
    sig = _mldsa_sign_det(pq_sec, payload)
    assert len(_b64u_decode(sig)) == 3309
    assert pqc.mldsa_verify(pq_pub, payload, sig) is True
    vectors.append({
        "id": "vc-mldsa65-valid-001",
        "kind": "verify_credential_mldsa65",
        "description": (
            "Valid VC, suite mldsa65-jcs-2026. Strip proof + credentialStatus, "
            "canonicalize (v1 README 1), ML-DSA-65.Verify(pk, canonical_bytes, "
            "sig, ctx=empty). proofValue = unpadded base64url of the 3309-byte "
            "signature. Expected verify true."
        ),
        "input": _with_proof(cred, pqc.SUITE_MLDSA65, pq_vm, sig),
        "expected": _expected(True),
        "now_reference": NOW_REFERENCE,
        "signing_payload": payload,
        "canonical_bytes_hex": canonicalize_json(payload).hex(),
        "signature_b64url": sig,
        "pubkey_raw_hex": pq_pub.hex(),
    })

    tampered = _with_proof(cred, pqc.SUITE_MLDSA65, pq_vm, sig)
    tampered["credentialSubject"]["riskTier"] = "hivh"
    t_payload = _signing_payload(tampered)
    assert pqc.mldsa_verify(pq_pub, t_payload, sig) is False
    vectors.append({
        "id": "vc-mldsa65-tampered-001",
        "kind": "verify_credential_mldsa65",
        "description": (
            "Tampered VC, suite mldsa65-jcs-2026: riskTier 'high' -> 'hivh' after "
            "signing. The proofValue no longer matches the canonical bytes -> "
            "verify false."
        ),
        "input": tampered,
        "expected": _expected(False),
        "now_reference": NOW_REFERENCE,
        "canonical_bytes_hex": canonicalize_json(t_payload).hex(),
        "signature_b64url": sig,
        "pubkey_raw_hex": pq_pub.hex(),
    })

    # --- hybrid Ed25519 + ML-DSA-65 -------------------------------------------
    h_cred = _credential(ed_did, "urn:uuid:b2b2b2b2-0000-4000-8000-000000000002")
    h_payload = _signing_payload(h_cred)
    h_canon = canonicalize_json(h_payload)
    ed_sig = sign_json_payload(ed_priv, h_payload)  # padded base64url, 88 chars
    pq_sig = _mldsa_sign_det(pq_sec, h_payload)     # unpadded base64url, 4412 chars
    ed_bad = base64.urlsafe_b64encode(_flip_first_byte(base64.urlsafe_b64decode(ed_sig))).decode("ascii")
    pq_bad = _b64u_nopad(_flip_first_byte(_b64u_decode(pq_sig)))

    hybrid_cases = [
        ("vc-hybrid-valid-001", f"{ed_sig}~{pq_sig}", True,
         "Valid hybrid proof '<ed25519>~<mldsa65>'. BOTH halves verify -> verify true."),
        ("vc-hybrid-ed25519-corrupt-001", f"{ed_bad}~{pq_sig}", False,
         "Ed25519 half has its first signature byte XOR 0x01; ML-DSA half is valid. "
         "Both halves MUST verify -> verify false."),
        ("vc-hybrid-mldsa65-corrupt-001", f"{ed_sig}~{pq_bad}", False,
         "ML-DSA-65 half has its first signature byte XOR 0x01; Ed25519 half is "
         "valid (classical-only downgrade). verify false."),
        ("vc-hybrid-swapped-001", f"{pq_sig}~{ed_sig}", False,
         "Halves swapped: '<mldsa65>~<ed25519>'. Order is fixed (Ed25519 first); "
         "a swapped proof MUST fail -> verify false."),
        ("vc-hybrid-no-separator-001", f"{ed_sig}{pq_sig}", False,
         "Separator '~' missing (halves concatenated). Not a hybrid proof -> "
         "verify false. A port MUST NOT split by length."),
    ]
    for vid, proof_value, ok, desc in hybrid_cases:
        assert pqc.hybrid_verify(ed_pub, pq_pub, h_payload, proof_value) is ok, vid
        vectors.append({
            "id": vid,
            "kind": "verify_credential_hybrid",
            "description": "Suite hybrid-ed25519-mldsa65-jcs-2026. " + desc,
            "input": _with_proof(h_cred, pqc.SUITE_HYBRID, ed_vm, proof_value),
            "expected": _expected(ok),
            "now_reference": NOW_REFERENCE,
            "canonical_bytes_hex": h_canon.hex(),
            "proof_value": proof_value,
            "ed25519_pubkey_raw_hex": ed_raw.hex(),
            "mldsa65_pubkey_raw_hex": pq_pub.hex(),
        })

    return {
        "spec": "attestix-verify-conformance",
        "version": "v1.1",
        "extends": "v1",
        "generator": "spec/verify/v1.1/generate_vectors.py",
        "description": (
            "Additive post-quantum vectors (FIPS 204 ML-DSA-65 and hybrid "
            "Ed25519+ML-DSA-65). A v1.1 port MUST also pass spec/verify/v1. "
            "See CONFORMANCE.md in this directory for the verify algorithms."
        ),
        "algorithms": {
            "mldsa65": {
                "standard": "FIPS 204 (August 2024)",
                "parameter_set": "ML-DSA-65",
                "variant": "pure ML-DSA (not HashML-DSA), context string empty",
                "public_key_bytes": 1952,
                "signature_bytes": 3309,
                "keygen": "ML-DSA.KeyGen_internal(xi), xi = mldsa65_seed_hex",
                "signing": "deterministic variant (rnd = 32 zero bytes); verifiers MUST also accept hedged signatures",
                "signature_encoding": "base64url, no padding",
                "reference_library": "dilithium-py (attestix[pqc] extra, >=1.0.0,<2.0.0)",
            },
            "ed25519": {
                "standard": "RFC 8032 Ed25519",
                "signature_encoding": "base64url WITH padding (88 chars)",
            },
        },
        "suites": {
            "mldsa65": pqc.SUITE_MLDSA65,
            "hybrid": pqc.SUITE_HYBRID,
            "hybrid_separator": "~",
        },
        "ed25519_did": ed_did,
        "ed25519_pubkey_raw_hex": ed_raw.hex(),
        "ed25519_seed_hex": ED25519_SEED_HEX,
        "mldsa65_did": pq_did,
        "mldsa65_pubkey_raw_hex": pq_pub.hex(),
        "mldsa65_seed_hex": MLDSA65_SEED_HEX,
        "vector_count": len(vectors),
        "vectors": vectors,
    }


def render(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def main():
    doc = build_doc()
    OUT.write_bytes(render(doc).encode("utf-8"))  # LF on every OS
    print(f"Wrote {OUT} ({doc['vector_count']} vectors)")
    for v in doc["vectors"]:
        print(f"  - {v['id']} [{v['kind']}]")


if __name__ == "__main__":
    main()
