"""ML-DSA-65 and hybrid signing (opt-in per purpose), checked with an
independent implementation (dilithium-py, the [pqc] extra)."""

import base64
import json

import attestix_core
import pytest

ml = pytest.importorskip("dilithium_py.ml_dsa", reason="requires the [pqc] extra (dilithium-py)").ML_DSA_65

from attestix.auth import crypto  # noqa: E402
from attestix.signing import ProviderSigner, select_signer  # noqa: E402

PW = "pq test password"
KEYS = attestix_core.keys


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")


def test_local_mldsa65_against_dilithium_py(tmp_path):
    s = ProviderSigner(KEYS.open_local(str(tmp_path / "ml.json"), PW, "ML-DSA-65"))
    assert s.alg == "ML-DSA-65" and s.did.startswith("did:key:z")
    pk = crypto.public_key_to_bytes(s.public_key())
    assert len(pk) == 1952
    sig = s.sign_bytes(b"attestix")
    assert len(sig) == 3309 and ml.verify(pk, b"attestix", sig, ctx=b"")
    # And the other way: dilithium-py signs, the Rust core verifies.
    vk, sk = ml.keygen()
    other = ml.sign(sk, b"m", ctx=b"")
    assert attestix_core.verify_signature("ML-DSA-65", vk, b"m", other)
    assert not attestix_core.verify_signature("ML-DSA-65", vk, b"n", other)
    assert crypto.did_key_to_public_key(s.did) == s.public_key()
    # Field names, not substrings: the random base64 ciphertext, lowercased, can contain "seed".
    def names(v):
        if isinstance(v, dict):
            for key, val in v.items():
                yield key.lower()
                yield from names(val)
        elif isinstance(v, list):
            for val in v:
                yield from names(val)
    fields = set(names(json.loads((tmp_path / "ml.json").read_text())))
    assert not [f for f in fields if "seed" in f.replace("kdf", "") or "private_key" in f], fields


def _hybrid_toml(tmp):
    (tmp / "attestix.toml").write_text("\n".join([
        "[keys.log]", 'provider = "local"', 'pq = "local"',
        "[keys.delegation]", 'provider = "local"', 'pq = "local"', ""]), encoding="utf-8")


def test_hybrid_log_checkpoints_and_delegation(tmp_attestix):
    _hybrid_toml(tmp_attestix)
    from attestix.services.delegation_service import DelegationService, _b64url, _segment
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    log = select_signer(purpose="log")
    assert log.alg == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    agent = IdentityService().create_identity("pq-agent", "manual")["agent_id"]
    prov = ProvenanceService()
    assert prov._signer.alg == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    prov.log_action(agent, "inference", input_summary="hybrid")
    prov.log_action(agent, "inference", input_summary="hybrid 2")
    trail = prov.verify_audit_trail(agent)
    assert trail["valid"] is True and trail["checkpoint"]["status"] == "verified", trail
    entry = next(e for e in prov.get_audit_trail(agent))
    assert entry["alg"] == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    assert len(base64.urlsafe_b64decode(entry["signature"])) == 64 + 3309

    d = DelegationService()
    tok = d.create_delegation("A", "B", ["read"])["token"]
    header = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    assert header["alg"] == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    assert d.verify_delegation(tok)["valid"] is True
    h, p, sig = tok.split(".")
    raw = _segment(sig)
    assert d.verify_delegation(f"{h}.{p}.{_b64url(raw[:64])}")["valid"] is False  # stripped
    flipped = raw[:100] + bytes([raw[100] ^ 1]) + raw[101:]
    assert d.verify_delegation(f"{h}.{p}.{_b64url(flipped)}")["valid"] is False   # ML-DSA half bad


def test_a_verifier_without_pq_reports_unsupported(tmp_attestix, monkeypatch):
    _hybrid_toml(tmp_attestix)
    from attestix.services.provenance_service import ProvenanceService

    prov = ProvenanceService()
    prov.log_action("pq-agent", "inference", input_summary="x")
    monkeypatch.setattr(crypto, "SUPPORTED_ALGS", ("EdDSA", "ES256"))
    trail = prov.verify_audit_trail("pq-agent")
    assert trail["valid"] is False
    assert any("Unsupported signature algorithm attestix-hybrid-EdDSA+ML-DSA-65-v1" in p for p in trail.get("problems", trail.get("issues", []))), trail
    s = select_signer(purpose="log")
    assert crypto.signature_status(s.public_key(), s.sign_bytes(b"m"), b"m") == "unsupported"
    monkeypatch.setattr(crypto, "SUPPORTED_ALGS", crypto.SUPPORTED_ALGS + ("attestix-hybrid-EdDSA+ML-DSA-65-v1",))
    assert crypto.signature_status(s.public_key(), s.sign_bytes(b"m"), b"m") == "valid"


def test_rotation_from_classical_to_hybrid_keeps_old_tokens(tmp_attestix, monkeypatch):
    from attestix.services.delegation_service import DelegationService
    from attestix.signing import history

    d = DelegationService()
    old = d.create_delegation("A", "B", ["read"])["token"]
    classical = select_signer(purpose="delegation")
    (tmp_attestix / "attestix.toml").write_text(
        '[keys.delegation]\nprovider = "local"\npq = "local"\n', encoding="utf-8")
    hybrid = select_signer(purpose="delegation", _check_history=False)
    history.rotate(classical, hybrid, ["delegation"])
    d2 = DelegationService()
    assert d2._signer.alg == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    assert d2.verify_delegation(old)["valid"] is True
    assert d2.verify_delegation(d2.create_delegation("B", "C", ["read"], parent_token=old)["token"])["valid"] is True


class _AwsMlDsaStub:
    def __init__(self):
        self.vk, self.sk = ml.keygen()
        self.calls = []

    def get_public_key(self, KeyId):
        spki = bytes.fromhex("308207b2300b0609608648016503040312038207a100") + self.vk
        return {"KeySpec": "ML_DSA_65", "PublicKey": spki}

    def sign(self, **kw):
        self.calls.append({k: v for k, v in kw.items() if k != "Message"})
        return {"Signature": ml.sign(self.sk, kw["Message"], ctx=b"")}


def test_aws_kms_mldsa65_stub():
    from attestix.signing.cloud import AwsKmsBackend

    stub = _AwsMlDsaStub()
    s = ProviderSigner(AwsKmsBackend("alias/pq", client=stub))
    assert s.alg == "ML-DSA-65"
    assert ml.verify(stub.vk, b"m", s.sign_bytes(b"m"), ctx=b"")
    assert stub.calls == [{"KeyId": "alias/pq", "MessageType": "RAW", "SigningAlgorithm": "ML_DSA_SHAKE_256"}]


def test_gcp_kms_mldsa65_stub():
    from attestix.signing.cloud import GcpKmsBackend

    vk, sk = ml.keygen()

    class Stub:
        def get_public_key(self, request):
            r = type("R", (), {})()
            r.algorithm = type("A", (), {"name": "PQ_SIGN_ML_DSA_65"})()
            r.protection_level = type("P", (), {"name": "SOFTWARE"})()
            r.pem = ""
            r.public_key = type("D", (), {"data": vk})()
            return r

        def asymmetric_sign(self, request):
            assert set(request) == {"name", "data"}
            return type("S", (), {"signature": ml.sign(sk, request["data"], ctx=b"")})()

    b = GcpKmsBackend("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", client=Stub())
    assert b.alg == "ML-DSA-65" and b.describe()["hardware"] is False
    assert ml.verify(vk, b"m", b.sign(b"m"), ctx=b"")
