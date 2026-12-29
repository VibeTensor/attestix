"""Services on the KeyProvider seam: ES256 keys, purposes, key history."""

import base64
import json

import pytest

PW = "services test password"



@pytest.fixture(autouse=True)
def _unknown_delegators(monkeypatch):
    # These tests delegate between plain names, not registered agents.
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")

def _toml(tmp, text):
    (tmp / "attestix.toml").write_text(text, encoding="utf-8")


@pytest.fixture
def es256(tmp_attestix, monkeypatch):
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    _toml(tmp_attestix, f'[keys]\nprovider = "local:{(tmp_attestix / "p256.json").as_posix()}"\nalg = "ES256"\n')


def _header(token):
    return json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))


def test_services_sign_and_verify_with_es256(es256):
    from attestix.services.delegation_service import DelegationService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    ids = IdentityService()
    assert ids._signer.alg == "ES256" and ids.server_did.startswith("did:key:zDn")
    agent = ids.create_identity("p256-agent", "manual", capabilities=["read"])
    assert agent["issuer"]["alg"] == "ES256"
    assert ids.verify_identity(agent["agent_id"])["valid"] is True

    d = DelegationService()
    tok = d.create_delegation("A", "B", ["read"])["token"]
    assert _header(tok)["alg"] == "ES256"
    child = d.create_delegation("B", "C", ["read"], parent_token=tok)["token"]
    assert d.verify_delegation(child)["valid"] is True

    p = ProvenanceService()
    assert "error" not in p.log_action(agent["agent_id"], "inference", input_summary="x")
    assert "error" not in p.log_action(agent["agent_id"], "inference", input_summary="y")
    trail = p.verify_audit_trail(agent["agent_id"])
    assert trail["valid"] is True, trail


def test_es256_jwt_high_s_twin_is_refused(es256):
    from attestix.services.delegation_service import DelegationService, _b64url, _segment

    N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    d = DelegationService()
    tok = d.create_delegation("A", "B", ["read"])["token"]
    h, p, s = tok.split(".")
    sig = _segment(s)
    twin = sig[:32] + (N - int.from_bytes(sig[32:], "big")).to_bytes(32, "big")
    assert d.verify_delegation(tok)["valid"] is True
    assert d.verify_delegation(f"{h}.{p}.{_b64url(twin)}")["valid"] is False


def test_vc2_credentials_use_ecdsa_jcs_2019_with_es256(es256):
    import hashlib

    import base58
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    from attestix.auth.jcs import canonicalize as jcs
    from attestix.services.credential_service import CredentialService

    cs = CredentialService()
    cred = cs.issue_credential(agent_id="did:key:z6MkX", credential_type="T", issuer_name="i", claims={"a": 1})
    assert "error" not in cred, cred
    proof = cred["proof"]
    assert (proof["type"], proof["cryptosuite"]) == ("DataIntegrityProof", "ecdsa-jcs-2019")
    assert cs.verify_credential(cred["id"])["valid"] is True
    assert cs.verify_credential_external(cred)["valid"] is True

    # Independent check (vc-di-ecdsa 3.3): SHA-256(JCS(proof config)) || SHA-256(JCS(document)),
    # ECDSA P-256 with SHA-256 over that, with Python's own JCS and OpenSSL.
    doc = {k: v for k, v in cred.items() if k != "proof"}
    config = {k: v for k, v in proof.items() if k != "proofValue"}
    data = hashlib.sha256(jcs(config)).digest() + hashlib.sha256(jcs(doc)).digest()
    sig = base58.b58decode(proof["proofValue"][1:])
    cs._signer.public_key().verify(
        encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
        data, ec.ECDSA(hashes.SHA256()))

    # VC 1.1 and presentations stay Ed25519Signature2020 only, refused loudly.
    assert "error" in cs.issue_credential(agent_id="did:key:z6MkX", credential_type="T",
                                          issuer_name="i", claims={}, vc_version="1.1")
    assert "error" in cs.issue_credential(agent_id="did:key:z6MkX", credential_type="T", issuer_name="i",
                                          claims={}, proof_type="Ed25519Signature2020")
    with pytest.raises(ValueError, match="Ed25519Signature2020 only"):
        cs._eddsa_signer()


def test_eddsa_credentials_cannot_claim_ecdsa(tmp_attestix):
    from attestix.services.credential_service import CredentialService

    r = CredentialService().issue_credential(agent_id="did:key:z6MkX", credential_type="T", issuer_name="i",
                                             claims={}, proof_type="ecdsa-jcs-2019")
    assert "error" in r


def test_anchoring_log_note_refuses_es256(es256):
    from attestix.audit import anchoring
    from attestix.signing import select_signer

    with pytest.raises(ValueError, match="Ed25519 only"):
        anchoring.log_vkey(select_signer(purpose="log"))


def test_p256_did_key_resolves_as_multikey(es256):
    from attestix.services.did_service import DIDService
    from attestix.signing import select_signer

    did = select_signer(purpose="log").did
    doc = DIDService().resolve_did(did)
    assert doc["verificationMethod"][0]["type"] == "Multikey"


def test_default_install_keeps_one_eddsa_key_for_every_purpose(tmp_attestix):
    from attestix.signing import PURPOSES, select_signer

    dids = {select_signer(purpose=p).did for p in PURPOSES}
    assert len(dids) == 1
    assert select_signer(purpose="log").alg == "EdDSA"
    # The 0.6 file format and the 0.6 in-process signer agree on the key.
    from attestix import config
    from attestix.auth.crypto import load_or_create_signing_key

    assert load_or_create_signing_key(config.SIGNING_KEY_FILE)[1] in dids
    assert "private_key_b64" in (tmp_attestix / ".signing_key.json").read_text()


def test_byte_identical_eddsa_signatures_to_0_6(tmp_attestix):
    from attestix.auth.crypto import load_or_create_signing_key, sign_json_payload
    from attestix.signing import select_signer

    from attestix import config

    priv, _ = load_or_create_signing_key(config.SIGNING_KEY_FILE)
    payload = {"a": 1, "b": ["x", "\u00e9"]}
    assert select_signer(purpose="credentials").sign(payload) == sign_json_payload(priv, payload)


@pytest.fixture
def separated(tmp_attestix, monkeypatch):
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    _toml(tmp_attestix, "\n".join([
        "[keys]", 'provider = "local"',
        "[keys.log]", 'provider = "local"',
        "[keys.delegation]", 'provider = "local"',
        "[keys.credentials]", 'provider = "local"',
        "[keys.anchoring]", 'provider = "local"', ""]))


def test_separate_key_per_purpose_end_to_end(separated, tmp_attestix):
    from attestix.services.delegation_service import DelegationService, _jws
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService
    from attestix.signing import PURPOSES, select_signer

    signers = {p: select_signer(purpose=p) for p in PURPOSES}
    assert len({s.did for s in signers.values()}) == 4
    for p in PURPOSES:
        assert (tmp_attestix / f".signing_key.{p}.json").exists()

    ids, d, prov = IdentityService(), DelegationService(), ProvenanceService()
    assert ids.server_did == signers["credentials"].did
    assert d._server_did == signers["delegation"].did
    agent = ids.create_identity("sep", "manual")["agent_id"]
    assert ids.verify_identity(agent)["valid"] is True
    tok = d.create_delegation("A", "B", ["read"])["token"]
    assert d.verify_delegation(tok)["valid"] is True
    prov.log_action(agent, "inference", input_summary="x")
    assert prov.verify_audit_trail(agent)["valid"] is True
    # Audit checkpoints use the log key, not the credentials key.
    from attestix.audit import AuditEventEmitter

    assert AuditEventEmitter()._get_signer().did == signers["log"].did

    # A key of one purpose is refused for another.
    claims = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
    claims["iss"] = signers["log"].did
    forged = _jws(claims, signers["log"])
    assert d.verify_delegation(forged)["valid"] is False


def test_unknown_keys_table_entries_are_errors(tmp_attestix):
    from attestix.settings import SettingsError
    from attestix.signing import select_signer

    _toml(tmp_attestix, '[keys.delegation]\nprovider = "local"\nbogus = 1\n')
    with pytest.raises(SettingsError):
        select_signer(purpose="delegation")
    _toml(tmp_attestix, '[keys]\nwhatever = 1\n')
    with pytest.raises(SettingsError):
        select_signer(purpose="log")


def test_secret_references_only(tmp_attestix, monkeypatch):
    from attestix.settings import SettingsError
    from attestix.signing import select_signer

    _toml(tmp_attestix, '[keys]\nprovider = "local"\npassword = "literal-secret"\n')
    with pytest.raises(SettingsError, match="reference"):
        select_signer(purpose="log")
