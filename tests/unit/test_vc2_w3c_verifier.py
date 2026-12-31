"""verify_credential_external and verify_presentation on W3C VC 2.0 shapes (vc-data-model-2.0 suite)."""

import copy
from datetime import datetime, timedelta, timezone

import pytest

from attestix.auth.crypto import did_key_fragment, generate_ed25519_keypair, public_key_to_did_key
from attestix.services import credential_service as cs
from attestix.services.credential_service import CredentialService
from attestix.signing import InProcessSigner

URL = "https://issuer.example/v1/status-lists/revocation"
V2 = "https://www.w3.org/ns/credentials/v2"
EX = "https://www.w3.org/ns/credentials/examples/v2"


def outsider():
    key, _ = generate_ed25519_keypair()
    return CredentialService(signer=InProcessSigner(key, public_key_to_did_key(key.public_key())),
                             status_list_url="https://outsider.example/list")


@pytest.fixture
def svc():
    return CredentialService(status_list_url=URL)


def signed(svc, **extra):
    """A caller-built VC 2.0 credential without credentialStatus, signed eddsa-jcs-2022."""
    cred = {"@context": [V2, EX], "type": ["VerifiableCredential"], "issuer": svc._server_did,
            "credentialSubject": {"id": "did:example:subject"}, **extra}
    return svc._attach_proof(cred, cs.EDDSA_JCS_2022, datetime.now(timezone.utc))


def test_vc2_without_status_entry_verifies(svc):
    cred = signed(svc)
    for verifier in (svc, outsider()):
        result = verifier.verify_credential_external(cred)
        assert result["valid"] is True, result
        assert result["revocation_status"] == "unknown"
        assert result["checks"]["not_revoked"] is None and result["checks"]["data_model_valid"] is True


@pytest.mark.parametrize("tamper", [
    lambda c: c["credentialSubject"].update(id="did:example:mallory"),
    lambda c: c.update(validUntil="2999-01-01T00:00:00Z"),
    lambda c: c["proof"].update(proofValue="z" + "1" * 86),
    lambda c: c.update(issuer=outsider()._server_did),
])
def test_tampered_vc2_without_status_entry_fails(svc, tamper):
    cred = copy.deepcopy(signed(svc))
    tamper(cred)
    assert outsider().verify_credential_external(cred)["valid"] is False


def test_vc2_without_status_keeps_issuer_binding(svc):
    # Signed by svc's key but claiming another issuer: the key comes from issuer, not the proof.
    other = outsider()
    cred = signed(svc)
    forged = other._attach_proof({**{k: v for k, v in cred.items() if k != "proof"}, "issuer": svc._server_did},
                                 cs.EDDSA_JCS_2022, datetime.now(timezone.utc))
    assert other.verify_credential_external(forged)["valid"] is False


def test_vc2_without_status_keeps_date_and_integer_checks(svc):
    soon = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert svc.verify_credential_external(signed(svc, validFrom=soon))["checks"]["not_before"] is False
    past = "2020-01-01T00:00:00Z"
    assert svc.verify_credential_external(signed(svc, validUntil=past))["checks"]["not_expired"] is False
    cred = signed(svc, credentialSubject={"id": "did:example:subject", "n": float(2**53)})
    cred["credentialSubject"]["n"] = 2**53 + 1
    result = svc.verify_credential_external(cred)
    assert result["valid"] is False and result["checks"]["integers_in_range"] is False


def test_locally_revoked_id_is_reported(svc):
    cred = signed(svc, id="urn:uuid:0b6f5a3e-1111-4222-8333-944455556666")
    # 0.7.0 storage contract: revoked ids are record-level rows (the write
    # revoke_credential makes), not a rewrite of the whole document.
    from attestix import config
    config.apply_ops("credentials", [["add_unique", "revoked_ids", {"": cred["id"]}, cred["id"], True]])
    result = svc.verify_credential_external(cred)
    assert result["valid"] is False and result["revocation_status"] == "revoked"


def test_other_proof_types_keep_the_legacy_path(svc):
    # Only VC 2.0 Data Integrity credentials take the new path; the rest verify as before.
    cred = signed(svc)
    cred["proof"]["type"] = "Ed25519Signature2020"
    assert svc.verify_credential_external(cred)["valid"] is False


# --- presentations ---

def sign_vp(svc, vp):
    did = svc._server_did
    return {**vp, "proof": {"type": "Ed25519Signature2020", "created": "2026-12-29T00:00:00Z",
                            "verificationMethod": f"{did}{did_key_fragment(did)}",
                            "proofPurpose": "authentication", "proofValue": svc._signer.sign(vp)}}


@pytest.fixture
def holder_vc(svc):
    cred = svc.issue_credential(agent_id="did:key:z6MkHolder", credential_type="AgentIdentityCredential",
                                issuer_name="Issuer", claims={})
    assert "error" not in cred, cred
    return cred


@pytest.mark.parametrize("shape", [
    {},
    {"type": "VerifiablePresentation"},
    {"type": ["VerifiablePresentation", "ExamplePresentation"],
     "@context": [V2, {"ExamplePresentation": "https://example.org/#ExamplePresentation"}]},
    {"@context": [V2, EX]},
    {"holder": {"id": "did:key:z6MkHolder"}},
    {"id": "urn:uuid:9c9a36f8-518f-4976-a934-6649502d0008"},
    {"single": True},
])
def test_vc2_presentation_shapes_verify(svc, holder_vc, shape):
    shape = dict(shape)
    vp = {"@context": [V2], "type": ["VerifiablePresentation"], "holder": "did:key:z6MkHolder",
          "verifiableCredential": holder_vc if shape.pop("single", False) else [holder_vc], **shape}
    result = svc.verify_presentation(sign_vp(svc, vp))
    assert result.get("valid") is True, result


@pytest.mark.parametrize("shape", [
    {"type": "NotAVerifiablePresentationAtAll"},
    {"type": ["ExamplePresentation"]},
    {"@context": [EX, V2]},
    {"@context": None},
    {"@context": [V2, 123192875]},
    {"holder": {"id": "did:key:z6MkSomeoneElse"}},
    {"verifiableCredential": ["eyJhbGciOiJFUzI1NiJ9.e30.sig"]},
    {"verifiableCredential": []},
])
def test_bad_presentations_are_rejected(svc, holder_vc, shape):
    vp = {"@context": [V2], "type": ["VerifiablePresentation"], "holder": "did:key:z6MkHolder",
          "verifiableCredential": [holder_vc], **shape}
    vp = {k: v for k, v in vp.items() if v is not None}
    assert svc.verify_presentation(sign_vp(svc, vp)).get("valid") is not True


def test_presentation_still_verifies_contained_credentials_and_proof(svc, holder_vc):
    vp = sign_vp(svc, {"@context": [V2], "type": "VerifiablePresentation", "holder": {"id": "did:key:z6MkHolder"},
                       "verifiableCredential": holder_vc})
    assert svc.verify_presentation(vp)["valid"] is True
    bad_proof = copy.deepcopy(vp)
    bad_proof["proof"]["proofValue"] = bad_proof["proof"]["proofValue"][::-1]
    assert svc.verify_presentation(bad_proof)["valid"] is False
    svc.revoke_credential(holder_vc["id"])
    assert svc.verify_presentation(vp)["checks"]["credentials_valid"] is False
