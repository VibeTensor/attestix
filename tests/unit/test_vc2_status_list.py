"""VC 2.0 credentials with a signed credentialStatus and a public Bitstring Status List."""

import json
from datetime import timedelta

import pytest

from attestix_core import vc  # noqa: E402

from attestix.auth.crypto import generate_ed25519_keypair, public_key_to_did_key  # noqa: E402
from attestix.services import credential_service as cs  # noqa: E402
from attestix.services.credential_service import CredentialService  # noqa: E402
from attestix.signing import InProcessSigner  # noqa: E402
from attestix.signing.signer import Signer  # noqa: E402

URL = "https://issuer.example/v1/status-lists/revocation"


@pytest.fixture
def svc():
    return CredentialService(status_list_url=URL)


def issue(svc, **kw):
    cred = svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="AgentIdentityCredential",
                                issuer_name="Issuer", claims={"role": "screening"}, vc_version="2.0", **kw)
    assert "error" not in cred, cred
    return cred


def outsider():
    key, _ = generate_ed25519_keypair()
    return CredentialService(signer=InProcessSigner(key, public_key_to_did_key(key.public_key())),
                             status_list_url="https://outsider.example/list")


def test_vc2_shape_and_signed_status(svc):
    cred = issue(svc)
    assert cred["@context"] == cs.VC2_CONTEXT
    assert {"validFrom", "validUntil"} <= cred.keys() and "issuanceDate" not in cred
    entry = cred["credentialStatus"]
    assert entry["type"] == "BitstringStatusListEntry" and entry["statusListCredential"] == URL
    assert cred["proof"]["type"] == "DataIntegrityProof" and cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    assert cred["proof"]["proofValue"].startswith("z")
    result = svc.verify_credential(cred["id"])
    assert result["valid"] is True and result["revocation_status"] == "not_revoked"

    # credentialStatus is inside the signature now: moving the entry breaks it.
    moved = json.loads(json.dumps(cred))
    moved["credentialStatus"]["statusListIndex"] = str((int(entry["statusListIndex"]) + 1) % 131072)
    assert outsider().verify_credential_external(moved, status_lists={URL: svc.status_list_credential()})[
        "checks"]["signature_valid"] is False


def test_revocation_flips_the_public_bit_without_touching_the_credential(svc):
    cred = issue(svc)
    before = svc.status_list_credential()
    assert svc.revoke_credential(cred["id"], reason="key leak")["revoked"] is True
    stored = svc._stored_row(cred["id"])
    assert stored["credentialStatus"] == cred["credentialStatus"]
    assert svc.verify_credential(cred["id"])["valid"] is False

    after = svc.status_list_credential()
    check = {"credential": cred, "statusLists": {URL: after}}
    assert vc.check_status(json.dumps(check), int(__import__("time").time())) is True
    check["statusLists"] = {URL: before}
    assert vc.check_status(json.dumps(check), int(__import__("time").time())) is False
    # Revoking again is idempotent.
    assert svc.revoke_credential(cred["id"])["revoked"] is True
    assert cs.load_status_list()["revoked"].count(int(cred["credentialStatus"]["statusListIndex"])) == 1


def test_outsider_reads_status_only_from_the_list(svc):
    cred = issue(svc)
    other = outsider()
    no_list = other.verify_credential_external(cred)
    assert no_list["revocation_status"] == "unknown" and no_list["valid"] is True
    with_list = other.verify_credential_external(cred, status_lists={URL: svc.status_list_credential()})
    assert with_list["revocation_status"] == "not_revoked" and with_list["valid"] is True
    forged = other.status_list_credential()
    forged["id"] = URL
    bad = other.verify_credential_external(cred, status_lists={URL: forged})
    assert bad["valid"] is False and bad["revocation_status"] == "unverifiable"
    assert "status_list_error" in bad


def test_stale_list_is_refused(svc):
    cred = issue(svc)
    stale = svc.status_list_credential(valid_for=timedelta(seconds=-1))
    result = outsider().verify_credential_external(cred, status_lists={URL: stale})
    assert result["valid"] is False and "expired" in result["status_list_error"]


def test_ed25519_signature_2020_profile(svc):
    cred = issue(svc, proof_type="Ed25519Signature2020")
    assert cs.ED25519_2020_CONTEXT in cred["@context"] and cred["proof"]["type"] == "Ed25519Signature2020"
    lst = svc.status_list_credential(proof_type="Ed25519Signature2020")
    assert outsider().verify_credential_external(cred, status_lists={URL: lst})["valid"] is True
    with pytest.raises(ValueError):
        svc.status_list_credential(proof_type="RsaSignature2018")


def test_bad_options_and_foreign_list(svc):
    assert "error" in svc.issue_credential(agent_id="a", credential_type="X", vc_version="3.0")
    assert "error" in svc.issue_credential(agent_id="a", credential_type="X", vc_version="2.0", proof_type="x")
    cred = issue(svc)
    elsewhere = CredentialService(status_list_url="https://elsewhere.example/list")
    assert "error" in elsewhere.revoke_credential(cred["id"])


def test_vc2_is_default_and_legacy_on_request(svc):
    cred = svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="AgentIdentityCredential",
                                issuer_name="Issuer", claims={})
    assert cred["credentialStatus"]["type"] == "BitstringStatusListEntry"
    assert (cred["proof"]["type"], cred["proof"]["cryptosuite"]) == ("DataIntegrityProof", "eddsa-jcs-2022")
    legacy = svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="AgentIdentityCredential",
                                  issuer_name="Issuer", claims={}, vc_version="1.1")
    assert legacy["credentialStatus"]["type"] == "RevocationList2021Status"
    assert legacy["proof"]["type"] == "Ed25519Signature2020"
    for c in (cred, legacy):
        assert svc.verify_credential(c["id"])["valid"] is True
        assert svc.revoke_credential(c["id"])["revoked"] is True
        assert svc.verify_credential(c["id"])["valid"] is False


def test_listed_credential_without_proof_or_with_bad_dates(svc):
    cred = issue(svc)
    no_proof = {k: v for k, v in cred.items() if k != "proof"}
    assert svc.verify_credential_external(no_proof)["checks"]["signature_valid"] is False
    assert "error" in svc.verify_credential_external({**cred, "validUntil": "not a date"})
    assert "error" in svc.verify_credential_external({**cred, "validUntil": "2030-01-01T00:00:00"})


def test_list_full(svc, monkeypatch):
    monkeypatch.setattr(cs, "STATUS_LIST_BITS", 1)
    issue(svc)
    assert "error" in svc.issue_credential(agent_id="a", credential_type="X", vc_version="2.0")


def test_valid_only_listing_drops_revoked_vc2(svc):
    keep, drop = issue(svc), issue(svc)
    svc.revoke_credential(drop["id"])
    ids = {c["id"] for c in svc.list_credentials(valid_only=True)}
    assert keep["id"] in ids and drop["id"] not in ids


def test_signer_without_raw_signing():
    class JsonOnly(Signer):
        def sign(self, payload):
            return ""

        def public_key(self):
            return None

        @property
        def did(self):
            return "did:key:x"

    with pytest.raises(NotImplementedError):
        JsonOnly().sign_bytes(b"x")


def test_status_list_endpoint_is_public(monkeypatch):
    from fastapi.testclient import TestClient

    from attestix.api.main import _rate_limiter, app

    monkeypatch.setenv("ATTESTIX_API_KEY", "k")
    monkeypatch.delenv("ATTESTIX_ALLOW_NO_AUTH", raising=False)
    _rate_limiter._hits.clear()
    client = TestClient(app)
    listed = client.get("/v1/status-lists/revocation")
    assert listed.status_code == 200 and "BitstringStatusListCredential" in listed.json()["type"]
    assert client.get("/v1/credentials").status_code == 401
    issued = client.post("/v1/credentials", headers={"X-API-Key": "k"}, json={
        "subject_id": "did:key:z6MkSubject", "credential_type": "AgentIdentityCredential",
        "issuer_name": "I", "claims": {}, "vc_version": "2.0"})
    assert issued.status_code == 201
    cred = issued.json()
    verified = client.post("/v1/credentials/verify-external", headers={"X-API-Key": "k"}, json={
        "credential": cred, "status_lists": {cred["credentialStatus"]["statusListCredential"]: listed.json()}})
    assert verified.status_code == 200 and verified.json()["revocation_status"] == "not_revoked"


def test_pinned_root_list(svc):
    cred = issue(svc)
    root = outsider()
    root.status_list_url = URL
    pinned = root.status_list_credential()
    result = outsider().verify_credential_external(
        cred, status_lists={URL: pinned}, trusted_root_issuer=root._server_did, trusted_root_status_list=URL)
    assert result["revocation_status"] == "not_revoked" and result["valid"] is True


def test_outsider_with_the_same_list_url_does_not_use_its_own_list(svc):
    # Two instances left on the same (default) list URL: the outsider must not
    # sign its own list and read the issuer's bit from it.
    cred = issue(svc)
    from attestix.signing import InProcessSigner as _S
    key, _ = generate_ed25519_keypair()
    twin = CredentialService(signer=_S(key, public_key_to_did_key(key.public_key())), status_list_url=URL)
    r = twin.verify_credential_external(cred)
    assert r["valid"] is True and r["revocation_status"] == "unknown", r
