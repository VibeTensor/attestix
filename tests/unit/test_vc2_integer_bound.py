"""VC 2.0 refuses integers outside +/-(2^53 - 1) (I-JSON, RFC 7493).

JCS writes every number as an ES6 double, so a larger integer shares its signed
bytes with its neighbours and could be changed without breaking the proof.
"""

import json

import pytest

from attestix.auth.crypto import generate_ed25519_keypair, public_key_to_did_key
from attestix.services.credential_service import CredentialService
from attestix.signing import InProcessSigner

URL = "https://issuer.example/v1/status-lists/revocation"
MAX = 2**53 - 1


@pytest.fixture
def svc():
    return CredentialService(status_list_url=URL)


def issue(svc, claims, vc_version="2.0"):
    return svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="AgentIdentityCredential",
                                issuer_name="Issuer", claims=claims, vc_version=vc_version)


def verify_outside(svc, cred):
    key, _ = generate_ed25519_keypair()
    other = CredentialService(signer=InProcessSigner(key, public_key_to_did_key(key.public_key())),
                              status_list_url="https://outsider.example/list")
    return other.verify_credential_external(cred, status_lists={URL: svc.status_list_credential()})


@pytest.mark.parametrize("claims", [{"n": 2**53}, {"n": 2**63 - 1}, {"n": -(2**53)}, {"a": [{"b": 2**64}]}])
def test_issue_refuses_integers_beyond_2_53(svc, claims):
    assert "error" in issue(svc, claims)


def test_out_of_range_integer_verifies_invalid(svc):
    cred = issue(svc, {"n": float(2**53)})
    assert "error" not in cred, cred
    assert verify_outside(svc, cred)["valid"] is True
    changed = json.loads(json.dumps(cred))
    changed["credentialSubject"]["n"] = 2**53 + 1
    result = verify_outside(svc, changed)
    assert result["valid"] is False
    assert result["checks"]["integers_in_range"] is False


def test_max_safe_integer_issues_and_verifies(svc):
    cred = issue(svc, {"n": MAX, "m": -MAX})
    assert "error" not in cred, cred
    result = verify_outside(svc, cred)
    assert result["valid"] is True and result["checks"]["integers_in_range"] is True


def test_vc11_is_unchanged(svc):
    cred = issue(svc, {"n": 2**53}, vc_version="1.1")
    assert "error" not in cred, cred
    assert svc.verify_credential_external(cred)["valid"] is True
    changed = json.loads(json.dumps(cred))
    changed["credentialSubject"]["n"] = 2**53 + 1
    assert svc.verify_credential_external(changed)["checks"]["signature_valid"] is False
