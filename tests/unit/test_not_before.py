"""Credentials and delegations dated in the future are not valid yet.

One clock tolerance (``CLOCK_TOLERANCE_SECONDS``, 60 s) applies to every
not-before check, as in the other Attestix SDKs.
"""

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from attestix.services import credential_service as cs


def issue_at(credential_service, monkeypatch, offset):
    class Shifted(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + offset

    monkeypatch.setattr(cs, "datetime", Shifted)
    cred = credential_service.issue_credential(
        agent_id="attestix:subject", credential_type="AgentIdentityCredential",
        issuer_name="test", claims={"name": "x"},
    )
    monkeypatch.setattr(cs, "datetime", datetime)
    return cred


@pytest.mark.parametrize("offset", [timedelta(hours=2), timedelta(seconds=120)])
def test_future_issuance_date_refused(credential_service, monkeypatch, offset):
    cred = issue_at(credential_service, monkeypatch, offset)
    stored = credential_service.verify_credential(cred["id"])
    assert stored["valid"] is False and stored["checks"]["not_before"] is False
    external = credential_service.verify_credential_external(cred)
    assert external["valid"] is False and external["checks"]["not_before"] is False


def test_issuance_within_tolerance_accepted(credential_service, monkeypatch):
    cred = issue_at(credential_service, monkeypatch, timedelta(seconds=30))
    assert credential_service.verify_credential(cred["id"])["valid"] is True
    assert credential_service.verify_credential_external(cred)["valid"] is True


def test_future_valid_from_refused(credential_service):
    cred = credential_service.issue_credential(
        agent_id="attestix:subject", credential_type="AgentIdentityCredential",
        issuer_name="test", claims={"name": "x"},
    )
    cred["validFrom"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    # Adding validFrom also breaks the proof; the date check must refuse it on its own.
    assert credential_service.verify_credential_external(cred)["checks"]["not_before"] is False


def test_null_valid_from_fails_closed(credential_service):
    cred = credential_service.issue_credential(
        agent_id="attestix:subject", credential_type="AgentIdentityCredential",
        issuer_name="test", claims={"name": "x"},
    )
    cred["validFrom"] = None
    assert not credential_service.verify_credential_external(cred).get("valid")


def _token(svc, nbf_offset):
    from attestix.auth.crypto import load_or_create_signing_key

    from attestix import config

    # The services' key file (0.7.0 reads the patched path, not the import-time default).
    key, did = load_or_create_signing_key(config.SIGNING_KEY_FILE)
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {"iss": did, "aud": "x:b", "sub": "x:b", "iat": now, "exp": now + 3600,
              "nbf": now + nbf_offset, "jti": f"j{nbf_offset}", "att": ["read"],
              "delegator": "x:a", "prf": [], "typ": "ucan/delegation"}
    return jwt.encode(claims, key, algorithm="EdDSA")


def test_delegation_nbf_uses_the_same_tolerance(delegation_service):
    # Minted outside the store: revocation unknown, accepted explicitly (nbf is under test).
    assert delegation_service.verify_delegation(_token(delegation_service, 30),
                                                on_unknown_revocation="accept")["valid"] is True
    late = delegation_service.verify_delegation(_token(delegation_service, 120), on_unknown_revocation="accept")
    assert late["valid"] is False and late["reason"] == "Token is not yet valid"
