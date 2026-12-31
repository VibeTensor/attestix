"""0.7.0: a delegation chain with a token this store has no record of fails closed
by default (as the 0.6.1 notes announced). ``on_unknown_revocation="accept"``, or
``ATTESTIX_ON_UNKNOWN_REVOCATION=accept`` for the MCP tool and the REST route, is
the explicit opt-out for offline or legacy deployments."""

import time

import pytest

from attestix.services.receiver_checks import check_chain

pytestmark = pytest.mark.usefixtures("unregistered_delegators")

CAP = ["payments:execute"]


def _unrecorded(svc, **claims):
    now = int(time.time())
    body = {"iss": svc._server_did, "iat": now, "nbf": now, "exp": now + 3600, "jti": "unrecorded-default",
            "att": CAP, "prf": [], "typ": "ucan/delegation", "aud": "pay", "sub": "pay", "delegator": "user"}
    body.update(claims)
    from attestix.services.delegation_service import _jws
    return _jws(body, svc._signer)


def test_unknown_token_is_refused_by_default(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    result = delegation_service.verify_delegation(_unrecorded(delegation_service))
    assert (result["valid"], result["reason_code"]) == (False, "revocation_status_indeterminate")


def test_accept_is_the_explicit_opt_out(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    result = delegation_service.verify_delegation(_unrecorded(delegation_service), on_unknown_revocation="accept")
    assert result["valid"] is True and result["chain_revocation_status"] == "unknown"


def test_environment_opt_out_for_the_surfaces(delegation_service, monkeypatch):
    monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "accept")
    assert delegation_service.verify_delegation(_unrecorded(delegation_service))["valid"] is True
    # An explicit argument still wins over the environment.
    out = delegation_service.verify_delegation(_unrecorded(delegation_service), on_unknown_revocation="refuse")
    assert out["valid"] is False


def test_bad_environment_value_fails_closed(delegation_service, monkeypatch):
    monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "maybe")
    result = delegation_service.verify_delegation(_unrecorded(delegation_service))
    assert result["valid"] is False and "on_unknown_revocation" in result["reason"]


def test_known_chain_still_verifies_by_default(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    parent = delegation_service.create_delegation("user", "orch", CAP)["token"]
    child = delegation_service.create_delegation("orch", "pay", CAP, parent_token=parent)["token"]
    result = delegation_service.verify_delegation(child)
    assert result["valid"] is True and result["chain_revocation_status"] == "not_revoked"


def test_unknown_parent_refused_by_default_at_the_top(delegation_service, monkeypatch):
    monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "accept")
    parent = _unrecorded(delegation_service, aud="orch", sub="orch", jti="unrecorded-parent-default")
    child = delegation_service.create_delegation("orch", "pay", CAP, parent_token=parent)["token"]
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION")
    result = delegation_service.verify_delegation(child)
    assert (result["valid"], result.get("reason_code")) == (False, "revocation_status_indeterminate")


def test_extending_an_unknown_parent_is_refused_by_default(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    parent = _unrecorded(delegation_service, aud="orch", sub="orch", jti="unrecorded-parent-2")
    out = delegation_service.create_delegation("orch", "pay", CAP, parent_token=parent)
    assert "error" in out and "indeterminate" in out["error"].lower(), out


def test_receiver_check_refuses_by_default(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    result = check_chain(delegation_service, _unrecorded(delegation_service))
    assert (result["valid"], result["reason_code"]) == (False, "revocation_status_indeterminate")
    assert result["unknown"] == ["unrecorded-default"]
    assert check_chain(delegation_service, _unrecorded(delegation_service),
                       on_unknown_revocation="accept")["valid"] is True


def test_rest_route_refuses_by_default(delegation_service, monkeypatch):
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION", raising=False)
    from attestix.api.routers.delegation import VerifyDelegationRequest, verify_delegation
    token = _unrecorded(delegation_service)
    assert verify_delegation(VerifyDelegationRequest(token=token), svc=delegation_service)["valid"] is False
    monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "accept")
    assert verify_delegation(VerifyDelegationRequest(token=token), svc=delegation_service)["valid"] is True
