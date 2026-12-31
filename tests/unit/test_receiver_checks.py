"""Receiver checks asked for in working-group vector sets.

Cadence cadence-aaif-verify 91e67c2 C12a to C12d (root principal kept, dropped,
swapped) and MoltyCel aae-conformance-vectors v1.10.0
revocation-report-without-lookup-v1 R01, R02, C01 (a status nobody looked up must
not count as not revoked).
"""

import time

import jwt
import pytest

from attestix.services.receiver_checks import check_chain

pytestmark = pytest.mark.usefixtures("unregistered_delegators")

CAP = ["payments:execute"]


def _chain(svc, hops):
    parent, made = None, []
    for frm, to in hops:
        out = svc.create_delegation(frm, to, CAP, parent_token=parent)
        assert "token" in out, out
        made.append(out)
        parent = out["token"]
    return made


def _unrecorded(svc, **claims):
    now = int(time.time())
    body = {"iss": svc._server_did, "iat": now, "nbf": now, "exp": now + 3600, "jti": "unrecorded-1",
            "att": CAP, "prf": [], "typ": "ucan/delegation", "aud": "pay", "sub": "pay", "delegator": "user"}
    body.update(claims)
    # The service holds no private key since 0.7.0: sign through its signer.
    from attestix.services.delegation_service import _jws
    return _jws(body, svc._signer)


def test_reports_root_principal_and_lineage(delegation_service):
    made = _chain(delegation_service, [("user", "orch"), ("orch", "pay"), ("pay", "sub")])
    result = check_chain(delegation_service, made[-1]["token"])
    assert result["valid"] is True
    assert result["root_principal"] == "user"
    assert result["lineage"] == [m["delegation"]["jti"] for m in made]
    assert result["chain_revocation_status"] == "not_revoked"


def test_expected_root_kept_passes(delegation_service):
    made = _chain(delegation_service, [("user", "orch"), ("orch", "pay"), ("pay", "sub")])
    assert check_chain(delegation_service, made[-1]["token"], expected_root="user")["valid"] is True


def test_root_dropped_at_hop_two_is_refused(delegation_service):
    made = _chain(delegation_service, [("orch", "pay"), ("pay", "sub")])
    result = check_chain(delegation_service, made[-1]["token"], expected_root="user")
    assert (result["valid"], result["reason_code"]) == (False, "root_principal_mismatch")
    assert result["root_principal"] == "orch"


def test_root_swapped_is_refused(delegation_service):
    made = _chain(delegation_service, [("other-user", "orch"), ("orch", "pay"), ("pay", "sub")])
    result = check_chain(delegation_service, made[-1]["token"], expected_root="user")
    assert (result["valid"], result["reason_code"]) == (False, "root_principal_mismatch")


def test_invalid_chain_is_returned_unchanged(delegation_service):
    result = check_chain(delegation_service, "not.a.token", expected_root="user")
    assert result["valid"] is False and "reason_code" not in result


def test_unknown_status_accepted_on_opt_out_and_reported(delegation_service):
    result = check_chain(delegation_service, _unrecorded(delegation_service), on_unknown_revocation="accept")
    assert result["valid"] is True
    assert result["chain_revocation_status"] == "unknown"


def test_unknown_status_refused_on_request(delegation_service):
    result = check_chain(delegation_service, _unrecorded(delegation_service), on_unknown_revocation="refuse")
    assert (result["valid"], result["reason_code"]) == (False, "revocation_status_indeterminate")
    assert result["unknown"] == ["unrecorded-1"]


def test_unknown_parent_is_seen(delegation_service, monkeypatch):
    parent = _unrecorded(delegation_service, aud="orch", sub="orch", jti="unrecorded-parent")
    monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "accept")  # extending it needs the opt-out
    child = delegation_service.create_delegation("orch", "pay", CAP, parent_token=parent)["token"]
    assert check_chain(delegation_service, child)["chain_revocation_status"] == "unknown"
    monkeypatch.delenv("ATTESTIX_ON_UNKNOWN_REVOCATION")
    assert check_chain(delegation_service, child, on_unknown_revocation="refuse")["valid"] is False


def test_recorded_chain_passes_refuse_mode(delegation_service):
    made = _chain(delegation_service, [("user", "orch"), ("orch", "pay")])
    assert check_chain(delegation_service, made[-1]["token"], on_unknown_revocation="refuse")["valid"] is True


def test_revoked_chain_stays_invalid(delegation_service):
    made = _chain(delegation_service, [("user", "orch"), ("orch", "pay")])
    delegation_service.revoke_delegation(made[0]["delegation"]["jti"])
    assert check_chain(delegation_service, made[-1]["token"], expected_root="user")["valid"] is False


def test_bad_mode_is_an_error(delegation_service):
    with pytest.raises(ValueError):
        check_chain(delegation_service, "x", on_unknown_revocation="maybe")
