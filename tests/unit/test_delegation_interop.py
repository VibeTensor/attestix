"""Cases from working-group vector sets that 0.6.0 did not pass.

Sources: Cadence C12b and C12c (root principal dropped or swapped at hop 2),
MoltyCel aae-conformance-vectors v1.10.0 revocation-report-without-lookup-v1
(R01, R02, C01), attenu-guard 0.23.0 reject_child_exp_exceeds_parent (new children no longer
outlive their parent; verification of old tokens is unchanged, because the
shared cross-SDK vectors in tests/fixtures/chain-links.json accept them), and the
VAID AIIM case 3 pack at 4880f28 (an action judged against a later revocation).
"""

import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest

pytestmark = pytest.mark.usefixtures("unregistered_delegators")

CAP = ["payments:execute"]


def _chain(svc, hops):
    tokens, parent = [], None
    for frm, to in hops:
        made = svc.create_delegation(frm, to, CAP, parent_token=parent)
        assert "token" in made, made
        tokens.append(made)
        parent = made["token"]
    return tokens


def _mint(svc, claims):
    now = int(time.time())
    body = {"iss": svc._server_did, "iat": now, "nbf": now, "exp": now + 3600, "jti": "minted-" + str(now),
            "att": CAP, "prf": [], "typ": "ucan/delegation"}
    body.update(claims)
    body.setdefault("sub", body.get("aud"))
    # The service holds no private key since 0.7.0: sign through its signer.
    from attestix.services.delegation_service import _jws
    return _jws(body, svc._signer)


class TestRootPrincipal:
    def test_reports_root_and_lineage(self, delegation_service):
        chain = _chain(delegation_service, [("user", "orch"), ("orch", "pay"), ("pay", "sub")])
        result = delegation_service.verify_delegation(chain[-1]["token"])
        assert result["valid"] is True
        assert result["root_principal"] == "user"
        assert result["lineage"] == [c["delegation"]["jti"] for c in chain]

    def test_expected_root_matches(self, delegation_service):
        chain = _chain(delegation_service, [("user", "orch"), ("orch", "pay")])
        assert delegation_service.verify_delegation(chain[-1]["token"], expected_root="user")["valid"] is True

    def test_swapped_root_is_refused(self, delegation_service):
        chain = _chain(delegation_service, [("other-user", "orch"), ("orch", "pay"), ("pay", "sub")])
        result = delegation_service.verify_delegation(chain[-1]["token"], expected_root="user")
        assert result["valid"] is False
        assert result["reason_code"] == "root_principal_mismatch"

    def test_dropped_root_is_refused(self, delegation_service):
        # hop 2 re-issued as a root of its own: the user is no longer in the chain
        chain = _chain(delegation_service, [("orch", "pay"), ("pay", "sub")])
        result = delegation_service.verify_delegation(chain[-1]["token"], expected_root="user")
        assert result["valid"] is False
        assert result["root_principal"] == "orch"


class TestTimeBounds:
    def test_child_expiry_is_clamped_to_parent(self, delegation_service):
        parent = delegation_service.create_delegation("user", "orch", CAP, expiry_hours=1)
        child = delegation_service.create_delegation("orch", "pay", CAP, expiry_hours=48,
                                                     parent_token=parent["token"])
        assert child["delegation"]["expires_at"] <= parent["delegation"]["expires_at"]


class TestUnknownRevocationStatus:
    def test_default_refuses_and_accept_reports_unknown(self, delegation_service):
        token = _mint(delegation_service, {"aud": "pay", "delegator": "user"})
        assert delegation_service.verify_delegation(token)["reason_code"] == "revocation_status_indeterminate"
        result = delegation_service.verify_delegation(token, on_unknown_revocation="accept")
        assert result["valid"] is True
        assert result["chain_revocation_status"] == "unknown"

    def test_refuse_mode_rejects_unknown_status(self, delegation_service):
        token = _mint(delegation_service, {"aud": "pay", "delegator": "user"})
        result = delegation_service.verify_delegation(token, on_unknown_revocation="refuse")
        assert result["valid"] is False
        assert result["reason_code"] == "revocation_status_indeterminate"

    def test_refuse_mode_sees_an_unknown_parent(self, delegation_service, monkeypatch):
        parent = _mint(delegation_service, {"aud": "orch", "delegator": "user"})
        monkeypatch.setenv("ATTESTIX_ON_UNKNOWN_REVOCATION", "accept")  # extending it needs the opt-out
        child = delegation_service.create_delegation("orch", "pay", CAP, parent_token=parent)["token"]
        assert delegation_service.verify_delegation(child)["chain_revocation_status"] == "unknown"
        assert delegation_service.verify_delegation(child, on_unknown_revocation="refuse")["valid"] is False

    def test_refuse_mode_accepts_known_chain(self, delegation_service):
        chain = _chain(delegation_service, [("user", "orch"), ("orch", "pay")])
        assert delegation_service.verify_delegation(chain[-1]["token"], on_unknown_revocation="refuse")["valid"]
