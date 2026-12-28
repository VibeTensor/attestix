"""A delegation is signed only for an issuer that holds the authority it grants.

Covers the service and the two surfaces that create delegations (MCP tool and
REST route); the CLI has no command that creates one.
"""

import json

import pytest


@pytest.fixture
def agent(identity_service):
    def make(*capabilities):
        return identity_service.create_identity(
            display_name="issuer", source_protocol="manual", capabilities=list(capabilities),
        )["agent_id"]
    return make


def test_unknown_issuer_refused(delegation_service):
    result = delegation_service.create_delegation("attestix:doesnotexist", "attestix:b", ["read"])
    assert "token" not in result
    assert "not a known agent" in result["error"]


def test_revoked_issuer_refused(delegation_service, identity_service, agent):
    issuer = agent("read")
    identity_service.revoke_identity(issuer, reason="test")
    result = delegation_service.create_delegation(issuer, "attestix:b", ["read"])
    assert "token" not in result
    assert "revoked" in result["error"]


def test_capability_not_held_refused(delegation_service, agent):
    issuer = agent("read")
    result = delegation_service.create_delegation(issuer, "attestix:b", ["read", "admin"])
    assert "token" not in result
    assert "['admin']" in result["error"]


def test_expired_issuer_refused(delegation_service, agent):
    from attestix.config import load_identities, save_identities

    issuer = agent("read")
    data = load_identities()
    data["agents"][0]["expires_at"] = "2020-01-01T00:00:00+00:00"
    save_identities(data)
    assert "expired" in delegation_service.create_delegation(issuer, "attestix:b", ["read"])["error"]


def test_held_capabilities_signed(delegation_service, agent):
    issuer = agent("read", "write")
    result = delegation_service.create_delegation(issuer, "attestix:b", ["read"])
    assert delegation_service.verify_delegation(result["token"])["valid"] is True


def test_child_issuer_may_be_unregistered(delegation_service, agent):
    # The audience of a parent is often an agent outside this store; its
    # authority comes from the parent token, which is still attenuated.
    root = delegation_service.create_delegation(agent("read", "write"), "external:b", ["read"])
    child = delegation_service.create_delegation(
        "external:b", "external:c", ["read"], parent_token=root["token"],
    )
    assert delegation_service.verify_delegation(child["token"])["valid"] is True


def test_revoked_child_issuer_refused(delegation_service, identity_service, agent):
    middle = agent("read")
    root = delegation_service.create_delegation(agent("read"), middle, ["read"])
    identity_service.revoke_identity(middle, reason="test")
    child = delegation_service.create_delegation(middle, "x:c", ["read"], parent_token=root["token"])
    assert "revoked" in child["error"]


def test_opt_in_allows_unregistered_issuer(delegation_service, monkeypatch):
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")
    result = delegation_service.create_delegation("free-form:a", "free-form:b", ["read"])
    assert delegation_service.verify_delegation(result["token"])["valid"] is True


def test_opt_in_still_refuses_revoked_issuer(delegation_service, identity_service, agent, monkeypatch):
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")
    issuer = agent("read")
    identity_service.revoke_identity(issuer, reason="test")
    assert "revoked" in delegation_service.create_delegation(issuer, "x:b", ["read"])["error"]


@pytest.mark.asyncio
async def test_mcp_tool_refuses_unheld_capability(agent):
    from attestix.main import mcp

    fn = mcp._tool_manager._tools["create_delegation"].fn
    refused = json.loads(await fn(issuer_agent_id="attestix:doesnotexist",
                                  audience_agent_id="attestix:b", capabilities="admin"))
    assert "token" not in refused and "error" in refused
    issuer = agent("read")
    refused = json.loads(await fn(issuer_agent_id=issuer, audience_agent_id="attestix:b",
                                  capabilities="admin"))
    assert "token" not in refused and "error" in refused


def test_rest_route_refuses_unknown_issuer():
    from fastapi.testclient import TestClient

    from attestix.api.main import app

    r = TestClient(app).post("/v1/delegations", json={
        "issuer_agent_id": "attestix:doesnotexist", "audience_agent_id": "attestix:b",
        "capabilities": ["admin"],
    })
    assert r.status_code == 400
