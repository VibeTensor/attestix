"""Regression tests: a verifier must not report success on stale or foreign data."""

import base64
import copy
import json
import logging
import threading
from pathlib import Path

import jwt
import pytest
from click.testing import CliRunner

from attestix import config
from attestix.auth.crypto import (
    encrypt_signing_key_file,
    load_or_create_signing_key,
    public_key_to_did_key,
)
from attestix.auth.ssrf import validate_and_pin_url
from attestix.cli import cli

pytestmark = pytest.mark.usefixtures("unregistered_delegators")


def _issue(credential_service, agent_id="agent", **kw):
    return credential_service.issue_credential(
        agent_id=agent_id, credential_type="Test", issuer_name="i", claims={}, **kw
    )


# --- on-chain anchors -------------------------------------------------------

def test_anchor_for_another_hash_is_not_verified(blockchain_service_mock):
    blockchain_service_mock.anchor_artifact("aa" * 32, "identity", "x")
    assert blockchain_service_mock.verify_anchor("aa" * 32)["verified"] is True
    data = config.load_anchors()
    data["anchors"][0]["artifact_hash"] = "bb" * 32
    config.save_anchors(data)
    assert blockchain_service_mock.verify_anchor("bb" * 32)["verified"] is False


@pytest.mark.parametrize("index,value", [(4, 1700000001), (7, "0x" + "22" * 20)])
def test_revoked_or_foreign_attestation_is_not_verified(blockchain_service_mock, index, value):
    blockchain_service_mock.anchor_artifact("aa" * 32, "identity", "x")
    call = blockchain_service_mock._eas_contract.functions.getAttestation.return_value.call
    row = call()
    row[index] = value
    call.side_effect = lambda: row
    assert blockchain_service_mock.verify_anchor("aa" * 32)["verified"] is False


# --- revocation -------------------------------------------------------------

def test_erasing_an_agent_keeps_its_revocations(identity_service, credential_service, delegation_service):
    agent = identity_service.create_identity("A", "mcp", capabilities=["read"])["agent_id"]
    credential = _issue(credential_service, agent)
    credential_service.revoke_credential(credential["id"], "r")
    delegation = delegation_service.create_delegation(agent, "B", ["read"])
    delegation_service.revoke_delegation(delegation["delegation"]["jti"], "r")

    identity_service.purge_agent_data(agent)
    identity_service.purge_agent_data(agent)

    assert credential_service.verify_credential_external(credential)["valid"] is False
    assert delegation_service.verify_delegation(delegation["token"])["valid"] is False
    assert agent not in config.CREDENTIALS_FILE.read_text() + config.DELEGATIONS_FILE.read_text()


def test_corrupt_store_never_reinstates_a_revoked_credential(credential_service):
    credential = _issue(credential_service)
    credential_service.revoke_credential(credential["id"], "r")
    config.CREDENTIALS_FILE.write_text("{broken")
    for _ in range(2):
        assert not credential_service.verify_credential_external(credential).get("valid")
    assert config.CREDENTIALS_FILE.read_text() == "{broken"


def test_embedded_revoked_status_is_honoured(credential_service):
    credential = copy.deepcopy(_issue(credential_service))
    credential["credentialStatus"]["revoked"] = True
    assert credential_service.verify_credential_external(credential)["valid"] is False


# --- delegation chains ------------------------------------------------------

def test_only_the_parent_audience_can_delegate_further(delegation_service):
    root = delegation_service.create_delegation("A", "B", ["read"])
    assert "token" in delegation_service.create_delegation("B", "C", ["read"], parent_token=root["token"])
    stolen = delegation_service.create_delegation("C", "D", ["read"], parent_token=root["token"])
    assert "token" not in stolen


@pytest.mark.parametrize("claim,value", [("delegator", "C"), ("att", ["read", "admin"])])
def test_broken_chain_minted_earlier_is_rejected(delegation_service, claim, value):
    import jwt
    root = delegation_service.create_delegation("A", "B", ["read"])
    child = delegation_service.create_delegation("B", "D", ["read"], parent_token=root["token"])
    claims = jwt.decode(child["token"], options={"verify_signature": False})
    claims[claim] = value
    from attestix.services.delegation_service import _jws
    forged = _jws(claims, delegation_service._signer)
    assert delegation_service.verify_delegation(child["token"])["valid"] is True
    assert delegation_service.verify_delegation(forged)["valid"] is False


# --- action-log chain -------------------------------------------------------

@pytest.mark.parametrize("row,change", [
    (25, {"input_summary": "x"}),
    (5, {"input_summary": "x", "prev_hash": None}),
    (29, {"signature": "AAAA"}),
])
def test_cli_audit_detects_any_changed_row(provenance_service, row, change):
    for i in range(30):
        provenance_service.log_action("ag", "inference" if i % 2 else "data_access", input_summary=str(i))
    for args in ([], ["--action-type", "inference"], ["--limit", "1"]):
        result = CliRunner().invoke(cli, ["audit", "ag", *args])
        assert result.exit_code == 0 and "VERIFIED" in result.output
    data = config.load_provenance()
    for key, value in change.items():
        if value is None:
            data["audit_log"][row].pop(key)
        else:
            data["audit_log"][row][key] = value
    config.save_provenance(data)
    result = CliRunner().invoke(cli, ["audit", "ag"])
    assert result.exit_code == 1 and "VERIFIED" not in result.output


# --- keys -------------------------------------------------------------------

def test_concurrent_first_use_agrees_on_one_identity(tmp_path):
    seen, barrier = [], threading.Barrier(12)

    def start():
        barrier.wait()
        seen.append(load_or_create_signing_key(tmp_path / "key.json")[1])

    threads = [threading.Thread(target=start) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(seen) == 12 and len(set(seen)) == 1


def test_corrupt_keypair_file_is_not_overwritten(did_service, tmp_attestix):
    did_service.create_did_key()
    keypairs = tmp_attestix / ".keypairs.json"
    keypairs.write_text("{broken")
    assert "error" in did_service.create_did_key()
    assert keypairs.read_text() == "{broken"


def test_did_web_keys_with_a_shared_path_prefix_are_both_kept(did_service, tmp_attestix):
    did_service.create_did_web("example.com", "agents/foo-agent-1")
    did_service.create_did_web("example.com", "agents/foo-agent-2")
    assert len(json.loads((tmp_attestix / ".keypairs.json").read_text())) == 2


@pytest.mark.parametrize("name", ["ATTESTIX_KEY_PASSWORD", "ATTESTIX_KEY_PASSPHRASE"])
def test_both_password_names_encrypt_private_keys(monkeypatch, tmp_attestix, did_service, name):
    monkeypatch.setenv(name, "a long test value")
    key_file = tmp_attestix / "key.json"
    did = load_or_create_signing_key(key_file)[1]
    did_service.create_did_key()
    assert "private_key_b64" not in key_file.read_text() + (tmp_attestix / ".keypairs.json").read_text()
    monkeypatch.delenv(name)
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", "a long test value")
    assert load_or_create_signing_key(key_file)[1] == did


def test_plaintext_key_still_loads_warns_and_can_be_encrypted(monkeypatch, tmp_path, caplog):
    key_file = tmp_path / "key.json"
    did = load_or_create_signing_key(key_file)[1]
    monkeypatch.setenv("ATTESTIX_KEY_PASSPHRASE", "a long test value")
    with caplog.at_level(logging.WARNING):
        assert load_or_create_signing_key(key_file)[1] == did
    assert "UNENCRYPTED" in caplog.text
    assert encrypt_signing_key_file(key_file) is True
    assert "private_key_b64" not in key_file.read_text()
    assert load_or_create_signing_key(key_file)[1] == did
    assert encrypt_signing_key_file(key_file) is False


# --- outbound requests ------------------------------------------------------

@pytest.mark.parametrize("host", ["100.100.100.200", "100.64.0.1", "224.0.0.1", "[fec0::1]", "169.254.169.254"])
def test_non_public_addresses_are_blocked(host):
    error, pinned = validate_and_pin_url(f"https://{host}/")
    assert error and not pinned


def test_public_address_is_allowed():
    assert validate_and_pin_url("https://1.1.1.1/")[0] is None


# --- holder and duplicate keys ----------------------------------------------

def test_parent_token_taken_from_a_child_fails_the_audience_check(delegation_service):
    root = delegation_service.create_delegation("A", "B", ["read", "write"])
    child = delegation_service.create_delegation("B", "C", ["read"], parent_token=root["token"])
    result = delegation_service.verify_delegation(child["token"], expected_audience="C")
    assert result["valid"] is True and result["audience_checked"] is True
    taken = result["proof_chain"][0]
    assert delegation_service.verify_delegation(taken, expected_audience="C")["valid"] is False
    assert delegation_service.verify_delegation(taken)["audience_checked"] is False


def _with_duplicate_role(credential_service):
    credential = credential_service.issue_credential(
        agent_id="a", credential_type="Test", issuer_name="i", claims={"role": "reader"}
    )
    text = json.dumps(credential)
    return text, text.replace('"role": "reader"', '"role": "admin", "role": "reader"')


def test_mcp_tool_rejects_duplicate_json_keys(credential_service):
    import asyncio
    from attestix.main import mcp
    good, bad = _with_duplicate_role(credential_service)

    def verify(text):
        tool = mcp._tool_manager.get_tool("verify_credential_external").fn
        return json.loads(asyncio.run(tool(credential_json=text)))

    assert verify(good)["valid"] is True
    assert "error" in verify(bad)


def test_rest_rejects_duplicate_json_keys(credential_service):
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    client = TestClient(app)
    good, bad = _with_duplicate_role(credential_service)
    # FastAPI 0.139 lists included routers in app.routes without a name.
    route = app.url_path_for("verify_credential_external")
    assert client.post(route, content='{"credential": %s}' % good, headers={"content-type": "application/json"}).json()["valid"] is True
    assert client.post(route, content='{"credential": %s}' % bad, headers={"content-type": "application/json"}).status_code == 400


def test_bundle_rows_with_duplicate_keys_fail_verification(tmp_path, identity_service):
    import dataclasses
    import hashlib
    from attestix.portability.bundle_reader import read_bundle
    from attestix.portability.bundle_writer import write_bundle
    identity_service.create_identity("A", "mcp")
    write_bundle(tmp_path / "b.tar.gz")
    bundle = read_bundle(tmp_path / "b.tar.gz")
    assert bundle.verify() == (True, [])
    body = bundle.raw_payloads["identities.jsonl"].replace(b'{"', b'{"name":"x","', 1)
    bundle.raw_payloads["identities.jsonl"] = body
    bundle.tables["identities"] = dataclasses.replace(
        bundle.tables["identities"], sha256=hashlib.sha256(body).hexdigest()
    )
    assert bundle.verify()[0] is False


# --- nothing checked, or not known, is not a pass ---------------------------

def test_presentation_without_credentials_is_not_valid(credential_service, sample_agent_id):
    credential = _issue(credential_service, sample_agent_id)
    make = credential_service.create_verifiable_presentation
    verify = credential_service.verify_presentation
    assert verify(make(sample_agent_id, [credential["id"]]))["valid"] is True
    result = verify(make(sample_agent_id, []))
    assert result["checks"]["vp_signature_valid"] is True and result["valid"] is False


def test_unknown_revocation_state_is_reported_as_unknown(credential_service, delegation_service):
    # Legacy suite: the issuer's own status list (VC 2.0) answers instead.
    credential = _issue(credential_service, vc_version="1.1")
    token = delegation_service.create_delegation("A", "B", ["read"])["token"]
    assert credential_service.verify_credential_external(credential)["revocation_status"] == "not_revoked"
    assert delegation_service.verify_delegation(token)["revocation_status"] == "not_revoked"
    for store in (config.CREDENTIALS_FILE, config.DELEGATIONS_FILE):
        store.unlink()
        store.with_name(store.name + ".journal").unlink(missing_ok=True)
    (config.DATA_DIR / "attestix.journal").unlink(missing_ok=True)  # 0.7.0: the shared WAL
    result = credential_service.verify_credential_external(credential)
    assert result["revocation_status"] == "unknown" and result["checks"]["not_revoked"] is None
    assert result["issuer"] == credential["issuer"]["id"]
    # 0.7.0: fails closed by default; with the opt-out it is reported as unknown.
    refused = delegation_service.verify_delegation(token)
    assert refused["valid"] is False and refused["reason_code"] == "revocation_status_indeterminate"
    assert delegation_service.verify_delegation(token, on_unknown_revocation="accept")["revocation_status"] == "unknown"


@pytest.mark.parametrize("vc_version", ["2.0", "1.1"])
@pytest.mark.parametrize("status,valid", [("valid", True), ("revoked", False)])
def test_imported_credential_keeps_its_signature_and_revocation(credential_service, status, valid, vc_version):
    from attestix.portability.importer import _row_credential
    credential = _issue(credential_service, vc_version=vc_version)
    row = {"id": "row", "workspace_id": "ws", "status": status, "vc_jsonld": credential}
    config.save_credentials({"credentials": [{**_row_credential(row), "tenant_id": "default"}]})
    result = credential_service.verify_credential(credential["id"])
    assert result["checks"]["signature_valid"] is True
    assert result["valid"] is valid
    assert credential_service.verify_credential_external(credential)["valid"] is valid


def _import(credential, status, tmp_path, name):
    from attestix.portability.bundle_reader import read_bundle
    from attestix.portability.importer import Importer
    from tests.fixtures.bundles.generate_sample_bundle import write_bundle

    path = tmp_path / f"{name}.tar.gz"
    write_bundle(path, tables=[("credentials", [{
        "id": name, "workspace_id": "w", "status": status, "revoked_at": None,
        "vc_jsonld": credential,
    }])])
    Importer().run(read_bundle(path), force=True)


def _assert_revoked(credential_service, credential):
    by_id = credential_service.verify_credential(credential["id"])
    assert by_id["valid"] is False and by_id["checks"]["not_revoked"] is False
    external = credential_service.verify_credential_external(credential)
    assert external["valid"] is False and external["revocation_status"] == "revoked"
    vp = credential_service.create_verifiable_presentation("agent", [credential["id"]])
    assert credential_service.verify_presentation(vp)["valid"] is False
    assert credential_service.list_credentials(valid_only=True) == []


@pytest.mark.parametrize("order", [("active", "revoked"), ("revoked", "active")])
def test_second_import_does_not_hide_a_cloud_revocation(credential_service, tmp_path, order):
    credential = _issue(credential_service)
    data = config.load_credentials()
    data["credentials"] = []
    config.save_credentials(data)
    for number, status in enumerate(order):
        _import(credential, status, tmp_path, f"c{number}")
    _assert_revoked(credential_service, credential)


def test_import_after_local_revocation_and_purge_stays_revoked(
    identity_service, credential_service, tmp_path,
):
    credential = _issue(credential_service)
    credential_service.revoke_credential(credential["id"], "r")
    _import(credential, "active", tmp_path, "c1")
    _assert_revoked(credential_service, credential)
    identity_service.purge_agent_data("agent")
    _import(credential, "active", tmp_path, "c2")
    _assert_revoked(credential_service, credential)


def test_listed_import_verifies(credential_service, tmp_path):
    credential = _issue(credential_service)
    data = config.load_credentials()
    data["credentials"] = []
    config.save_credentials(data)
    _import(credential, "active", tmp_path, "c1")
    listed, = credential_service.list_credentials()
    assert credential_service.verify_credential_external(listed)["valid"] is True


@pytest.mark.parametrize("status,valid", [
    ([{"type": "X"}], True), ([{"type": "X"}, {"revoked": True}], False), ("text", True),
])
def test_status_that_is_not_an_object(credential_service, status, valid):
    # Legacy suite: VC 2.0 signs credentialStatus, so any edit fails its proof.
    credential = {**_issue(credential_service, vc_version="1.1"), "credentialStatus": status}
    assert credential_service.verify_credential_external(credential)["valid"] is valid


def test_revocation_is_kept_when_the_status_is_a_list(
    identity_service, credential_service, tmp_path,
):
    credential = {**_issue(credential_service), "credentialStatus": [{"type": "X"}]}
    _import(credential, "revoked", tmp_path, "c1")
    data = config.load_credentials()
    data["credentials"][-1]["credentialStatus"] = [{"type": "X"}, {"revoked": True}]
    config.save_credentials(data)
    _assert_revoked(credential_service, credential)
    listed = CliRunner().invoke(cli, ["credential", "--list", "--agent-id", "agent"])
    assert listed.exit_code == 0 and "ACTIVE" not in listed.output
    status = CliRunner().invoke(cli, ["status", "--json"])
    assert json.loads(status.output)["credentials_active"] == 0
    assert "error" not in identity_service.purge_agent_data("agent")
    assert credential["id"] in config.load_credentials()["revoked_ids"]


def test_second_row_does_not_hide_a_revoked_identity(identity_service):
    agent = identity_service.create_identity("A", "mcp")
    data = config.load_identities()
    data["agents"].append({"agent_id": agent["agent_id"], "revoked": True})
    config.save_identities(data)
    assert identity_service.verify_identity(agent["agent_id"])["valid"] is False


# --- delegation tokens: vectors shared with the SDKs ------------------------

CHAINS = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "chain-links.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("name,chain,valid", [
    *((c["name"], c["chain"], c["reason"] is None) for c in CHAINS["cases"]
      # One token holds its whole chain, so no separate parent can be unlinked.
      if "listed parent" not in (c["reason"] or "")),
    *((c["name"], c["chain"], c["valid"]) for c in CHAINS["malformed"]),
])
def test_shared_chain_vectors(delegation_service, name, chain, valid):
    delegation_service._server_did = CHAINS["issuer"]
    # Shared offline vectors: no store has their tokens, so revocation is
    # unknown by construction and accepted explicitly (signature, time and
    # attenuation verdicts are what the vectors pin).
    result = delegation_service.verify_delegation(chain[-1], on_unknown_revocation="accept")
    assert result["valid"] is valid, result


PRESENTATIONS = [v for v in json.loads(
    (Path(__file__).parents[2] / "spec" / "verify" / "v1" / "vectors.json").read_text(encoding="utf-8")
)["vectors"] if v["kind"] == "verify_presentation"]


@pytest.mark.parametrize("vector", PRESENTATIONS, ids=[v["id"] for v in PRESENTATIONS])
def test_shared_presentation_vectors(credential_service, vector):
    """The JS verifier gives the same verdicts on these with trustedSigners."""
    credential_service._server_did = vector["input"]["trusted_signers"][0]
    result = credential_service.verify_presentation(
        vector["input"]["presentation"],
        expected_challenge=vector["input"].get("expected_challenge"),
        expected_domain=vector["input"].get("expected_domain"),
    )
    assert result["valid"] is vector["expected"]["valid"], result


@pytest.mark.parametrize("capabilities", [None, "read", ["read", 5], [None], {"read": 1}])
def test_capabilities_that_are_not_strings_are_not_signed(delegation_service, capabilities):
    assert "error" in delegation_service.create_delegation("a", "b", capabilities)
    assert config.load_delegations()["delegations"] == []


def test_fractional_lifetime_gives_an_integer_expiry(delegation_service):
    token = delegation_service.create_delegation("a", "b", ["read"], expiry_hours=0.5)["token"]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert type(claims["exp"]) is int and claims["exp"] - claims["iat"] == 1800
