"""Issue with key A, rotate to key B on another provider, old artifacts verify.

Key B is a Vault Transit key when ATTESTIX_TEST_VAULT_ADDR/_TOKEN are set (the
release run), else a second local key file (and the test says so).
"""

import base64
import json
import os
import time
import urllib.request
import uuid

import pytest

PW = "rotation test password"



@pytest.fixture(autouse=True)
def _unknown_delegators(monkeypatch):
    # These tests delegate between plain names, not registered agents.
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")

def _new_key_ref(tmp, monkeypatch):
    addr, token = os.environ.get("ATTESTIX_TEST_VAULT_ADDR"), os.environ.get("ATTESTIX_TEST_VAULT_TOKEN")
    if addr and token:
        name = f"e2e-b-{uuid.uuid4().hex[:6]}"
        for path, body in (("sys/mounts/transit", {"type": "transit"}), (f"transit/keys/{name}", {"type": "ed25519"})):
            req = urllib.request.Request(f"{addr}/v1/{path}", json.dumps(body).encode(), method="POST",
                                         headers={"X-Vault-Token": token})
            try:
                urllib.request.urlopen(req, timeout=10).read()
            except Exception:
                pass
        monkeypatch.setenv("VAULT_ADDR", addr)
        monkeypatch.setenv("VAULT_TOKEN", token)
        monkeypatch.setenv("ATTESTIX_VAULT_ALLOW_HTTP", "1")  # dev server on a test network
        return f"vault-transit://{name}", "vault-transit"
    print("NOTE: no Vault configured; key B is a second local key file")
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    return f"local:{(tmp / 'key_b.json').as_posix()}", "local"


def _claims(token):
    return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))


def _services():
    from attestix.services.credential_service import CredentialService
    from attestix.services.delegation_service import DelegationService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService

    return IdentityService(), CredentialService(), DelegationService(), ProvenanceService()


def test_rotation_keeps_old_artifacts_valid(tmp_attestix, monkeypatch):
    from attestix.services.delegation_service import _jws
    from attestix.signing import KeyProviderError, PURPOSES, select_signer
    from attestix.signing import history

    # Key A: the 0.6 default (one local key for every purpose).
    ids, creds, deleg, prov = _services()
    key_a = select_signer(purpose="log")
    agent = ids.create_identity("rot-agent", "manual", capabilities=["read"])["agent_id"]
    cred = creds.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={"x": 1})
    token = deleg.create_delegation("A", "B", ["read"])["token"]
    prov.log_action(agent, "inference", input_summary="by A")
    assert prov.verify_audit_trail(agent)["valid"] is True

    # Rotate every purpose to key B on another provider.
    ref, provider = _new_key_ref(tmp_attestix, monkeypatch)
    from attestix.signing import ProviderSigner, _open, resolve_reference

    r, opts, _ = resolve_reference(None, {"signer": ref})
    key_b = ProviderSigner(_open(r, opts, None, "config"), reference=r)
    assert key_b.provider == provider and key_b.did != key_a.did
    entry = history.rotate(key_a, key_b, PURPOSES)
    assert set(entry["signatures"]) == {history.load()[0]["kid"], entry["kid"]}

    # Until the configuration names B, signing refuses (no silent use of A).
    with pytest.raises(KeyProviderError, match="not the current"):
        select_signer(purpose="log")
    monkeypatch.setenv("ATTESTIX_SIGNER", ref)
    from attestix.services.cache import clear_cache

    clear_cache()
    ids, creds, deleg, prov = _services()
    assert ids.server_did == key_b.did

    # Everything A issued still verifies.
    assert ids.verify_identity(agent)["valid"] is True
    assert creds.verify_credential(cred["id"])["valid"] is True
    assert deleg.verify_delegation(token)["valid"] is True
    assert prov.verify_audit_trail(agent)["valid"] is True

    # New artifacts carry B, and chain onto A's.
    agent2 = ids.create_identity("rot-agent-2", "manual")
    assert agent2["issuer"]["did"] == key_b.did
    token2 = deleg.create_delegation("B", "C", ["read"], parent_token=token)["token"]
    assert _claims(token2)["iss"] == key_b.did
    assert deleg.verify_delegation(token2)["valid"] is True
    prov.log_action(agent, "inference", input_summary="by B")
    trail = prov.verify_audit_trail(agent)
    assert trail["valid"] is True, trail
    cred2 = creds.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={})
    assert cred2["issuer"]["id"] == key_b.did if isinstance(cred2["issuer"], dict) else cred2["issuer"] == key_b.did

    # Out of window: A signing after the rotation is refused.
    late = _claims(token)
    late.update(iat=int(time.time()) + 1, nbf=int(time.time()), jti="late-a")
    assert deleg.verify_delegation(_jws(late, key_a))["valid"] is False

    # The CLI view lists both keys with A closed.
    rows = history.describe()
    a_rows = [x for x in rows if x["did"] == key_a.did]
    assert len(a_rows) == 4 and all(x["valid_to"] for x in a_rows)


def test_tampered_history_is_refused(tmp_attestix, monkeypatch):
    from attestix.signing import PURPOSES, select_signer
    from attestix.signing import history

    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    key_a = select_signer(purpose="delegation")
    from attestix.signing import ProviderSigner
    import attestix_core

    key_b = ProviderSigner(attestix_core.keys.open_local(str(tmp_attestix / "b.json"), PW, "EdDSA"))
    history.rotate(key_a, key_b, ["delegation"])
    path = history.history_path()
    good = path.read_text()
    assert history.load() is not None

    def refused(mutate):
        doc = json.loads(good)
        mutate(doc["entries"])
        path.write_text(json.dumps(doc))
        with pytest.raises(history.KeyHistoryError):
            history.load()

    refused(lambda e: e[1].update(valid_from="2000-01-01T00:00:00+00:00"))  # backdate B
    refused(lambda e: e[0].update(purposes=["log"]))                          # narrow A
    refused(lambda e: e.pop(0))                                               # drop genesis
    refused(lambda e: e[1]["signatures"].pop(e[0]["kid"]))                    # no outgoing signature
    refused(lambda e: e.reverse())
    # A third key added without the outgoing key's signature.
    key_c = ProviderSigner(attestix_core.keys.open_local(str(tmp_attestix / "c.json"), PW, "EdDSA"))

    def forge(e):
        new = history._entry(key_c, 2, history._digest(e[1]), ["delegation"], "2030-01-01T00:00:00+00:00", e[1]["kid"])
        new["signatures"] = {new["kid"]: key_c.sign(new)}
        e.append(new)

    refused(forge)

    # A verifier fed a tampered history reports the token invalid.
    path.write_text(good)
    monkeypatch.setenv("ATTESTIX_SIGNER_DELEGATION", f"local:{(tmp_attestix / 'b.json').as_posix()}")
    from attestix.services.delegation_service import DelegationService

    d = DelegationService()
    tok = d.create_delegation("A", "B", ["read"])["token"]
    assert d.verify_delegation(tok)["valid"] is True
    doc = json.loads(good)
    doc["entries"][1]["valid_from"] = "2099-01-01T00:00:00+00:00"
    path.write_text(json.dumps(doc))
    assert d.verify_delegation(tok)["valid"] is False


def test_history_root_pin(tmp_attestix, monkeypatch):
    from attestix.signing import history, select_signer
    import attestix_core
    from attestix.signing import ProviderSigner

    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    a = select_signer(purpose="log")
    b = ProviderSigner(attestix_core.keys.open_local(str(tmp_attestix / "b.json"), PW, "EdDSA"))
    history.rotate(a, b, ["log"])
    assert history.load(root=a.did)
    with pytest.raises(history.KeyHistoryError, match="pinned"):
        history.load(root=b.did)
