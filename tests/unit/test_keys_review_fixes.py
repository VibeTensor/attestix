"""Regression tests for the 0.7.0 key review (findings 2, 3, 4, 6)."""

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import attestix_core
import pytest

from attestix.signing import ProviderSigner, select_signer
from attestix.signing import history
from attestix.signing.providers import HybridSigner

PW = "review fixes password"
KEYS = attestix_core.keys


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    monkeypatch.setenv("ATTESTIX_ALLOW_UNKNOWN_DELEGATORS", "1")


def _local(tmp, name, alg="EdDSA"):
    return ProviderSigner(KEYS.open_local(str(tmp / name), PW, alg))


def _claims(token):
    return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))


def _hybrid_ref(tmp, monkeypatch, classical_file, pq_file):
    monkeypatch.setenv("ATTESTIX_SIGNER_DELEGATION", f"local:{(tmp / classical_file).as_posix()}")
    monkeypatch.setenv("ATTESTIX_SIGNER_DELEGATION_PQ", f"local:{(tmp / pq_file).as_posix()}")


# --- finding 2: delegation issuer key ------------------------------------------

def test_classical_only_signature_of_a_hybrid_key_is_refused(tmp_attestix, monkeypatch):
    from attestix.services.delegation_service import DelegationService, _jws

    k0 = select_signer(purpose="delegation")
    hybrid = HybridSigner(_local(tmp_attestix, "k1.json"), _local(tmp_attestix, "pq.json", "ML-DSA-65"))
    history.rotate(k0, hybrid, ["delegation"])
    _hybrid_ref(tmp_attestix, monkeypatch, "k1.json", "pq.json")
    d = DelegationService()
    assert d._signer.alg == "attestix-hybrid-EdDSA+ML-DSA-65-v1"
    # iat before the hybrid's window, signed by its classical half only.
    claims = _claims(d.create_delegation("A", "B", ["read"])["token"])
    claims.update(iat=int(time.time()) - 3600, nbf=int(time.time()) - 3600, jti="classical-only")
    assert d.verify_delegation(_jws(claims, hybrid._classical))["valid"] is False


def test_token_with_another_iss_is_refused(tmp_attestix):
    from attestix.services.delegation_service import DelegationService, _jws

    d = DelegationService()
    claims = _claims(d.create_delegation("A", "B", ["read"])["token"])
    claims.update(iss="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", jti="other-iss")
    assert d.verify_delegation(_jws(claims, d._signer))["valid"] is False


def test_rotated_out_key_is_refused_for_new_tokens(tmp_attestix):
    from attestix.services.delegation_service import DelegationService

    old_service = DelegationService()  # a long-running process that still holds k0
    history.rotate(old_service._signer, _local(tmp_attestix, "k1.json"), ["delegation"])
    time.sleep(1.1)  # past the one-second iat slack of the rotation
    late = old_service.create_delegation("A", "B", ["read"])["token"]
    assert old_service.verify_delegation(late)["valid"] is False


# --- finding 3: presentations ----------------------------------------------------

def test_presentation_by_a_retired_key_with_backdated_created_is_refused(tmp_attestix, monkeypatch):
    from attestix.services.cache import clear_cache
    from attestix.services.credential_service import CredentialService

    old = CredentialService()
    cred = old.issue_credential(agent_id="did:key:z6MkX", credential_type="T", issuer_name="i", claims={})
    history.rotate(old._signer, _local(tmp_attestix, "k1.json"), ["credentials"])
    vp = old.create_verifiable_presentation("did:key:z6MkX", [cred["id"]])  # retired key, signed now
    vp["proof"]["created"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()  # not signed
    monkeypatch.setenv("ATTESTIX_SIGNER_CREDENTIALS", f"local:{(tmp_attestix / 'k1.json').as_posix()}")
    clear_cache()
    assert CredentialService().verify_presentation(vp)["checks"]["vp_signature_valid"] is False


# --- finding 4: resolve by purpose, time and key id --------------------------------

def test_old_checkpoints_keep_their_classical_key_after_a_hybrid_rotation(tmp_attestix, monkeypatch):
    from attestix.services.provenance_service import ProvenanceService

    p = ProvenanceService()
    assert "error" not in p.log_action("agent-r", "inference", input_summary="before")
    k0 = p._signer
    hybrid = HybridSigner(k0, _local(tmp_attestix, "pq.json", "ML-DSA-65"))  # same classical key and DID
    history.rotate(k0, hybrid, ["log"])
    monkeypatch.setenv("ATTESTIX_SIGNER_LOG_PQ", f"local:{(tmp_attestix / 'pq.json').as_posix()}")
    p2 = ProvenanceService()
    assert p2._signer.alg == "attestix-hybrid-EdDSA+ML-DSA-65-v1" and p2._signer.did == k0.did
    assert p2.verify_audit_trail("agent-r")["valid"] is True
    assert "error" not in p2.log_action("agent-r", "inference", input_summary="after")
    assert p2.verify_audit_trail("agent-r")["valid"] is True


def test_rotate_picks_the_current_entry_when_dids_repeat(tmp_attestix):
    k0 = select_signer(purpose="log")
    hybrid = HybridSigner(k0, _local(tmp_attestix, "pq.json", "ML-DSA-65"))
    history.rotate(k0, hybrid, ["log"])
    k2 = _local(tmp_attestix, "k2.json")
    entry = history.rotate(hybrid, k2, ["log"])
    entries = history.load()
    assert entry["supersedes"] == entries[1]["kid"] != entries[0]["kid"]
    assert history.current("log")["did"] == k2.did


def test_a_stale_registry_key_does_not_override_the_services_own_key(tmp_attestix, monkeypatch):
    from attestix.services.provenance_service import ProvenanceService

    classical = select_signer(purpose="log")
    monkeypatch.setenv("ATTESTIX_SIGNER_LOG_PQ", f"local:{(tmp_attestix / 'pq.json').as_posix()}")
    select_signer(purpose="log")  # registers the hybrid under the same purpose and DID
    p = ProvenanceService(signer=classical)
    p.log_action("agent-s", "inference", input_summary="classical")
    assert p.verify_audit_trail("agent-s")["valid"] is True


# --- finding 6: a broken [keys] table must not disable the history pin -------------

def test_settings_error_is_not_swallowed(tmp_attestix):
    from attestix.settings import SettingsError

    k0 = select_signer(purpose="log")
    history.rotate(k0, _local(tmp_attestix, "k1.json"), ["log"])
    (tmp_attestix / "attestix.toml").write_text('[keys]\nhistory_root = "did:key:zX"\nbogus = 1\n', encoding="utf-8")
    with pytest.raises(SettingsError):
        history.trusted_key(k0.did, datetime.now(timezone.utc), "log", k0.did)


# --- finding 5: Vault over plain http ------------------------------------------------

def test_vault_plain_http_to_a_remote_host_is_refused():
    with pytest.raises(RuntimeError, match="^invalid:.*https"):
        KEYS.vault_transit("http://vault.example:8200", "t", "k")
    with pytest.raises(RuntimeError, match="^unavailable:"):
        KEYS.vault_transit("http://127.0.0.1:9", "t", "k")
