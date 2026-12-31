"""Work guards for offline credential verification (benchmark P1).

verify_credential_external deep-copied the whole credential store for one
revocation lookup (about 30 ms with 1,000 stored credentials), decoded the
issuer did:key on every call and built the canonical form in pure Python.
"""

import time
from statistics import median

import pytest

from attestix import config
from attestix.auth import crypto
from attestix.storage import file_repository
from attestix.storage.file_repository import FileRepository

pytestmark = pytest.mark.perf


def _count(monkeypatch, owner, name):
    calls = []
    real = getattr(owner, name)

    def counted(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, counted)
    return calls


def _issue(identity_service, credential_service, **kwargs):
    agent = identity_service.create_identity("agent", "manual")["agent_id"]
    return credential_service.issue_credential(
        agent_id=agent, credential_type="AgentAuthorization", issuer_name="ops",
        claims={"grant": "payments:send"}, **kwargs,
    )


@pytest.fixture
def legacy(identity_service, credential_service):
    return _issue(identity_service, credential_service, vc_version="1.1")


def _fill_store(n=2000):
    data = config.load_credentials()
    row = data["credentials"][0]
    data["credentials"] += [{**row, "id": f"urn:uuid:filler-{i}"} for i in range(n)]
    config.save_credentials(data)


def _no_store_copy(copies):
    return not any(isinstance(a[0], dict) and a[0].get("credentials") for a in copies)


def test_legacy_verify_reads_the_store_once_without_copying(monkeypatch, legacy, credential_service):
    _fill_store()
    reads = _count(monkeypatch, FileRepository, "_cached_document")
    copies = _count(monkeypatch, file_repository, "deepcopy")
    result = credential_service.verify_credential_external(legacy)
    assert result["valid"] and result["checks"]["not_revoked"] is True
    # 0.7.0: at most one read, none while the store is unchanged (stat-validated cache).
    assert len(reads) <= 1 and _no_store_copy(copies)


def test_vc2_verify_reads_the_store_once_without_copying(monkeypatch, identity_service, credential_service):
    credential = _issue(identity_service, credential_service)
    _fill_store()
    lists = {credential["credentialStatus"]["statusListCredential"]: credential_service.status_list_credential()}
    reads = _count(monkeypatch, FileRepository, "_cached_document")
    copies = _count(monkeypatch, file_repository, "deepcopy")
    assert credential_service.verify_credential_external(credential, status_lists=lists)["valid"]
    # 0.7.0: at most one read, none while the store is unchanged (stat-validated cache).
    assert len(reads) <= 1 and _no_store_copy(copies)


def test_the_issuer_did_key_is_decoded_once(monkeypatch, legacy, credential_service):
    decodes = _count(monkeypatch, crypto.base58, "b58decode")
    for _ in range(3):
        assert credential_service.verify_credential_external(legacy)["valid"]
    assert len(decodes) <= 1


def test_the_canonical_form_is_built_in_the_rust_core(monkeypatch, legacy, credential_service):
    python_walks = _count(monkeypatch, crypto, "_normalize_for_signing")
    assert credential_service.verify_credential_external(legacy)["valid"]
    assert python_walks == []


def test_verify_with_a_large_store_stays_well_under_the_old_10_ms(legacy, credential_service):
    # 0.6.0: about 60 ms with 2,000 stored credentials. The fix does not copy
    # the store, so only the scan for the id remains.
    _fill_store()
    times = []
    for _ in range(30):
        start = time.perf_counter()
        assert credential_service.verify_credential_external(legacy)["valid"]
        times.append(time.perf_counter() - start)
    # Before the fix this took about 60 ms; 5 ms leaves room for a shared CI host.
    assert median(times) < 0.005, median(times)
