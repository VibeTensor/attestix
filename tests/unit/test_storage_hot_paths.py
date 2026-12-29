"""Benchmark V2 hot paths: verify without a locked full-store read, appends
without reading the whole log, and compare-and-set record updates. Every case
keeps the same tamper detection as before."""

import json
import os
import random
import subprocess
import sys
from pathlib import Path

import attestix_core
import pytest

from attestix import config
from attestix.audit import checkpoint as cp
from attestix.storage.repository import ConflictError

ROOT = Path(__file__).resolve().parents[2]


def _child(code, data_dir, **env):
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                         env={**os.environ, "ATTESTIX_DATA_DIR": str(data_dir), **env}, cwd=ROOT)
    assert out.returncode == 0, out.stderr[-3000:]
    return out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""


ISSUE = """
import json
from attestix.services import CredentialService, IdentityService
agent = IdentityService().create_identity("a", "manual")["agent_id"]
print(json.dumps(CredentialService().issue_credential(agent_id=agent, credential_type="T", issuer_name="i",
                                                      claims={"k": 1}, vc_version="{v}")))
"""


def _refuse_locks_and_whole_reads(monkeypatch, repo):
    def no(*a, **k):
        raise AssertionError("a locked or whole-document read on a hot path")

    monkeypatch.setattr(type(repo), "transaction", no)
    for name in ("load_document", "peek_document", "list"):
        monkeypatch.setattr(repo, name, no)


@pytest.mark.parametrize("version", ["2.0", "1.1"])
def test_outsider_verify_takes_no_lock_and_reads_no_document(tmp_attestix, tmp_path, monkeypatch, version):
    """The Benchmark V2 outsider cell: an empty local store, the issuer elsewhere."""
    cred = json.loads(_child(ISSUE.replace("{v}", version), tmp_path / "issuer"))
    from attestix.services.credential_service import CredentialService

    svc = CredentialService()
    assert svc.verify_credential_external(cred)["valid"] is True
    _refuse_locks_and_whole_reads(monkeypatch, config._repo())
    for _ in range(3):
        result = svc.verify_credential_external(cred)
        assert result["valid"] is True, result


REVOKE = """
from attestix.services import CredentialService
print(CredentialService().revoke_credential("{cid}", "by process B"))
"""


@pytest.mark.parametrize("backend", ["file", "sqlite"])
@pytest.mark.parametrize("version", ["2.0", "1.1"])
def test_revocation_by_another_process_is_seen_by_the_next_verify(tmp_attestix, monkeypatch, backend, version):
    env = {} if backend == "file" else {"ATTESTIX_STORAGE": "sqlite"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    config._repository = None
    from attestix.services import CredentialService, IdentityService

    agent = IdentityService().create_identity("a", "manual")["agent_id"]
    svc = CredentialService()
    cred = svc.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={}, vc_version=version)
    for _ in range(3):  # warm every cache
        assert svc.verify_credential(cred["id"])["valid"] is True
        assert svc.verify_credential_external(svc._stored_row(cred["id"]) or cred)["valid"] is True
    _child(REVOKE.replace("{cid}", cred["id"]), tmp_attestix, **env)
    assert svc.verify_credential(cred["id"])["valid"] is False
    external = svc.verify_credential_external(cred)
    assert external["valid"] is False and external["checks"]["not_revoked"] is False


def _agent_log(n, agent="agent:hot"):
    from attestix.services import ProvenanceService

    prov = ProvenanceService()
    for i in range(n):
        assert "error" not in prov.log_action(agent, "inference", input_summary=f"q{i}")
    return prov, agent


@pytest.mark.parametrize("backend", ["file", "sqlite"])
def test_append_reads_no_whole_log(tmp_attestix, monkeypatch, backend):
    """After the first append, log_action and the audit emitter extend their
    compact ranges: no whole-document read, no full-log checkpoint."""
    if backend == "sqlite":
        monkeypatch.setenv("ATTESTIX_STORAGE", "sqlite")
        config._repository = None
    prov, agent = _agent_log(5)
    repo = config._repo()

    def no(*a, **k):
        raise AssertionError("whole-log read during an append")

    for name in ("load_document", "peek_document", "list"):
        monkeypatch.setattr(repo, name, no)
    monkeypatch.setattr(cp, "sign_checkpoint", no)
    monkeypatch.setattr(cp, "verify_checkpoint", no)
    for i in range(5):
        result = prov.log_action(agent, "inference", input_summary=f"more {i}")
        assert "error" not in result, result
    monkeypatch.undo()
    config._repository = repo
    assert prov.verify_audit_trail(agent)["valid"] is True
    assert prov._emitter.verify()["valid"] is True


def test_incremental_root_equals_the_full_root():
    """Property: the compact range after n appends has the root merkle_root
    computes over all n leaves, for random and edge sizes."""
    rng = random.Random(2026)
    sizes = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257] + [rng.randrange(1, 2000) for _ in range(20)]
    entries = [{"chain_hash": os.urandom(32).hex()} for _ in range(max(sizes))]
    frontier, done = [], 0
    for n in sorted(set(sizes)):
        while done < n:
            frontier = cp.extend(frontier, done, entries[done])
            done += 1
        want = attestix_core.merkle_root(cp.leaves(entries[:n])).hex()
        assert cp.frontier_root(frontier) == want, n


def test_edited_range_or_cut_log_is_never_signed(tmp_attestix):
    prov, agent = _agent_log(4)
    repo = config._repo()
    row = repo.get("provenance_checkpoints", agent, id_field="agent_id")

    edited = {**row, "frontier": [os.urandom(32).hex() for _ in row["frontier"]]}
    repo.apply_ops("provenance", [["put_by", "checkpoints", {"agent_id": agent}, edited]])
    refused = prov.log_action(agent, "inference", input_summary="over an edited range")
    assert refused.get("checkpoint_status") == "mismatch", refused

    repo.apply_ops("provenance", [["put_by", "checkpoints", {"agent_id": agent}, row]])
    newest = repo.find_last("provenance_audit_log", {"agent_id": agent})
    repo.apply_ops("provenance", [["del_by", "audit_log", {"log_id": newest["log_id"]}]])
    refused = prov.log_action(agent, "inference", input_summary="over a cut log")
    assert refused.get("checkpoint_status") == "truncated", refused
    assert prov.verify_audit_trail(agent)["valid"] is False


def test_concurrent_record_update_is_never_lost(tmp_attestix, monkeypatch):
    """A write landing between a revocation's read and write must survive it,
    and the revocation must survive the write."""
    from attestix.services import IdentityService

    ids = IdentityService()
    agent = ids.create_identity("a", "manual")["agent_id"]
    repo = config._repo()
    real = repo.apply_ops
    raced = []

    def racing(collection, ops, **kw):
        if collection == "identities" and not raced:
            raced.append(1)
            ids.update_reputation(agent, 0.75)  # another writer, between read and write
        return real(collection, ops, **kw)

    monkeypatch.setattr(repo, "apply_ops", racing)
    assert ids.revoke_identity(agent, "compromised")
    row = ids.get_identity(agent)
    assert row["revoked"] is True and row["reputation_score"] == 0.75


def test_status_index_is_never_given_out_twice(tmp_attestix, monkeypatch):
    """Two issuers drawing the same random index at once (simulated with a
    stale read) must not both get it."""
    from attestix.services import CredentialService, IdentityService
    import attestix.services.credential_service as cs

    agent = IdentityService().create_identity("a", "manual")["agent_id"]
    svc = CredentialService()
    draws = iter([7, 7, 9, 11, 13])
    monkeypatch.setattr(cs.secrets, "randbelow", lambda n: next(draws))
    first = svc.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={}, vc_version="2.0")
    monkeypatch.setattr(cs, "load_status_list", lambda: {"allocated": [], "revoked": [], "urls": []})  # stale view
    second = svc.issue_credential(agent_id=agent, credential_type="T", issuer_name="i", claims={}, vc_version="2.0")
    a = first["credentialStatus"]["statusListIndex"]
    b = second["credentialStatus"]["statusListIndex"]
    assert a != b


@pytest.mark.skipif(sys.platform == "win32", reason="flock path (Windows uses filelock)")
def test_lock_fds_stay_bounded_and_held_locks_survive(tmp_path):
    # Added on release/0.7.0: the per-directory lock fd cache had no bound, so a
    # process that used many data directories (the full suite) ran out of fds.
    from attestix.storage import file_repository as fr

    def open_fds():
        return len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None

    held_path = str(tmp_path / "held.lock")
    before = open_fds()
    with fr._THREAD_LOCK, fr._flock(held_path):
        held_fd = fr._FLOCK_FDS[(os.getpid(), held_path)]
        for i in range(fr._FLOCK_MAX * 3):
            with fr._flock(str(tmp_path / f"d{i}.lock")):
                pass
        # The held lock's fd was never closed, so its lock is still ours.
        assert fr._FLOCK_FDS[(os.getpid(), held_path)] == held_fd
        os.fstat(held_fd)
        probe = os.open(held_path, os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                import fcntl
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
    mine = [s for s in fr._FLOCK_FDS if s[0] == os.getpid()]
    assert len(mine) <= fr._FLOCK_MAX
    if before is not None:
        assert open_fds() - before <= fr._FLOCK_MAX
