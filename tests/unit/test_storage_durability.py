"""Root-cause findings S1-S5/S9: verify without the lock, one durable record
(one fsync) per log append, fsync outside the lock, no polling lock, and
all-or-nothing crash safety for the entry, its event and both checkpoints."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from attestix import config
from tests.conftest import file_storage_only

ROOT = Path(__file__).resolve().parents[2]
#: Each case names its backend; the run's own storage settings do not leak in.
BASE_ENV = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_STORAGE")}


def _run(code, data_dir, **env):
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180, cwd=ROOT,
                          env={**BASE_ENV, "ATTESTIX_DATA_DIR": str(data_dir), **env})


@file_storage_only
def test_delegation_verify_takes_no_lock_and_reads_no_document(tmp_attestix, unregistered_delegators, monkeypatch):
    from attestix.services import DelegationService

    svc = DelegationService()
    token = None
    for hop in range(3):
        token = svc.create_delegation(f"agent:{hop}", f"agent:{hop + 1}", ["read"], parent_token=token)["token"]
    assert svc.verify_delegation(token)["valid"]
    repo = config._repo()

    def no(*a, **k):
        raise AssertionError("a locked or whole-document read in verify_delegation")

    monkeypatch.setattr(type(repo), "transaction", no)
    for name in ("load_document", "peek_document"):
        monkeypatch.setattr(repo, name, no)
    assert svc.verify_delegation(token)["valid"]


@file_storage_only
def test_delegation_verify_checks_the_store_and_key_history_once_per_chain(
        tmp_attestix, unregistered_delegators, monkeypatch):
    # Benchmark V2 S9: per-hop freshness checks and key-history reads made a
    # 10-hop verify 1.55x slower (p95) than one whole-document read per chain.
    from attestix.services import DelegationService
    from attestix.signing import history
    from attestix.storage.file_repository import FileRepository

    svc = DelegationService()
    token = None
    for hop in range(10):
        token = svc.create_delegation(f"agent:{hop}", f"agent:{hop + 1}", ["read"], parent_token=token)["token"]
    assert svc.verify_delegation(token)["valid"]
    calls = {"fresh": 0, "history": 0}
    fresh, snap = FileRepository._fresh_document, history.snapshot

    def count_fresh(self, *a):
        calls["fresh"] += 1
        return fresh(self, *a)

    def count_history():
        calls["history"] += 1
        return snap()

    monkeypatch.setattr(FileRepository, "_fresh_document", count_fresh)
    monkeypatch.setattr(history, "snapshot", count_history)
    assert svc.verify_delegation(token)["valid"]
    assert calls == {"fresh": 1, "history": 1}, calls
    assert svc.verify_delegation(token)["valid"]  # the next verify checks again
    assert calls == {"fresh": 2, "history": 2}, calls


REVOKE_DELEGATION = """
from attestix.services import DelegationService
print(DelegationService().revoke_delegation("{jti}", "by process B"))
"""


@file_storage_only
@pytest.mark.parametrize("backend", ["file", "sqlite"])
def test_delegation_revocation_by_another_process_is_seen(tmp_attestix, unregistered_delegators, monkeypatch, backend):
    env = {"ATTESTIX_ALLOW_UNKNOWN_DELEGATORS": "1", **({} if backend == "file" else {"ATTESTIX_STORAGE": "sqlite"})}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    config._repository = None
    from attestix.services import DelegationService

    svc = DelegationService()
    made = svc.create_delegation("agent:a", "agent:b", ["read"])
    for _ in range(3):
        assert svc.verify_delegation(made["token"])["valid"]
    out = _run(REVOKE_DELEGATION.replace("{jti}", made["delegation"]["jti"]), tmp_attestix, **env)
    assert out.returncode == 0, out.stderr[-2000:]
    assert svc.verify_delegation(made["token"])["valid"] is False


def _appender():
    from attestix.services import ProvenanceService

    prov = ProvenanceService()
    for i in range(3):
        assert "error" not in prov.log_action("agent:d", "inference", input_summary=f"warm {i}")
    return prov


@file_storage_only
def test_one_fsync_per_log_append_and_never_under_the_lock(tmp_attestix, monkeypatch):
    from attestix.storage import file_repository as fr

    prov = _appender()
    lock = str(Path(config.DATA_DIR).resolve() / ".storage.lock")
    calls = []
    real = os.fsync

    def counting(fd):
        held = getattr(fr._HELD, "held", {}).get(lock, 0)
        calls.append(held)
        return real(fd)

    monkeypatch.setattr(os, "fsync", counting)
    assert "error" not in prov.log_action("agent:d", "inference", input_summary="counted")
    assert calls == [0], f"fsyncs per append (lock depth at each): {calls}"


@file_storage_only
def test_one_database_write_per_log_append(tmp_attestix, monkeypatch):
    monkeypatch.setenv("ATTESTIX_STORAGE", "sqlite")
    config._repository = None
    prov = _appender()
    repo = config._repo()
    real, writes = repo._pool, []  # _store is the pool, or the thread's open section

    class Counting:
        def __getattr__(self, name):
            attr = getattr(real, name)
            if name in ("apply", "apply_many", "replace"):
                def counted(*a, **k):
                    writes.append(name)
                    return attr(*a, **k)
                return counted
            return attr

    monkeypatch.setattr(repo, "_pool", Counting())
    assert "error" not in prov.log_action("agent:d", "inference", input_summary="counted")
    assert writes == ["apply_many"], writes


@file_storage_only
def test_the_data_dir_lock_does_not_poll(tmp_attestix, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("flock is POSIX; Windows keeps filelock")
    import filelock

    def no(*a, **k):
        raise AssertionError("filelock polling on the storage lock")

    monkeypatch.setattr(filelock.FileLock, "acquire", no)
    from attestix.storage import FileRepository

    with FileRepository().transaction():
        pass


CRASH = r"""
import json, os, sys
point = sys.argv[1]
from attestix.services import ProvenanceService
prov = ProvenanceService()
for i in range(3):
    prov.log_action("agent:c", "inference", input_summary=f"before {i}")
real_write, real_fsync = os.write, os.fsync
if point == "torn":       # die half way through writing the record
    def write(fd, data):
        if b'"audit_log"' in bytes(data):
            real_write(fd, bytes(data)[: len(data) // 2]); os._exit(9)
        return real_write(fd, data)
    os.write = write
if point == "unsynced":   # the record is written, the process dies before fsync
    def fsync(fd):
        os._exit(9)
    os.fsync = fsync
r = prov.log_action("agent:c", "inference", input_summary="the crashing one")
print("ACK", r["log_id"], flush=True)   # acknowledged: must survive
os._exit(9)
"""

CHECK = r"""
import json
from attestix import config
from attestix.services import ProvenanceService
from attestix.audit import AuditEventEmitter
p = ProvenanceService()
entries = [e["log_id"] for e in config.load_provenance()["audit_log"] if e["agent_id"] == "agent:c"]
events = [e["target_id"] for e in config._repo().load_document("audit")["events"] if e.get("action") == "provenance.log_action"]
print(json.dumps({"entries": entries, "events": events, "trail": p.verify_audit_trail("agent:c")["valid"],
                  "chain": AuditEventEmitter().verify()["valid"]}))
"""


@pytest.mark.parametrize("backend", ["file", "sqlite"])
@pytest.mark.parametrize("point", ["torn", "unsynced", "acked"])
def test_crash_leaves_all_or_nothing_and_never_loses_an_ack(tmp_path, backend, point):
    data = tmp_path / f"crash-{backend}-{point}"
    env = {} if backend == "file" else {"ATTESTIX_STORAGE": "sqlite"}
    crashed = subprocess.run([sys.executable, "-c", CRASH, point], capture_output=True, text=True, timeout=180,
                             cwd=ROOT, env={**BASE_ENV, "ATTESTIX_DATA_DIR": str(data), **env})
    assert crashed.returncode == 9, crashed.stderr[-2000:]
    acked = [line.split()[1] for line in crashed.stdout.splitlines() if line.startswith("ACK")]
    after = _run(CHECK, data, **env)
    assert after.returncode == 0, after.stderr[-2000:]
    state = json.loads(after.stdout.strip().splitlines()[-1])
    # All or nothing: every stored entry has its event and every event its entry.
    assert sorted(state["entries"]) == sorted(state["events"]), state
    assert state["trail"] and state["chain"], state
    for log_id in acked:
        assert log_id in state["entries"], f"acknowledged append {log_id} was lost"
    if backend == "file" and point == "torn":
        assert len(state["entries"]) == 3  # the torn record is dropped whole
    # The store takes writes again after the crash.
    again = _run("from attestix.services import ProvenanceService\n"
                 "assert 'error' not in ProvenanceService().log_action('agent:c', 'inference')", data, **env)
    assert again.returncode == 0, again.stderr[-2000:]
