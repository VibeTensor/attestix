"""Process-level storage conformance: concurrent writers, crash atomicity,
erasure in the backend's own files, lossless migration, refused endpoints.

Parametrized over the adapters in ``backends.py``; infrastructure adapters skip
with the name of their missing environment variable.
"""

import hashlib
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import permutations
from pathlib import Path

import pytest

from attestix import config
from attestix.storage import ConflictError, select_repository
from attestix.storage.partitioned import MemoryBlobs, ObjectRepository
from attestix.storage.repository import record_digest
from tests.contract import backends

ROOT = Path(__file__).resolve().parents[2]

WORKER = r"""
import json, os, sys
sys.path.insert(0, os.environ["ATX_ROOT"])
from attestix.storage import ConflictError, FileRepository, select_repository
opts, mode, who, n = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
repo = FileRepository(data_dir=opts["path"]) if opts["backend"] == "file" else select_repository(opts)
if mode == "append":  # extend one chain with retry on conflict
    done = conflicts = 0
    while done < n:
        last, head = repo.last("audit", tenant_id="t")
        prev = last["event_id"] if last else None
        try:
            repo.append("audit", {"event_id": f"{who}-{done}", "prev": prev}, tenant_id="t",
                        expected_head=head, id_field="event_id")
            done += 1
        except ConflictError:
            conflicts += 1
    print(json.dumps({"conflicts": conflicts}))
elif mode == "batches":  # multi-record batches until killed
    if os.environ.get("ATX_EXIT_ON_WRITE"):  # die half way through a journal write
        real, calls = os.write, [0]
        def torn(fd, data):
            calls[0] += 1
            if calls[0] == int(os.environ["ATX_EXIT_ON_WRITE"]):
                real(fd, bytes(data)[: len(data) // 2])
                os._exit(9)
            return real(fd, data)
        os.write = torn
    print("ready", flush=True)
    for b in range(n):
        ops = [["append", "entries", {"batch": f"{who}-{b}", "i": i, "pad": "x" * 200}] for i in range(40)]
        repo.apply_ops("provenance", ops)
"""


def _worker(opts, *args, env=None):
    return subprocess.Popen(
        [sys.executable, "-c", WORKER, json.dumps(opts), *map(str, args)],
        env={**os.environ, "ATX_ROOT": str(ROOT), **(env or {})},
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _opts(name, tmp_path):
    if name == "memory":
        pytest.skip("memory: one process only")
    return backends.options(name, tmp_path)


def _open(opts):
    from attestix.storage import FileRepository

    return FileRepository(data_dir=opts["path"]) if opts["backend"] == "file" else select_repository(dict(opts))


@pytest.mark.parametrize("name", backends.PERSISTENT)
def test_concurrent_append_from_two_processes_stays_linear(name, tmp_path):
    opts = _opts(name, tmp_path)
    backends.skip_single_writer(_open(opts))
    procs = [_worker(opts, "append", who, 25) for who in ("p1", "p2")]
    outs = [p.communicate(timeout=300) for p in procs]
    assert all(p.returncode == 0 for p in procs), [o[1][-2000:] for o in outs]
    rows = _open(opts).list("audit", tenant_id="t")
    assert len(rows) == 50
    for prev, row in zip([None] + rows, rows):
        assert row["prev"] == (prev["event_id"] if prev else None), "two writers extended the same head"
    print(name, "conflicts retried:", [json.loads(o[0])["conflicts"] for o in outs])


def _batches_whole(repo):
    counts = {}
    for row in repo.load_document("provenance")["entries"]:
        counts[row["batch"]] = counts.get(row["batch"], 0) + 1
    assert all(c == 40 for c in counts.values()), f"partial batch after a crash: {counts}"
    return len(counts)


@pytest.mark.parametrize("name", backends.PERSISTENT)
def test_killed_writer_leaves_old_or_new_state(name, tmp_path):
    opts = _opts(name, tmp_path)
    rng = random.Random(7)
    for round_ in range(4):
        proc = _worker(opts, "batches", f"k{round_}", 10_000)
        assert proc.stdout.readline().strip() == "ready", proc.stderr.read()
        time.sleep(rng.uniform(0.2, 1.0))
        proc.kill()  # SIGKILL (TerminateProcess on Windows) mid-write at an arbitrary point
        proc.wait(30)
        _batches_whole(_open(opts))
    assert _batches_whole(_open(opts)) > 0
    # The store still takes writes after the crashes.
    _open(opts).apply_ops("provenance", [["append", "entries", {"batch": "after", "i": i}] for i in range(40)])
    _batches_whole(_open(opts))


@pytest.mark.parametrize("nth", [1, 3])
def test_torn_journal_line_is_dropped(tmp_path, nth):
    """Injected crash half way through the file backend's journal write."""
    opts = backends.options("file", tmp_path)
    _open(opts).apply_ops("provenance", [["append", "entries", {"batch": -1, "i": i}] for i in range(40)])
    proc = _worker(opts, "batches", "k", 50, env={"ATX_EXIT_ON_WRITE": str(nth)})
    proc.communicate(timeout=60)
    assert proc.returncode == 9
    assert _batches_whole(_open(opts)) == nth  # the batch being written is gone, earlier ones stay


def _raw_bytes(name, repo, opts):
    """Everything the backend holds, read beside Attestix."""
    if name == "file":
        return b"".join(p.read_bytes() for p in Path(opts["path"]).iterdir() if p.is_file())
    if name == "sqlite":
        repo._store.after_erase()
        base = Path(opts["path"])
        return b"".join(p.read_bytes() for p in base.parent.glob(base.name + "*") if p.is_file())
    if name == "postgres":
        return json.dumps([repo.load_partition(t, d) for t, d in repo.partitions()]).encode()
    blobs, prefix = repo._blobs, repo._prefix.rstrip("/")
    return b"".join(bytes(blobs.get(p)[0]) for p in (blobs.list(prefix) if prefix else blobs.list("data")))


@pytest.mark.parametrize("name", backends.ALL)
def test_erased_content_is_unreachable_in_the_backend(name, tmp_path):
    if name == "memory":
        repo, opts = backends.build("memory", tmp_path)[0], {}
    else:
        opts = backends.options(name, tmp_path)
        repo = _open(opts)
    secret = "pii-" + os.urandom(6).hex()
    repo.create("identities", {"agent_id": "a:1", "name": secret}, tenant_id="acme", id_field="agent_id")
    for i in range(5):  # journal lines / rows / object versions holding the secret
        repo.update("identities", "a:1", {"agent_id": "a:1", "name": secret, "v": i}, tenant_id="acme",
                    id_field="agent_id")
    repo.apply_ops("provenance", [["append", "entries", {"note": secret}], ["append", "entries", {"note": "keep"}]])
    if name == "file":
        repo.compact("provenance")
        repo.apply_ops("provenance", [["append", "entries", {"note": "after"}]])  # .bak now holds the secret
    assert secret.encode() in _raw_bytes(name, repo, opts) or name == "memory"

    assert repo.erase("identities", "a:1", tenant_id="acme", id_field="agent_id")
    repo.erase_from_document("provenance", lambda d: ({**d, "entries": [e for e in d["entries"]
                                                                      if e.get("note") != secret]}, {"n": 1}))
    assert repo.get("identities", "a:1", tenant_id="acme", id_field="agent_id") is None
    assert [e["note"] for e in repo.load_document("provenance")["entries"]] == ["keep", "after"][: 2 if name == "file" else 1]
    if name == "memory":
        raw = b"".join(v[0] for v in repo._blobs._data.values())
    else:
        raw = _raw_bytes(name, repo, opts)
    assert secret.encode() not in raw


# --- migration --------------------------------------------------------------------

PAIRS = list(permutations(backends.PERSISTENT, 2))


def _fill(repo):
    """Services write real records (signatures, chains, checkpoints)."""
    from attestix.audit.emitter import AuditEventEmitter
    from attestix.services.credential_service import CredentialService
    from attestix.services.identity_service import IdentityService
    from attestix.services.provenance_service import ProvenanceService
    from attestix.services.reputation_service import ReputationService
    from attestix.signing import InProcessSigner

    with config.use_repository(repo):
        ident = IdentityService()
        agent = ident.create_identity("migrant", "manual", capabilities=["read"])["agent_id"]
        CredentialService().issue_credential(agent_id=agent, credential_type="AgentAuthorization",
                                             issuer_name="ops", claims={"k": "\u00e9"}, vc_version="1.1")
        cs = CredentialService()
        vc2 = cs.issue_credential(agent_id=agent, credential_type="AgentAuthorization", issuer_name="ops",
                                  claims={"n": 1.5}, vc_version="2.0")
        cs.revoke_credential(vc2["id"], "test")
        prov = ProvenanceService()
        for i in range(3):
            assert "error" not in prov.log_action(agent, "inference", input_summary=f"q{i}")
        ReputationService().record_interaction(agent, "did:key:zOther", "success", "general")
        emitter = AuditEventEmitter(repository=repo, signer=InProcessSigner())
        for i in range(3):
            emitter.emit(action="test.acme", target_id=f"x{i}", target_collection="identities",
                         actor="did:key:zT", tenant_id="acme")
        repo.create("identities", {"agent_id": "acme:1", "display_name": "tenant record"}, tenant_id="acme",
                    id_field="agent_id")
    return agent


def _fingerprint(repo):
    return sorted((t, d, record_digest(repo.load_partition(t, d))) for t, d in repo.partitions())


@pytest.mark.parametrize("src_name,dst_name", PAIRS, ids=[f"{a}-to-{b}" for a, b in PAIRS])
def test_migration_is_lossless_between_every_pair(src_name, dst_name, tmp_path):
    from attestix.storage.migrate import migrate

    src_opts = backends.options(src_name, tmp_path)
    dst_opts = backends.options(dst_name, tmp_path)
    src = _open(src_opts)
    agent = _fill(src)
    before = _fingerprint(src)

    report = migrate(src, _open(dst_opts))
    assert report["ok"], json.dumps(report, indent=1)[:4000]
    assert report["records"] > 10
    assert _fingerprint(src) == before  # the source is never modified
    dst = _open(dst_opts)
    for tenant, document in src.partitions():
        a, b = src.load_partition(tenant, document), dst.load_partition(tenant, document)
        for key in set(a) | set(b):
            if isinstance(a.get(key, []), list):
                assert [record_digest(r) for r in a.get(key, [])] == [record_digest(r) for r in b.get(key, [])]
            else:
                assert record_digest(a.get(key)) == record_digest(b.get(key))
    assert report["verified"]["provenance_logs"][agent]["status"] == "verified"
    assert report["verified"]["audit_chains"]["acme"]["valid"]
    # A second run refuses the now non-empty destination.
    with pytest.raises(ValueError, match="not empty"):
        migrate(src, _open(dst_opts))


def test_migration_reports_a_mismatch(tmp_path):
    from attestix.storage import FileRepository, MemoryRepository
    from attestix.storage.migrate import migrate

    src = FileRepository(data_dir=backends.options("file", tmp_path)["path"])
    _fill(src)

    class Lossy(MemoryRepository):
        def import_partition(self, tenant_id, document, data):
            if document == "audit":
                data = {**data, "events": data.get("events", [])[:-1]}
            super().import_partition(tenant_id, document, data)

    report = migrate(src, Lossy())
    assert not report["ok"]
    assert any("audit" in m for m in report["mismatches"])


# --- endpoints without conditional writes ---------------------------------------


class _IgnoresConditions(MemoryBlobs):
    def put(self, path, data, when, e_tag=None, version=None):
        return super().put(path, data, "always")


def test_blob_store_without_conditional_writes_is_refused():
    with pytest.raises(ValueError, match="does not enforce conditional writes"):
        ObjectRepository(_IgnoresConditions())
    repo = ObjectRepository(_IgnoresConditions(), single_writer=True)
    repo.create("identities", {"agent_id": "a"}, id_field="agent_id")
    assert repo.get("identities", "a", id_field="agent_id")["agent_id"] == "a"


class _DumbS3(BaseHTTPRequestHandler):
    """An S3 endpoint that stores objects and ignores If-Match / If-None-Match."""
    objects: dict = {}

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", etag=None):
        self.send_response(code)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Last-Modified", formatdate(usegmt=True))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        etag = '"%s"' % hashlib.md5(data).hexdigest()
        self.objects[self.path.split("?")[0]] = (data, etag)
        self._send(200, etag=etag)

    def do_GET(self):
        got = self.objects.get(self.path.split("?")[0])
        self._send(200, got[0], got[1]) if got else self._send(404)

    do_HEAD = do_GET

    def do_DELETE(self):
        self.objects.pop(self.path.split("?")[0], None)
        self._send(204)


def test_s3_endpoint_without_conditional_writes_is_refused(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DumbS3)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ATX_DUMB_KEY", "k")
    monkeypatch.setenv("ATX_DUMB_SECRET", "s")
    opts = {"backend": "s3", "url": "s3://bucket/p", "endpoint": f"http://127.0.0.1:{server.server_port}",
            "region": "us-east-1", "allow_http": True,
            "access_key_id": "env:ATX_DUMB_KEY", "secret_access_key": "env:ATX_DUMB_SECRET"}
    try:
        with pytest.raises(ValueError, match="does not enforce conditional writes"):
            select_repository(dict(opts))
        repo = select_repository({**opts, "single_writer": True})
        repo.create("identities", {"agent_id": "a"}, id_field="agent_id")
        assert repo.get("identities", "a", id_field="agent_id")["agent_id"] == "a"
    finally:
        server.shutdown()


def test_conflict_error_is_exported():
    assert issubclass(ConflictError, RuntimeError)


@pytest.mark.parametrize("name", ["memory", "s3", "azure"])
def test_lease_release_never_drops_a_taken_over_lease(name, tmp_path):
    """A holder whose lease expired and was taken over must not release the
    new holder's lease when it finally unlocks."""
    if name == "memory":
        blobs = MemoryBlobs()
        make = lambda: ObjectRepository(blobs)  # noqa: E731
    else:
        opts = backends.options(name, tmp_path)
        make = lambda: select_repository(dict(opts))  # noqa: E731
    a, b, c = make(), make(), make()
    a.LEASE_SECONDS = 0.3
    assert a._lock("global", 1000)
    time.sleep(0.5)  # a's lease expires while a still thinks it holds it
    assert b._lock("global", 3000)  # b takes it over
    a._unlock("global")  # late release by the old holder
    assert not c._lock("global", 300), "the old holder released the new holder's lease"
    b._unlock("global")
    assert c._lock("global", 1000)
    c._unlock("global")


@pytest.mark.parametrize("name", ["memory", "s3", "azure"])
def test_write_after_the_lease_was_lost_aborts(name, tmp_path):
    """A lease that expired mid-operation and was taken over must stop the old
    holder's writes, not let them land under the new holder."""
    if name == "memory":
        blobs = MemoryBlobs()
        make = lambda: ObjectRepository(blobs)  # noqa: E731
    else:
        opts = backends.options(name, tmp_path)
        make = lambda: select_repository(dict(opts))  # noqa: E731
    a, b = make(), make()
    a.LEASE_SECONDS = 0.3
    with a.transaction("job:lease"):
        a.apply_ops("identities", [["append", "agents", {"agent_id": "early"}]])  # renews: still ours
        time.sleep(0.5)
        assert b._lock("job:lease", 3000)
        with pytest.raises(ConflictError, match="lock"):
            a.apply_ops("identities", [["append", "agents", {"agent_id": "late"}]])
    assert [r["agent_id"] for r in b.load_document("identities")["agents"]] == ["early"]
    b._unlock("job:lease")
