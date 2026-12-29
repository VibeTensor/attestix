"""Independent review attack tests, attestix 0.7.0 storage (fork A).

Kept from the reviewer's file with these changes on release/0.7.0: the three tests
that proved named 0.7.0 limits (R16 policy text check, R17b phantom cache record,
R18d file find_last tenant) assert the secure behaviour as strict xfails; R10 (lost
journal base) is fixed and runs as written. Postgres, S3 and Azure tests run when
REV_PG_URL, REV_S3_ENDPOINT and REV_AZ are set."""
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path

import pytest

from attestix.storage import FileRepository, select_repository
from attestix.storage.repository import ConflictError

PG = os.environ.get("REV_PG_URL")  # postgresql://app@host/db?sslmode=disable, password in REV_PG_PASSWORD
PG_ADMIN = os.environ.get("REV_PG_ADMIN_DSN")
S3 = os.environ.get("REV_S3_ENDPOINT")
AZ = os.environ.get("REV_AZ")


def pg_repo(schema):
    return select_repository({"backend": "postgres", "url": PG, "password": "env:REV_PG_PASSWORD", "schema": schema})


def raw(dsn):
    import psycopg
    return psycopg.connect(dsn, autocommit=True)


def app_dsn():
    from urllib.parse import urlsplit
    p = urlsplit(PG)
    return f"host={p.hostname} port={p.port or 5432} dbname={p.path.lstrip('/')} user={p.username} password={os.environ['REV_PG_PASSWORD']} sslmode=disable"


needs_pg = pytest.mark.skipif(not PG, reason="no pg")


# --- Postgres tenant isolation ------------------------------------------------------

@needs_pg
def test_pg_raw_sql_without_tenant_and_after_commit_sees_nothing():
    schema = "r" + uuid.uuid4().hex[:10]
    repo = pg_repo(schema)
    repo.create("identities", {"agent_id": "a1", "secret": "A"}, tenant_id="tenant-a", id_field="agent_id")
    repo.create("identities", {"agent_id": "b1"}, tenant_id="tenant-b", id_field="agent_id")
    with raw(app_dsn()) as c:
        c.execute(f"SET search_path TO {schema}")
        assert c.execute("SELECT count(*) FROM attestix_records").fetchone()[0] == 0
        with c.transaction():
            c.execute("SELECT set_config('attestix.tenant', 'tenant-a', true)")
            rows = c.execute("SELECT tenant_id FROM attestix_records").fetchall()
            assert rows and all(r[0] == "tenant-a" for r in rows)
        # transaction-local setting is gone (placeholder now '' rather than NULL)
        assert c.execute("SELECT current_setting('attestix.tenant', true)").fetchone()[0] in ("", None)
        assert c.execute("SELECT count(*) FROM attestix_records").fetchone()[0] == 0
        # WITH CHECK: cannot write another tenant's row under my scope
        with pytest.raises(Exception):
            with c.transaction():
                c.execute("SELECT set_config('attestix.tenant', 'tenant-b', true)")
                c.execute("INSERT INTO attestix_records VALUES ('tenant-a','identities','agents','l',99,NULL,'{}')")
        # attestix_tenants has no RLS: every tenant id is visible to any scope (Info)
        with c.transaction():
            c.execute("SELECT set_config('attestix.tenant', 'tenant-b', true)")
            names = {r[0] for r in c.execute("SELECT tenant_id FROM attestix_tenants").fetchall()}
        print("tenant ids visible from tenant-b scope:", sorted(names))


@needs_pg
def test_pg_hostile_tenant_names_stay_isolated():
    schema = "h" + uuid.uuid4().hex[:10]
    repo = pg_repo(schema)
    names = ["a' OR '1'='1", "a\\", "%", "_", "default ", "Default", "a;DROP TABLE attestix_records;--", "ü", "x" * 256]
    for n in names:
        repo.create("identities", {"agent_id": "id", "who": n}, tenant_id=n, id_field="agent_id")
    for n in names:
        rows = repo.list("identities", tenant_id=n)
        assert [r["who"] for r in rows] == [n], n
    for bad in ["a\x1fb", "a\x00b", "", "x" * 257]:
        with pytest.raises(Exception):
            repo.create("identities", {"agent_id": "id"}, tenant_id=bad, id_field="agent_id")


@needs_pg
def test_pg_filter_field_injection_refused():
    from attestix_core import storage as native
    schema = "f" + uuid.uuid4().hex[:10]
    repo = pg_repo(schema)
    repo.create("identities", {"agent_id": "a"}, tenant_id="t", id_field="agent_id")
    for field in ["x' OR '1'='1", "a\") OR 1=1 --", "a b", "$.x"]:
        with pytest.raises(Exception):
            repo._store.find("t", "identities", "agents", [(field, '"a"')])
    with pytest.raises(Exception):
        select_repository({"backend": "postgres", "url": PG, "password": "env:REV_PG_PASSWORD",
                           "schema": "public; DROP TABLE x"})


@needs_pg
@pytest.mark.skipif(not PG_ADMIN, reason="no admin")
@pytest.mark.xfail(strict=True, reason="R16 named 0.7.0 limit: open checks the policy by name (docs/storage.md)")
def test_pg_open_does_not_detect_a_weakened_policy():
    """Open checks FORCE RLS and the policy NAME only. A permissive extra policy or an
    altered attestix_tenant policy (the app role owns the table, so it can do this
    itself) silently removes tenant isolation."""
    schema = "p" + uuid.uuid4().hex[:10]
    repo = pg_repo(schema)
    repo.create("identities", {"agent_id": "a1"}, tenant_id="tenant-a", id_field="agent_id")
    with raw(app_dsn()) as c:  # the app role is the table owner
        c.execute(f"SET search_path TO {schema}")
        c.execute("ALTER POLICY attestix_tenant ON attestix_records USING (true)")
    reopened = pg_repo(schema)  # no error: open() accepts it
    assert reopened._store.load("tenant-b", "identities") == []  # the app-level WHERE still holds
    with raw(app_dsn()) as c:
        c.execute(f"SET search_path TO {schema}")
        with c.transaction():
            c.execute("SELECT set_config('attestix.tenant', 'tenant-b', true)")
            n = c.execute("SELECT count(*) FROM attestix_records WHERE tenant_id = 'tenant-a'").fetchone()[0]
    print("raw SQL rows of tenant-a visible in tenant-b scope after reopen:", n)
    assert n == 0  # secure: RLS still in force (or open() refused the altered policy)


# --- object storage ----------------------------------------------------------------

def obj_repo(kind, prefix):
    if kind == "s3":
        return select_repository({"backend": "s3", "url": f"s3://attestix/{prefix}", "endpoint": S3,
                                  "region": "us-east-1", "allow_http": True,
                                  "access_key_id": "env:REV_S3_KEY", "secret_access_key": "env:REV_S3_SECRET"})
    return select_repository({"backend": "azure", "url": f"az://attestix/{prefix}", "use_emulator": True,
                              "allow_http": True, "account": "devstoreaccount1", "access_key": "env:REV_AZ_KEY"})


@pytest.mark.parametrize("kind", ["s3", "azure"])
def test_object_store_tenant_names_cannot_escape_prefix(kind):
    if (kind == "s3" and not S3) or (kind == "azure" and not AZ):
        pytest.skip("no endpoint")
    prefix = "rev" + uuid.uuid4().hex[:8]
    repo = obj_repo(kind, prefix)
    names = ["../evil", "..", ".", "a/b", "a%2Fb", "%2e%2e", "/abs", "ab", "Ab", "_6162", "a\\b", "a b", "ü"]
    for n in names:
        repo.create("identities", {"agent_id": "id", "who": n}, tenant_id=n, id_field="agent_id")
    for n in names:
        assert [r["who"] for r in repo.list("identities", tenant_id=n)] == [n], n
    keys = repo._blobs.list(prefix)
    print(kind, sorted(keys))
    for k in keys:
        assert k.startswith(prefix + "/data/") or k.startswith(prefix + "/probe/"), k
        assert ".." not in k.split("/") and "" not in k.split("/"), k
    assert sorted(t for t, d in repo.partitions()) == sorted(names)
    with pytest.raises(Exception):
        obj_repo(kind, "../outside")


@pytest.mark.skipif(not S3, reason="no s3")
def test_object_store_concurrent_appends_do_not_lose_records():
    prefix = "race" + uuid.uuid4().hex[:8]
    code = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {str(Path(__file__).parent)!r})
        from test_attack_storage import obj_repo
        from attestix.storage.repository import ConflictError
        r = obj_repo("s3", {prefix!r})
        n = 0
        while n < 25:
            row, head = r.last("audit")
            try:
                r.append("audit", {{"event_id": f"{{os.getpid()}}-{{n}}"}}, expected_head=head, id_field="event_id")
                n += 1
            except ConflictError:
                pass
        """)
    procs = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(3)]
    assert all(p.wait(timeout=600) == 0 for p in procs)
    rows = obj_repo("s3", prefix).list("audit")
    ids = [r["event_id"] for r in rows]
    assert len(ids) == 75 and len(set(ids)) == 75


# --- file backend ------------------------------------------------------------------

def run_py(code, data_dir, check=True):
    env = dict(os.environ, ATTESTIX_DATA_DIR=str(data_dir))
    p = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], env=env, capture_output=True, text=True, timeout=600)
    if check and p.returncode:
        raise AssertionError(p.stdout + p.stderr)
    return p


def test_file_tenant_names_are_only_fields(tmp_path):
    d = tmp_path / "data"
    repo = FileRepository(data_dir=d)
    for n in ["../../escape", "/etc/passwd", "C:\\x", "\\\\host\\share", "a:stream", "\x00", "con"]:
        repo.create("identities", {"agent_id": "id", "who": n}, tenant_id=n, id_field="agent_id")
        assert [r["who"] for r in repo.list("identities", tenant_id=n)] == [n]
    created = {p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")}
    assert all(c == "data" or c.startswith("data/") for c in created), created
    with pytest.raises(Exception):
        repo.create("../../x", {"id": 1})


@pytest.mark.xfail(strict=True, reason="R18d named 0.7.0 limit: file find_last ignores the tenant (default tenant only)")
def test_file_find_last_and_lookup_ignore_tenant_unlike_sql(tmp_path):
    """Contract drift (Info): FileRepository.find_last ignores tenant_id; the SQL and
    object backends scope it to the partition."""
    f = FileRepository(data_dir=tmp_path / "f")
    s = select_repository({"backend": "sqlite", "path": str(tmp_path / "s.db")})
    for repo in (f, s):
        repo.apply_ops("audit", [["append", "events", {"event_id": "e1", "tenant_id": "tenant-a", "x": 1}]],
                       tenant_id="tenant-a")
    print("file find_last for tenant-b:", f.find_last("audit", {"x": 1}, tenant_id="tenant-b"))
    print("sqlite find_last for tenant-b:", s.find_last("audit", {"x": 1}, tenant_id="tenant-b"))
    assert s.find_last("audit", {"x": 1}, tenant_id="tenant-b") is None
    assert f.find_last("audit", {"x": 1}, tenant_id="tenant-b") is None  # secure: same as SQL


WRITE = """
from attestix.storage import FileRepository
import sys
r = FileRepository()
for i in range({n}):
    r.create("identities", {{"agent_id": "{tag}-%d" % i}}, id_field="agent_id")
    print("ACK", i, flush=True)
"""
COUNT = """
from attestix.storage import FileRepository
print(len(FileRepository().list("identities")))
"""


def count(d):
    return int(run_py(COUNT, d).stdout.split()[-1])


def test_wal_base_lost_makes_new_acknowledged_writes_disappear(tmp_path):
    d = tmp_path / "data"
    run_py(WRITE.format(n=20, tag="a"), d)
    run_py("from attestix.storage import FileRepository\nFileRepository().compact('identities')", d)
    assert not (d / "attestix.journal").exists() and (d / "attestix.journal.base").exists()
    doc = json.loads((d / "identities.json").read_text())
    print("doc _wal_seq", doc.get("_wal_seq"), "base", (d / "attestix.journal.base").read_text())
    # a restore that keeps the documents but not the base file (0.6.0 docs: back up the
    # JSON files and their .json.journal files)
    (d / "attestix.journal.base").unlink()
    run_py(WRITE.format(n=5, tag="b"), d)  # five acknowledged writes
    after = count(d)
    print("records after 5 acknowledged writes on top of 20:", after)
    assert after == 25, f"acknowledged writes lost: {after} of 25 visible"


def test_wal_holds_records_absent_from_json_files(tmp_path):
    """A backup of *.json + *.json.journal (0.6.0 guidance) misses attestix.journal."""
    d = tmp_path / "data"
    run_py(WRITE.format(n=30, tag="a"), d)
    files = sorted(p.name for p in d.iterdir())
    in_json = len(json.loads((d / "identities.json").read_text())["agents"])
    print("files", files, "rows in identities.json", in_json, "visible", count(d))
    bk = tmp_path / "restore"
    bk.mkdir()
    for p in d.iterdir():
        if p.name.endswith(".json") or p.name.endswith(".json.journal") or p.name.startswith(".signing"):
            (bk / p.name).write_bytes(p.read_bytes())
    print("visible after json+json.journal restore:", count(bk))
    assert count(bk) < 30


def test_torn_tail_dropped_and_whole_garbage_line_reported(tmp_path):
    d = tmp_path / "data"
    run_py(WRITE.format(n=5, tag="a"), d)
    wal = d / "attestix.journal"
    with open(wal, "ab") as s:
        s.write(b'{"seq": 999, "docs": {"identities": [["append", "agents", {"agent_id": "tor')
    assert count(d) == 5
    run_py(WRITE.format(n=1, tag="c"), d)
    assert count(d) == 6
    assert wal.read_bytes().endswith(b"\n") and b"tor" not in wal.read_bytes()
    with open(wal, "ab") as s:
        s.write(b"garbage\n")
    p = run_py(COUNT, d, check=False)
    assert p.returncode != 0 and "restore from your backup" in p.stderr


@pytest.mark.skipif(not hasattr(signal, "SIGKILL"), reason="POSIX kill -9")
def test_kill_minus_9_never_loses_an_acknowledged_append(tmp_path):
    d = tmp_path / "data"
    total_ack = 0
    for round_ in range(15):
        env = dict(os.environ, ATTESTIX_DATA_DIR=str(d))
        p = subprocess.Popen([sys.executable, "-c", WRITE.format(n=100000, tag=f"r{round_}")], env=env,
                             stdout=subprocess.PIPE, text=True)
        time.sleep(0.4 + 0.07 * round_)
        os.kill(p.pid, signal.SIGKILL)
        out = p.communicate()[0]
        acks = out.count("ACK")
        total_ack += acks
        stored = count(d)
        assert total_ack <= stored <= total_ack + 15 * 1, (round_, total_ack, stored)
    print("acknowledged", total_ack, "stored", count(d))


def test_concurrent_cas_writers_and_lock_free_readers(tmp_path):
    d = tmp_path / "data"
    writer = """
    import os
    from attestix.storage import FileRepository
    from attestix.storage.repository import ConflictError
    r = FileRepository(); n = 0
    while n < 150:
        row, head = r.last("audit")
        try:
            r.append("audit", {"event_id": "%d-%d" % (os.getpid(), n)}, expected_head=head, id_field="event_id"); n += 1
        except ConflictError:
            pass
    """
    reader = """
    import time
    from attestix.storage import FileRepository
    r = FileRepository(); seen = 0; t = time.time()
    while time.time() - t < 12:
        rows, cur = r.scan("audit", limit=10000)
        ids = [x["event_id"] for x in rows]
        assert len(ids) == len(set(ids)), "duplicate"
        assert len(ids) >= seen, ("went back", len(ids), seen)
        seen = len(ids)
        for x in rows[-3:]:
            assert r.lookup("audit", x["event_id"], id_field="event_id")
    print("reader saw", seen)
    """
    env = dict(os.environ, ATTESTIX_DATA_DIR=str(d))
    ws = [subprocess.Popen([sys.executable, "-c", textwrap.dedent(writer)], env=env) for _ in range(4)]
    rs = [subprocess.Popen([sys.executable, "-c", textwrap.dedent(reader)], env=env, stderr=subprocess.PIPE, text=True)
          for _ in range(2)]
    assert all(w.wait(timeout=600) == 0 for w in ws)
    for r in rs:
        _, err = r.communicate(timeout=600)
        assert r.returncode == 0, err
    rows = FileRepository(data_dir=d).list("audit")
    assert len(rows) == 600 and len({x["event_id"] for x in rows}) == 600


@pytest.mark.xfail(strict=True, reason="R17b named limit (also in 0.6.1): a failed write stays in this process's cache")
def test_failed_commit_leaves_phantom_record_in_cache(tmp_path):
    """Pre-existing (0.6.1 has the same order): the cached document is mutated
    before the durable write; a write that raises leaves the record visible to this
    process only."""
    repo = FileRepository(data_dir=tmp_path / "d")
    repo.create("identities", {"agent_id": "ok"}, id_field="agent_id")
    repo.create("identities", {"agent_id": "ok2"}, id_field="agent_id")
    with pytest.raises(ValueError):
        repo.create("identities", {"agent_id": "nan", "score": float("nan")}, id_field="agent_id")
    here = [r["agent_id"] for r in repo.list("identities")]
    fresh = [r["agent_id"] for r in FileRepository(data_dir=tmp_path / "d").list("identities")]
    print("same process:", here, "fresh process:", fresh)
    assert "nan" not in here and "nan" not in fresh  # secure: a refused write is visible nowhere


# --- migration ----------------------------------------------------------------------

def test_migrate_partial_failure_leaves_a_dest_that_refuses_rerun(tmp_path):
    from attestix.storage.migrate import migrate
    src = FileRepository(data_dir=tmp_path / "src")
    for t in ("default", "t2", "t3"):
        src.create("identities", {"agent_id": "a-" + t}, tenant_id=t, id_field="agent_id")
    dest = select_repository({"backend": "sqlite", "path": str(tmp_path / "d.db")})
    real, calls = dest.import_partition, []

    def flaky(*a):
        calls.append(a)
        if len(calls) == 2:
            raise OSError("disk went away")
        return real(*a)
    dest.import_partition = flaky
    with pytest.raises(OSError):
        migrate(src, dest)
    dest2 = select_repository({"backend": "sqlite", "path": str(tmp_path / "d.db")})
    with pytest.raises(ValueError, match="not empty"):
        migrate(src, dest2)


def test_migrate_detects_a_dropped_record(tmp_path):
    from attestix.storage.migrate import migrate
    src = FileRepository(data_dir=tmp_path / "src")
    for i in range(3):
        src.create("identities", {"agent_id": f"a{i}"}, tenant_id="t2", id_field="agent_id")
    dest = select_repository({"backend": "sqlite", "path": str(tmp_path / "d.db")})
    real = dest.import_partition

    def drop(t, doc, data):
        if doc == "identities":
            data = dict(data, agents=data["agents"][:-1])
        return real(t, doc, data)
    dest.import_partition = drop
    rep = migrate(src, dest)
    assert not rep["ok"] and any("identities" in m for m in rep["mismatches"]), rep
