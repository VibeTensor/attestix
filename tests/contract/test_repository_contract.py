"""Shared Repository contract suite (v0.4.0, FR-004 / SC-003).

This suite is parametrized over EVERY adapter (memory, file, sqlite, postgres,
s3, azure, gcs; see ``backends.py``) so all of them pass identical assertions,
enforcing Liskov substitution at the persistence boundary (constitution
principle III). Process-level properties (concurrent writers, crashes,
erasure in the backend's own files, migration) are in test_storage_backends.py.
"""

import threading

import pytest

from attestix.storage import ConflictError, FileRepository, Repository
from tests.contract import backends

# A representative collection from the seven entity families. The contract is
# uniform across collections, so one is sufficient to exercise the invariants.
COLLECTION = "identities"
ID_FIELD = "agent_id"


@pytest.fixture(params=backends.ALL)
def built(request, tmp_path):
    """``(repository, reopen)`` for each adapter (infrastructure ones skip
    with the missing variable's name)."""
    return backends.build(request.param, tmp_path)


@pytest.fixture
def repo(built) -> Repository:
    """A fresh Repository implementation per parametrized run."""
    return built[0]


def _record(agent_id: str, **extra) -> dict:
    rec = {ID_FIELD: agent_id, "display_name": f"agent {agent_id}"}
    rec.update(extra)
    return rec


def test_is_repository_subclass(repo):
    assert isinstance(repo, Repository)


def test_create_returns_stored_record(repo):
    stored = repo.create(COLLECTION, _record("a:1"), id_field=ID_FIELD)
    assert stored[ID_FIELD] == "a:1"
    # The stored copy is tenant-tagged with the default tenant.
    assert stored["tenant_id"] == "default"


def test_create_rejects_missing_id_field(repo):
    # A record without the id_field would be unqueryable; create must reject it
    # and must NOT store the record (no identity corruption across adapters).
    with pytest.raises(ValueError):
        repo.create(COLLECTION, {"display_name": "no id here"}, id_field=ID_FIELD)
    assert repo.list(COLLECTION, id_field=ID_FIELD) == []


def test_update_rejects_mismatched_id(repo):
    # update must not silently change a record's identity.
    repo.create(COLLECTION, _record("a:1", v=1), id_field=ID_FIELD)
    with pytest.raises(ValueError):
        repo.update(
            COLLECTION, "a:1", _record("a:2", v=2), id_field=ID_FIELD
        )
    # The original record is untouched.
    assert repo.get(COLLECTION, "a:1", id_field=ID_FIELD)["v"] == 1


def test_round_trip_get(repo):
    repo.create(COLLECTION, _record("a:1", note="hello"), id_field=ID_FIELD)
    got = repo.get(COLLECTION, "a:1", id_field=ID_FIELD)
    assert got is not None
    assert got[ID_FIELD] == "a:1"
    assert got["note"] == "hello"


def test_get_missing_returns_none(repo):
    assert repo.get(COLLECTION, "does-not-exist", id_field=ID_FIELD) is None


def test_default_tenant_equivalence(repo):
    # Creating without tenant_id == creating with tenant_id="default".
    repo.create(COLLECTION, _record("a:1"), id_field=ID_FIELD)
    via_explicit = repo.get(COLLECTION, "a:1", tenant_id="default", id_field=ID_FIELD)
    via_omitted = repo.get(COLLECTION, "a:1", id_field=ID_FIELD)
    assert via_explicit is not None
    assert via_omitted is not None
    assert via_explicit[ID_FIELD] == via_omitted[ID_FIELD]


def test_tenant_isolation_get(repo):
    repo.create(COLLECTION, _record("a:1"), tenant_id="acme", id_field=ID_FIELD)
    # The same id is invisible from a different tenant scope.
    assert repo.get(COLLECTION, "a:1", tenant_id="globex", id_field=ID_FIELD) is None
    assert repo.get(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD) is not None


def test_tenant_isolation_list(repo):
    repo.create(COLLECTION, _record("a:1"), tenant_id="acme", id_field=ID_FIELD)
    repo.create(COLLECTION, _record("g:1"), tenant_id="globex", id_field=ID_FIELD)
    acme = repo.list(COLLECTION, tenant_id="acme", id_field=ID_FIELD)
    globex = repo.list(COLLECTION, tenant_id="globex", id_field=ID_FIELD)
    assert [r[ID_FIELD] for r in acme] == ["a:1"]
    assert [r[ID_FIELD] for r in globex] == ["g:1"]


def test_no_cross_tenant_merge(repo):
    # The SAME record_id under two tenants are two distinct records.
    repo.create(COLLECTION, _record("dup", who="acme"), tenant_id="acme", id_field=ID_FIELD)
    repo.create(COLLECTION, _record("dup", who="globex"), tenant_id="globex", id_field=ID_FIELD)
    a = repo.get(COLLECTION, "dup", tenant_id="acme", id_field=ID_FIELD)
    g = repo.get(COLLECTION, "dup", tenant_id="globex", id_field=ID_FIELD)
    assert a["who"] == "acme"
    assert g["who"] == "globex"


def test_list_filters_and_limit(repo):
    repo.create(COLLECTION, _record("a:1", kind="x"), id_field=ID_FIELD)
    repo.create(COLLECTION, _record("a:2", kind="y"), id_field=ID_FIELD)
    repo.create(COLLECTION, _record("a:3", kind="x"), id_field=ID_FIELD)
    only_x = repo.list(COLLECTION, filters={"kind": "x"}, id_field=ID_FIELD)
    assert {r[ID_FIELD] for r in only_x} == {"a:1", "a:3"}
    limited = repo.list(COLLECTION, limit=2, id_field=ID_FIELD)
    assert len(limited) == 2


def test_update_replaces_record(repo):
    repo.create(COLLECTION, _record("a:1", v=1), id_field=ID_FIELD)
    updated = repo.update(COLLECTION, "a:1", _record("a:1", v=2), id_field=ID_FIELD)
    assert updated is not None
    assert updated["v"] == 2
    assert repo.get(COLLECTION, "a:1", id_field=ID_FIELD)["v"] == 2


def test_update_missing_returns_none(repo):
    assert repo.update(COLLECTION, "nope", _record("nope"), id_field=ID_FIELD) is None


def test_update_respects_tenant(repo):
    repo.create(COLLECTION, _record("a:1", v=1), tenant_id="acme", id_field=ID_FIELD)
    # Updating under the wrong tenant must not touch the acme record.
    assert repo.update(
        COLLECTION, "a:1", _record("a:1", v=99), tenant_id="globex", id_field=ID_FIELD
    ) is None
    assert repo.get(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD)["v"] == 1


def test_delete_returns_true_when_removed(repo):
    repo.create(COLLECTION, _record("a:1"), id_field=ID_FIELD)
    # Evaluate the side-effectful call outside the assert so it is not stripped
    # under `python -O` (assertions are removed but their expressions vanish too).
    deleted = repo.delete(COLLECTION, "a:1", id_field=ID_FIELD)
    assert deleted is True
    assert repo.get(COLLECTION, "a:1", id_field=ID_FIELD) is None


def test_idempotent_delete_of_missing(repo):
    # Deleting a missing id returns False and does NOT raise.
    deleted = repo.delete(COLLECTION, "ghost", id_field=ID_FIELD)
    assert deleted is False


def test_delete_respects_tenant(repo):
    repo.create(COLLECTION, _record("a:1"), tenant_id="acme", id_field=ID_FIELD)
    deleted = repo.delete(COLLECTION, "a:1", tenant_id="globex", id_field=ID_FIELD)
    assert deleted is False
    assert repo.get(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD) is not None


def test_legacy_record_without_tenant_reads_as_default():
    """A record persisted WITHOUT a tenant_id field reads under 'default' (FR-013).

    This is the upgrade path for v0.3.0 data. Only the file repository represents
    the legacy on-disk shape, so this targets it directly by writing a record that
    lacks tenant_id and confirming it surfaces under the default tenant.
    """
    repo = FileRepository()
    # Write a legacy-shaped document (no tenant_id) straight through the document
    # API, mimicking pre-upgrade data on disk.
    doc = repo.load_document(COLLECTION)
    doc["agents"].append({ID_FIELD: "legacy:1", "display_name": "old"})
    repo.save_document(COLLECTION, doc)

    got = repo.get(COLLECTION, "legacy:1", id_field=ID_FIELD)
    assert got is not None
    assert got[ID_FIELD] == "legacy:1"
    # And it is visible in the default-tenant listing.
    listed = repo.list(COLLECTION, tenant_id="default", id_field=ID_FIELD)
    assert any(r[ID_FIELD] == "legacy:1" for r in listed)


# --- 0.7.0 contract: compare-and-set, last, scan, erase, documents ------------


def test_append_compare_and_set(repo):
    record, head = repo.last("audit", tenant_id="acme")
    assert (record, head) == (None, 0)
    head = repo.append("audit", {"event_id": "e1"}, tenant_id="acme", expected_head=head, id_field="event_id")
    with pytest.raises(ConflictError):
        repo.append("audit", {"event_id": "fork"}, tenant_id="acme", expected_head=0, id_field="event_id")
    last, now = repo.last("audit", tenant_id="acme")
    assert last["event_id"] == "e1" and last["tenant_id"] == "acme" and now == head
    repo.append("audit", {"event_id": "e2"}, tenant_id="acme", expected_head=head, id_field="event_id")
    assert [r["event_id"] for r in repo.list("audit", tenant_id="acme")] == ["e1", "e2"]
    # Another tenant's chain has its own head.
    assert repo.last("audit", tenant_id="globex") == (None, 0)


def test_scan_pages_through_in_order(repo):
    for i in range(7):
        repo.create("audit", {"event_id": f"e{i}"}, tenant_id="acme", id_field="event_id")
    repo.create("audit", {"event_id": "other"}, tenant_id="globex", id_field="event_id")
    seen, cursor = [], None
    while True:
        page, cursor = repo.scan("audit", tenant_id="acme", cursor=cursor, limit=3)
        seen += [r["event_id"] for r in page]
        if cursor is None:
            break
    assert seen == [f"e{i}" for i in range(7)]
    assert repo.scan("audit", tenant_id="nobody") == ([], None)


def test_erase_removes_every_copy(repo):
    repo.create(COLLECTION, _record("a:1", secret="pii-1"), tenant_id="acme", id_field=ID_FIELD)
    repo.create(COLLECTION, _record("a:2"), tenant_id="acme", id_field=ID_FIELD)
    repo.update(COLLECTION, "a:1", _record("a:1", secret="pii-2"), tenant_id="acme", id_field=ID_FIELD)
    assert repo.erase(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD) is True
    assert repo.get(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD) is None
    assert [r[ID_FIELD] for r in repo.list(COLLECTION, tenant_id="acme")] == ["a:2"]
    assert repo.erase(COLLECTION, "a:1", tenant_id="acme", id_field=ID_FIELD) is False


def test_document_api_is_record_level(repo):
    repo.apply_ops("reputation", [["append", "interactions", {"agent_id": "x", "n": 1}],
                                  ["put_key", "scores", "x", {"trust_score": 0.5}]])
    repo.apply_ops("reputation", [["append", "interactions", {"agent_id": "y", "n": 2}],
                                  ["put_key", "scores", "x", {"trust_score": 0.7}],
                                  ["put_by", "interactions", {"agent_id": "x"}, {"agent_id": "x", "n": 9}]])
    doc = repo.load_document("reputation")
    assert doc["interactions"] == [{"agent_id": "x", "n": 9}, {"agent_id": "y", "n": 2}]
    assert doc["scores"] == {"x": {"trust_score": 0.7}}
    repo.apply_ops("reputation", [["del_by", "interactions", {"agent_id": "x"}]])
    assert repo.load_document("reputation")["interactions"] == [{"agent_id": "y", "n": 2}]
    # A guarded batch is all or nothing.
    with pytest.raises(ConflictError):
        repo.apply_ops("reputation", [["append", "interactions", {"agent_id": "z"}]], guard=("interactions", 0))
    assert len(repo.load_document("reputation")["interactions"]) == 1
    # A mutated read result never reaches storage.
    repo.load_document("reputation")["interactions"].clear()
    assert len(repo.load_document("reputation")["interactions"]) == 1


def test_document_api_sees_only_the_default_tenant(repo):
    repo.create(COLLECTION, _record("a:1"), tenant_id="acme", id_field=ID_FIELD)
    repo.apply_ops(COLLECTION, [["append", "agents", _record("d:1")]])
    rows = repo.load_document(COLLECTION)["agents"]
    if isinstance(repo, FileRepository):
        assert {r[ID_FIELD] for r in rows} == {"a:1", "d:1"}  # one file, rows tagged
    else:
        assert [r[ID_FIELD] for r in rows] == ["d:1"]
    assert [r[ID_FIELD] for r in repo.list(COLLECTION, tenant_id="default")] == ["d:1"]


def test_partitions_round_trip_unchanged(repo):
    repo.create(COLLECTION, _record("a:1", n=1.5, uni="\u00e9\u4e2d"), tenant_id="acme", id_field=ID_FIELD)
    repo.apply_ops("reputation", [["put_key", "scores", "x", {"s": [1, None, True]}]])
    parts = set(repo.partitions())
    assert {("acme", "identities"), ("default", "reputation")} <= parts
    acme = repo.load_partition("acme", "identities")
    assert acme["agents"] == [{**_record("a:1", n=1.5, uni="\u00e9\u4e2d"), "tenant_id": "acme"}]


def test_second_instance_cannot_fork_the_chain(built):
    repo, reopen = built
    backends.skip_single_writer(repo)
    other = reopen()
    _, head = repo.last("audit", tenant_id="t")
    repo.append("audit", {"event_id": "a"}, tenant_id="t", expected_head=head, id_field="event_id")
    with pytest.raises(ConflictError):
        other.append("audit", {"event_id": "b"}, tenant_id="t", expected_head=head, id_field="event_id")
    _, head2 = other.last("audit", tenant_id="t")
    other.append("audit", {"event_id": "b"}, tenant_id="t", expected_head=head2, id_field="event_id")
    assert [r["event_id"] for r in repo.list("audit", tenant_id="t")] == ["a", "b"]


def test_transaction_excludes_a_second_instance(built):
    repo, reopen = built
    backends.skip_single_writer(repo)
    other = reopen()
    if other is repo:
        pytest.skip("memory: one process, threads share the instance lock")
    entered = threading.Event()
    done = []

    def contender():
        with other.transaction("job:a"):
            done.append("other")

    with repo.transaction("job:a"):
        with repo.transaction("job:a"):  # re-entrant
            t = threading.Thread(target=contender)
            t.start()
            entered.wait(0.5)
            assert done == []
            done.append("repo")
    t.join(30)
    assert done == ["repo", "other"]


def test_scan_cursor_survives_deletes_and_updates(repo):
    """Cursors name a record, not a position: deleting or updating records
    between pages returns every surviving record exactly once."""
    for i in range(10):
        repo.create("audit", {"event_id": f"e{i}"}, tenant_id="acme", id_field="event_id")
    page, cursor = repo.scan("audit", tenant_id="acme", limit=3)
    seen = [r["event_id"] for r in page]
    for gone in ("e1", "e2", "e5"):  # includes the last record returned
        repo.delete("audit", gone, tenant_id="acme", id_field="event_id")
    repo.update("audit", "e0", {"event_id": "e0", "v": 1}, tenant_id="acme", id_field="event_id")
    page, cursor = repo.scan("audit", tenant_id="acme", cursor=cursor, limit=3)
    seen += [r["event_id"] for r in page]
    repo.update("audit", "e6", {"event_id": "e6", "v": 1}, tenant_id="acme", id_field="event_id")
    repo.delete("audit", "e3", tenant_id="acme", id_field="event_id")
    while cursor is not None:
        page, cursor = repo.scan("audit", tenant_id="acme", cursor=cursor, limit=3)
        seen += [r["event_id"] for r in page]
    assert seen == ["e0", "e1", "e2", "e3", "e4", "e6", "e7", "e8", "e9"]


def test_erasure_does_not_overwrite_a_concurrent_write(built):
    repo, reopen = built
    if isinstance(repo, FileRepository):
        pytest.skip("file: erasure holds the cross-process lock for its whole run, so writers wait")
    backends.skip_single_writer(repo)
    other = reopen()
    repo.apply_ops("provenance", [["append", "entries", {"note": "secret"}], ["append", "entries", {"note": "keep"}]])
    raced = []

    def scrub(doc):
        if not raced:  # another writer lands between the erasure's read and write
            raced.append(1)
            other.apply_ops("provenance", [["append", "entries", {"note": "concurrent"}]])
        doc["entries"] = [e for e in doc["entries"] if e.get("note") != "secret"]
        return doc, {"erased": 1}

    assert repo.erase_from_document("provenance", scrub) == {"erased": 1}
    assert [e["note"] for e in repo.load_document("provenance")["entries"]] == ["keep", "concurrent"]
