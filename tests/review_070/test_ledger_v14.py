"""Re-review fixes (0.7.0 V1.4): locks namespaced by schema, the checkpoint chain
itself protected (record references, local witness, anchor ticks, an expected
checkpoint), the object-store ledger rolled into sealed segments, the
single_writer claim and the bounded scope-lock table. Postgres cases skip without
ATTESTIX_TEST_PG_URL; the rest run on the in-memory object store, which runs the
same shared-ledger code as S3, Azure and GCS."""

import json
import os
import threading
import time
from urllib.parse import urlsplit

import pytest

from attestix import config
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request
from attestix.storage.memory_repository import MemoryRepository
from attestix.storage.partitioned import MemoryBlobs, ObjectRepository

RULES = {"version": "v14", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "*"}]}
PG = os.environ.get("ATTESTIX_TEST_PG_URL")


def _svc(scope="tenant"):
    return PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], chain_scope=scope, checkpoint_every=0)


def _calls(svc, n, agent="a"):
    for i in range(n):
        svc.after_action(svc.before_action(tool_request(agent, "lookup", {"i": i})), "committed")


def _pg(schema):
    from attestix.storage import select_repository
    p = urlsplit(PG)
    os.environ["ATX_V14_PW"] = p.password or ""
    bare = f"postgresql://{p.username}@{p.hostname}:{p.port or 5432}{p.path}" + (f"?{p.query}" if p.query else "")
    return select_repository({"backend": "postgres", "url": bare, "password": "env:ATX_V14_PW", "schema": schema})


@pytest.fixture
def repo():
    r = MemoryRepository()
    with config.use_repository(r):
        yield r


# --- N2: separate deployments in one database never wait on each other ----------------

@pytest.mark.skipif(not PG, reason="ATTESTIX_TEST_PG_URL is not set")
def test_a_lock_in_one_schema_does_not_block_another_schema():
    a, b = _pg("v14a_" + os.urandom(3).hex()), _pg("v14b_" + os.urandom(3).hex())
    held, release = threading.Event(), threading.Event()

    def hold():  # the same tenant and chain in schema a, held for a while
        with a.locked([("policy", "decisions/t")], tenant_id="default"), a.transaction("attestix-policy:default:t"):
            held.set()
            release.wait(20)
    t = threading.Thread(target=hold)
    t.start()
    assert held.wait(10)
    try:
        with config.use_repository(b):
            t0 = time.monotonic()
            d = _svc().before_action(tool_request("a", "lookup", {}))
            with b.transaction("attestix-policy:default:t"):
                pass
            took = time.monotonic() - t0
    finally:
        release.set()
        t.join()
    assert d.allowed and took < 3, (d.reason_code, took)


# --- N3: the checkpoint chain itself --------------------------------------------------

def _doc(repo):
    path = repo._path(repo._tenant, "policy")
    return path, json.loads(bytes(repo._blobs.get(path)[0]))


def _put(repo, path, obj):
    repo._blobs.put(path, json.dumps(obj).encode(), "always")


def test_deleting_the_newest_checkpoint_and_its_records_is_detected(repo, tmp_attestix):
    svc = _svc()
    _calls(svc, 3)
    cp1 = svc.checkpoint()
    _calls(svc, 2)
    svc.checkpoint()
    _calls(svc, 1)
    assert svc.verify_log()["valid"]
    path, obj = _doc(repo)
    # Roll the ledger back to cp1: drop the newest checkpoint and every record after cp1.
    size = cp1["chains"][0]["size"]
    obj["doc"]["checkpoints"] = obj["doc"]["checkpoints"][:1]
    obj["doc"]["decisions/t"] = obj["doc"]["decisions/t"][:size]
    obj["doc"]["effect_keys/t"] = obj["doc"]["effect_keys/t"][:3]
    _put(repo, path, obj)
    fresh = _svc()
    # From the ledger alone this is a consistent older state ...
    assert fresh.verify_log(witness=False)["valid"]
    # ... the local witness of this host knows the newest checkpoint ...
    out = fresh.verify_log()
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_missing", out
    assert out["problem"]["source"] == "witness"
    # ... and so does a copy kept outside the database.
    expected = {"seq": 1, "hash": json.loads(
        (tmp_attestix / "policy-checkpoints.witness.jsonl").read_text().splitlines()[-1])["hash"]}
    out = fresh.verify_log(expected_checkpoint=expected, witness=False)
    assert not out["valid"] and out["problem"]["source"] == "expected", out


def test_deleting_every_checkpoint_is_detected_from_the_records(repo):
    svc = _svc("agent")
    _calls(svc, 2, "a")
    svc.checkpoint()
    _calls(svc, 2, "b")  # these records name checkpoint 0
    path, obj = _doc(repo)
    obj["doc"]["checkpoints"] = []
    _put(repo, path, obj)
    out = _svc("agent").verify_log(witness=False)
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_missing", out


def test_an_anchor_tick_pins_the_newest_checkpoint(repo, tmp_attestix):
    from attestix.services.provenance_service import ProvenanceService
    svc = _svc()
    _calls(svc, 2)
    cp0 = svc.checkpoint()
    _calls(svc, 2)
    svc.checkpoint()
    assert ProvenanceService().anchor_tick()["root"]  # commits to checkpoint 1
    path, obj = _doc(repo)
    size = cp0["chains"][0]["size"]
    obj["doc"]["checkpoints"] = obj["doc"]["checkpoints"][:1]
    obj["doc"]["decisions/t"] = obj["doc"]["decisions/t"][:size]
    _put(repo, path, obj)
    (tmp_attestix / "policy-checkpoints.witness.jsonl").unlink()  # this host's copy is gone too
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_missing", out
    assert out["problem"]["source"] == "anchor"


# --- N5: the object-store ledger stays small ------------------------------------------

def test_object_store_ledger_rolls_into_sealed_segments(repo):
    svc = _svc()
    _calls(svc, 700)
    svc.checkpoint()
    path, obj = _doc(repo)
    active = len(json.dumps(obj))
    sealed = obj["seq"].get("sealed", {})
    assert sealed.get("decisions/t") and sealed.get("effect_keys/t"), list(sealed)
    assert len(obj["doc"]["decisions/t"]) <= ObjectRepository.SEGMENT_ROWS + 2
    fresh = _svc()
    out = fresh.verify_log()
    assert out["valid"] and out["decisions"] == 700 and out["effects"] == 700, out
    assert len(fresh.records()) == 1400
    # The object written on every call holds the tail only.
    assert active < 1_200_000, active
    # A changed or missing sealed segment is reported, never a shorter valid chain.
    seg = sealed["decisions/t"][0]["path"]
    body = json.loads(bytes(repo._blobs.get(seg)[0]))
    repo._segments.clear()
    repo._blobs.put(seg, json.dumps({"rows": body["rows"][:-1], "seqs": body["seqs"][:-1]}).encode(), "always")
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "segment_invalid", out
    assert "digest" in out["problem"]["reason"]
    repo._segments.clear()
    repo._blobs.delete(seg)
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "segment_invalid", out


# --- N6: single_writer keeps one writer --------------------------------------------------

def test_single_writer_refuses_a_second_writer(monkeypatch):
    monkeypatch.setenv("ATTESTIX_POLICY_SINGLE_WRITER", "1")
    blobs = MemoryBlobs()
    one = ObjectRepository(blobs, single_writer=True)
    two = ObjectRepository(blobs, single_writer=True)
    with config.use_repository(one):
        assert _svc().before_action(tool_request("a", "lookup", {})).allowed
    with config.use_repository(two):
        d = _svc().before_action(tool_request("a", "lookup", {}))
    assert not d.allowed and d.reason_code == "record_write_failed", d.response
    assert "another decision point" in d.response["context"]["detail"]


# --- N7: the scope-lock table holds only scopes in use ----------------------------------

def test_scope_lock_table_is_bounded(repo):
    for i in range(200):
        with repo.transaction(f"attacker-session-{i}"):
            pass
    assert len(repo._scope_locks) == 0


# --- final check B1: no checkpoint left, or the whole ledger gone ------------------------

def test_witness_catches_a_ledger_with_no_checkpoint_left(repo, tmp_attestix):
    svc = _svc()
    _calls(svc, 2)
    svc.checkpoint()
    _calls(svc, 2)  # these name checkpoint 0
    path, obj = _doc(repo)
    obj["doc"]["checkpoints"] = []
    obj["doc"]["decisions/t"] = [r for r in obj["doc"]["decisions/t"] if "cp" not in r]
    _put(repo, path, obj)
    assert _svc().verify_log(witness=False)["valid"]  # consistent from the ledger alone
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_missing", out
    assert out["problem"]["source"] == "witness"


def test_witness_catches_a_deleted_ledger_unless_recreated_on_purpose(repo, tmp_attestix):
    svc = _svc()
    _calls(svc, 2)
    svc.checkpoint()
    repo._blobs.delete(repo._path(repo._tenant, "policy"))
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_missing", out
    assert _svc().verify_log(allow_new_ledger=True)["valid"]
    # A new ledger with its own first checkpoint is "replaced" until allowed.
    fresh = _svc()
    _calls(fresh, 1)
    fresh.checkpoint(), fresh.checkpoint()
    lines = (tmp_attestix / "policy-checkpoints.witness.jsonl").read_text().splitlines()
    (tmp_attestix / "policy-checkpoints.witness.jsonl").write_text(lines[0] + "\n")  # only the old ledger's row
    out = _svc().verify_log()
    assert not out["valid"] and out["problem"]["code"] == "ledger_replaced", out
    assert _svc().verify_log(allow_new_ledger=True)["valid"]
