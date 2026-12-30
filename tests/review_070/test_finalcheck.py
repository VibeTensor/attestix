"""Final check of 0.7.0 at 6c7d861: N2 schema isolation, N3 checkpoint deletion with and
without the witness, N5 sealed segments on MinIO and Azurite. Each test asserts the
SECURE behaviour; failures are findings. *_info tests print and always pass."""

import json
import os
import threading
import time
from urllib.parse import urlsplit

import pytest

from attestix import config
from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request

PG = os.environ.get("ATTESTIX_TEST_PG_URL")
needs_pg = pytest.mark.skipif(not PG, reason="ATTESTIX_TEST_PG_URL not set")
RULES = {"version": "rr3", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "noop"},
                                                         {"id": "pay", "effect": "allow", "action": "payments.send"}]}


def _pg_repo(schema):
    from attestix.storage import select_repository
    p = urlsplit(PG)
    os.environ["ATX_RR3_PW"] = p.password or ""
    bare = f"postgresql://{p.username}@{p.hostname}:{p.port or 5432}{p.path}" + (f"?{p.query}" if p.query else "")
    return select_repository({"backend": "postgres", "url": bare, "password": "env:ATX_RR3_PW", "schema": schema})


def _svc(**kw):
    return PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], checkpoint_every=0, **kw)


# ------------------------------------------------------------------ N2: schema isolation

@needs_pg
def test_lock_in_one_schema_does_not_block_another(tmp_path):
    a, b = "rr3a_" + os.urandom(3).hex(), "rr3b_" + os.urandom(3).hex()
    config._repository = _pg_repo(a)
    holder = _svc()
    holder.before_action(tool_request("x", "noop", {}))
    ledger = holder._ledger()
    held, release = threading.Event(), threading.Event()

    def hold():
        with ledger.section("t"):
            held.set()
            release.wait(15)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(10)
    try:
        # Another schema, same tenant and chain name: must not wait.
        repo_b = _pg_repo(b)
        config._repository = repo_b
        other = _svc()
        t0 = time.perf_counter()
        d_other = other.before_action(tool_request("x", "noop", {}))
        other_s = time.perf_counter() - t0
        # Control: the same schema waits (the lock is real).
        config._repository = _pg_repo(a)
        same = _svc()
        t0 = time.perf_counter()
        d_same = same.before_action(tool_request("x", "noop", {}))
        same_s = time.perf_counter() - t0
    finally:
        release.set()
        t.join()
    print("SCHEMA other", d_other.reason_code, round(other_s, 2), "same", d_same.reason_code, round(same_s, 2))
    assert d_other.allowed and other_s < 3, (d_other.reason_code, other_s)
    assert same_s >= 4 or not d_same.allowed, ("control did not wait: the section holds no lock", same_s)


# ------------------------------------------------------------------ N3: checkpoint deletion

def _sql(schema, statements):
    import psycopg
    p = urlsplit(PG)
    dsn = (f"host={p.hostname} port={p.port or 5432} dbname={p.path.lstrip('/')} user={p.username} "
           f"password={p.password} sslmode=disable")
    with psycopg.connect(dsn) as c:
        c.execute(f"SET search_path TO {schema}")
        c.execute("SELECT set_config('attestix.tenant', 'default', true)")
        for st in statements:
            c.execute(st)
        c.commit()


def _history(schema, op):
    config._repository = _pg_repo(schema)
    svc = _svc(signer=op[0], chain_scope="session")
    for s in ("s1", "s2", "s3"):
        for i in range(4):
            d = svc.before_action(tool_request("agent-c", "noop", {"i": i}, session_id=s))
            svc.after_action(d, "committed")
    svc.checkpoint()                      # checkpoint 0
    for s in ("s1", "s2"):
        svc.before_action(tool_request("agent-c", "noop", {"j": 1}, session_id=s))
    svc.checkpoint()                      # checkpoint 1
    svc.before_action(tool_request("agent-c", "noop", {"k": 1}, session_id="s1"))
    return svc


POL = "collection='policy'"
CASES = {
    # (statements, detect with witness, detect without witness)
    "baseline": ([], False, False),
    "delete_newest_checkpoint": ([f"DELETE FROM attestix_records WHERE {POL} AND list_key='checkpoints' AND seq = "
                                  f"(SELECT max(seq) FROM attestix_records WHERE {POL} AND list_key='checkpoints')"],
                                 True, True),
    "delete_all_checkpoints": ([f"DELETE FROM attestix_records WHERE {POL} AND list_key='checkpoints'"], True, True),
    "rollback_to_first_checkpoint": (
        [f"DELETE FROM attestix_records WHERE {POL} AND list_key='checkpoints' AND seq <> (SELECT min(seq) FROM "
         f"attestix_records WHERE {POL} AND list_key='checkpoints')",
         f"DELETE FROM attestix_records WHERE {POL} AND list_key LIKE 'decisions/%' AND body ~ '\"cp\":'"],
        True, False),
    "full_rollback_before_first_checkpoint": (
        [f"DELETE FROM attestix_records WHERE {POL} AND list_key='checkpoints'",
         f"DELETE FROM attestix_records WHERE {POL} AND list_key LIKE 'decisions/%' AND body ~ '\"cp\":'"],
        True, False),
    "delete_whole_ledger": ([f"DELETE FROM attestix_records WHERE {POL}"], True, False),
}


@needs_pg
@pytest.mark.parametrize("witness", [True, False])
@pytest.mark.parametrize("case", list(CASES))
def test_checkpoint_deletion(case, witness, tmp_path):
    pytest.importorskip("psycopg")
    schema = "rr3cp_" + os.urandom(4).hex()
    op = cd.generate_key()
    _history(schema, op)
    stmts, want_w, want_nw = CASES[case]
    _sql(schema, stmts)
    config._repository = _pg_repo(schema)
    res = _svc(signer=op[0], chain_scope="session").verify_log([op[1]], witness=witness)
    detected = not res["valid"]
    want = want_w if witness else want_nw
    print("CPDEL", case, "witness" if witness else "no-witness", "detected" if detected else "NOT detected",
          res.get("problem"), "decisions", res.get("decisions"), "checkpoints", res.get("checkpoints"))
    assert detected == want or (detected and not want and case != "baseline"), res


# ------------------------------------------------------------------ N5: sealed segments on object stores

AZ_KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="


def _obj_repo(kind, prefix):
    from attestix.storage import select_repository
    if kind == "s3":
        os.environ["ATX3_S3K"], os.environ["ATX3_S3S"] = "minioadmin", "minioadmin123"
        return select_repository({"backend": "s3", "url": f"s3://attestix/{prefix}", "endpoint": "http://atx070r3-minio:9000",
                                  "region": "us-east-1", "allow_http": True, "access_key_id": "env:ATX3_S3K",
                                  "secret_access_key": "env:ATX3_S3S"})
    os.environ["AZURITE_BLOB_STORAGE_URL"] = "http://atx070r3-azurite:10000"
    os.environ["ATX3_AZK"] = AZ_KEY
    return select_repository({"backend": "azure", "url": f"az://attestix/{prefix}", "use_emulator": True,
                              "allow_http": True, "account": "devstoreaccount1", "access_key": "env:ATX3_AZK"})


@pytest.mark.skipif(not os.environ.get("RR3_OBJ"), reason="RR3_OBJ not set")
@pytest.mark.parametrize("kind", ["s3", "azure"])
def test_segments_roll_and_tampering_is_caught(kind, tmp_path):
    prefix = "rr3seg-" + os.urandom(4).hex()
    repo = config._repository = _obj_repo(kind, prefix)
    op = cd.generate_key()
    svc = _svc(signer=op[0])
    lat = []
    for i in range(700):
        t0 = time.perf_counter()
        d = svc.before_action(tool_request("agent-o", "noop", {"i": i}))
        svc.after_action(d, "committed")
        lat.append(time.perf_counter() - t0)
    svc.checkpoint()
    blobs = repo._blobs
    segs = sorted(p for p in blobs.list(prefix) if ".seg/" in p) if hasattr(blobs, "list") else []
    docs = [p for p in blobs.list(prefix) if p.endswith("policy.json") or "/policy" in p and ".seg/" not in p]
    sizes = {p: len(bytes(blobs.get(p)[0])) for p in docs if blobs.get(p)}
    ok = svc.verify_log([op[1]])
    print("SEG", kind, "segments", len(segs), "main sizes", sizes, "first/last check ms",
          round(lat[0] * 1000), round(sum(lat[-50:]) / 50 * 1000), "verify", ok["valid"], ok.get("decisions"))
    assert ok["valid"] and ok["decisions"] == 700 and segs, ok
    results = {}
    # 1. Overwrite a sealed segment with its rows minus the last one (segments are not digest-checked on read).
    target = segs[len(segs) // 2]
    body = json.loads(bytes(blobs.get(target)[0]))
    short = json.dumps({"rows": body["rows"][:-1], "seqs": body["seqs"][:-1]}).encode()
    cur = blobs.get(target)
    blobs.put(target, short, "match", cur[1], cur[2] if len(cur) > 2 else None)
    config._repository = _obj_repo(kind, prefix)  # fresh process view (no segment cache)
    r1 = _svc(signer=op[0]).verify_log([op[1]])
    results["shortened_segment"] = (r1["valid"], (r1.get("problem") or {}).get("code"))
    # 2. Delete a sealed segment.
    blobs.delete(segs[0])
    config._repository = _obj_repo(kind, prefix)
    try:
        r2 = _svc(signer=op[0]).verify_log([op[1]])
        results["deleted_segment"] = (r2["valid"], (r2.get("problem") or {}).get("code"))
    except Exception as e:  # noqa: BLE001 - an error is a refusal, which is fine
        results["deleted_segment"] = ("error", type(e).__name__)
    print("SEGTAMPER", kind, results)
    assert results["shortened_segment"][0] is False, results
    assert results["deleted_segment"][0] in (False, "error"), results
