"""Threads x processes against one Postgres ledger, for several containers at once.

    python threads_host.py run    SCHEMA SCOPE PROCS THREADS SECONDS LABEL   # one container
    python threads_host.py verify SCHEMA SCOPE                               # after all of them

Each process runs THREADS threads that call before_action and after_action over
6 shared agents (so callers in other containers write the same chains) for
SECONDS seconds. ``run`` prints one JSON line per container: calls, refusals,
errors, p99 and max latency. ``verify`` checkpoints and verifies the ledger.
Needs ATTESTIX_TEST_PG_URL. Used by vm_threads.sh (re-review finding N1).
"""

import json
import multiprocessing as mp
import os
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

RULES = {"version": "threads-1", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "*"}]}
AGENTS = [f"agent-{i}" for i in range(6)]


def _service(schema, scope):
    d = os.environ.setdefault("ATTESTIX_DATA_DIR", tempfile.mkdtemp())
    if os.environ.get("TH_KEYFILE") and not os.path.exists(os.path.join(d, ".signing_key.json")):
        # Replicas of one deployment share the server signing key (audit and
        # action-log checkpoints are signed with it).
        import shutil
        shutil.copy(os.environ["TH_KEYFILE"], os.path.join(d, ".signing_key.json"))
        os.chmod(os.path.join(d, ".signing_key.json"), 0o600)
    from attestix import config
    from attestix.services.policy_engines import RuleEngine
    from attestix.services.policy_service import PolicyService
    from attestix.storage import select_repository
    url = urlsplit(os.environ["ATTESTIX_TEST_PG_URL"])
    os.environ["ATX_TH_PW"] = url.password or ""
    bare = f"postgresql://{url.username}@{url.hostname}:{url.port or 5432}{url.path}" + (
        f"?{url.query}" if url.query else "")
    config._repository = select_repository({"backend": "postgres", "url": bare, "password": "env:ATX_TH_PW",
                                            "schema": schema})
    key = os.environ.get("TH_OPERATOR_KEY")
    signer = None
    if key:
        from attestix.services import chain_delegation as cd
        signer = cd.load_key(key)
    return PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], chain_scope=scope, checkpoint_every=0,
                         signer=signer)


def _proc(schema, scope, threads, seconds, start_at, q):
    from attestix.services.policy_service import tool_request
    svc = _service(schema, scope)
    lat, bad = [], []
    while time.time() < start_at:
        time.sleep(0.01)
    stop = time.time() + seconds

    def loop(i):
        k = 0
        while time.time() < stop:
            agent = AGENTS[(i + k) % len(AGENTS)]
            k += 1
            t0 = time.perf_counter()
            try:
                d = svc.before_action(tool_request(agent, "noop", {"i": k}, session_id=f"{agent}-s{k % 4}"))
                if d.allowed:
                    svc.after_action(d, "committed")
                else:
                    bad.append(f"{d.reason_code}: {d.response['context'].get('detail', '')}"[:160])
            except Exception as e:  # noqa: BLE001
                bad.append(repr(e)[:160])
            lat.append(time.perf_counter() - t0)

    ts = [threading.Thread(target=loop, args=(i,)) for i in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    q.put({"n": len(lat), "bad": len(bad), "first_bad": bad[:2],
           "p99_s": sorted(lat)[int(len(lat) * 0.99)] if lat else None, "max_s": max(lat) if lat else None})


def run(schema, scope, procs, threads, seconds, label):
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    start_at = float(os.environ.get("TH_START", time.time() + 5))
    ps = [ctx.Process(target=_proc, args=(schema, scope, threads, seconds, start_at, q)) for _ in range(procs)]
    for p in ps:
        p.start()
    rows = [q.get(timeout=seconds + 300) for _ in ps]
    for p in ps:
        p.join()
    print(json.dumps({"label": label, "scope": scope, "procs": procs, "threads": threads,
                      "calls": sum(r["n"] for r in rows), "bad": sum(r["bad"] for r in rows),
                      "first_bad": [b for r in rows for b in r["first_bad"]][:3],
                      "p99_s": max(r["p99_s"] or 0 for r in rows), "max_s": max(r["max_s"] or 0 for r in rows),
                      "checks_per_s": round(sum(r["n"] for r in rows) / seconds, 1)}))


def verify(schema, scope):
    svc = _service(schema, scope)
    svc.checkpoint()
    out = svc.verify_log(witness=False)
    print(json.dumps({"valid": out["valid"], "problem": out["problem"], "chains": out["chains"],
                      "decisions": out["decisions"], "effects": out["effects"], "pending": len(out["pending"])}))


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6]), sys.argv[7])
    else:
        verify(sys.argv[2], sys.argv[3])
