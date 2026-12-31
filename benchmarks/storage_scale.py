"""Storage scaling benchmark (Benchmark V2 method, report section 5.3). Not part
of the test suite (pytest collects tests/ only); run it by hand on a quiet host.

  python benchmarks/storage_scale.py append --backend sqlite --entries 1000000
  python benchmarks/storage_scale.py verify --backend sqlite --n 1000

``append``: one agent's provenance log. Real ``log_action`` calls (with the
audit event and both checkpoints, as in production) up to ``--continuous``
entries, summarised per ``--window`` entries (mean, p50, p95, current RSS).
The log is then grown to each further mark (3e5, 1e6) by writing correctly
chained and signed entries in bulk (5,000 per transaction, the compact range
kept, the checkpoint signed once at the end; the same entry fields as
``log_action``), and ``--sample`` real appends are timed at each mark (after ``--warm``
untimed ones). A
least-squares slope of the window means over log size closes the run, with a
full-log verify at the end when ``--verify`` is given.

``verify``: the Benchmark V2 outsider cell: a credential issued by another
process with its own data directory, verified ``--n`` times by a process whose
own store is empty.

Postgres: set ATTESTIX_STORAGE_URL; a fresh schema is used per run. One JSON
line per measurement on stdout.
"""

import argparse
import json
import os
import resource
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone

MARKS = (300_000, 1_000_000)


def emit(**d):
    sys.stdout.write(json.dumps(d) + "\n")
    sys.stdout.flush()


def rss_mb() -> float:
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20


def summ(xs):
    xs = sorted(xs)
    n = len(xs)
    return {"n": n, "mean": sum(xs) / n, "p50": xs[n // 2], "p95": xs[min(n - 1, int(0.95 * n))], "max": xs[-1]}


def setup(backend: str) -> str:
    data = tempfile.mkdtemp(prefix=f"atx_scale_{backend}_")
    os.environ["ATTESTIX_DATA_DIR"] = data
    if backend != "file":
        os.environ["ATTESTIX_STORAGE"] = backend
    if backend == "postgres":
        with open(os.path.join(data, "attestix.toml"), "w") as f:
            f.write(f'[storage]\nschema = "bench_{uuid.uuid4().hex[:12]}"\n')
    return data


def fill(prov, agent: str, target: int) -> None:
    """Grow the agent's log to ``target`` entries in bulk, chained and signed."""
    from attestix import config
    from attestix.audit import checkpoint as cp

    repo = config._repo()
    row = repo.get("provenance_checkpoints", agent, id_field="agent_id")
    frontier, size, head, name = row["frontier"], row["size"], row["head"], row["log_id"]
    signer, did = prov._signer, prov._server_did
    while size < target:
        ops = []
        for _ in range(min(5000, target - size)):
            text = prov._privacy.scrub({"input_summary": f"pay invoice {size}", "output_summary": "ok",
                                        "decision_rationale": "approved by approver@corp"})
            entry = {"log_id": f"audit:{uuid.uuid4().hex[:12]}", "agent_id": agent, "action_type": "external_call",
                     "human_override": False, "timestamp": datetime.now(timezone.utc).isoformat(),
                     "logged_by": did, **({"alg": signer.alg} if signer.alg != "EdDSA" else {}),
                     cp.REQUIRED_FIELD: True, **text, "prev_hash": head}
            entry["chain_hash"] = prov._chain_hash(head, entry)
            entry["signature"] = signer.sign({k: v for k, v in entry.items() if k != "signature"})
            frontier = cp.extend(frontier, size, entry)
            size, head = size + 1, entry["chain_hash"]
            ops.append(["append", "audit_log", entry])
        repo.apply_ops("provenance", ops)
    new = {"agent_id": agent, "checkpoint": cp.sign_head(signer, name, size, cp.frontier_root(frontier)),
           "log_id": name, "size": size, "frontier": frontier, "head": head}
    repo.apply_ops("provenance", [["put_by", "checkpoints", {"agent_id": agent}, new]],
                   guard={"row": "checkpoints", "match": {"agent_id": agent}, "expected": row})


def append(args):
    setup(args.backend)
    from attestix.services import IdentityService, ProvenanceService

    prov = ProvenanceService()
    agent = IdentityService().create_identity("agent", "manual")["agent_id"]
    n = [0]

    def one():
        t0 = time.perf_counter_ns()
        r = prov.log_action(agent, "external_call", input_summary=f"pay invoice {n[0]}", output_summary="ok",
                            decision_rationale="approved by approver@corp")
        n[0] += 1
        if "error" in r:
            raise RuntimeError(r["error"][:300])
        return (time.perf_counter_ns() - t0) / 1e6

    start, points, window = time.perf_counter(), [], []
    while n[0] < min(args.continuous, args.entries):
        window.append(one())
        if len(window) == args.window:
            s = summ(window)
            points.append((n[0], s["mean"]))
            emit(backend=args.backend, kind="window", entries=n[0], rss_mb=round(rss_mb(), 1),
                 elapsed_s=round(time.perf_counter() - start, 1), **s)
            window = []
    for mark in [m for m in args.marks if n[0] < m <= args.entries]:
        t0 = time.perf_counter()
        fill(prov, agent, mark)
        n[0] = mark
        emit(backend=args.backend, kind="filled", entries=mark, fill_s=round(time.perf_counter() - t0, 1))
        for _ in range(args.warm):  # untimed: let the backend settle after a bulk fill (WAL, page cache)
            one()
        s = summ([one() for _ in range(args.sample)])
        points.append((n[0], s["mean"]))
        emit(backend=args.backend, kind="mark", entries=n[0], rss_mb=round(rss_mb(), 1),
             elapsed_s=round(time.perf_counter() - start, 1), **s)
    xs, ys = [p[0] for p in points], [p[1] for p in points]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    slope = sum((x - mx) * (y - my) for x, y in points) / max(1e-9, sum((x - mx) ** 2 for x in xs))
    out = {"backend": args.backend, "kind": "summary", "entries": n[0], "intercept_ms": my - slope * mx,
           "slope_ms_per_1000_entries": slope * 1000, "peak_rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024}
    if args.verify:
        t0 = time.perf_counter()
        v = prov.verify_audit_trail(agent)
        out.update(verify_full_s=round(time.perf_counter() - t0, 1), verify_valid=v["valid"],
                   entries_checked=v["entries_checked"], checkpoint=v.get("checkpoint", {}).get("status"))
    emit(**out)


ISSUE = """
import json
from attestix.services import CredentialService, IdentityService
agent = IdentityService().create_identity("agent", "manual")["agent_id"]
print(json.dumps(CredentialService().issue_credential(agent_id=agent, credential_type="AgentAuthorization",
      issuer_name="ops", claims={"grant": "payments:send"})))
"""


def verify(args):
    # The issuer is another deployment: its own data directory and default store.
    issuer_env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_STORAGE")}
    issuer_env["ATTESTIX_DATA_DIR"] = tempfile.mkdtemp(prefix="atx_issuer_")
    cred = json.loads(subprocess.run([sys.executable, "-c", ISSUE], env=issuer_env, capture_output=True, text=True,
                                     check=True).stdout.strip().splitlines()[-1])
    setup(args.backend)
    from attestix.services import CredentialService

    svc = CredentialService()
    assert svc.verify_credential_external(cred)["valid"]
    for _ in range(20):
        svc.verify_credential_external(cred)
    xs = []
    for _ in range(args.n):
        t0 = time.perf_counter_ns()
        svc.verify_credential_external(cred)
        xs.append((time.perf_counter_ns() - t0) / 1e6)
    emit(backend=args.backend, kind="verify", **summ(xs))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("append", "verify"))
    p.add_argument("--backend", default="sqlite", choices=("file", "sqlite", "postgres"))
    p.add_argument("--entries", type=int, default=1_000_000)
    p.add_argument("--continuous", type=int, default=100_000)
    p.add_argument("--window", type=int, default=10_000)
    p.add_argument("--sample", type=int, default=2_000)
    p.add_argument("--warm", type=int, default=0, help="untimed appends after each bulk fill")
    p.add_argument("--n", type=int, default=1_000)
    p.add_argument("--marks", type=lambda v: [int(x) for x in v.split(",")], default=list(MARKS))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    append(args) if args.mode == "append" else verify(args)


if __name__ == "__main__":
    main()
