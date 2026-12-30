"""One "host" of the multi-host ledger check: a process with its own data
directory (its own local files, as a separate container or VM has) that shares
only the Postgres database with the others, and forks N callers that all make
the same call at the same moment.

    python multihost_host.py setup   CASE_DIR CASE      # once: keys, approval or chain, case.json
    python multihost_host.py host    CASE_DIR NAME N    # each host: N callers -> CASE_DIR/NAME.json
    python multihost_host.py verify  CASE_DIR           # chain, approval uses, budget rows -> JSON

Needs ATTESTIX_TEST_PG_URL (postgresql://user:password@host:port/db?sslmode=...). MH_SCOPE picks the
chain scope (tenant, agent or session; with session every caller is on its own chain, so the
approval and the budget are checked across chains).
Used by tests/review_070/test_multihost_ledger.py (hosts as subprocesses) and
by the VM run with each host in its own container.
"""

import json
import multiprocessing as mp
import os
import sys
import time
from pathlib import Path

RULES = {"version": "multihost-1", "default": "deny", "rules": [
    {"id": "small", "effect": "allow", "action": "payments.send",
     "when": [{"path": "context.args.amount", "op": "lte", "value": 1000}]},
    {"id": "large", "effect": "ask", "action": "payments.send",
     "when": [{"path": "context.args.amount", "op": "gt", "value": 1000}]}]}


def _use_postgres(data_dir: Path, schema: str) -> None:
    """This host's own data directory, the shared Postgres schema."""
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "attestix.toml").write_text(f'[storage]\nschema = "{schema}"\n', encoding="utf-8")
    os.environ["ATTESTIX_DATA_DIR"] = str(data_dir)
    os.environ["ATTESTIX_STORAGE"] = "postgres"
    os.environ["ATTESTIX_STORAGE_URL"] = os.environ["ATTESTIX_TEST_PG_URL"]


def _service(case: dict):
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_engines import RuleEngine
    from attestix.services.policy_service import PolicyService
    signer = cd.load_key(case["operator_key"])
    return PolicyService(RuleEngine(RULES), trust=case["trust"], mode="enforce", signer=signer, notifiers=[],
                         chain_scope=os.environ.get("MH_SCOPE", "tenant"), checkpoint_every=0)


def setup(case_dir: Path, kind: str) -> None:
    case_dir.mkdir(parents=True, exist_ok=True)
    schema = "mh_" + os.urandom(5).hex()
    _use_postgres(case_dir / "setup-data", schema)
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_service import approve, tool_request
    op_key, op_did = cd.generate_key()
    cd.save_key(op_key, str(case_dir / "operator.pem"))
    principal, principal_did = cd.generate_key()
    case = {"kind": kind, "schema": schema, "operator_key": str(case_dir / "operator.pem"), "operator": op_did}
    if kind == "approval":
        case["trust"] = {"approvers": [principal_did]}
        svc = _service(case)
        ask = svc.evaluate(tool_request("agent-mh", "payments.send", {"amount": 5000, "currency": "USD",
                                                                      "payee": "acct:v1"}))
        case["request"] = tool_request("agent-mh", "payments.send", {"amount": 5000, "currency": "USD", "payee": "acct:v1"},
                                       approval=approve(principal, ask["context"]["access_request"]))
    else:
        a, b = cd.generate_key(), cd.generate_key()
        cst = {"max_amount": {"value": 1000, "currency": "USD"}, "payees": ["acct:v1"],
               "budget": {"id": "ops", "value": 1000, "currency": "USD"}}
        t1 = cd.delegate(principal, a[1], ["payments.send"], constraints=cst)
        t2 = cd.delegate(a[0], b[1], ["payments.send"], parent=t1)
        case["trust"] = {"root_principals": [principal_did]}
        case["request"] = tool_request(b[1], "payments.send", {"amount": 600, "currency": "USD", "payee": "acct:v1"},
                                       delegation=t2)
    case["start_at"] = time.time() + 20  # every host's callers fire at this moment
    (case_dir / "case.json").write_text(json.dumps(case), encoding="utf-8")


def _caller(case, q, session):
    svc = _service(case)
    req = json.loads(json.dumps(case["request"]))
    if session:  # session scope: every caller on its own chain, one tenant-wide approval and budget
        req.setdefault("context", {})["session_id"] = session
    delay = case["start_at"] - time.time()
    if delay > 0:
        time.sleep(delay)
    try:
        d = svc.before_action(req)
        q.put([d.allowed, d.reason_code])
    except Exception as e:  # noqa: BLE001
        q.put(["exc", repr(e)])


def host(case_dir: Path, name: str, n: int) -> None:
    case = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    _use_postgres(case_dir / f"data-{name}", case["schema"])
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    sess = os.environ.get("MH_SCOPE") == "session"
    procs = [ctx.Process(target=_caller, args=(case, q, f"{name}-{i}" if sess else None)) for i in range(n)]
    for p in procs:
        p.start()
    res = [q.get(timeout=180) for _ in procs]
    for p in procs:
        p.join()
    (case_dir / f"{name}.json").write_text(json.dumps(res), encoding="utf-8")


def verify(case_dir: Path) -> dict:
    case = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    _use_postgres(case_dir / "verify-data", case["schema"])
    from attestix import config
    svc = _service(case)
    results = [r for f in sorted(case_dir.glob("h*.json")) for r in json.loads(f.read_text(encoding="utf-8"))]
    svc.checkpoint()
    log = svc.verify_log([case["operator"]])
    repo = config._repo()
    budgets = repo._scan("default", "policy", "budgets", 0, 1000)
    uses = repo._scan("default", "policy", "approval_uses", 0, 1000)
    out = {"kind": case["kind"], "callers": len(results),
           "allowed": sum(1 for r in results if r[0] is True),
           "errors": [r for r in results if r[0] == "exc"],
           "reasons": sorted({r[1] for r in results if r[0] is not True}),
           "log_valid": log["valid"], "log_problem": log.get("problem") or log.get("problems"),
           "records": len(svc.records()), "chains": log.get("chains"), "checkpoints": log.get("checkpoints"),
           "approval_uses": len(uses),
           "budget_spent": [r.get("spent") for _, r in budgets],
           "next_call": svc.before_action(__import__("attestix.services.policy_service", fromlist=["x"]).tool_request(
               "agent-mh", "payments.send", {"amount": 1})).reason_code}
    print(json.dumps(out))
    return out


if __name__ == "__main__":
    cmd, d = sys.argv[1], Path(sys.argv[2])
    if cmd == "setup":
        setup(d, sys.argv[3])
    elif cmd == "host":
        host(d, sys.argv[3], int(sys.argv[4]))
    else:
        verify(d)
