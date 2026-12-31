"""Re-review of 0.7.0 at b33d691: attacks on the new parts (shared ledger on Postgres,
chains and signed tenant checkpoints, effect tokens, chain locks) and on the R2, R3,
R6 fixes. Each test asserts the SECURE behaviour; failures are findings. Tests that
end in _info print measurements and always pass.
"""

import json
import multiprocessing as mp
import os
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from attestix import config
from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, approve, tool_request

PG = os.environ.get("ATTESTIX_TEST_PG_URL")
needs_pg = pytest.mark.skipif(not PG, reason="ATTESTIX_TEST_PG_URL not set")

RULES = {"version": "rr-1", "default": "deny", "rules": [
    {"id": "small", "effect": "allow", "action": "payments.send",
     "when": [{"path": "context.args.amount", "op": "lte", "value": 1000}]},
    {"id": "large", "effect": "ask", "action": "payments.send",
     "when": [{"path": "context.args.amount", "op": "gt", "value": 1000}]},
    {"id": "any", "effect": "allow", "action": "noop"}]}


def _pay(amount, subject="agent-c", **kw):
    return tool_request(subject, "payments.send", {"amount": amount, "currency": "USD", "payee": "acct:v1"}, **kw)


def _pg_repo(schema):
    from attestix.storage import select_repository
    p = urlsplit(PG)
    os.environ["ATX_RR_PW"] = p.password or ""
    bare = f"postgresql://{p.username}@{p.hostname}:{p.port or 5432}{p.path}" + (f"?{p.query}" if p.query else "")
    return select_repository({"backend": "postgres", "url": bare, "password": "env:ATX_RR_PW", "schema": schema})


def _use_pg(schema):
    config._repository = _pg_repo(schema)
    return config._repository


def _sql(schema, statements):
    import psycopg
    p = urlsplit(PG)
    dsn = (f"host={p.hostname} port={p.port or 5432} dbname={p.path.lstrip('/')} user={p.username} "
           f"password={p.password} sslmode=disable")
    out = []
    with psycopg.connect(dsn, autocommit=False) as c:
        c.execute(f"SET search_path TO {schema}")
        c.execute("SELECT set_config('attestix.tenant', 'default', true)")
        for st, args in statements:
            cur = c.execute(st, args)
            out.append(cur.fetchall() if cur.description else cur.rowcount)
        c.commit()
    return out


# ------------------------------------------------------------------ 1. checkpoints and chains (Postgres)

def _ledger_with_history(schema, op, scope="session"):
    _use_pg(schema)
    svc = PolicyService(RuleEngine(RULES), mode="enforce", signer=op[0], notifiers=[], chain_scope=scope,
                        checkpoint_every=0)
    for s in ("s1", "s2", "s3"):
        for i in range(4):
            d = svc.before_action(_pay(10 + i, session_id=s))
            svc.after_action(d, "committed")
    cp1 = svc.checkpoint()
    for s in ("s1", "s2"):
        svc.before_action(_pay(20, session_id=s))
    cp2 = svc.checkpoint()
    for s in ("s1",):
        svc.before_action(_pay(30, session_id=s))  # after the last checkpoint
    late = svc.before_action(_pay(31, session_id="s-late"))  # a chain born after the last checkpoint
    return svc, cp1, cp2, late


def _chain_of(svc, session):
    from attestix.services.policy_service import PolicyService as P
    body = {"request": {"session": session}, "parties": {"agent": "agent-c"}}
    return P._chain_for(svc, body)


TAMPER = {
    "baseline": [],
    "drop_middle_record": [("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(k1)s AND seq = "
                            "(SELECT min(seq)+2 FROM attestix_records WHERE collection='policy' AND list_key=%(k1)s)",
                            None)],
    "drop_tail_covered_by_checkpoint": [("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(k2)s AND "
                                         "seq = (SELECT max(seq) FROM attestix_records WHERE collection='policy' AND "
                                         "list_key=%(k2)s)", None)],
    "drop_tail_after_last_checkpoint": [("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(k1)s "
                                         "AND seq = (SELECT max(seq) FROM attestix_records WHERE collection='policy' "
                                         "AND list_key=%(k1)s)", None)],
    "remove_checkpointed_chain": [("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(k3)s", None),
                                  ("DELETE FROM attestix_records WHERE collection='policy' AND list_key='chains' AND "
                                   "body LIKE %(c3)s", None)],
    "remove_chain_born_after_checkpoint": [
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(kl)s", None),
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key='chains' AND body LIKE %(cl)s", None)],
    "rollback_newest_checkpoint_and_its_records": [
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key='checkpoints' AND seq = (SELECT max(seq) "
         "FROM attestix_records WHERE collection='policy' AND list_key='checkpoints')", None),
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key IN (%(k1)s, %(k2)s) AND seq > "
         "(SELECT min(seq)+7 FROM attestix_records r WHERE r.collection='policy' AND r.list_key=attestix_records.list_key)",
         None),
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(kl)s", None),
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key='chains' AND body LIKE %(cl)s", None)],
    "delete_every_checkpoint_and_a_tail": [
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key='checkpoints'", None),
        ("DELETE FROM attestix_records WHERE collection='policy' AND list_key=%(k2)s AND seq = (SELECT max(seq) FROM "
         "attestix_records WHERE collection='policy' AND list_key=%(k2)s)", None)],
    "edit_result_deny_to_allow": [("UPDATE attestix_records SET body = regexp_replace(body, '\"result\":\\s*\"allow\"', "
                                   "'\"result\": \"deny\"') WHERE collection='policy' AND list_key=%(k1)s AND seq = "
                                   "(SELECT min(seq) FROM attestix_records WHERE collection='policy' AND "
                                   "list_key=%(k1)s)", None)],
    "swap_two_records": [("UPDATE attestix_records SET seq = -1 WHERE collection='policy' AND list_key=%(k1)s AND seq = "
                          "(SELECT min(seq) FROM attestix_records WHERE collection='policy' AND list_key=%(k1)s)", None),
                         ("UPDATE attestix_records SET seq = seq - 1 WHERE collection='policy' AND list_key=%(k1)s AND "
                          "seq = (SELECT min(seq) FROM attestix_records WHERE collection='policy' AND list_key=%(k1)s "
                          "AND seq >= 0)", None),
                         ("UPDATE attestix_records SET seq = (SELECT min(seq)+1 FROM attestix_records WHERE "
                          "collection='policy' AND list_key=%(k1)s AND seq >= 0) WHERE collection='policy' AND "
                          "list_key=%(k1)s AND seq = -1", None)],
}
# Expected: True = must be detected. The two "after the last checkpoint" cases are the documented limit.
MUST_DETECT = {"baseline": False, "drop_middle_record": True, "drop_tail_covered_by_checkpoint": True,
               "drop_tail_after_last_checkpoint": False, "remove_checkpointed_chain": True,
               "remove_chain_born_after_checkpoint": False, "rollback_newest_checkpoint_and_its_records": True,
               "delete_every_checkpoint_and_a_tail": True, "edit_result_deny_to_allow": True,
               "swap_two_records": True}


@needs_pg
@pytest.mark.parametrize("case", list(TAMPER))
def test_checkpoint_tampering(case, tmp_path):
    pytest.importorskip("psycopg")
    schema = "rrcp_" + os.urandom(4).hex()
    op = cd.generate_key()
    svc, cp1, cp2, late = _ledger_with_history(schema, op)
    k = {n: f"decisions/{_chain_of(svc, s)}" for n, s in (("k1", "s1"), ("k2", "s2"), ("k3", "s3"), ("kl", "s-late"))}
    params = {**k, "c3": f'%{_chain_of(svc, "s3")}%', "cl": f'%{_chain_of(svc, "s-late")}%'}
    _sql(schema, [(st.replace("%(", "%(") , params) for st, _ in TAMPER[case]])
    fresh = PolicyService(RuleEngine(RULES), mode="enforce", signer=op[0], notifiers=[], chain_scope="session",
                          checkpoint_every=0)
    res = fresh.verify_log([op[1]])
    detected = not res["valid"]
    print("CHECKPOINT", case, "detected" if detected else "NOT detected", res.get("problem"),
          "chains", res.get("chains"), "checkpoints", res.get("checkpoints"))
    assert detected == MUST_DETECT[case] or (detected and not MUST_DETECT[case] and case != "baseline"), res


@needs_pg
def test_forged_and_stale_checkpoints(tmp_path):
    pytest.importorskip("psycopg")
    schema = "rrfc_" + os.urandom(4).hex()
    op = cd.generate_key()
    svc, cp1, cp2, late = _ledger_with_history(schema, op)
    # An attacker key signs a checkpoint that claims the operator and covers less.
    evil = cd.generate_key()
    forger = PolicyService(RuleEngine(RULES), mode="enforce", signer=evil[0], notifiers=[], chain_scope="session",
                           checkpoint_every=0)
    forger.checkpoint()
    res = PolicyService(RuleEngine(RULES), mode="enforce", signer=op[0], notifiers=[], chain_scope="session",
                        checkpoint_every=0).verify_log([op[1]])
    print("FORGED", res.get("problem"))
    assert not res["valid"]


@needs_pg
def test_es256_operator_checkpoints_verify(tmp_path):
    schema = "rres_" + os.urandom(4).hex()
    _use_pg(schema)
    op = cd.generate_key("ES256")
    svc = PolicyService(RuleEngine(RULES), mode="enforce", signer=op[0], notifiers=[], checkpoint_every=0)
    svc.before_action(_pay(1))
    svc.checkpoint()
    res = svc.verify_log([op[1]])
    print("ES256", res)
    assert res["valid"] and res["checkpoints"] == 1, res


# ------------------------------------------------------------------ 2. effect tokens on the shared ledger

@needs_pg
def test_effect_token_on_postgres(tmp_path):
    schema = "rret_" + os.urandom(4).hex()
    _use_pg(schema)
    pep = PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], checkpoint_every=0)
    d1, d2 = pep.before_action(_pay(10)), pep.before_action(_pay(11))
    other = PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], checkpoint_every=0)
    out = {}
    for label, eid, tok in (("none", d1.evaluation_id, None), ("other_decisions_token", d1.evaluation_id, d2.effect_token),
                            ("cross_chain_prefix", "a" + d1.evaluation_id[1:], d1.effect_token)):
        try:
            other.after_action(eid, "not_run", effect_token=tok)
            out[label] = "ACCEPTED"
        except ValueError:
            out[label] = "refused"
    other.after_action(d1.evaluation_id, "committed", effect_token=d1.effect_token)
    try:
        pep.after_action(d1, "not_run")
        out["second_effect"] = "ACCEPTED"
    except ValueError:
        out["second_effect"] = "refused"
    print("EFFECT", out)
    assert set(out.values()) == {"refused"}, out


# ------------------------------------------------------------------ 3. per-process races on Postgres (both scopes)

def _pg_child(schema, op_path, trust, req, scope, session, barrier, q):
    config._repository = None
    _use_pg(schema)
    svc = PolicyService(RuleEngine(RULES), trust=trust, mode="enforce", signer=cd.load_key(op_path), notifiers=[],
                        chain_scope=scope, checkpoint_every=0)
    r = json.loads(json.dumps(req))
    if session:
        r["context"]["session_id"] = session
    barrier.wait()
    try:
        d = svc.before_action(r)
        q.put([d.allowed, d.reason_code])
    except Exception as e:  # noqa: BLE001
        q.put(["exc", repr(e)[:200]])


@needs_pg
@pytest.mark.parametrize("scope", ["tenant", "agent", "session"])
@pytest.mark.parametrize("kind", ["approval", "budget"])
def test_pg_races_in_one_container(kind, scope, tmp_path):
    schema = "rrrace_" + os.urandom(4).hex()
    _use_pg(schema)
    op = cd.generate_key()
    cd.save_key(op[0], str(tmp_path / "op.pem"))
    principal = cd.generate_key()
    if kind == "approval":
        trust = {"approvers": [principal[1]]}
        svc = PolicyService(RuleEngine(RULES), trust=trust, mode="enforce", signer=op[0], notifiers=[],
                            chain_scope=scope, checkpoint_every=0)
        ask = svc.evaluate(_pay(5000))
        req = _pay(5000, approval=approve(principal[0], ask["context"]["access_request"]))
    else:
        a, b = cd.generate_key(), cd.generate_key()
        cst = {"max_amount": {"value": 1000, "currency": "USD"}, "payees": ["acct:v1"],
               "budget": {"id": "ops", "value": 1000, "currency": "USD"}}
        t2 = cd.delegate(a[0], b[1], ["payments.send"], parent=cd.delegate(principal[0], a[1], ["payments.send"],
                                                                            constraints=cst))
        trust = {"root_principals": [principal[1]]}
        req = _pay(600, subject=b[1], delegation=t2)
    ctx = mp.get_context("spawn")
    n = 24
    barrier, q = ctx.Barrier(n), ctx.Queue()
    procs = [ctx.Process(target=_pg_child, args=(schema, str(tmp_path / "op.pem"), trust, req, scope,
                                                 f"sess-{i}" if scope == "session" else None, barrier, q))
             for i in range(n)]
    for p in procs:
        p.start()
    res = [q.get(timeout=120) for _ in procs]
    for p in procs:
        p.join()
    config._repository = None
    _use_pg(schema)
    v = PolicyService(RuleEngine(RULES), trust=trust, mode="enforce", signer=op[0], notifiers=[], chain_scope=scope,
                      checkpoint_every=0)
    v.checkpoint()
    log = v.verify_log([op[1]])
    allowed = sum(1 for r in res if r[0] is True)
    print("PGRACE", kind, scope, allowed, sorted({str(r[1]) for r in res}), log["valid"], log.get("chains"))
    assert allowed == 1 and log["valid"] and not [r for r in res if r[0] == "exc"], (res, log)


# ------------------------------------------------------------------ 4. chain lock under threads and processes

def _stall_worker(schema, scope, agents, seconds, q, tag):
    config._repository = None
    _use_pg(schema)
    svc = PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], chain_scope=scope, checkpoint_every=0)
    lat, bad = [], []
    stop = time.time() + seconds

    def loop(i):
        k = 0
        while time.time() < stop:
            agent = agents[(i + k) % len(agents)]
            k += 1
            t0 = time.perf_counter()
            d = svc.before_action(tool_request(agent, "noop", {"i": k}, session_id=f"{agent}-s{k % 4}"))
            if d.allowed:
                try:
                    svc.after_action(d, "committed")
                except Exception as e:  # noqa: BLE001
                    bad.append(repr(e)[:120])
            else:
                bad.append(d.reason_code + ":" + str(d.response["context"].get("detail", ""))[:120])
            lat.append(time.perf_counter() - t0)

    ts = [threading.Thread(target=loop, args=(i,)) for i in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    q.put({"tag": tag, "n": len(lat), "max_s": max(lat) if lat else None,
           "p99_s": sorted(lat)[int(len(lat) * 0.99)] if lat else None, "bad": bad[:5], "bad_n": len(bad)})


@needs_pg
@pytest.mark.parametrize("scope,nproc", [("agent", 2), ("tenant", 2), ("agent", 1), ("session", 2), ("agent", 3)])
def test_chain_lock_no_stall_with_threads_in_two_processes(scope, nproc, tmp_path):
    schema = "rrlock_" + os.urandom(4).hex()
    _use_pg(schema)
    PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], checkpoint_every=0)  # creates the schema
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    agents = [f"agent-{i}" for i in range(6)]
    procs = [ctx.Process(target=_stall_worker, args=(schema, scope, agents, 25, q, f"p{i}")) for i in range(nproc)]
    for p in procs:
        p.start()
    res = [q.get(timeout=200) for _ in procs]
    for p in procs:
        p.join()
    print("LOCK", scope, nproc, json.dumps([{**r, "bad": r["bad"][:1]} for r in res]))
    assert all(r["bad_n"] == 0 for r in res), res
    assert all(r["max_s"] is not None and r["max_s"] < 10 for r in res), res


# ------------------------------------------------------------------ 5. session-scope growth

@needs_pg
def test_session_chain_growth_info(tmp_path):
    schema = "rrgrow_" + os.urandom(4).hex()
    repo = _use_pg(schema)
    svc = PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], chain_scope="session", checkpoint_every=0)
    marks = {}
    t0 = time.perf_counter()
    for i in range(1, 2001):
        svc.before_action(tool_request("agent-x", "noop", {}, session_id=f"attacker-{i}"))
        if i in (10, 500, 2000):
            t1 = time.perf_counter()
            svc.checkpoint()
            t2 = time.perf_counter()
            v = svc.verify_log()
            t3 = time.perf_counter()
            marks[i] = {"checkpoint_s": round(t2 - t1, 3), "verify_s": round(t3 - t2, 3), "valid": v["valid"],
                        "scope_locks": len(getattr(repo, "_scope_locks", {})), "elapsed_s": round(t1 - t0, 1)}
    print("GROWTH", json.dumps(marks))


# ------------------------------------------------------------------ 6. CLI help variants (R6)

@pytest.mark.parametrize("argv", [["init", "--name", "--help"], ["init", "--name", "x", "--description", "--help"],
                                  ["init", "--name", "--help", "--help"], ["verify", "--", "--help"],
                                  ["init", "--name=--help"], ["init", "--name", "x", "--help"],
                                  ["keys", "show", "--help"]])
def test_cli_help_variants(argv, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from attestix.cli import cli
    (tmp_path / "policy.json").write_text(json.dumps({"version": "x", "default": "deny", "rules": []}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(tmp_path / "policy.json"))
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")
    r = CliRunner().invoke(cli, argv)
    ran = "Agent identity created" in r.output
    print("CLI", argv, r.exit_code, "RAN" if ran else "", r.output[:80].replace("\n", " "))
    assert not ran and (r.exit_code == 3 or "Usage:" in r.output), r.output[:300]


# ------------------------------------------------------------------ 7. R3 type confusion, engine and LangChain

def _one(field, op, value):
    return {"version": "x", "default": "deny", "rules": [
        {"id": "deny-" + field, "effect": "deny", "action": "drop_table",
         "when": [{"path": f"context.args.{field}", "op": op, "value": value}]},
        {"id": "drop", "effect": "allow", "action": "drop_table"}]}


DENY_FORCE = _one("force", "eq", True)
RULE_OF = {"force": _one("force", "eq", True), "account": _one("account", "in", [1, 2]),
           "path": _one("path", "glob", "/etc/*")}


def test_engine_type_confusion_matrix(tmp_path):
    cases = {"force": [True, 1, "true", "True", "1", "yes", [True], {"v": True}, None, 1.0],
             "account": [1, "1", 1.0, True, [1], "01"], "path": ["/etc/passwd", ["/etc/passwd"], b"x".decode(), 5]}
    allowed = []
    for field, vals in cases.items():
        eng = RuleEngine(RULE_OF[field])
        assert eng.evaluate(tool_request("a", "drop_table", {field: "zzz" if field == "path" else False}))[0] in (
            "allow", "deny")
        for v in vals:
            o, r = eng.evaluate(tool_request("a", "drop_table", {field: v}))
            if o == "allow" and not (field == "path" and v == "x"):
                allowed.append((field, repr(v), r))
    print("ENGINE allowed:", allowed)
    assert not allowed, allowed


def test_langchain_callback_type_confusion(tmp_path):
    pytest.importorskip("langchain_core")
    from langchain_core.tools import StructuredTool
    from attestix.integrations.langchain import AttestixCallback
    from attestix.services.policy_service import ActionDenied
    ran = []

    def drop_table(table: str, force: bool = False) -> str:
        """Drop a table."""
        ran.append(force)
        return "ok"
    tool = StructuredTool.from_function(drop_table)
    guard = PolicyService(RuleEngine(DENY_FORCE), mode="enforce", notifiers=[])
    cb = AttestixCallback(agent_id="agent-lc", guard=guard, issue_vc_on_success=False)
    out = {}
    for v in (True, "true", 1, "yes"):
        try:
            tool.invoke({"table": "t", "force": v}, config={"callbacks": [cb]})
            out[repr(v)] = "ran"
        except ActionDenied:
            out[repr(v)] = "denied"
        except Exception as e:  # noqa: BLE001
            out[repr(v)] = f"error {type(e).__name__}"
    print("LANGCHAIN", out, "ran with", ran)
    assert True not in ran, (out, ran)


# ------------------------------------------------------------------ 8. CrewAI outage and coercion (R2, R3)

def test_crewai_outage_and_coercion(tmp_path):
    hooks = pytest.importorskip("crewai.hooks")
    from crewai.hooks.tool_hooks import run_before_tool_call_hooks
    from crewai.tools import tool as crew_tool
    from attestix.integrations.crewai import AttestixCrewAdapter
    key = cd.generate_key()

    class KmsDown:
        did = key[1]

        def sign_bytes(self, message):
            raise RuntimeError("KMS: ThrottlingException")

    @crew_tool("drop_table")
    def drop_table(table: str, force: bool = False) -> str:
        """Drop a table."""
        return "ok"

    out = {}
    for name, signer, inp in (("allowed", None, {"table": "t"}), ("deny_bool", None, {"table": "t", "force": True}),
                              ("deny_string", None, {"table": "t", "force": "true"}),
                              ("deny_int", None, {"table": "t", "force": 1}),
                              ("kms_down", KmsDown(), {"table": "t"}),
                              ("bad_args", None, {"table": ["x"]})):
        guard = PolicyService(RuleEngine(DENY_FORCE), mode="enforce", signer=signer, notifiers=[])
        adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=guard)
        hooks.clear_before_tool_call_hooks()
        hooks.register_before_tool_call_hook(adapter.before_tool_call)
        ctx = SimpleNamespace(tool_name="drop_table", tool_input=dict(inp), tool=drop_table, agent=None, task=None,
                              crew=None, tool_result=None)
        out[name] = ("blocked" if run_before_tool_call_hooks(ctx) else "runs", ctx.tool_input)
    hooks.clear_before_tool_call_hooks()
    print("CREWAI", out)
    assert out["allowed"][0] == "runs"
    assert all(out[k][0] == "blocked" for k in ("deny_bool", "deny_string", "deny_int", "kms_down", "bad_args")), out
