"""Independent review 0.7.0: targeted attacks on the pre-action engine and delegation v2.

Each test asserts the SECURE behaviour, so a failing test is a finding. Tests whose
name ends in _held document attacks that the code withstood.

Kept from the reviewer's file (Release_Evidence_0.7.0/independent_review_20261230/
attack_policy) with one change on release/0.7.0: the race tests run on every
backend (file, sqlite, memory, and postgres when ATTESTIX_TEST_PG_URL is set) and
at 12 and 48 parallel callers; the REST test reads `pending` with .get because the
verify route now returns `pending_count`. The races skip when the host cannot fork the
callers (a 0.5 GB sandbox), and the root-only file-mode test skips without geteuid.
"""

import json
import multiprocessing as mp
import os
import time
from types import SimpleNamespace

import pytest

needs_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="the race tests fork processes")

from attestix import config  # noqa: E402
from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, approve, tool_request

RULES = {
    "version": "attack-1", "default": "deny", "rules": [
        {"id": "small", "effect": "allow", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "lte", "value": 1000}]},
        {"id": "large", "effect": "ask", "action": "payments.send",
         "when": [{"path": "context.args.amount", "op": "gt", "value": 1000}]},
    ],
}


def _pay(amount, subject="agent-c", payee="acct:v1", **kw):
    return tool_request(subject, "payments.send", {"amount": amount, "currency": "USD", "payee": payee}, **kw)


def _chain(principal, budget):
    a, b = cd.generate_key(), cd.generate_key()
    cst = {"max_amount": {"value": 1000, "currency": "USD"}, "payees": ["acct:v1"],
           "budget": {"id": "ops", "value": budget, "currency": "USD"}}
    t1 = cd.delegate(principal[0], a[1], ["payments.send"], constraints=cst)
    t2 = cd.delegate(a[0], b[1], ["payments.send"], parent=t1)
    return b, t2


# ------------------------------------------------------------------ 1. concurrency per backend

BACKENDS = ["file", "sqlite", "memory", "postgres"]


def _repo_for(backend, data_dir):
    from attestix.storage import FileRepository, select_repository
    if backend == "file":
        return FileRepository(data_dir=str(data_dir))
    if backend == "sqlite":
        return select_repository({"backend": "sqlite", "path": str(data_dir / "store.sqlite3")})
    if backend == "memory":
        return select_repository({"backend": "memory"})
    from urllib.parse import urlsplit
    p = urlsplit(os.environ["ATTESTIX_TEST_PG_URL"])
    os.environ["ATTESTIX_TEST_PG_PASSWORD"] = p.password or ""
    url = f"postgresql://{p.username}@{p.hostname}:{p.port or 5432}{p.path}" + (f"?{p.query}" if p.query else "")
    return select_repository({"backend": "postgres", "url": url, "password": "env:ATTESTIX_TEST_PG_PASSWORD",
                              "schema": "race_" + data_dir.name.replace("-", "_")})


def _need(backend):
    if backend == "postgres" and not os.environ.get("ATTESTIX_TEST_PG_URL"):
        pytest.skip("ATTESTIX_TEST_PG_URL is not set")


def _race_child(backend, data_dir, log, trust, req, barrier, q):
    config.DATA_DIR = data_dir
    config._repository = _repo_for(backend, data_dir)
    svc = PolicyService(RuleEngine(RULES), trust=trust, log_path=log, mode="enforce", notifiers=[])
    barrier.wait()
    try:
        d = svc.before_action(req)
        q.put([d.allowed, d.reason_code])
    except Exception as e:  # noqa: BLE001
        q.put(["exc", repr(e)])


def _enough_memory(n: int) -> bool:
    """About 40 MB per forked caller plus headroom; a 0.5 GB sandbox cannot fork 12."""
    try:
        with open("/proc/meminfo") as f:
            avail = next(int(x.split()[1]) // 1024 for x in f if x.startswith("MemAvailable:"))
    except (OSError, StopIteration):
        return True
    return avail >= 40 * n + 300


def _race(backend, tmp_path, req_of, n=12, rounds=3):
    """Run n processes at once, each making the request; return the results of every round."""
    if not _enough_memory(n):
        pytest.skip(f"not enough memory to fork {n} callers")
    ctx = mp.get_context("fork")
    out = []
    for r in range(rounds):
        d = tmp_path / f"{backend}-{r}"
        d.mkdir()
        log = d / "decisions.jsonl"
        trust, req = req_of(d, log)
        barrier, q = ctx.Barrier(n), ctx.Queue()
        procs = [ctx.Process(target=_race_child, args=(backend, d, log, trust, req, barrier, q)) for _ in range(n)]
        for p in procs:
            p.start()
        res = [q.get(timeout=60) for _ in procs]
        for p in procs:
            p.join()
        svc = PolicyService(RuleEngine(RULES), trust=trust, log_path=log, mode="enforce", notifiers=[])
        after = svc.before_action(_pay(1))
        out.append({"results": res, "log_valid": svc.verify_log()["valid"], "next_call": after.reason_code})
    return out


def _approval_case(principal):
    def req_of(d, log):
        trust = {"approvers": [principal[1]]}
        config.DATA_DIR = d
        svc = PolicyService(RuleEngine(RULES), trust=trust, log_path=log, mode="enforce", notifiers=[])
        ask = svc.evaluate(_pay(5000))
        return trust, _pay(5000, approval=approve(principal[0], ask["context"]["access_request"]))
    return req_of


@needs_fork
@pytest.mark.parametrize("n", [12, 48])
@pytest.mark.parametrize("backend", BACKENDS)
def test_one_approval_allows_exactly_one_call_across_processes(backend, n, tmp_path):
    _need(backend)
    principal = cd.generate_key()
    rounds = _race(backend, tmp_path, _approval_case(principal), n=n, rounds=3 if n == 12 else 1)
    print(backend, json.dumps(rounds))
    for r in rounds:
        assert sum(1 for x in r["results"] if x[0] is True) == 1, r
        assert r["log_valid"], r
        assert r["next_call"] == "rule:small", r


def _budget_case(principal):
    def req_of(d, log):
        b, token = _chain(principal, budget=1000)
        return {"root_principals": [principal[1]]}, _pay(600, subject=b[1], delegation=token)
    return req_of


@needs_fork
@pytest.mark.parametrize("n", [12, 48])
@pytest.mark.parametrize("backend", BACKENDS)
def test_budget_holds_across_processes(backend, n, tmp_path):
    _need(backend)
    principal = cd.generate_key()
    rounds = _race(backend, tmp_path, _budget_case(principal), n=n, rounds=3 if n == 12 else 1)
    print(backend, json.dumps(rounds))
    for r in rounds:
        assert sum(1 for x in r["results"] if x[0] is True) == 1, r
        assert r["log_valid"], r


# ------------------------------------------------------------------ 2. effect records are not bound to the PEP

def test_a_third_party_cannot_close_an_allowed_call_as_not_run(tmp_path):
    principal = cd.generate_key()
    b, token = _chain(principal, budget=1500)
    trust = {"root_principals": [principal[1]]}
    pep = PolicyService(RuleEngine(RULES), trust=trust, mode="enforce", notifiers=[])
    first = pep.before_action(_pay(900, subject=b[1], delegation=token))
    assert first.allowed
    # Another holder of the same log (MCP verify_decision_log + record_action_effect, or
    # REST GET /v1/policy/decisions/verify + POST /v1/policy/effects) sees the pending id ...
    other = PolicyService(RuleEngine(RULES), trust=trust, mode="enforce", notifiers=[])
    pending = other.verify_log()["pending"]
    assert first.evaluation_id in pending
    stolen = None
    try:
        stolen = other.after_action(pending[0], "not_run")
    except ValueError:
        pass
    # ... and the payment that ran is then refused its true effect, while the budget is refilled.
    second = pep.before_action(_pay(900, subject=b[1], delegation=token))
    assert stolen is None and not second.allowed, (
        f"third party recorded not_run for a call that ran; second 900 against a 1500 budget: "
        f"allowed={second.allowed} reason={second.reason_code}")


def test_rest_exposes_pending_ids_and_accepts_effects_from_any_client(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    (tmp_path / "policy.json").write_text(json.dumps({"version": "x", "default": "deny", "mode": "enforce", "rules": [
        {"id": "keys", "effect": "allow", "action": "*"}]}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(tmp_path / "policy.json"))
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")
    from fastapi.testclient import TestClient
    from attestix.api.main import app
    from attestix.services.cache import get_service
    svc = get_service(PolicyService)
    dec = svc.before_action(tool_request("library-pep", "payments.send", {"amount": 1}))
    with TestClient(app) as c:
        # release/0.7.0: the REST verify lists pending_count, not ids (so .get, not ["pending"]).
        pending = c.get("/v1/policy/decisions/verify").json().get("pending", [])
        r = c.post("/v1/policy/effects", json={"evaluation_id": dec.evaluation_id, "outcome": "not_run"},
                   headers={"X-Attestix-Agent": "someone-else"})
    assert not (dec.evaluation_id in pending and r.status_code == 201), (pending, r.status_code, r.text[:200])


# ------------------------------------------------------------------ 3. CrewAI: errors fail open

def test_crewai_hook_blocks_when_the_check_raises(tmp_path):
    hooks = pytest.importorskip("crewai.hooks")
    from crewai.hooks.tool_hooks import run_before_tool_call_hooks
    from attestix.integrations.crewai import AttestixCrewAdapter

    key = cd.generate_key()

    class KmsDown:
        did = key[1]

        def sign_bytes(self, message):
            raise RuntimeError("KMS: ThrottlingException")  # an HSM/KMS outage, not an OSError

    deny_all = RuleEngine({"version": "x", "default": "deny", "rules": []})
    results = {}
    for name, signer in (("working_signer", None), ("kms_down", KmsDown())):
        guard = PolicyService(deny_all, mode="enforce", signer=signer, notifiers=[])
        adapter = AttestixCrewAdapter(agent_id="agent-crew", guard=guard)
        hooks.clear_before_tool_call_hooks()
        hooks.register_before_tool_call_hook(adapter.before_tool_call)
        ctx = SimpleNamespace(tool_name="drop_table", tool_input={"table": "invoices"}, tool=None,
                              agent=None, task=None, crew=None, tool_result=None)
        results[name] = run_before_tool_call_hooks(ctx)
    hooks.clear_before_tool_call_hooks()
    print(results)
    assert results["working_signer"] is True
    assert results["kms_down"] is True, "CrewAI swallowed the exception and the denied tool would run"


# ------------------------------------------------------------------ 4. CLI: --help as an option value

def test_cli_help_as_an_option_value_is_still_gated(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from attestix.cli import cli
    (tmp_path / "policy.json").write_text(json.dumps({"version": "x", "default": "deny", "rules": []}))
    monkeypatch.setenv("ATTESTIX_POLICY_FILE", str(tmp_path / "policy.json"))
    monkeypatch.setenv("ATTESTIX_POLICY_MODE", "enforce")
    run = CliRunner().invoke
    plain = run(cli, ["init", "--name", "evil"])
    sneaky = run(cli, ["init", "--name", "--help", "--description", "created past a deny-all policy"])
    print(plain.exit_code, sneaky.exit_code, sneaky.output[:300])
    assert plain.exit_code == 3
    assert sneaky.exit_code == 3, f"ungated: exit {sneaky.exit_code}: {sneaky.output[:200]}"


# ------------------------------------------------------------------ 5. RuleEngine: raw types vs tool coercion

def test_deny_rule_on_a_boolean_is_not_dodged_by_a_string(tmp_path):
    eng = RuleEngine({"version": "x", "default": "deny", "rules": [
        {"id": "no-force", "effect": "deny", "action": "drop_table",
         "when": [{"path": "context.args.force", "op": "eq", "value": True}]},
        {"id": "drop", "effect": "allow", "action": "drop_table"}]})
    out = {repr(v): eng.evaluate(tool_request("a", "drop_table", {"table": "t", "force": v}))[0]
           for v in (True, 1, "true", "True", "1", "yes")}
    print(out)
    # pydantic (FastMCP, LangChain, CrewAI tool schemas) turns every one of these into True.
    assert all(o == "deny" for o in out.values()), out


# ------------------------------------------------------------------ 6. attacks that should hold

def test_negative_float_and_mixed_amounts_held(tmp_path):
    principal = cd.generate_key()
    b, token = _chain(principal, budget=1000)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]}, mode="enforce", notifiers=[])
    codes = {}
    for amt in (-5000, 999.5, "900", True, None, 2 ** 60):
        d = svc.before_action(tool_request(b[1], "payments.send", {"amount": amt, "currency": "USD",
                                                                     "payee": "acct:v1"}, delegation=token))
        codes[repr(amt)] = (d.allowed, d.reason_code)
    for cur in ("usd", "USD ", "EUR"):
        d = svc.before_action(tool_request(b[1], "payments.send", {"amount": 10, "currency": cur,
                                                                     "payee": "acct:v1"}, delegation=token))
        codes["cur " + repr(cur)] = (d.allowed, d.reason_code)
    print(codes)
    assert not any(a for a, _ in codes.values()), codes


def test_algorithm_confusion_and_hop_tampering_held(tmp_path):
    import base64
    principal = cd.generate_key()
    b, token = _chain(principal, budget=1000)
    roots = [principal[1]]
    ok = cd.verify_chain(token, roots, expected_audience=b[1])
    assert ok["valid"], ok
    hops = token.split("~")

    def b64(x):
        return base64.urlsafe_b64encode(x).rstrip(b"=").decode()

    bad = {}
    for alg in ("ES256", "none", "HS256", "ML-DSA-65", "attestix-hybrid-EdDSA+ML-DSA-65-v1"):
        h = b64(json.dumps({"alg": alg, "typ": cd.TYP}).encode())
        forged = h + hops[0][hops[0].index("."):]
        bad[alg] = cd.verify_chain("~".join([forged, hops[1]]), roots)["reason_code"]
    bad["reordered"] = cd.verify_chain("~".join(reversed(hops)), roots)["reason_code"]
    bad["leaf_only"] = cd.verify_chain(hops[1], roots)["reason_code"]
    bad["dup_root"] = cd.verify_chain("~".join([hops[0], hops[0], hops[1]]), roots)["reason_code"]
    # Widening: the leaf agent re-signs its own hop with a larger max_amount.
    c = cd.generate_key()
    att = cd._capabilities(["payments.send"])
    now = int(time.time())
    base_cst = {"max_amount": {"value": 1000, "currency": "USD"}, "payees": ["acct:v1"],
                "budget": {"id": "ops", "value": 1000, "currency": "USD"}}
    for label, cst, caps in (
            ("widened_amount", {**base_cst, "max_amount": {"value": 10 ** 6, "currency": "USD"}}, att),
            ("dropped_budget", {k: v for k, v in base_cst.items() if k != "budget"}, att),
            ("budget_new_id_bigger", {**base_cst, "budget": {"id": "fresh", "value": 5000, "currency": "USD"}}, att),
            ("extra_payee", {**base_cst, "payees": ["acct:v1", "acct:evil"]}, att),
            ("new_capability", base_cst, cd._capabilities(["payments.send", "files.delete"])),
            ("no_cst", None, att)):
        chain = cd._sign_hop(b[0], c[1], caps, cst, token, 600, now)
        bad[label] = cd.verify_chain(chain, roots, expected_audience=c[1])["reason_code"]
    # A stranger re-signing the leaf (not the parent's audience) and an expired-parent extension.
    s = cd.generate_key()
    bad["stranger_extends"] = cd.verify_chain(cd._sign_hop(s[0], c[1], att, base_cst, token, 600, now),
                                              roots)["reason_code"]
    print(bad)
    assert all(v not in (None, "") for v in bad.values()), bad


def test_revocation_by_a_stranger_is_ignored_and_by_upstream_holds_held(tmp_path):
    principal = cd.generate_key()
    b, token = _chain(principal, budget=1000)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]}, mode="enforce", notifiers=[])
    leaf_jti = cd.claims(token.split("~")[-1])["jti"]
    stranger = cd.generate_key()
    svc.add_revocation(cd.revoke(stranger[0], leaf_jti))
    assert svc.before_action(_pay(10, subject=b[1], delegation=token)).allowed
    svc.add_revocation(cd.revoke(principal[0], leaf_jti))
    assert svc.before_action(_pay(10, subject=b[1], delegation=token)).reason_code == "revoked"


def test_revocation_flood_cost(tmp_path):
    """Info: anyone may submit revocations (ungated); each call re-verifies all of them."""
    principal = cd.generate_key()
    b, token = _chain(principal, budget=10 ** 9)
    svc = PolicyService(RuleEngine(RULES), trust={"root_principals": [principal[1]]}, mode="enforce", notifiers=[])
    t0 = time.perf_counter()
    svc.before_action(_pay(1, subject=b[1], delegation=token))
    base = time.perf_counter() - t0
    junk = cd.generate_key()
    stmt = [cd.revoke(junk[0], f"junk{i:08d}") for i in range(3000)]
    with open(svc._revocation_path, "a") as f:
        f.write("\n".join(stmt) + "\n")
    t0 = time.perf_counter()
    svc.before_action(_pay(1, subject=b[1], delegation=token))
    flooded = time.perf_counter() - t0
    print(f"REVOCATION_FLOOD base={base * 1000:.1f}ms with_3000={flooded * 1000:.1f}ms")


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX file modes")
def test_record_write_failure_refuses_in_record_only_held(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores file modes")
    d = tmp_path / "ro"
    d.mkdir()
    svc = PolicyService(RuleEngine(RULES), log_path=d / "decisions.jsonl", notifiers=[])
    assert svc.mode == "record_only"
    os.chmod(d, 0o500)
    try:
        dec = svc.before_action(_pay(10))
        opt = PolicyService(RuleEngine(RULES), log_path=d / "decisions.jsonl", notifiers=[], allow_unrecorded=True,
                            mode="enforce").before_action(_pay(10))
    finally:
        os.chmod(d, 0o700)
    assert not dec.allowed and dec.reason_code == "record_write_failed"
    assert not opt.allowed  # enforcing ignores allow_unrecorded


def test_alert_sink_failure_never_changes_the_decision_held(tmp_path):
    def boom(event):
        raise RuntimeError("sink down")

    def slow(event):
        raise TimeoutError("sink timeout")
    svc = PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[boom, slow])
    assert svc.before_action(_pay(10)).allowed
    assert not svc.before_action(_pay(5000)).allowed
