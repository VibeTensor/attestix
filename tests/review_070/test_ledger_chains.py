"""Shared ledger chains (0.7.0 V1.3), on the in-memory object store, which runs the
same shared-ledger code as Postgres and S3: one chain per tenant, agent or session,
each verifiable on its own; a signed tenant checkpoint that catches a dropped or
reordered record; object stores that cannot prove conditional writes refuse."""

import json

import pytest

from attestix import config
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request
from attestix.storage.memory_repository import MemoryRepository
from attestix.storage.partitioned import MemoryBlobs, ObjectRepository

RULES = {"version": "c", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "*"}]}


@pytest.fixture
def repo():
    r = MemoryRepository()
    with config.use_repository(r):
        yield r


def _svc(scope):
    return PolicyService(RuleEngine(RULES), mode="enforce", notifiers=[], chain_scope=scope, checkpoint_every=0)


@pytest.mark.parametrize("scope,chains", [("tenant", 1), ("agent", 3), ("session", 6)])
def test_chains_per_scope_verify_alone_and_together(repo, scope, chains):
    svc = _svc(scope)
    for agent in ("a", "b", "c"):
        for s in ("s1", "s2"):
            d = svc.before_action(tool_request(agent, "lookup", {}, session_id=f"{agent}-{s}"))
            assert d.allowed and d.evaluation_id.split(".")[0] in svc.chain_ids()
            svc.after_action(d, "committed")
    assert len(svc.chain_ids()) == chains
    svc.checkpoint()
    out = svc.verify_log()
    assert out["valid"] and out["chains"] == chains and out["decisions"] == 6 and out["effects"] == 6, out
    # Each chain on its own, offline, as a decision log file (no checkpoint needed).
    import attestix_core
    ledger = svc._ledger()
    for c in svc.chain_ids():
        text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in ledger.rows(ledger.chain_key(c)))
        assert json.loads(attestix_core.decision_log_verify(text, [svc.operator_did]))["valid"]


def test_checkpoint_catches_a_dropped_or_reordered_record(repo):
    svc = _svc("agent")
    for agent in ("a", "b"):
        for _ in range(3):
            svc.after_action(svc.before_action(tool_request(agent, "lookup", {})), "committed")
    svc.checkpoint()
    assert svc.verify_log()["valid"]
    ledger = svc._ledger()
    key = ledger.chain_key(svc.chain_ids()[0])
    path = repo._path(repo._tenant, "policy")

    def tamper(change):  # rewrite the stored ledger object behind the service's back
        obj = json.loads(bytes(repo._blobs.get(path)[0]))
        change(obj["doc"])
        repo._blobs.put(path, json.dumps(obj).encode(), "always")

    kept = list(json.loads(bytes(repo._blobs.get(path)[0]))["doc"][key])
    # Cut the chain's tail: on its own it is still a valid chain, the checkpoint says otherwise.
    tamper(lambda d: d.__setitem__(key, kept[:-2]))
    out = svc.verify_log()
    assert not out["valid"] and out["problem"]["code"] == "dropped_or_reordered", out
    # Reorder: swap the last two records (their hash links break, and the checkpoint head moves).
    tamper(lambda d: d.__setitem__(key, kept[:-2] + [kept[-1], kept[-2]]))
    assert not svc.verify_log()["valid"]
    # A forged checkpoint (its signature no longer matches) is caught too.
    tamper(lambda d: (d.__setitem__(key, kept), d["checkpoints"][-1].__setitem__("chains", [])))
    out = svc.verify_log()
    assert not out["valid"] and out["problem"]["code"] == "checkpoint_invalid", out


def test_an_approval_is_single_use_across_chains(repo):
    """Session chains: three calls with one approval land on three chains; the
    tenant-wide approval check lets exactly one through."""
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_service import approve
    key, did = cd.generate_key()
    rules = {"version": "c", "default": "deny", "rules": [{"id": "ask", "effect": "ask", "action": "pay"}]}
    svc = PolicyService(RuleEngine(rules), trust={"approvers": [did]}, mode="enforce", notifiers=[],
                        chain_scope="session", checkpoint_every=0)
    ask = svc.evaluate(tool_request("a", "pay", {"n": 1}, session_id="s0"))
    approval = approve(key, ask["context"]["access_request"])
    got = [svc.before_action(tool_request("a", "pay", {"n": 1}, approval=approval, session_id=s))
           for s in ("s1", "s2", "s3")]
    assert [d.allowed for d in got].count(True) == 1, [d.reason_code for d in got]
    assert {d.reason_code for d in got if not d.allowed} == {"approval_used"}
    assert len({d.evaluation_id.split(".")[0] for d in got}) == 3
    assert svc.verify_log()["valid"]


class _IgnoresConditions(MemoryBlobs):
    def put(self, path, data, when, e_tag=None, version=None):
        return super().put(path, data, "always")


def test_object_store_without_conditional_writes_refuses_to_start(monkeypatch):
    with pytest.raises(ValueError, match="conditional writes"):
        ObjectRepository(_IgnoresConditions())
    single = ObjectRepository(_IgnoresConditions(), single_writer=True)
    monkeypatch.delenv("ATTESTIX_POLICY_SINGLE_WRITER", raising=False)
    with config.use_repository(single):
        with pytest.raises(RuntimeError, match="single_writer"):
            _svc("tenant")  # at construction, not at the first call
        monkeypatch.setenv("ATTESTIX_POLICY_SINGLE_WRITER", "1")
        assert _svc("tenant").before_action(tool_request("a", "lookup", {})).allowed
