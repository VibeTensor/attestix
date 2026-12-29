"""The pre-action check costs the same with a long decision log as with a short one."""

import statistics
import time

from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request

RULES = {"version": "p", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "files.read"}]}
REQ = tool_request("agent-1", "files.read", {"path": "a"})


def _median_call(svc, n=40):
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        d = svc.before_action(REQ)
        svc.after_action(d, "committed")
        times.append(time.perf_counter() - t0)
    return statistics.median(times)


def test_per_call_cost_does_not_grow_with_the_log():
    svc = PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False)
    small = _median_call(svc)
    for _ in range(600):
        svc.after_action(svc.before_action(REQ), "committed")
    large = _median_call(svc)  # log now holds about 1,300 records
    assert len(svc.records()) > 1200
    # Deterministic: a call parses only the records it appends, not the log.
    from attestix.services import policy_service
    seen = []
    real_add = policy_service._Index.add
    policy_service._Index.add = lambda self, rec, raw: (seen.append(1), real_add(self, rec, raw))[1]
    try:
        svc.after_action(svc.before_action(REQ), "committed")
    finally:
        policy_service._Index.add = real_add
    assert len(seen) == 2, len(seen)
    # Loose wall-clock bound only (shared hosts are noisy); O(n) re-reads were about 8x.
    assert large < 5.0 * small + 0.005, (small, large)
    # A second instance (another worker) picks up the same log and state.
    other = PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False)
    d = other.before_action(REQ)
    assert d.record["seq"] == len(svc.records()) - 1
    assert other.verify_log()["valid"]


def test_entry_v2_in_the_background_is_written_and_verifies():
    from attestix.services.provenance_service import ProvenanceService
    svc = PolicyService(RuleEngine(RULES), mode="enforce", log_actions="background")
    for _ in range(5):
        eff = svc.after_action(svc.before_action(REQ), "committed")
        assert eff["entry"] == {"queued": True}
    svc.flush_entries()
    trail = ProvenanceService().get_audit_trail("agent-1")
    assert sum(e.get("entry_version") == 2 for e in trail) == 5
    assert ProvenanceService().verify_audit_trail("agent-1")["valid"]


def test_record_is_durable_before_the_decision_returns(monkeypatch):
    import os
    svc = PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False)
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd)))
    d = svc.before_action(REQ)
    assert d.allowed and len(synced) == 1


def test_failed_fsync_refuses_the_call_when_enforcing(monkeypatch):
    import os
    svc = PolicyService(RuleEngine(RULES), mode="enforce", log_actions=False)
    def boom(fd):
        raise OSError("disk gone")
    monkeypatch.setattr(os, "fsync", boom)
    d = svc.before_action(REQ)
    assert not d.allowed and d.reason_code == "record_write_failed"


CRASH = r"""
import json, os, sys, time
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import PolicyService, tool_request
rules = {"version": "p", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "files.read"}]}
real = PolicyService._log_entry
PolicyService._log_entry = staticmethod(lambda *a: (time.sleep(2), real(*a)))  # a slow writer
svc = PolicyService(RuleEngine(rules), mode="enforce", log_actions="background")
for _ in range(5):
    svc.after_action(svc.before_action(tool_request("agent-1", "files.read", {})), "committed")
print(json.dumps({"operator": svc.operator_did, "log": str(svc.log_path)}), flush=True)
os._exit(0)  # crash: no atexit flush
"""


def test_background_entries_can_be_lost_on_crash_but_the_signed_log_is_complete(tmp_path):
    import json
    import os
    import subprocess
    import sys
    import attestix_core
    data = tmp_path / "crash"
    data.mkdir()
    env = dict(os.environ, ATTESTIX_DATA_DIR=str(data))
    out = subprocess.run([sys.executable, "-c", CRASH], env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    info = json.loads(out.stdout.strip().splitlines()[-1])
    log = json.loads(attestix_core.decision_log_verify(open(info["log"]).read(), [info["operator"]]))
    assert log["valid"] and log["effects"] == 5 and log["pending"] == []
    written = sum(p.read_text().count('"entry_version"') for p in data.glob("provenance*"))
    assert written == 0  # the queued entries v2 were lost with the process, as documented
