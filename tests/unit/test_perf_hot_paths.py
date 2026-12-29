"""Hot-path speed-ups keep every check (Benchmark V2 root-cause fixes).

1. The verifier skips the Python integer walk only when the JSON text cannot
   hold an integer beyond 2^53 - 1.
2. The REST rate limit keeps its sliding-window semantics with O(1) pruning.
3. Auth, rate limit and idempotency run as pure ASGI with the same answers.
4. Decision records use group commit: no call returns before an fsync that
   covers its own record.
"""

import json
import os
import threading
import time

import pytest
from hypothesis import given, settings, strategies as st

from attestix.services import credential_service as cs

# ---------------------------------------------------------------- 1. integer fast path

json_values = st.recursive(
    st.none() | st.booleans() | st.integers(min_value=-(2**70), max_value=2**70)
    | st.floats(allow_nan=False, allow_infinity=False) | st.text(alphabet="0123456789ab\u00e9\U0001f600", max_size=24),
    lambda kids: st.lists(kids, max_size=4) | st.dictionaries(st.text(max_size=4), kids, max_size=4),
    max_leaves=20,
)


@settings(max_examples=1000, deadline=None)
@given(json_values)
def test_integer_fast_path_never_passes_an_out_of_range_integer(value):
    if not cs._may_hold_unsafe_integer(cs._json(value)):
        assert cs._exact_integers(value)


# ---------------------------------------------------------------- 2. rate limit window


def test_rate_limit_window_semantics(monkeypatch):
    from attestix.api.main import RateLimitState

    clock = [1000.0]
    monkeypatch.setattr("attestix.api.main.time.time", lambda: clock[0])
    rl = RateLimitState(max_requests=3, window_seconds=10)
    assert [rl.is_allowed("ip") for _ in range(4)] == [True, True, True, False]
    assert rl.remaining("ip") == 0 and rl.remaining("other") == 3
    clock[0] += 10.0  # hits at exactly now - window have expired (as before: kept only t > cutoff)
    assert rl.remaining("ip") == 3 and rl.is_allowed("ip")
    # A refused request is not counted, and pruning pops only expired hits.
    assert len(rl._hits["ip"]) == 1


def test_rate_limit_prune_is_not_a_scan_of_the_window(monkeypatch):
    from attestix.api.main import RateLimitState

    rl = RateLimitState(max_requests=10**9, window_seconds=60)
    for _ in range(50_000):
        rl.is_allowed("ip")
    hits = rl._hits["ip"]
    # deque pruning compares from the oldest end and stops at the first live hit
    seen = []

    class Probe(float):
        def __le__(self, other):
            seen.append(1)
            return float.__le__(self, other)

    hits[0] = Probe(hits[0])
    rl.is_allowed("ip")
    assert len(seen) == 1


# ---------------------------------------------------------------- 3. pure ASGI middlewares


@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient

    from attestix.api.main import _rate_limiter, app

    monkeypatch.setenv("ATTESTIX_API_KEY", "perf-test-key")
    monkeypatch.delenv("ATTESTIX_ALLOW_NO_AUTH", raising=False)
    _rate_limiter._hits.clear()
    return TestClient(app)


def test_middlewares_are_pure_asgi():
    from starlette.middleware.base import BaseHTTPMiddleware

    from attestix.api.main import APIKeyMiddleware, RateLimitMiddleware, _IdempotencyGate

    for cls in (APIKeyMiddleware, RateLimitMiddleware, _IdempotencyGate):
        assert not issubclass(cls, BaseHTTPMiddleware)


def test_auth_and_rate_limit_answers_are_unchanged(client, monkeypatch):
    from attestix.api.main import _rate_limiter

    body = {"display_name": "Perf Agent", "source_protocol": "api_key"}
    assert client.post("/v1/identities", json=body).status_code == 401
    assert client.post("/v1/identities", json=body, headers={"X-API-Key": "nope"}).status_code == 403
    ok = client.post("/v1/identities", json=body, headers={"Authorization": "Bearer perf-test-key"})
    assert ok.status_code == 201
    assert ok.headers["X-RateLimit-Limit"] == str(_rate_limiter.max_requests)
    assert int(ok.headers["X-RateLimit-Remaining"]) == _rate_limiter.max_requests - 3
    assert client.get("/health").status_code == 200 and "X-RateLimit-Limit" not in client.get("/health").headers
    tenant = client.post("/v1/identities", json=body,
                         headers={"X-API-Key": "perf-test-key", "X-Attestix-Tenant": "acme"})
    assert tenant.status_code == 400
    monkeypatch.setattr(_rate_limiter, "max_requests", 1)
    _rate_limiter._hits.clear()
    client.post("/v1/identities", json=body, headers={"X-API-Key": "perf-test-key"})
    limited = client.post("/v1/identities", json=body, headers={"X-API-Key": "perf-test-key"})
    assert limited.status_code == 429 and limited.headers["Retry-After"] == str(_rate_limiter.window_seconds)


def test_no_key_configured_still_fails_closed(client, monkeypatch):
    monkeypatch.delenv("ATTESTIX_API_KEY")
    assert client.post("/v1/identities", json={}).status_code == 503
    assert client.get("/health").status_code == 200


def test_idempotency_still_replays_through_the_gate(client):
    body = {"display_name": "Perf Agent", "source_protocol": "api_key"}
    headers = {"X-API-Key": "perf-test-key", "Idempotency-Key": "perf-gate-1"}
    first = client.post("/v1/identities", json=body, headers=headers)
    again = client.post("/v1/identities", json=body, headers=headers)
    assert first.status_code == again.status_code == 201
    assert again.headers.get("Idempotency-Replayed") == "true"
    assert again.json()["agent_id"] == first.json()["agent_id"]


# ---------------------------------------------------------------- 4. group commit

READ = {"id": "read", "effect": "allow", "action": "files.read"}


def test_group_commit_never_returns_before_its_record_is_fsynced(tmp_path, monkeypatch):
    from attestix.services import policy_service as ps
    from attestix.services.policy_engines import RuleEngine

    svc = ps.PolicyService(RuleEngine({"version": "g-1", "default": "deny", "rules": [READ]}),
                           log_path=tmp_path / "decisions.jsonl")
    real_fsync, done, lock = os.fsync, [], threading.Lock()

    def slow_fsync(fd):
        size = os.fstat(fd).st_size
        time.sleep(0.02)  # a slow disk, so concurrent callers overlap
        real_fsync(fd)
        with lock:
            done.append(size)  # bytes covered by a finished fsync

    monkeypatch.setattr(ps.os, "fsync", slow_fsync)
    results, barrier = [], threading.Barrier(8)

    def call(i):
        barrier.wait()
        d = svc.before_action(ps.tool_request(f"agent-{i}", "files.read", {}))
        with lock:
            results.append((d.record["seq"], max(done)))

    threads = [threading.Thread(target=call, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 8
    lines = (tmp_path / "decisions.jsonl").read_bytes().split(b"\n")[:-1]
    ends = {json.loads(ln)["seq"]: sum(len(x) + 1 for x in lines[: i + 1]) for i, ln in enumerate(lines)}
    for seq, durable in results:
        assert durable >= ends[seq], (seq, durable, ends[seq])
    assert len(done) < 8  # callers shared fsyncs
    assert svc.verify_log()["valid"]


def test_group_commit_failure_refuses_the_call(tmp_path, monkeypatch):
    from attestix.services import policy_service as ps
    from attestix.services.policy_engines import RuleEngine

    svc = ps.PolicyService(RuleEngine({"version": "g-2", "default": "deny", "rules": [READ]}),
                           log_path=tmp_path / "decisions.jsonl", mode="enforce")

    def broken(fd):
        raise OSError(5, "I/O error")

    monkeypatch.setattr(ps.os, "fsync", broken)
    d = svc.before_action(ps.tool_request("agent", "files.read", {}))
    assert not d.allowed and d.reason_code == "record_write_failed"
    monkeypatch.undo()
    assert svc.before_action(ps.tool_request("agent", "files.read", {})).allowed  # no stuck leader
