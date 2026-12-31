"""Hot-path speed-ups keep every check (Benchmark V2 root-cause fixes).

1. The verifier skips the Python integer walk only when the JSON text cannot
   hold an integer beyond 2^53 - 1.
2. The REST rate limit keeps its sliding-window semantics with O(1) pruning.
3. Auth, rate limit and idempotency run as pure ASGI with the same answers.
"""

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


def test_policy_effect_layer_is_pure_asgi():
    # Added on release/0.7.0: the policy branch's effect recorder joined the
    # perf branch's pure ASGI stack (its REST effect tests cover the behaviour).
    from starlette.middleware.base import BaseHTTPMiddleware

    from attestix.api.main import PolicyEffectMiddleware

    assert not issubclass(PolicyEffectMiddleware, BaseHTTPMiddleware)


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
