"""Attestix REST API - FastAPI application.

REST API wrapper for the Attestix attestation infrastructure (v0.4.0-rc.2
release candidate; single-maintainer project, no independent third-party
security audit yet).
Provides RESTful endpoints for agent identity, verifiable credentials,
EU AI Act compliance, reputation, provenance, delegation, DIDs,
agent cards, and blockchain anchoring.
"""

import hmac
import ipaddress
import hashlib
import os
import time
import logging
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from typing import Optional

from attestix import __version__

try:
    from fastapi import Depends, FastAPI, HTTPException, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse
    from starlette.datastructures import Headers, MutableHeaders
except ImportError as _api_extra_missing:  # pragma: no cover - exercised in fresh venvs
    raise ImportError(
        "attestix.api requires the FastAPI stack. Install the [api] extra:\n"
        "    pip install --pre 'attestix[api]'\n"
        "or install fastapi + uvicorn directly alongside attestix."
    ) from _api_extra_missing

from attestix.auth.crypto import strict_json_loads
from attestix.api.routers import (
    identity,
    credentials,
    compliance,
    reputation,
    provenance,
    delegation,
    did,
    agent_cards,
    blockchain,
    policy,
)

logger = logging.getLogger("attestix.api")


# ---------------------------------------------------------------------------
# Rate limiting (in-memory sliding window)
# ---------------------------------------------------------------------------

class RateLimitState:
    """Simple in-memory rate limiter using a sliding window counter.

    Tracks request timestamps per client IP within a configurable window
    and enforces a maximum number of requests per window. An LRU cap on the
    number of tracked IPs prevents an attacker from exhausting memory by
    cycling through a huge set of source IPs (for example via
    ``X-Forwarded-For`` spoofing when the app is deployed without a trusted
    proxy in front of it).
    """

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: int = 60,
        max_tracked_ips: int = 10000,
    ):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_tracked_ips = max_tracked_ips
        # OrderedDict + move_to_end gives O(1) LRU semantics.
        # Timestamps per IP, oldest first: pruning pops only expired ones, so a
        # request costs O(1) amortised however many hits the window holds (a
        # list rebuilt per request cost O(hits) on the event loop).
        self._hits: "OrderedDict[str, deque[float]]" = OrderedDict()

    def _touch(self, client_ip: str) -> "deque[float]":
        """Get or create the timestamp deque for ``client_ip`` with LRU bookkeeping."""
        if client_ip in self._hits:
            self._hits.move_to_end(client_ip)
            return self._hits[client_ip]
        # Evict least-recently-seen buckets until we have room.
        while len(self._hits) >= self.max_tracked_ips:
            self._hits.popitem(last=False)
        self._hits[client_ip] = deque()
        return self._hits[client_ip]

    def _prune(self, timestamps: "deque[float]", now: float) -> None:
        cutoff = now - self.window_seconds
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

    def is_allowed(self, client_ip: str) -> bool:
        now = time.time()
        timestamps = self._touch(client_ip)
        self._prune(timestamps, now)
        if len(timestamps) >= self.max_requests:
            return False
        timestamps.append(now)
        return True

    def remaining(self, client_ip: str) -> int:
        timestamps = self._hits.get(client_ip)
        if timestamps is None:
            return self.max_requests
        self._prune(timestamps, time.time())
        return max(0, self.max_requests - len(timestamps))


_rate_limiter = RateLimitState(
    max_requests=int(os.environ.get("RATE_LIMIT_MAX", "60")),
    window_seconds=int(os.environ.get("RATE_LIMIT_WINDOW", "60")),
    max_tracked_ips=int(os.environ.get("RATE_LIMIT_MAX_TRACKED_IPS", "10000")),
)


# ---------------------------------------------------------------------------
# Client IP resolution
# ---------------------------------------------------------------------------
#
# ``request.client.host`` is the socket peer. Behind any reverse proxy or
# load balancer (ALB, Cloudflare, nginx, Fly.io, Railway, Render, etc.) that
# is the proxy's IP, so every client on Earth would share one rate-limit
# bucket. We therefore honour ``X-Forwarded-For`` / ``X-Real-IP`` only when
# the request actually originated from an operator-configured trusted proxy.

def _parse_trusted_proxies(raw: str) -> list:
    """Parse a comma-separated list of IPs / CIDR blocks into network objects."""
    networks = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            # Do not log the raw entry value: TRUSTED_PROXIES is by design a list
            # of network CIDRs, but env vars in general can hold secrets and CodeQL
            # (py/clear-text-logging-sensitive-data) flags raw env-derived values
            # in logs. Log only the length for diagnostics.
            logger.warning("Ignoring invalid TRUSTED_PROXIES entry (length %d)", len(entry))
    return networks


_TRUSTED_PROXIES = _parse_trusted_proxies(os.environ.get("TRUSTED_PROXIES", ""))
_TRUSTED_PROXIES_WARNED = False


def _ip_in_trusted_networks(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in _TRUSTED_PROXIES)


def _extract_first_forwarded(value: str) -> Optional[str]:
    """Return the left-most non-empty entry from an ``X-Forwarded-For`` value."""
    for entry in value.split(","):
        candidate = entry.strip()
        if candidate:
            return candidate
    return None


def _resolve_client_ip(request: Request) -> str:
    """Resolve the true client IP for rate-limiting.

    Behaviour:
    - If ``TRUSTED_PROXIES`` is configured AND the request came in from one of
      those proxies, honour ``X-Real-IP`` or the left-most ``X-Forwarded-For``
      entry. This is the per-true-client IP we want to rate-limit on.
    - Otherwise fall back to ``request.client.host`` and emit a one-shot
      WARNING so operators notice the misconfiguration rather than silently
      buckshotting every request into a single bucket.
    """
    global _TRUSTED_PROXIES_WARNED

    peer = request.client.host if request.client else "unknown"

    if _TRUSTED_PROXIES and _ip_in_trusted_networks(peer):
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
        fwd = request.headers.get("X-Forwarded-For")
        if fwd:
            first = _extract_first_forwarded(fwd)
            if first:
                return first
        return peer

    # No trusted proxy configured - or the peer is not one of them. If
    # forwarding headers are present anyway, warn once so operators know we
    # are NOT trusting them.
    if not _TRUSTED_PROXIES and (
        request.headers.get("X-Forwarded-For")
        or request.headers.get("X-Real-IP")
    ):
        if not _TRUSTED_PROXIES_WARNED:
            logger.warning(
                "Received X-Forwarded-For/X-Real-IP but TRUSTED_PROXIES is "
                "not configured. Falling back to socket peer for rate "
                "limiting. Set TRUSTED_PROXIES to the CIDR of your LB/CDN "
                "so per-client rate limits work correctly."
            )
            _TRUSTED_PROXIES_WARNED = True

    return peer


# ---------------------------------------------------------------------------
# API key authentication middleware
# ---------------------------------------------------------------------------

class _ASGIMiddleware:
    """Pure ASGI middleware: ``check`` returns a response to send or None to go on.

    BaseHTTPMiddleware builds a memory stream, task groups and a wrapped
    response body per request and per layer; these checks only need headers.
    """

    def __init__(self, app):
        self.app = app

    def check(self, request: Request):  # pragma: no cover - overridden
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        response = self.check(Request(scope))
        if response is None:
            return await self.app(scope, receive, send)
        return await response(scope, receive, send)


class APIKeyMiddleware(_ASGIMiddleware):
    """Validate X-API-Key header against ATTESTIX_API_KEY env var.

    Auth is REQUIRED by default. If ATTESTIX_API_KEY is unset the server
    fails closed (503 on every non-open path) so that a single missing env
    var cannot silently expose write/destroy endpoints such as
    ``purge_agent_data``. To run without auth (development/tests only), the
    operator must explicitly set ``ATTESTIX_ALLOW_NO_AUTH`` to a truthy value.
    Health check, docs, and OpenAPI schema endpoints are always open. Also
    accepts ``Authorization: Bearer <key>`` as a fallback.
    """

    # The revocation list is public by design: any verifier must be able to read it.
    OPEN_PATHS = {"/", "/health", "/docs", "/redoc", "/openapi.json",
                  "/v1/status-lists/revocation"}

    @staticmethod
    def _allow_no_auth() -> bool:
        return os.environ.get("ATTESTIX_ALLOW_NO_AUTH", "").strip().lower() in {
            "1", "true", "yes", "on",
        }

    def _tenant_rejection(self, request: Request):
        # Runs only after authentication so unauthenticated callers keep the
        # 401/403/503 outcome and do not learn the tenant policy.
        tenant = request.headers.get("X-Attestix-Tenant", "default").strip()
        if request.url.path not in self.OPEN_PATHS and tenant not in {"", "default"}:
            return JSONResponse(
                status_code=400,
                content={"error": "The default REST server is single-tenant; "
                         "non-default tenant headers are not supported."},
            )
        return None

    def check(self, request: Request):
        api_key = os.environ.get("ATTESTIX_API_KEY")

        # No key configured. Open paths are always served; everything else
        # fails closed unless the operator explicitly opted into no-auth mode.
        if not api_key:
            if request.url.path in self.OPEN_PATHS or self._allow_no_auth():
                return self._tenant_rejection(request)
            return JSONResponse(
                status_code=503,
                content={
                    "error": (
                        "Server is refusing requests because no API key is "
                        "configured. Set ATTESTIX_API_KEY to require "
                        "authentication, or set ATTESTIX_ALLOW_NO_AUTH=1 to "
                        "run without auth (development only)."
                    )
                },
            )

        # Allow open paths without auth
        if request.url.path in self.OPEN_PATHS:
            return None

        # Check X-API-Key header first (preferred)
        provided_key = request.headers.get("X-API-Key", "")

        # Fallback: check Authorization: Bearer <key>
        if not provided_key:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                provided_key = auth_header[len("Bearer "):]

        if not provided_key:
            return JSONResponse(
                status_code=401,
                content={"error": "Missing API key. Provide X-API-Key header or Authorization: Bearer <key>"},
            )

        # Constant-time comparison to prevent byte-by-byte timing attacks
        # that could reveal the configured API key.
        if not hmac.compare_digest(provided_key, api_key):
            return JSONResponse(
                status_code=403,
                content={"error": "Invalid API key"},
            )

        return self._tenant_rejection(request)


# ---------------------------------------------------------------------------
# Rate limiting middleware
# ---------------------------------------------------------------------------

class RateLimitMiddleware(_ASGIMiddleware):
    """Enforce per-IP rate limits using a sliding window counter."""

    OPEN_PATHS = {"/health"}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        # Skip rate limiting for health checks
        if request.url.path in self.OPEN_PATHS:
            return await self.app(scope, receive, send)

        client_ip = _resolve_client_ip(request)
        if not _rate_limiter.is_allowed(client_ip):
            remaining = _rate_limiter.remaining(client_ip)
            response = JSONResponse(
                status_code=429,
                content={"error": "Rate limit exceeded. Try again later."},
                headers={
                    "X-RateLimit-Limit": str(_rate_limiter.max_requests),
                    "X-RateLimit-Remaining": str(remaining),
                    "Retry-After": str(_rate_limiter.window_seconds),
                },
            )
            return await response(scope, receive, send)

        async def send_with_limits(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-RateLimit-Limit"] = str(_rate_limiter.max_requests)
                headers["X-RateLimit-Remaining"] = str(_rate_limiter.remaining(client_ip))
            await send(message)

        return await self.app(scope, receive, send_with_limits)


# ---------------------------------------------------------------------------
# Application lifecycle
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.environ.get("ATTESTIX_DURABILITY", "safe").strip().lower() == "fast":
        raise RuntimeError("REST requires safe durability; fast mode is for single-writer batches")
    logger.info("Attestix API starting up")
    from attestix import config as _config
    if _config.STATUS_LIST_URL == _config.STATUS_LIST_URL_DEFAULT:
        logger.warning("ATTESTIX_STATUS_LIST_URL is not set: VC 2.0 credentials issued here name the "
                       "localhost status list, which outside verifiers cannot reach")
    if not os.environ.get("ATTESTIX_API_KEY"):
        if APIKeyMiddleware._allow_no_auth():
            logger.warning(
                "ATTESTIX_API_KEY is not set and ATTESTIX_ALLOW_NO_AUTH is "
                "enabled: the API is serving ALL endpoints WITHOUT "
                "authentication. Do not use this configuration in production."
            )
        else:
            logger.warning(
                "ATTESTIX_API_KEY is not set: the API will refuse all "
                "non-public requests (503) until a key is configured. Set "
                "ATTESTIX_API_KEY, or ATTESTIX_ALLOW_NO_AUTH=1 for local dev."
            )
    yield
    logger.info("Attestix API shutting down")


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

async def _reject_duplicate_json_keys(request: Request):
    """Refuse bodies whose repeated keys other parsers may read differently."""
    body = await request.body()
    if body:
        try:
            strict_json_loads(body)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid JSON or duplicate key")


_UNGATED_PREFIXES = ("/access/v1/", "/v1/policy/", "/v1/delegation-chains/")


async def _policy_guard(request: Request):
    """Runtime enforcement for REST: each route call passes the pre-action check.

    Off unless enforcement, a policy file or ATTESTIX_POLICY_GUARD=1 is set.
    The agent is the X-Attestix-Agent header (self-asserted unless a
    delegation in X-Attestix-Delegation binds it), else ATTESTIX_GUARD_SUBJECT.
    """
    from attestix.services.policy_service import guard_from_env, guarded_call
    path = request.url.path
    if path in APIKeyMiddleware.OPEN_PATHS or path.startswith(_UNGATED_PREFIXES):
        return
    guard = guard_from_env()
    if guard is None:
        return
    route = request.scope.get("route")
    body = await request.body()
    try:
        parsed = strict_json_loads(body) if body else {}
    except ValueError:
        parsed = None
    args = {"path": dict(request.path_params), "query": dict(request.query_params),
            "body": parsed if parsed is not None else {"raw_sha256": hashlib.sha256(body).hexdigest()}}
    decision = guarded_call(guard, request.headers.get("X-Attestix-Agent")
                            or os.environ.get("ATTESTIX_GUARD_SUBJECT", "rest-client"),
                            getattr(route, "name", path), args, resource_type="rest",
                            delegation=request.headers.get("X-Attestix-Delegation"))
    if not decision.allowed:
        raise HTTPException(status_code=403, detail=decision.response)
    request.state.attestix_decision = decision


class PolicyEffectMiddleware:
    """Records the effect of a gated REST call once the route has answered.

    Pure ASGI like the other layers: the status comes from the response start,
    and the decision from the request state the route's ``_policy_guard`` wrote
    (``request.state`` is ``scope["state"]``). As before, a route that raises
    records no effect here.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        state = scope.setdefault("state", {})
        status = []

        async def send_and_note(message):
            if message["type"] == "http.response.start":
                status.append(message["status"])
            await send(message)

        await self.app(scope, receive, send_and_note)
        decision = state.get("attestix_decision")
        if decision is not None and status:
            from attestix.services.policy_service import guard_from_env
            guard = guard_from_env()
            if guard is not None:
                code = status[0]
                outcome = "committed" if code < 400 else ("not_run" if code < 500 else "unknown")
                guard.after_action(decision, outcome)


app = FastAPI(
    title="Attestix API",
    description=(
        "Attestation infrastructure for AI agents. "
        "Identity, verifiable credentials, EU AI Act compliance, "
        "reputation, provenance, delegation, DIDs, agent cards, "
        "and blockchain anchoring."
    ),
    version=__version__,
    lifespan=lifespan,
    dependencies=[Depends(_reject_duplicate_json_keys), Depends(_policy_guard)],
    docs_url="/docs",
    redoc_url="/redoc",
)

# Innermost: records the effect of a call the pre-action check let through.
app.add_middleware(PolicyEffectMiddleware)

# CORS - allow all origins in dev, restrict via env in production
allowed_origins = os.environ.get("CORS_ORIGINS", "*").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Idempotency (v0.4.0 US3 / P3) — mounted as a strict no-op without a key
# ---------------------------------------------------------------------------
# `idempotency.middleware.IdempotencyMiddleware` honors the Stripe-style
# `Idempotency-Key` header on write methods (POST/PUT/PATCH/DELETE), backed by the
# reusable store + helper in `idempotency/` (covered by
# tests/integration/test_idempotency.py and tests/integration/test_idempotency_middleware.py).
#
# Mount contract (FR-022, FR-024): the middleware is a STRICT no-op unless an
# `Idempotency-Key` header is present. Its `dispatch` returns `call_next(request)`
# immediately for non-write methods AND for write methods without the header, so
# the request/response stream is never touched in the default path — a self-hoster
# who never sends a key gets byte-identical v0.3.0 behavior, including for
# streaming/file responses (those endpoints simply pass through). The request body
# is read (and replayed via `request._receive`) only on a write request that
# actually carries the key, so the body-replay path is opt-in per request.
#
# Guarded so a default install lacking the Starlette stack (in which case
# `IdempotencyMiddleware is None`) still imports/serves unchanged.
from attestix.idempotency.middleware import IDEMPOTENCY_HEADER as _IDEMPOTENCY_HEADER
from attestix.idempotency.middleware import IdempotencyMiddleware as _IdempotencyMiddleware
from attestix.idempotency.middleware import WRITE_METHODS as _IDEMPOTENT_METHODS


class _IdempotencyGate:
    """Send only write requests that carry an Idempotency-Key through the
    (BaseHTTPMiddleware) idempotency middleware; every other request skips
    its per-request stream and task-group cost. Its dispatch passes such
    requests straight to the app anyway."""

    def __init__(self, app):
        self.app = app
        self.idempotent = _IdempotencyMiddleware(app)

    async def __call__(self, scope, receive, send):
        if (scope["type"] == "http" and scope.get("method", "").upper() in _IDEMPOTENT_METHODS
                and Headers(scope=scope).get(_IDEMPOTENCY_HEADER)):
            return await self.idempotent(scope, receive, send)
        return await self.app(scope, receive, send)


if _IdempotencyMiddleware is not None:
    app.add_middleware(_IdempotencyGate)

# Starlette executes the last registered middleware first. Authentication and
# rate limiting must run before a cached response can be read or reserved.
app.add_middleware(APIKeyMiddleware)
app.add_middleware(RateLimitMiddleware)


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/health", tags=["system"])
def health_check():
    """Health check endpoint for load balancers and uptime monitors."""
    return {
        "status": "healthy",
        "service": "attestix-api",
        "version": __version__,
    }


# ---------------------------------------------------------------------------
# Global exception handler
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(
        "Unhandled exception on %s %s: %s",
        request.method, request.url.path, exc, exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error"},
    )


# ---------------------------------------------------------------------------
# Mount routers
# ---------------------------------------------------------------------------

app.include_router(identity.router)
app.include_router(credentials.router)
app.include_router(compliance.router)
app.include_router(reputation.router)
app.include_router(provenance.router)
app.include_router(delegation.router)
app.include_router(did.router)
app.include_router(agent_cards.router)
app.include_router(blockchain.router)
app.include_router(policy.router)


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("ATTESTIX_API_HOST", "127.0.0.1")
    port = int(os.environ.get("ATTESTIX_API_PORT", "8000"))
    uvicorn.run("api.main:app", host=host, port=port, reload=False)
