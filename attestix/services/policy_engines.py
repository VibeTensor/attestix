"""Policy engines behind the pre-action check.

An engine takes an OpenID AuthZEN 1.0 evaluation request (subject, action,
resource, context) and returns ``(outcome, reason_code)`` with outcome
``allow``, ``deny`` or ``ask``. Any exception counts as deny (the service
catches it). Policies are not portable between engines; requests and the
signed decision records are.

Each engine may carry ``mode``: ``"enforce"`` switches enforcement on for
that policy even when the instance runs record-only (the default).

1. :class:`RuleEngine` - built in, a small JSON or TOML rule list. Pro tool
   rules (tool name and argument globs) and the MCP Guard are written as
   rules of this engine, so the three cannot drift.
2. :class:`OPAEngine` - OPA REST data API; version and bundle revisions come
   from ``?provenance``.
3. :class:`CedarEngine` - Cedar through ``cedarpy``. Cedar skips a policy
   whose evaluation errors, so an erroring ``forbid`` would let a ``permit``
   stand; this adapter denies whenever Cedar reports any error.
"""

from __future__ import annotations

import fnmatch
import json
import tomllib
import urllib.request
from abc import ABC, abstractmethod
from pathlib import Path

from attestix.auth.crypto import strict_json_loads
from attestix.auth.ssrf import https_or_loopback, open_operator_url

OUTCOMES = ("allow", "deny", "ask")


class PolicyEngine(ABC):
    """The adapter interface (portable design 9.2)."""

    @abstractmethod
    def describe(self) -> dict:
        """``{"name", "version", "policy_digest"}`` of the policy that decided."""

    @abstractmethod
    def evaluate(self, request: dict) -> tuple:
        """``(outcome, reason_code)`` for an AuthZEN request."""


def _digest(value) -> str:
    import attestix_core
    return attestix_core.jcs_digest(json.dumps(value, allow_nan=False))


_MISSING = object()


def _path(request: dict, dotted: str):
    value = request
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


def _jtype(v) -> str:
    """The JSON type of a value: Python's True == 1 and "true" != True must not
    decide a rule, so values are compared only within one JSON type."""
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if v is None:
        return "null"
    return "array" if isinstance(v, list) else "object" if isinstance(v, dict) else "other"


class _Undecidable(Exception):
    """A condition whose argument has another JSON type than its value."""


def _same(a, b) -> bool:
    if _jtype(a) != _jtype(b):
        raise _Undecidable
    return a == b


def _ordered(a, b):
    if _jtype(a) != _jtype(b) or _jtype(a) not in ("number", "string"):
        raise _Undecidable
    return a, b


def _member(a, b) -> bool:
    if not isinstance(b, list) or not any(_jtype(x) == _jtype(a) for x in b):
        raise _Undecidable
    return any(_jtype(x) == _jtype(a) and x == a for x in b)


def _glob(a, b) -> bool:
    if not isinstance(a, str):
        raise _Undecidable
    return fnmatch.fnmatchcase(a, b)


_OPS = {
    "eq": _same,
    "ne": lambda a, b: not _same(a, b),
    "lt": lambda a, b: (lambda x, y: x < y)(*_ordered(a, b)),
    "lte": lambda a, b: (lambda x, y: x <= y)(*_ordered(a, b)),
    "gt": lambda a, b: (lambda x, y: x > y)(*_ordered(a, b)),
    "gte": lambda a, b: (lambda x, y: x >= y)(*_ordered(a, b)),
    "in": _member,
    "glob": _glob,
}
_RULE_KEYS = {"id", "effect", "action", "resource", "subject", "role", "when", "unless"}
_UNLESS_KEYS = {"action", "resource", "subject", "role", "when"}
_COND_KEYS = {"path", "op", "value"}
_POLICY_KEYS = {"version", "default", "rules", "mode"}
_MODES = (None, "enforce", "record_only")


class RuleEngine(PolicyEngine):
    """Built-in rules. Precedence: any matching deny, then ask, then allow,
    else ``default`` (``deny`` or ``ask``; an allow default is refused).

    A rule matches on ``action`` (glob on action.name), ``resource`` and
    ``subject`` (globs on ``type:id``), ``role`` (subject.properties.role)
    and every ``when`` condition (``path``, ``op``, ``value``), unless one of
    its ``unless`` entries (same fields) matches; this carries Pro's
    allow-exceptions to deny rules. A condition
    that cannot be evaluated (missing input, or an argument of another JSON
    type than the condition's value: no "true" for true, no 1 for true, no
    "5" for 5) fails closed: it holds for deny and ask rules and does not hold
    for allow rules. Rules see the arguments as sent; surfaces that can
    (MCP Guard, CrewAI) validate them against the tool's schema first.
    """

    def __init__(self, policy: dict):
        if not isinstance(policy, dict) or set(policy) - _POLICY_KEYS:
            raise ValueError(f"policy: unknown keys {sorted(set(policy) - _POLICY_KEYS)}")
        if not isinstance(policy.get("version"), str) or not policy["version"]:
            raise ValueError("policy: version must be a non-empty string")
        if policy.get("mode") not in _MODES:
            raise ValueError("policy: mode must be enforce or record_only")
        self.mode = policy.get("mode")
        if policy.get("default", "deny") not in ("deny", "ask"):
            raise ValueError("policy: default must be deny or ask")
        rules = policy.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("policy: rules must be a list")
        for r in rules:
            if not isinstance(r, dict) or set(r) - _RULE_KEYS:
                raise ValueError(f"policy rule: unknown keys {sorted(set(r) - _RULE_KEYS)}")
            if not isinstance(r.get("id"), str) or r.get("effect") not in OUTCOMES:
                raise ValueError("policy rule: needs an id and an effect of allow, deny or ask")
            for k in ("action", "resource", "subject", "role"):
                if k in r and not isinstance(r[k], str):
                    raise ValueError(f"policy rule {r['id']}: {k} must be a string")
            for u in r.get("unless", []):
                if not isinstance(u, dict) or set(u) - _UNLESS_KEYS:
                    raise ValueError(f"policy rule {r['id']}: an unless entry may hold {sorted(_UNLESS_KEYS)}")
            for c in r.get("when", []) + [c for u in r.get("unless", []) for c in u.get("when", [])]:
                if not isinstance(c, dict) or set(c) != _COND_KEYS or c["op"] not in _OPS:
                    raise ValueError(f"policy rule {r['id']}: a condition needs path, op ({', '.join(_OPS)}) and value")
        self._policy = policy
        self._digest = _digest(policy)

    @classmethod
    def from_file(cls, path) -> "RuleEngine":
        text = Path(path).read_text(encoding="utf-8")
        return cls(tomllib.loads(text) if str(path).endswith(".toml") else strict_json_loads(text))

    def describe(self) -> dict:
        return {"name": "attestix-rules", "version": self._policy["version"], "policy_digest": self._digest}

    @staticmethod
    def _holds(cond: dict, request: dict, fail_closed: bool) -> bool:
        value = _path(request, cond["path"])
        if value is _MISSING:
            return fail_closed
        try:
            return bool(_OPS[cond["op"]](value, cond["value"]))
        except (TypeError, _Undecidable):
            # Another JSON type than the rule's value (for example "true" for a
            # boolean, which a tool's lax validation would turn into True):
            # cannot be evaluated, so it holds for deny and ask rules.
            return fail_closed

    def _matches(self, rule: dict, request: dict) -> bool:
        if not self._fields_match(rule, request, rule["effect"] != "allow"):
            return False
        # An exception holds only when it clearly matches, so a deny stays on doubt.
        return not any(self._fields_match(u, request, False) for u in rule.get("unless", []))

    def _fields_match(self, rule: dict, request: dict, fail_closed: bool) -> bool:
        sub, act, res = request["subject"], request["action"], request["resource"]
        if "action" in rule and not fnmatch.fnmatchcase(act["name"], rule["action"]):
            return False
        if "resource" in rule and not fnmatch.fnmatchcase(f"{res['type']}:{res['id']}", rule["resource"]):
            return False
        if "subject" in rule and not fnmatch.fnmatchcase(f"{sub['type']}:{sub['id']}", rule["subject"]):
            return False
        if "role" in rule and (sub.get("properties") or {}).get("role") != rule["role"]:
            return False
        return all(self._holds(c, request, fail_closed) for c in rule.get("when", []))

    def evaluate(self, request: dict) -> tuple:
        hits = {o: [] for o in OUTCOMES}
        for rule in self._policy.get("rules", []):
            if self._matches(rule, request):
                hits[rule["effect"]].append(rule["id"])
        for outcome in ("deny", "ask", "allow"):
            if hits[outcome]:
                return outcome, f"rule:{hits[outcome][0]}"
        return self._policy.get("default", "deny"), "default"


class OPAEngine(PolicyEngine):
    """OPA REST data API: ``POST {url}/v1/data/{path}?provenance`` with
    ``{"input": request}``. The result may be ``"allow"|"deny"|"ask"``,
    ``{"outcome", "reason"}`` or a boolean; anything else, or no result, is
    deny. The URL is operator configuration, not request input."""

    def __init__(self, url: str, path: str, *, timeout: float = 2.0, mode: str | None = None):
        if mode not in _MODES:
            raise ValueError("mode must be enforce or record_only")
        self.mode = mode
        if not https_or_loopback(url):
            raise ValueError("OPA url must be https (http only to localhost, such as a sidecar)")
        self._url = f"{url.rstrip('/')}/v1/data/{path.strip('/')}?provenance"
        self._timeout = timeout
        self._info = {"name": "opa", "version": "unknown", "policy_digest": None}

    def describe(self) -> dict:
        return dict(self._info)

    def evaluate(self, request: dict) -> tuple:
        req = urllib.request.Request(self._url, data=json.dumps({"input": request}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with open_operator_url(req, self._timeout) as resp:
            body = strict_json_loads(resp.read(1024 * 1024).decode("utf-8"))
        prov = body.get("provenance") or {}
        bundles = prov.get("bundles") or {}
        self._info = {"name": "opa", "version": prov.get("version", "unknown"),
                      "policy_digest": ",".join(f"bundles:{n}={b.get('revision')}" for n, b in sorted(bundles.items()))
                      or None}
        result = body.get("result", None)
        if isinstance(result, bool):
            return ("allow" if result else "deny"), "opa"
        if isinstance(result, dict):
            outcome, reason = result.get("outcome"), str(result.get("reason") or "opa")
        else:
            outcome, reason = result, "opa"
        if outcome not in OUTCOMES:
            return "deny", "engine_undefined"
        return outcome, reason


class CedarEngine(PolicyEngine):
    """Cedar via ``cedarpy``. The AuthZEN request maps to
    ``principal = <subject.type>::"<subject.id>"``, ``action = Action::"<name>"``,
    ``resource = <resource.type>::"<resource.id>"`` and ``context`` minus the
    delegation token and approval. ``ask_policies`` is a second policy set:
    when the main set allows and the ask set also permits, the outcome is ask.
    """

    def __init__(self, policies: str, *, ask_policies: str = "", entities: list | None = None,
                 mode: str | None = None):
        import cedarpy  # noqa: F401  (fail at construction, not at first call)
        if mode not in _MODES:
            raise ValueError("mode must be enforce or record_only")
        self.mode = mode
        self._policies, self._ask, self._entities = policies, ask_policies, entities or []
        self._digest = _digest({"policies": policies, "ask": ask_policies})

    def describe(self) -> dict:
        import cedarpy
        return {"name": "cedar", "version": getattr(cedarpy, "__version__", "unknown"),
                "policy_digest": self._digest}

    def _decide(self, policies: str, request: dict) -> str:
        import cedarpy
        ctx = {k: v for k, v in (request.get("context") or {}).items() if k not in ("delegation", "approval")}
        def lit(s: str) -> str:  # Cedar string literal: quotes and backslashes escaped, text kept raw
            return json.dumps(s, ensure_ascii=False)
        q = {
            "principal": f'{request["subject"]["type"]}::{lit(request["subject"]["id"])}',
            "action": f'Action::{lit(request["action"]["name"])}',
            "resource": f'{request["resource"]["type"]}::{lit(request["resource"]["id"])}',
            "context": ctx,
        }
        result = cedarpy.is_authorized(q, policies, self._entities)
        errors = list(getattr(result.diagnostics, "errors", []) or [])
        if errors:
            raise RuntimeError(f"cedar reported {len(errors)} evaluation error(s)")
        return "allow" if result.allowed else "deny"

    def evaluate(self, request: dict) -> tuple:
        if self._decide(self._policies, request) == "deny":
            return "deny", "cedar"
        if self._ask and self._decide(self._ask, request) == "allow":
            return "ask", "cedar:ask"
        return "allow", "cedar"


def engine_from_env() -> PolicyEngine:
    """Engine named by ``ATTESTIX_POLICY_FILE`` (rules, .json or .toml); with
    no file every action is denied (``reason_code`` default)."""
    import os
    path = os.environ.get("ATTESTIX_POLICY_FILE")
    if path:
        return RuleEngine.from_file(path)
    return RuleEngine({"version": "none", "default": "deny", "rules": []})
