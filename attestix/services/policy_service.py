"""The pre-action check: allow, deny or ask before a tool or MCP call runs.

One interface for every surface (Python, MCP, REST, CLI, LangChain, OpenAI
Agents, CrewAI, and the Pro and Guard hosts)::

    guard = PolicyService(RuleEngine.from_file("policy.json"), trust=...)
    decision = guard.before_action(tool_request(agent_did, "payments.send", args,
                                                delegation=token))
    if not decision.allowed:
        raise ActionDenied(decision)
    result = run_the_tool(...)
    guard.after_action(decision, "committed", result=result)

Requests and responses are OpenID AuthZEN 1.0 evaluations. ``ask`` follows the
AuthZEN Access Request and Approval Profile (draft 1): ``decision: false``,
``context.reason = "approval_required"`` and ``context.access_request``; the
approval comes back in ``context.approval`` (``id``, ``approved_until``,
``state``). Here ``state`` is a signed grant bound to the exact call (subject,
action, resource, SHA-256 of the RFC 8785 arguments) and it is consumed once;
single use is an Attestix rule beyond the draft.

Every evaluation appends a decision record (engine, version, policy digest,
input digest, result, time, single-use id) to a signed, hash-chained JSON
Lines log; an allowed decision is the pending record of its call and is
written before the call may run. If it cannot be written the call is refused.
``after_action`` closes it with one effect record (``committed``, ``not_run``
or ``unknown``) and an action log entry v2 that names the grant, the
principal, the tool call and the decision. Errors anywhere deny.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import attestix_core

from attestix import config
from attestix.storage.repository import ConflictError
from attestix.services import chain_delegation as cd
from attestix.services.policy_engines import OUTCOMES, PolicyEngine, engine_from_env
from attestix.auth.ssrf import https_or_loopback as _https_or_loopback, open_operator_url

logger = logging.getLogger("attestix.policy")
# Process-wide counters (no metrics backend in the OSS package): read them with
# metrics() or GET /v1/policy/metrics and scrape or alert on them.
METRICS = defaultdict(int)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False


def metrics() -> dict:
    return dict(METRICS)


def public_log_summary(result: dict) -> dict:
    """``verify_log`` for API and MCP clients: lists of decision ids become
    counts, so no client learns the id of another client's pending decision."""
    return {(f"{k}_count" if isinstance(v, list) and k in ("pending", "open") else k):
            (len(v) if isinstance(v, list) and k in ("pending", "open") else v) for k, v in result.items()}


RECORD_TYP = "attestix-decision/v1"
CHECKPOINT_TYP = "attestix-ledger-checkpoint/v1"
GENESIS = "sha256:" + "0" * 64
MAX_REQUEST = 256 * 1024
_FIELDS = {"subject": ("type", "id"), "action": ("name",), "resource": ("type", "id")}
_APPROVAL_KEYS = {"id", "approved_at", "approved_until", "state"}


def refusal_message(decision: "Decision") -> str:
    """What an agent should read when its call was refused: not run, why, what next."""
    ctx = decision.response.get("context", {})
    if decision.outcome == "ask":
        return (f"APPROVAL REQUIRED: the Attestix pre-action check did not run this call "
                f"(evaluation {decision.evaluation_id}). A person must approve this exact call first. "
                "Do not retry it or try to reach the same effect another way; tell the user approval is pending.")
    return (f"REFUSED: the Attestix pre-action check did not run this call ({ctx.get('reason', decision.reason_code)}, "
            f"evaluation {decision.evaluation_id}). Do not retry it or try to reach the same effect another way; "
            "tell the user it was refused.")


class ActionDenied(PermissionError):
    """Raised by the integrations when the check does not allow the call."""

    def __init__(self, decision: "Decision"):
        super().__init__(f"Attestix pre-action check: {decision.outcome} ({decision.reason_code})")
        self.decision = decision


@dataclass
class Decision:
    allowed: bool          # what the caller must do (True for every verdict in record-only mode, the default)
    outcome: str           # allow, deny or ask
    reason_code: str
    evaluation_id: Optional[str]
    response: dict         # the AuthZEN evaluation response
    enforced: bool = True
    record: Optional[dict] = field(default=None, repr=False)
    # Secret that lets only the enforcement point that made this decision record
    # its effect (never logged, never listed; only its SHA-256 is kept).
    effect_token: Optional[str] = field(default=None, repr=False)


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def digest(value) -> str:
    """SHA-256 of the RFC 8785 bytes; refuses repeated keys and integers outside I-JSON."""
    return attestix_core.jcs_digest(json.dumps(value, allow_nan=False))


def tool_request(subject: str, tool: str, args: dict, *, action: Optional[str] = None,
                 subject_type: str = "agent", resource_type: str = "tool",
                 subject_properties: Optional[dict] = None, delegation: Optional[str] = None,
                 approval: Optional[dict] = None, session_id: Optional[str] = None) -> dict:
    """The AuthZEN request for one tool call (action name defaults to the tool name).

    ``session_id`` groups the calls of one agent run for alerts and summaries.
    """
    req = {"subject": {"type": subject_type, "id": subject}, "action": {"name": action or tool},
           "resource": {"type": resource_type, "id": tool}, "context": {"args": args}}
    if session_id:
        req["context"]["session_id"] = session_id
    if subject_properties:
        req["subject"]["properties"] = subject_properties
    if delegation:
        req["context"]["delegation"] = delegation
    if approval:
        req["context"]["approval"] = approval
    return req


def _request_problem(req) -> Optional[str]:
    if not isinstance(req, dict) or not {"subject", "action", "resource"} <= set(req) \
            or set(req) - {"subject", "action", "resource", "context"}:
        return "needs subject, action, resource and optional context only"
    for name, fields in _FIELDS.items():
        obj = req[name]
        if not isinstance(obj, dict) or set(obj) - set(fields) - {"properties"}:
            return f"{name} has unknown members"
        for f in fields:
            if not isinstance(obj.get(f), str) or not 0 < len(obj[f]) <= 256:
                return f"{name}.{f} must be a string of 1 to 256 characters"
        if not isinstance(obj.get("properties", {}), dict):
            return f"{name}.properties must be an object"
    ctx = req.get("context", {})
    if not isinstance(ctx, dict):
        return "context must be an object"
    if "delegation" in ctx and not isinstance(ctx["delegation"], str):
        return "context.delegation must be a token string"
    ap = ctx.get("approval")
    if ap is not None and (not isinstance(ap, dict) or set(ap) - _APPROVAL_KEYS
                           or not isinstance(ap.get("id"), str) or not isinstance(ap.get("state"), str)):
        return "context.approval needs id and state"
    if not isinstance(ctx.get("args", {}), dict):
        return "context.args must be an object"
    return None


def approve(key, access_request: dict, *, ttl_seconds: int = 600, now: Optional[int] = None) -> dict:
    """Sign a single-use approval for the call an ``ask`` named (approver side).

    Returns the AuthZEN approval object to put in ``context.approval``.
    """
    now = int(time.time()) if now is None else now
    expires = datetime.fromisoformat(access_request["expires_at"].replace("Z", "+00:00")).timestamp()
    if now > expires:
        raise ValueError("the access request has expired; evaluate the call again")
    jti, exp = secrets.token_urlsafe(16), now + ttl_seconds
    state = cd.jws(key, cd.APPROVAL_TYP, {"iss": cd.did_of(key), "jti": jti, "iat": now, "exp": exp,
                                          "rol": "principal", "bnd": access_request["binding"]})
    return {"id": jti, "approved_at": _iso(now), "approved_until": _iso(exp), "state": state}


class PolicyService:
    """The single pre-action check.

    Args:
        engine: a :class:`PolicyEngine` (default: ``ATTESTIX_POLICY_FILE`` rules,
            or deny everything).
        trust: ``{"root_principals", "approvers", "operators"}`` (default:
            ``ATTESTIX_TRUST_FILE`` read by ``chain_delegation.load_trust``).
        on_unknown: ``"refuse"`` (default) or ``"warn"`` when revocation status
            cannot be read.
        mode: ``"record_only"`` (the default: every call is evaluated and recorded
            as a signed decision record, nothing is blocked) or ``"enforce"``
            (deny and ask block, every failure denies). Default from
            ``ATTESTIX_POLICY_MODE``. A policy can also switch enforcement on for
            itself (``"mode": "enforce"`` in a rule file, ``mode=`` on the OPA and
            Cedar adapters). Enforcement is on when either says so; a policy can
            never switch off an instance's enforcement.
        require_delegation: deny calls that carry no delegation chain.
        signer: operator signer (``.did`` and ``.sign_bytes``, Ed25519 or P-256);
            default the instance key.
        constraint_fields: argument names for ``amount``, ``currency``, ``payee``
            and ``purpose`` in the constraint check.
        log_actions: write an action log entry v2 per effect: ``True``/``"sync"``
            (default), ``"background"`` (one worker thread, off the caller's path;
            ``flush_entries()`` waits for it; entries still queued are lost if
            the process crashes, while the signed effect record is already on
            disk), or ``False``.
        allow_unrecorded: opt-out, off by default (also
            ``ATTESTIX_POLICY_ALLOW_UNRECORDED=1``). A decision record that cannot
            be written refuses the call in every mode, because the evidence must
            have no silent gaps. With this set, record-only mode lets the call run
            unrecorded (still logged and counted). Enforcing ignores it.
    """

    def __init__(self, engine: Optional[PolicyEngine] = None, *, trust: Optional[dict] = None,
                 on_unknown: str = "refuse", mode: Optional[str] = None, require_delegation: bool = False,
                 signer=None, log_path=None, constraint_fields: Optional[dict] = None,
                 approval_ttl: int = 600, log_actions=True, allow_unrecorded: Optional[bool] = None,
                 notifiers: Optional[list] = None, tenant_id: str = "default",
                 chain_scope: Optional[str] = None, checkpoint_every: float = 60.0,
                 clock: Callable[[], float] = time.time):
        mode = mode or os.environ.get("ATTESTIX_POLICY_MODE") or "record_only"
        if on_unknown not in ("refuse", "warn") or mode not in ("enforce", "record_only"):
            raise ValueError("on_unknown must be refuse or warn; mode must be enforce or record_only")
        self._engine = engine or engine_from_env()
        if trust is None and os.environ.get("ATTESTIX_TRUST_FILE"):
            trust = cd.load_trust(os.environ["ATTESTIX_TRUST_FILE"])
        self._trust = {k: list((trust or {}).get(k, [])) for k in ("root_principals", "approvers", "operators")}
        self._on_unknown, self._mode, self._require = on_unknown, mode, require_delegation
        if signer is None:
            from attestix.signing.inprocess_signer import InProcessSigner
            signer = InProcessSigner()
        self.operator_did, self._alg, self._sign = cd._signer(signer)
        self._log_path = Path(log_path) if log_path else None
        self._fields = {"amount": "amount", "currency": "currency", "payee": "payee", "purpose": "purpose",
                        **(constraint_fields or {})}
        self._approval_ttl, self._log_actions, self._clock = approval_ttl, log_actions, clock
        if log_actions not in (True, False, "sync", "background"):
            raise ValueError("log_actions must be True, False, 'sync' or 'background'")
        if allow_unrecorded is None:
            allow_unrecorded = os.environ.get("ATTESTIX_POLICY_ALLOW_UNRECORDED") == "1"
        self._allow_unrecorded = bool(allow_unrecorded)
        self._index: Optional[_Index] = None
        self._ledgers: dict = {}  # repository id -> shared ledger or None
        self._tenant = tenant_id
        # Shared ledger only: one chain per tenant (default), agent or session.
        self._chain_scope = chain_scope or os.environ.get("ATTESTIX_POLICY_CHAIN_SCOPE") or "tenant"
        if self._chain_scope not in CHAIN_SCOPES:
            raise ValueError(f"chain_scope must be one of {CHAIN_SCOPES}")
        self._chains: dict = {}  # chain id -> _Index (shared ledger)
        self._stripes = [threading.Lock() for _ in range(64)]
        self._shared_chains: set = set()  # chains other writers appended to lately
        self._checkpoint_every, self._last_checkpoint = checkpoint_every, time.monotonic()
        self._known_cp = False  # newest tenant checkpoint known here: False = not read yet
        self._announced = False
        self._effect_keys: dict = {}  # decision id -> SHA-256 of its effect token
        if log_path is None:
            self._ledger()  # refuse to start on object storage that cannot prove conditional writes
        # Human-facing alerts, outside anything the model writes (see notifiers_from_env).
        self._notifiers = list(notifiers) if notifiers is not None else notifiers_from_env()
        self._queue = None

    # --- storage: two owner-only JSON Lines files -------------------------

    @property
    def log_path(self) -> Path:
        return self._log_path or Path(config.DATA_DIR) / "decisions.jsonl"

    def _ledger(self) -> Optional[_SharedLedger]:
        """The shared ledger when the storage backend is shared between hosts
        (Postgres, object storage) and no local ``log_path`` was given; else
        None: the local files next to the log (file, SQLite and memory backends
        are single-host)."""
        if self._log_path is not None:
            return None
        repo = config._repo()
        key = id(repo)
        if key not in self._ledgers:
            self._ledgers = {key: _ledger_for(repo, self._tenant)}
        return self._ledgers[key]

    def _announce_local(self) -> None:
        """Once per instance: say that the local decision state is single-host,
        louder when other processes or hosts use the same log."""
        if self._announced:
            return
        self._announced = True
        import socket
        reg = self.log_path.with_name(self.log_path.stem + ".processes.jsonl")
        me = {"host": socket.gethostname(), "pid": os.getpid(), "time": int(time.time())}
        try:
            self._append_line(reg, json.dumps(me), sync=False)
            rows = [json.loads(x) for x in self._lines(reg)[-500:]]
        except (OSError, ValueError):
            return
        recent = [r for r in rows if me["time"] - r.get("time", 0) < 86400]
        hosts = sorted({r.get("host") for r in recent} - {me["host"]})
        others = {r.get("pid") for r in recent if r.get("host") == me["host"] and r.get("pid") != me["pid"]}
        alive = [p for p in others if isinstance(p, int) and _alive(p)]
        if hosts:
            logger.warning("pre-action check: the decision log %s is used from several hosts (%s): the file, SQLite "
                           "and memory backends keep approvals and budgets per host, so a replay or a budget "
                           "overrun across hosts is not stopped. Use Postgres for several replicas.",
                           self.log_path, ", ".join([me["host"], *hosts]))
        elif alive:
            logger.warning("pre-action check: %d other process(es) on this host use the decision log %s; that is "
                           "safe on one host (an OS file lock), but this backend is single-host: use Postgres "
                           "for replicas on several hosts.", len(alive), self.log_path)

    def _log_lock(self):
        """Exclusive lock for the decision log and its approvals and revocations,
        across threads and processes, whatever the storage backend: they are
        local files next to the log, so an OS file lock on that directory, not
        the backend's transaction (which takes no lock on SQL and object
        backends), makes check-and-append, single-use approvals and budgets
        atomic. Per host: hosts that share a database do not share this log."""
        if self._ledger() is not None:
            # Shared ledger: no process-wide lock; each write is conditional on its
            # chain head and rows (see _SharedLedger), so chains run in parallel.
            from contextlib import nullcontext
            return nullcontext()
        self._announce_local()
        from attestix.storage.file_repository import dir_lock
        return dir_lock(self.log_path.parent)

    @property
    def _effect_key_path(self) -> Path:
        return self.log_path.with_name(self.log_path.stem + ".effect-keys.jsonl")

    def _effect_key_ok(self, eid: str, token) -> bool:
        """True when ``token`` is the effect token issued with decision ``eid``."""
        if not isinstance(token, str) or not token:
            return False
        want = hashlib.sha256(token.encode("utf-8")).hexdigest()
        have = self._effect_keys.get(eid)
        ledger = self._ledger()
        if have is None and ledger is not None and isinstance(eid, str) and "." in eid:
            row = ledger.find(ledger.keys_key(eid.split(".", 1)[0]), {"id": eid})
            have = (row or {}).get("key")
        if have is None and ledger is None:
            # Another process of the same enforcement point (a CLI run, a hook).
            # ponytail: linear scan of a small file; index it if pending decisions pile up.
            for line in self._lines(self._effect_key_path):
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("id") == eid:
                    have = row.get("key")
        return isinstance(have, str) and hmac.compare_digest(have, want)

    @property
    def _revocation_path(self) -> Path:
        return self.log_path.with_name(self.log_path.stem + ".revocations.jsonl")

    def _sync(self) -> "_Index":
        """The log index, brought up to date under the storage lock.

        The log is append-only, so only bytes written since the last call are
        read: the check costs the same at 10 records or 100,000. A log that
        shrank, or whose last known line changed, is read again from the start.
        """
        path = self.log_path
        idx = self._index if self._index is not None and self._index.path == path else _Index(path)
        size = path.stat().st_size if path.exists() else 0
        if size < idx.size or not idx.tail_matches():
            idx = _Index(path)
        if size > idx.size:
            with open(path, "rb") as f:
                f.seek(idx.size)
                chunk = f.read(size - idx.size)
            if not chunk.endswith(b"\n"):
                raise ValueError("the decision log ends in a torn line; restore it before writing")
            for line in chunk.split(b"\n")[:-1]:
                if line.strip():
                    idx.add(json.loads(line), line)
                idx.size += len(line) + 1
        self._index = idx
        return idx

    @staticmethod
    def _append_line(path: Path, line: str, sync: bool = True) -> None:
        fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            data = (line + "\n").encode("utf-8")
            if os.write(fd, data) != len(data):
                raise OSError("short write to the decision log")
            if sync:
                os.fsync(fd)
        finally:
            os.close(fd)

    def _flush(self) -> None:
        """Make every record written so far durable. Called after the storage
        lock is released and before the decision is returned, so the record is
        on disk before the call can run, while concurrent callers' fsyncs
        overlap instead of queueing behind the lock."""
        if self._ledger() is not None:
            return  # the database or object store committed the write durably
        fd = os.open(str(self.log_path), os.O_WRONLY | os.O_APPEND)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _lines(path: Path) -> list:
        if not path.exists():
            return []
        return [ln for ln in path.read_text(encoding="utf-8").split("\n") if ln.strip()]

    def records(self) -> list:
        # A torn or edited line raises here, so nothing is appended after it.
        ledger = self._ledger()
        if ledger is not None:
            doc = ledger.snapshot()
            return [r for c in self._chains_in(doc) for r in doc.get(ledger.chain_key(c), [])]
        return [json.loads(ln) for ln in self._lines(self.log_path)]

    @staticmethod
    def record_hash(record: dict) -> str:
        return attestix_core.decision_record_hash(json.dumps(record))

    def _append(self, idx: "_Index", body: dict, effect_key: Optional[dict] = None) -> dict:
        rec = {"typ": RECORD_TYP, **body, "seq": idx.seq, "prev": idx.head,
               "time": int(self._clock()),
               "signed_by": {"did": self.operator_did, "role": "operator", "alg": self._alg}}
        sig = self._sign(attestix_core.decision_signing_bytes(json.dumps(rec)))
        rec["sig"] = cd._b64(sig)
        line = json.dumps(rec, separators=(",", ":"))
        self._append_line(self.log_path, line, sync=False)
        if effect_key is not None:
            self._append_line(self._effect_key_path, json.dumps(effect_key), sync=False)
        raw = line.encode("utf-8")
        idx.add(rec, raw)
        idx.size += len(raw) + 1
        return rec

    def verify_log(self, operators: Optional[list] = None, *, expected_checkpoint: Optional[dict] = None,
                   witness: bool = True, allow_new_ledger: bool = False) -> dict:
        """Offline check of the whole log with the operators' did:keys.

        Shared ledger: ``expected_checkpoint`` (``{"seq", "hash"}``, from a copy
        kept outside the database, for example an anchor receipt's opening or
        an earlier export) must still be in the ledger. So must the newest
        checkpoint this host wrote (its local witness file) and the newest one
        in an anchor tick, unless ``witness=False``. Without one of these, a
        rollback of the newest checkpoint together with every record after the
        one before it cannot be told from a ledger that never had them. A
        ledger with no checkpoint left, or another first checkpoint, while the
        witness or an anchor tick saw this store's ledger, fails
        (``checkpoint_missing`` or ``ledger_replaced``) unless
        ``allow_new_ledger=True`` says it was recreated on purpose."""
        ops = operators or self._trust["operators"] or [self.operator_did]
        if self._ledger() is not None:
            return self._verify_shared(list(ops), expected_checkpoint, witness, allow_new_ledger)
        text = self.log_path.read_text(encoding="utf-8") if self.log_path.exists() else ""
        return json.loads(attestix_core.decision_log_verify(text, list(ops)))

    def add_revocation(self, statement: str) -> dict:
        """Keep a signed revocation statement; the chain check decides whether
        its signer may revoke the hop it names."""
        if not isinstance(statement, str) or len(statement) > 4096 or statement.count(".") != 2:
            raise ValueError("a revocation is a compact JWS of at most 4096 characters")
        rev = cd.claims(statement).get("rev")
        ledger = self._ledger()
        with self._log_lock():
            if ledger is not None:
                ledger.write([["append", "revocations", {"rev": rev, "statement": statement}]], [])
            else:
                self._append_line(self._revocation_path, statement)
        return {"stored": True, "rev": rev}

    @property
    def _approval_path(self) -> Path:
        return self.log_path.with_name(self.log_path.stem + ".approvals.jsonl")

    def add_approval(self, approval: dict) -> dict:
        """Keep a signed approval so the same call, made again, finds it.

        For surfaces that cannot carry ``context.approval`` (MCP tools, REST
        routes, CLI commands, framework hooks, proxied servers). The approval
        is verified and consumed at the call, once, like one passed inline.
        """
        if not isinstance(approval, dict) or set(approval) - _APPROVAL_KEYS \
                or not isinstance(approval.get("id"), str) or not isinstance(approval.get("state"), str) \
                or len(approval["state"]) > 8192:
            raise ValueError("an approval needs id and state (from approve())")
        bnd = cd.claims(approval["state"]).get("bnd")
        if not isinstance(bnd, dict):
            raise ValueError("the approval does not name a call")
        ledger = self._ledger()
        with self._log_lock():
            if ledger is not None:
                ledger.write([["append", "stored_approvals", dict(approval)]], [])
            else:
                self._append_line(self._approval_path, json.dumps(approval, separators=(",", ":")))
        return {"stored": True, "id": approval["id"], "binding": bnd}

    def _stored_approval(self, binding: dict) -> Optional[dict]:
        """Newest stored approval for this exact call that is not yet used,
        else the newest used one (so a replay is reported as approval_used)."""
        # ponytail: linear scan of a small file; index by binding if approvals pile up.
        matches = []
        ledger = self._ledger()
        stored = ledger.rows("stored_approvals") if ledger is not None else [
            line for line in self._lines(self._approval_path)]
        for line in stored:
            try:
                ap = line if isinstance(line, dict) else json.loads(line)
                if cd.claims(ap["state"]).get("bnd") == binding:
                    matches.append(ap)
            except (ValueError, KeyError, TypeError):
                continue
        if not matches:
            return None
        used = self._index.approvals if self._index is not None else set()
        fresh = [ap for ap in matches if ap["id"] not in used]
        return (fresh or matches)[-1]

    def revocation_statements(self) -> list:
        ledger = self._ledger()
        if ledger is not None:
            return [r["statement"] for r in ledger.rows("revocations") if isinstance(r.get("statement"), str)]
        return self._lines(self._revocation_path)

    def _revocations(self) -> list:
        return self.revocation_statements()

    # --- the check ----------------------------------------------------------

    def evaluate(self, request: dict) -> dict:
        """AuthZEN evaluation response for ``request`` (records the decision).

        For a decision that takes an effect, ``context.effect_token`` is the
        secret the caller must present to record it (REST, MCP, CLI)."""
        d = self.before_action(request)
        if d.effect_token is None:
            return d.response
        return {**d.response, "context": {**d.response["context"], "effect_token": d.effect_token}}

    def _notify(self, decision: Decision, rec: Optional[dict], request=None) -> None:
        """Tell a human about a deny, ask or refused replay. Best effort: a sink that
        fails is logged and counted, and never changes the decision."""
        if not self._notifiers:
            return
        req = (rec or {}).get("request") or (request if isinstance(request, dict) else {}) or {}
        event = {"event": "attestix.decision.alert", "outcome": decision.outcome, "reason": decision.reason_code,
                 "evaluation_id": decision.evaluation_id, "enforced": decision.enforced,
                 "record": {"seq": rec["seq"], "hash": self.record_hash(rec)} if rec else None,
                 "log": str(self.log_path), "operator": self.operator_did, "time": int(self._clock()),
                 "agent": (req.get("subject") or {}).get("id"), "session": req.get("session"),
                 "action": (req.get("action") or {}).get("name"),
                 "resource": "{type}:{id}".format(**req["resource"]) if isinstance(req.get("resource"), dict)
                 and {"type", "id"} <= set(req["resource"]) else None}
        for sink in self._notifiers:
            try:
                sink(event)
            except Exception as exc:  # noqa: BLE001 - alerts never decide anything
                METRICS["alert_sink_failed"] += 1
                logger.error("pre-action alert sink %s failed: %s", getattr(sink, "__name__", sink), exc)

    def blocked_calls(self, session_id: Optional[str] = None) -> list:
        """Refused and asked calls from the signed log (optionally one session)."""
        out = []
        for r in self.records():
            req = r.get("request") or {}
            if r.get("kind") == "decision" and r.get("result") != "allow" and (
                    session_id is None or req.get("session") == session_id):
                out.append({"time": r["time"], "action": (req.get("action") or {}).get("name"),
                            "result": r["result"], "reason": r["reason_code"], "decision": r["id"],
                            "session": req.get("session"), "agent": (r.get("parties") or {}).get("agent")})
        return out

    def notice(self, session_id: str) -> str:
        """Fixed text, not written by any model, naming the refused calls of a run ('' if none)."""
        blocked = self.blocked_calls(session_id)
        if not blocked:
            return ""
        lines = "; ".join(f"{b['action']} ({b['result']}: {b['reason']}, decision {b['decision']})" for b in blocked)
        return (f"\n\n[Attestix notice, not written by the agent: {len(blocked)} tool call(s) in this run were "
                f"not run by the pre-action check: {lines}. Signed log: {self.log_path.name}]")

    @property
    def mode(self) -> str:
        """Effective mode: ``enforce`` when the instance or the policy enforces."""
        policy_mode = getattr(self._engine, "mode", None)
        return "enforce" if "enforce" in (self._mode, policy_mode) else "record_only"

    def before_action(self, request: dict) -> Decision:
        now = int(self._clock())
        eid = secrets.token_urlsafe(16)
        mode = self.mode
        enforce = mode == "enforce"
        body = {"kind": "decision", "id": eid, "call_id": eid, "mode": mode, "on_unknown": self._on_unknown,
                "engine": self._describe(), "input_digest": None, "args_digest": None,
                "revocation": {"result": "not_requested", "checked_at": None, "max_age": None},
                "parties": {"agent": None, "principal": None, "operator": self.operator_did}}
        outcome, reason, extra = self._decide(request, now, body)
        body.update(result=outcome, reason_code=reason)
        ledger = self._ledger()
        try:
            if ledger is not None:
                eid, outcome, reason, rec, token = self._write_shared(ledger, body, extra, outcome, reason, mode)
                return self._finish(request, eid, outcome, reason, mode, enforce, rec, token)
        except Exception as exc:  # noqa: BLE001 - same refusal as the local path below
            return self._unrecorded(exc, mode, enforce, request)
        try:
            with self._log_lock():
                idx = self._sync()
                outcome, reason = self._stateful_checks(idx, body, extra, outcome, reason)
                body.update(result=outcome, reason_code=reason)
                token = key = None
                if outcome == "allow" or mode == "record_only":  # the decisions the index keeps open
                    token = secrets.token_urlsafe(24)
                    key = hashlib.sha256(token.encode("utf-8")).hexdigest()
                rec = self._append(idx, body, {"id": eid, "key": key} if key else None)
                if key:
                    if len(self._effect_keys) >= 100_000:  # ponytail: bounded; older ones fall back to the store
                        self._effect_keys.clear()
                    self._effect_keys[eid] = key
            self._flush()
        except Exception as exc:  # noqa: BLE001 - storage, signer (KMS, HSM) or log failure
            self._index = None  # disk state unknown: read the log again next time
            return self._unrecorded(exc, mode, enforce, request)
        return self._finish(request, eid, outcome, reason, mode, enforce, rec, token)

    # --- shared ledger (Postgres, object storage) ---------------------------

    def _chain_for(self, body: dict) -> str:
        """The chain a decision belongs to: the tenant's, or the agent's or the
        session's within it (``chain_scope``). Ids are hashed: chain names are
        storage keys, agent ids may be anything."""
        if self._chain_scope == "tenant":
            return "t"
        req = body.get("request") or {}
        session = req.get("session") if self._chain_scope == "session" else None
        value = session or (body.get("parties") or {}).get("agent") or ""
        return ("s" if session else "a") + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]

    def chain_ids(self) -> list:
        """Every chain of this tenant in the shared ledger (empty for local files)."""
        ledger = self._ledger()
        return [] if ledger is None else sorted(r["chain"] for r in ledger.rows("chains") if "chain" in r)

    @staticmethod
    def _chains_in(doc: dict) -> list:
        return sorted(r["chain"] for r in doc.get("chains", []) if isinstance(r, dict) and "chain" in r)

    def _sync_chain(self, ledger, chain: str, cached_ok: bool = False) -> "_Index":
        """The chain's index, read up to the newest record. ``cached_ok``: use the
        cached view as it is (the optimistic first attempt; a stale view loses
        the head compare-and-set and is read again)."""
        idx = self._chains.get(chain)
        if idx is not None and cached_ok and chain not in self._shared_chains:
            return idx
        if idx is None:
            idx = self._chains[chain] = _Index((ledger, chain))
        key = ledger.chain_key(chain)
        start = idx.cursor
        while True:
            rows = ledger.rows_after(key, idx.cursor)
            if not rows:
                # Another writer appended since our last write: read first next
                # time too (a cached view would only lose the compare-and-set).
                if idx.cursor != start:
                    self._shared_chains.add(chain)
                else:
                    self._shared_chains.discard(chain)
                return idx
            for pos, rec in rows:
                idx.add(rec, json.dumps(rec, separators=(",", ":")).encode("utf-8"))
                idx.cursor = pos

    def _sign_record(self, idx: "_Index", body: dict) -> dict:
        rec = {"typ": RECORD_TYP, **body, "seq": idx.seq, "prev": idx.head,
               "time": int(self._clock()),
               "signed_by": {"did": self.operator_did, "role": "operator", "alg": self._alg}}
        rec["sig"] = cd._b64(self._sign(attestix_core.decision_signing_bytes(json.dumps(rec))))
        return rec

    def _append_shared(self, ledger, chain: str, idx: "_Index", body: dict, effect_key=None,
                       limits: Optional[dict] = None, call_id: Optional[str] = None) -> dict:
        """One conditional write: the chain head as read, a new approval id (unique
        index), each budget row as read and within its limit, the effect key."""
        # The newest tenant checkpoint this writer knows, inside the signed record:
        # deleting that checkpoint (or all of them) later shows as a gap.
        cp_ref = self._newest_checkpoint(ledger)
        rec = self._sign_record(idx, {**body, "cp": cp_ref} if cp_ref else body)
        key = ledger.chain_key(chain)
        ops, guards = [["append", key, rec]], [(key, idx.cursor)]
        if idx.cursor == 0:  # a new chain: register it for checkpoints (no conflict if known)
            ops.append(["add_unique", "chains", {"chain": chain}, {"chain": chain, "scope": self._chain_scope}, True])
        if rec.get("kind") == "decision" and rec.get("result") == "allow":
            if rec.get("approval"):
                aid = rec["approval"]["id"]
                ops.append(["add_unique", "approval_uses", {"id": aid}, {"id": aid, "decision": rec["id"]}])
            b_ops, b_guards = ledger.budget_ops(rec.get("charges", []), limits or {}, +1)
            ops += b_ops
            guards += b_guards
        elif rec.get("kind") == "effect" and rec.get("outcome") == "not_run":
            dec = idx.open.get(rec.get("decision_id")) or {}
            b_ops, b_guards = ledger.budget_ops(dec.get("charges", []), {}, -1)
            ops += b_ops
            guards += b_guards
        if effect_key is not None:
            ops.append(["append", ledger.keys_key(chain), effect_key])
        if call_id is not None:
            ops.append(["append", "calls", {"call_id": call_id, "id": rec["id"]}])
        ledger.write(ops, guards)
        return rec

    @staticmethod
    def _cache_written(idx: "_Index", rec: dict) -> None:
        """After the section committed: the written record joins the cached view
        (unless a read already brought it in)."""
        if idx.seq == rec["seq"]:
            idx.add(rec, json.dumps(rec, separators=(",", ":")).encode("utf-8"))
            idx.cursor += 1  # appends take the next sequence (SQL MAX+1, object list length)

    def _chain_mutex(self, chain: str):
        """Threads of this process take turns on a chain's cached view (one of
        64 striped locks), before the database lock and never after it."""
        return self._stripes[int(hashlib.sha256(chain.encode()).hexdigest()[:8], 16) % len(self._stripes)]

    def _retry(self, chain: str, attempt: int, deadline: float) -> None:
        """A lost compare-and-set: read the chain again (at once the first time:
        under the chain lock that was only a stale cached view), else wait a little."""
        if attempt > 1:  # the cached view is a prefix of the chain; reread it whole only if that fails
            self._chains.pop(chain, None)
        self._shared_chains.add(chain)
        if time.monotonic() > deadline:
            raise ConflictError("the decision chain kept moving; refusing rather than writing on a stale view")
        if attempt > 1:
            from attestix.storage.repository import backoff
            backoff(attempt - 1)

    def _write_shared(self, ledger, body: dict, extra: dict, outcome: str, reason: str, mode: str):
        chain = self._chain_for(body)
        old = body["id"]
        eid = f"{chain}.{old}"
        base = {**body, "id": eid, "call_id": eid if body.get("call_id") == old else body["call_id"]}
        call_id = base["call_id"] if base["call_id"] != eid else None
        limits = {b["jti"]: b["value"] for b in extra.get("budgets") or []}
        deadline = time.monotonic() + 10
        # One section per attempt (Postgres: one transaction on a connection of
        # its own that holds the chain's transaction lock; writers of one chain
        # queue first come, first served, other chains do not wait). The cached
        # view is tried first; a lost compare-and-set, a lock wait over the
        # section's timeout or a deadlock rolls the attempt back and retries.
        attempt = 0
        with self._chain_mutex(chain):
            while True:
                try:
                    with ledger.section(chain):
                        out, idx = self._write_shared_once(ledger, chain, eid, base, call_id, limits, extra,
                                                           outcome, reason, mode, attempt == 0)
                    break
                except ConflictError:
                    attempt += 1
                    self._retry(chain, attempt, deadline)
            self._cache_written(idx, out[3])
        if out[4]:
            if len(self._effect_keys) >= 100_000:  # ponytail: bounded; older ones fall back to the store
                self._effect_keys.clear()
            self._effect_keys[eid] = hashlib.sha256(out[4].encode("utf-8")).hexdigest()
        self._maybe_checkpoint()  # outside the section: it reads every chain's head
        return out

    def _write_shared_once(self, ledger, chain, eid, base, call_id, limits, extra, outcome, reason, mode,
                           cached_ok):
        # One attempt; the caller retries on ConflictError.
        b = dict(base)
        idx = self._sync_chain(ledger, chain, cached_ok=cached_ok)
        o, r = self._stateful_checks(idx, b, extra, outcome, reason)
        if o == "allow" and b.get("approval") and ledger.find("approval_uses", {"id": b["approval"]["id"]}):
            # Used in another chain of the tenant (single use is tenant-wide).
            b.pop("approval", None)
            b.pop("charges", None)
            o, r = "deny", "approval_used"
        if isinstance(b.get("access_request"), dict):
            b["access_request"] = {**b["access_request"], "evaluation_id": eid}
        b.update(result=o, reason_code=r)
        token = key = None
        if o == "allow" or mode == "record_only":
            token = secrets.token_urlsafe(24)
            key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        try:
            rec = self._append_shared(ledger, chain, idx, b, {"id": eid, "key": key} if key else None,
                                      limits, call_id if key else None)
        except _OverBudget:
            # The tenant's budget row (another chain or host) says no: refuse.
            b.pop("approval", None)
            b.pop("charges", None)
            o, r = "deny", "over_budget"
            b.update(result=o, reason_code=r)
            if mode != "record_only":
                token = key = None
            rec = self._append_shared(ledger, chain, idx, b, {"id": eid, "key": key} if key else None,
                                      limits, call_id if key else None)
        return (eid, o, r, rec, token), idx

    def _effect_shared(self, ledger, eid: str, outcome: str, token, result_digest, trusted: bool, trace=None):
        if not isinstance(eid, str) or "." not in eid:
            raise ValueError("only an allowed decision has an effect")
        chain = eid.split(".", 1)[0]
        deadline, attempt = time.monotonic() + 10, 0
        with self._chain_mutex(chain):
            return self._effect_shared_locked(ledger, chain, eid, outcome, token, result_digest, trusted,
                                              deadline, attempt, trace)

    def _effect_shared_locked(self, ledger, chain, eid, outcome, token, result_digest, trusted, deadline, attempt,
                              trace=None):
        sync_log = trace is not None and self._log_actions in (True, "sync")
        while True:
            try:
                with ledger.section(chain):
                    # The decision must be in view: an unknown id reads the chain once more.
                    idx = self._sync_chain(ledger, chain, cached_ok=attempt == 0 and eid in
                                           getattr(self._chains.get(chain), "open", {}))
                    if eid in idx.closed:
                        raise ValueError("the effect of this decision is already recorded")
                    dec = idx.open.get(eid)
                    if dec is None:
                        raise ValueError("only an allowed decision has an effect")
                    if not trusted and not self._effect_key_ok(eid, token):
                        raise ValueError("the effect of a decision can only be recorded with its effect_token, "
                                         "by the enforcement point that made it")
                    eff = self._append_shared(ledger, chain, idx, {
                        "kind": "effect", "id": f"{chain}.{secrets.token_urlsafe(16)}", "decision_id": eid,
                        "call_id": dec.get("call_id"), "outcome": outcome, "result_digest": result_digest})
                    # The action log entry v2 (and its audit event) in the same
                    # transaction: one commit per effect instead of two, and both or
                    # neither are stored.
                    entry = self._log_entry(dec, eff, *trace) if sync_log else None
                break
            except ConflictError:
                attempt += 1
                self._retry(chain, attempt, deadline)
        self._cache_written(idx, eff)
        return dec, eff, entry

    def _maybe_checkpoint(self) -> None:
        if self._checkpoint_every and time.monotonic() - self._last_checkpoint >= self._checkpoint_every:
            self._last_checkpoint = time.monotonic()
            try:
                self.checkpoint()
            except Exception as exc:  # noqa: BLE001 - a checkpoint never decides a call
                logger.error("pre-action check: tenant checkpoint not written: %s", exc)

    @staticmethod
    def _cp_bytes(body: dict) -> bytes:
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    @classmethod
    def _cp_hash(cls, cp: dict) -> str:
        return hashlib.sha256(cls._cp_bytes(cp)).hexdigest()

    def _newest_checkpoint(self, ledger) -> Optional[dict]:
        """``{"seq", "hash"}`` of the newest tenant checkpoint known here (read
        from the ledger once, then kept current by our own checkpoints)."""
        if self._known_cp is False:
            row, _ = ledger.last("checkpoints")
            self._known_cp = {"seq": row["seq"], "hash": self._cp_hash(row)} if isinstance(row, dict) else None
        return self._known_cp

    #: Chains per tenant above which every checkpoint logs a warning (session ids
    #: and self-asserted agent ids are caller-chosen, so chains are unbounded).
    MAX_CHAINS = int(os.environ.get("ATTESTIX_POLICY_MAX_CHAINS", "10000"))

    def checkpoint(self) -> Optional[dict]:
        """Sign the tenant's chains as they are now (each chain's size and head
        record hash) and append it to the tenant's checkpoint chain, so a reviewer
        can prove that no record was dropped or reordered and no chain went
        missing up to that point. Shared ledger only (None with local files);
        taken every ``checkpoint_every`` seconds by a writer, or on demand.

        The checkpoint chain itself lives in the same database: every decision
        record names the newest checkpoint its writer knew, this host keeps the
        newest one it wrote in a local witness file, and an anchor tick
        (``ProvenanceService.anchor_tick``) carries the newest one to the
        anchoring providers, so deleting checkpoints is detected by
        ``verify_log``."""
        ledger = self._ledger()
        if ledger is None:
            return None
        doc = ledger.snapshot()  # one read of the ledger, not one per chain
        chain_ids = self._chains_in(doc)
        if len(chain_ids) > self.MAX_CHAINS:
            logger.warning("pre-action check: tenant %s has %d decision chains (over %d): session or agent ids "
                           "are creating chains without bound", self._tenant, len(chain_ids), self.MAX_CHAINS)
        chains = []
        for c in chain_ids:
            rows = doc.get(ledger.chain_key(c)) or []
            if rows:
                chains.append({"chain": c, "size": rows[-1]["seq"] + 1, "head": self.record_hash(rows[-1])})
        for _attempt in range(5):
            prev, head = ledger.last("checkpoints")
            body = {"typ": CHECKPOINT_TYP, "tenant": self._tenant, "seq": (prev or {}).get("seq", -1) + 1,
                    "prev": self._cp_hash(prev) if prev else GENESIS,
                    "time": int(self._clock()), "chains": chains,
                    "signed_by": {"did": self.operator_did, "role": "operator", "alg": self._alg}}
            cp = {**body, "sig": cd._b64(self._sign(self._cp_bytes(body)))}
            try:
                ledger.write([["append", "checkpoints", cp]], [("checkpoints", head)])
            except ConflictError:
                continue  # another writer checkpointed at the same moment: read its head, sign again
            self._known_cp = {"seq": cp["seq"], "hash": self._cp_hash(cp)}
            self._witness(ledger, cp)
            return cp
        return None

    # --- the local witness of written checkpoints ------------------------------

    @property
    def _witness_path(self) -> Path:
        return Path(config.DATA_DIR) / "policy-checkpoints.witness.jsonl"

    def _ledger_id(self, ledger, first: Optional[dict]) -> Optional[str]:
        """A ledger is known by its first checkpoint (a recreated ledger has another)."""
        return self._cp_hash(first) if first else None

    def _witness(self, ledger, cp: dict) -> None:
        """Append the checkpoint just written to this host's witness file."""
        try:
            first = cp if cp["seq"] == 0 else (ledger.rows_after("checkpoints", 0, 1) or [(0, None)])[0][1]
            row = {"store": self._store_id(ledger), "tenant": self._tenant, "ledger": self._ledger_id(ledger, first),
                   "seq": cp["seq"], "hash": self._cp_hash(cp), "time": cp["time"]}
            self._append_line(self._witness_path, json.dumps(row, sort_keys=True), sync=False)
        except Exception as exc:  # noqa: BLE001 - the witness never decides a call
            logger.warning("pre-action check: checkpoint witness not written: %s", exc)

    @staticmethod
    def _store_id(ledger) -> str:
        return getattr(ledger.repo, "store_id", None) or ledger.repo.describe()

    def _expected_checkpoints(self, ledger, first: Optional[dict], expected: Optional[dict], witness: bool,
                              allow_new_ledger: bool = False) -> list:
        """``(source, {"seq", "hash"} or None)`` the ledger must hold. None means
        the source saw checkpoints of this store and tenant, but in a ledger
        that is no longer there (no checkpoint left, or another first one)."""
        out = []
        if expected:
            out.append(("expected", {"seq": expected.get("seq"), "hash": expected.get("hash")}))
        if not witness:
            return out
        lid = self._ledger_id(ledger, first)
        if self._witness_path.exists():
            seen = [json.loads(ln) for ln in self._lines(self._witness_path)]
            seen = [w for w in seen if w.get("tenant") == self._tenant and w.get("store") == self._store_id(ledger)]
            mine = [w for w in seen if lid and w.get("ledger") == lid]
            if mine:
                newest = max(mine, key=lambda w: w.get("seq", -1))
                out.append(("witness", {"seq": newest["seq"], "hash": newest["hash"]}))
            elif seen and not allow_new_ledger:
                out.append(("witness", None))
        anchored = anchored_policy_checkpoint(self._tenant, lid)
        if anchored:
            out.append(("anchor", anchored))
        elif not allow_new_ledger and anchored_policy_checkpoint(self._tenant, None):
            out.append(("anchor", None))
        return out

    def _verify_shared(self, operators: list, expected: Optional[dict] = None, witness: bool = True,
                       allow_new_ledger: bool = False) -> dict:
        """Every chain on its own (as ``decision_log_verify`` checks a log file),
        single use of approvals across the tenant, every signed checkpoint
        against the chains it names, every checkpoint a record names, and the
        expected newest checkpoints (argument, witness file, anchor tick)."""
        from attestix.auth.crypto import did_key_to_public_key, verify_raw
        ledger = self._ledger()
        from attestix.storage.partitioned import SealedSegmentError
        try:
            doc = ledger.snapshot()  # one read: verify cost is linear in the ledger, whatever the chain count
        except SealedSegmentError as exc:
            logger.warning("sealed ledger segment invalid: %s", exc)
            return {"valid": False, "chains": 0, "count": 0, "decisions": 0, "effects": 0, "pending": [],
                    "checkpoints": 0, "problem": {"code": "segment_invalid",
                                                   "reason": "a sealed ledger segment failed its digest check (details in the server log)"}}
        out = {"valid": True, "chains": 0, "count": 0, "decisions": 0, "effects": 0, "pending": [],
               "problem": None, "checkpoints": 0}
        hashes, approvals, named = {}, set(), {}

        def fail(problem):
            if out["valid"]:
                out["valid"], out["problem"] = False, problem

        for c in self._chains_in(doc):
            rows = [r for r in doc.get(ledger.chain_key(c), []) if isinstance(r, dict)]
            text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
            res = json.loads(attestix_core.decision_log_verify(text, list(operators)))
            out["chains"] += 1
            for k in ("count", "decisions", "effects"):
                out[k] += res.get(k, 0)
            out["pending"] += res.get("pending", [])
            if not res["valid"]:
                fail({"chain": c, **(res.get("problem") or {})})
            hashes[c] = [self.record_hash(r) for r in rows]
            for r in rows:
                ref = r.get("cp")
                if isinstance(ref, dict) and isinstance(ref.get("seq"), int):
                    named[ref["seq"]] = (ref.get("hash"), c)
                aid = (r.get("approval") or {}).get("id") if r.get("result") == "allow" else None
                if aid:
                    if aid in approvals:
                        fail({"chain": c, "code": "approval_reused", "reason": f"approval {aid} allowed twice"})
                    approvals.add(aid)
        keys = {}
        for d in operators:
            try:
                keys[d] = did_key_to_public_key(d)
            except Exception:  # noqa: BLE001 - an operator id that is not a did:key cannot sign checkpoints
                pass
        prev, have = GENESIS, {}
        cps = [c for c in doc.get("checkpoints", []) if isinstance(c, dict)]
        for i, cp in enumerate(cps):
            out["checkpoints"] += 1
            body = {k: v for k, v in cp.items() if k != "sig"}
            did = (cp.get("signed_by") or {}).get("did")
            try:
                sig_ok = did in keys and verify_raw(keys[did], cd._unb64(cp["sig"]), self._cp_bytes(body))
            except Exception:  # noqa: BLE001
                sig_ok = False
            if not sig_ok or cp.get("seq") != i or cp.get("prev") != prev or cp.get("typ") != CHECKPOINT_TYP:
                fail({"checkpoint": i, "code": "checkpoint_invalid", "reason": "signature, order or link"})
            for e in cp.get("chains", []):
                h = hashes.get(e.get("chain"))
                size = e.get("size", 0)
                if h is None or not isinstance(size, int) or size < 1 or len(h) < size or h[size - 1] != e.get("head"):
                    fail({"checkpoint": i, "chain": e.get("chain"), "code": "dropped_or_reordered",
                          "reason": "a chain no longer holds the records a signed checkpoint covered"})
            prev = self._cp_hash(cp)
            have[cp.get("seq")] = prev
        for seq, (h, c) in sorted(named.items()):
            if have.get(seq) != h:
                fail({"checkpoint": seq, "chain": c, "code": "checkpoint_missing",
                      "reason": "a record names a tenant checkpoint that is no longer in the ledger"})
        for source, e in self._expected_checkpoints(ledger, cps[0] if cps else None, expected, witness,
                                                    allow_new_ledger):
            if e is None:
                fail({"code": "ledger_replaced" if cps else "checkpoint_missing", "source": source,
                      "reason": f"the {source} saw checkpoints of this ledger that are no longer in it (every "
                                "checkpoint deleted, or the ledger replaced); pass allow_new_ledger=True only "
                                "for a ledger recreated on purpose"})
            elif have.get(e.get("seq")) != e.get("hash"):
                fail({"checkpoint": e.get("seq"), "code": "checkpoint_missing", "source": source,
                      "reason": f"the newest checkpoint known from the {source} is no longer in the ledger"})
        out["pending"].sort()
        return out

    def _unrecorded(self, exc, mode, enforce, request) -> Decision:
        """Any failure to write the signed record (a full disk, a corrupt log, a
        signer or KMS outage, a lost database) refuses the call: no surface may run
        it unrecorded. Record-only means policy verdicts never block, not that
        evidence may have gaps: refuse, unless the operator opted into
        availability for record-only mode."""
        run_anyway = not enforce and self._allow_unrecorded
        ledger = self._ledger()
        where = ledger.describe() if ledger is not None else f"decision log {self.log_path.name}"
        detail = f"{where} could not be written: {type(exc).__name__}: " \
                 f"{getattr(exc, 'strerror', None) or exc}"
        METRICS["record_write_failed"] += 1
        if run_anyway:
            METRICS["unrecorded_calls_allowed"] += 1
        logger.error("pre-action check: %s (mode=%s, call %s)", detail, mode,
                     "allowed unrecorded" if run_anyway else "refused")
        resp = {"decision": run_anyway, "context": {
            "evaluation_id": None, "outcome": "deny", "mode": mode, "reason": "record_write_failed",
            "detail": detail, "unrecorded": run_anyway}}
        decision = Decision(run_anyway, "deny", "record_write_failed", None, resp, enforce)
        self._notify(decision, None, request)
        return decision

    def _finish(self, request, eid, outcome, reason, mode, enforce, rec, token) -> Decision:
        ctx = {"evaluation_id": eid, "outcome": outcome, "reason": reason, "mode": mode,
               "record": {"seq": rec["seq"], "hash": self.record_hash(rec)}}
        if outcome == "ask":
            ctx["reason"] = "approval_required"
            ctx["access_request"] = rec["access_request"]
        # Record-only: the verdict is in context.outcome and the record; the
        # decision tells the PEP to proceed, so nothing is blocked.
        allowed = outcome == "allow" or not enforce
        resp = {"decision": allowed, "context": ctx}
        decision = Decision(allowed, outcome, reason, eid, resp, enforce, rec, token)
        if outcome != "allow":
            self._notify(decision, rec)
        return decision

    def _describe(self) -> dict:
        try:
            info = self._engine.describe()
            return {k: info.get(k) for k in ("name", "version", "policy_digest")}
        except Exception:  # noqa: BLE001 - describe must not break the check
            return {"name": type(self._engine).__name__, "version": "unknown", "policy_digest": None}

    def _decide(self, request, now: int, body: dict):
        """Stateless part: request shape, chain and constraints, engine, approval
        signature. Returns (outcome, reason, extra) for the stateful checks."""
        extra = {}
        problem = _request_problem(request)
        if problem is None and len(json.dumps(request, default=str)) > MAX_REQUEST:
            problem = "request too large"
        if problem is None:
            try:
                ctx = request.get("context", {})
                body["input_digest"] = digest({**request, "context": {k: v for k, v in ctx.items() if k != "approval"}})
                body["args_digest"] = digest(ctx.get("args", {}))
            except (TypeError, ValueError):
                problem = "request is not I-JSON"
        if problem is not None:
            if isinstance(request, dict) and isinstance(request.get("subject"), dict):
                body["parties"]["agent"] = request["subject"].get("id") if isinstance(
                    request["subject"].get("id"), str) else None
            return "deny", "invalid_request", extra
        sub, act, res = request["subject"], request["action"], request["resource"]
        ctx = request.get("context", {})
        body["parties"]["agent"] = sub["id"]
        if isinstance(ctx.get("call_id"), str) and 0 < len(ctx["call_id"]) <= 128:
            # The caller's own id for the call (for example Claude Code's tool_use_id).
            body["call_id"] = ctx["call_id"]
        body["request"] = {"subject": {"type": sub["type"], "id": sub["id"]}, "action": {"name": act["name"]},
                           "resource": {"type": res["type"], "id": res["id"]}}
        if isinstance(ctx.get("session_id"), str) and 0 < len(ctx["session_id"]) <= 128:
            body["request"]["session"] = ctx["session_id"]
        approvers = list(self._trust["approvers"])

        token = ctx.get("delegation")
        if token:
            try:
                revs = self._revocations()
                body["revocation"] = {"result": "fresh", "checked_at": now, "max_age": 0}
            except Exception:  # noqa: BLE001 - an unreadable store is unknown status, never "fresh"
                body["revocation"] = {"result": "unknown", "checked_at": None, "max_age": None}
                if self._on_unknown == "refuse":
                    return "deny", "revocation_status_unknown", extra
                revs = []
            out = json.loads(attestix_core.chain_check_call(
                token, self._trust["root_principals"], revs, now, sub["id"],
                json.dumps({"action": act, "resource": {"type": res["type"], "id": res["id"]}}),
                json.dumps(self._call_fields(ctx.get("args", {})))))
            if not out["valid"]:
                if out["reason_code"] == "revoked":
                    body["revocation"]["result"] = "revoked"
                return "deny", out["reason_code"], extra
            body["parties"]["principal"] = out["root_principal"]
            body["chain"] = {"root_principal": out["root_principal"], "leaf_jti": out["lineage"][-1],
                             "lineage": out["lineage"], "chain_digest": digest(token),
                             "cst_digest": digest(out["constraints"]) if out["constraints"] is not None else None}
            approvers.append(out["root_principal"])
            if not out["call"]["allowed"]:
                return "deny", out["call"]["reason_code"], extra
            extra["budgets"] = out["call"]["budgets"]
            extra["amount"] = self._call_fields(ctx.get("args", {})).get("amount")
        elif self._require:
            return "deny", "delegation_required", extra

        try:
            outcome, reason = self._engine.evaluate(request)
            if outcome not in OUTCOMES:
                raise ValueError(f"engine returned {outcome!r}")
            reason = str(reason)[:128]
        except Exception:  # noqa: BLE001 - every engine failure denies
            return "deny", "engine_error", extra
        finally:
            body["engine"] = self._describe()
        if outcome != "ask":
            return outcome, reason, extra

        binding = {"sub": sub["id"], "act": act["name"], "res": f"{res['type']}:{res['id']}",
                   "args": body["args_digest"]}
        approval = ctx.get("approval") or self._stored_approval(binding)
        if approval is None:
            body["access_request"] = {"expires_at": _iso(now + self._approval_ttl), "binding": binding,
                                      "evaluation_id": body["id"]}
            return "ask", reason, extra
        v = json.loads(attestix_core.approval_verify(approval["state"], approvers, json.dumps(binding), now))
        if not v["valid"]:
            return "deny", f"approval_{v['reason_code']}", extra
        if v["id"] != approval["id"]:
            return "deny", "approval_id_mismatch", extra
        extra["approval"] = {"id": v["id"], "approver": v["approver"], "approved_until": v["approved_until"]}
        return "allow", "approved", extra

    def _call_fields(self, args: dict) -> dict:
        f, call = self._fields, {}
        if f["amount"] in args:
            call["amount"] = {"value": args[f["amount"]], "currency": args.get(f["currency"])}
        for k in ("payee", "purpose"):
            if f[k] in args:
                call[k] = args[f[k]]
        return call

    @staticmethod
    def _stateful_checks(idx: "_Index", body: dict, extra: dict, outcome: str, reason: str):
        """Under the storage lock: single use of the approval, then budgets."""
        if outcome != "allow":
            return outcome, reason
        if "approval" in extra:
            if extra["approval"]["id"] in idx.approvals:
                return "deny", "approval_used"
            body["approval"] = extra["approval"]
        budgets = extra.get("budgets") or []
        if budgets:
            amount = extra["amount"]["value"]
            if any(idx.spent[b["jti"]] + amount > b["value"] for b in budgets):
                body.pop("approval", None)
                return "deny", "over_budget"
            body["charges"] = [{"jti": b["jti"], "id": b["id"], "value": amount, "currency": b["currency"]}
                               for b in budgets]
        return outcome, reason

    def after_action(self, decision, outcome: str = "committed", result=None, *,
                     effect_token: Optional[str] = None,
                     trace_id: Optional[str] = None, span_id: Optional[str] = None,
                     parent_entry: Optional[str] = None, _trusted: bool = False) -> dict:
        """Record the observed effect of an allowed call, once.

        Only the enforcement point that made the decision may: pass the
        :class:`Decision` (it carries its effect token), or its id with
        ``effect_token``. Anyone else, for example a client that read the id
        from a log listing, is refused, so a call that ran cannot be closed as
        ``not_run`` (which would refund its budget)."""
        if outcome not in ("committed", "not_run", "unknown"):
            raise ValueError("outcome must be committed, not_run or unknown")
        eid = decision.evaluation_id if isinstance(decision, Decision) else decision
        token = decision.effect_token if isinstance(decision, Decision) else effect_token
        result_digest = None if result is None else digest(json.loads(json.dumps(result, default=str)))
        ledger = self._ledger()
        if ledger is not None:
            dec, eff, entry = self._effect_shared(ledger, eid, outcome, token, result_digest, _trusted,
                                                  (trace_id, span_id, parent_entry))
            return self._after_effect(dec, eff, trace_id, span_id, parent_entry, entry)
        with self._log_lock():
            idx = self._sync()
            if eid in idx.closed:
                raise ValueError("the effect of this decision is already recorded")
            dec = idx.open.get(eid)
            if dec is None:
                raise ValueError("only an allowed decision has an effect")
            if not _trusted and not self._effect_key_ok(eid, token):
                raise ValueError("the effect of a decision can only be recorded with its effect_token, "
                                 "by the enforcement point that made it")
            try:
                eff = self._append(idx, {"kind": "effect", "id": secrets.token_urlsafe(16), "decision_id": eid,
                                         "call_id": dec.get("call_id"), "outcome": outcome,
                                         "result_digest": result_digest})
            except OSError:
                self._index = None
                raise
        try:
            self._flush()
        except OSError:
            self._index = None
            raise
        return self._after_effect(dec, eff, trace_id, span_id, parent_entry)

    def _after_effect(self, dec, eff, trace_id, span_id, parent_entry, entry=None) -> dict:
        out = dict(eff)
        args = (dec, eff, trace_id, span_id, parent_entry)
        if entry is not None:  # written with the effect, in the same transaction
            out["entry"] = entry
        elif self._log_actions == "background":
            # The signed effect record above is the evidence; the action log
            # entry v2 that mirrors it is written off the caller's path.
            self._entries().put(args)
            out["entry"] = {"queued": True}
        elif self._log_actions:
            out["entry"] = self._log_entry(*args)
        return out

    def after_call(self, call_id: str, outcome: str = "committed", result=None) -> Optional[dict]:
        """``after_action`` for the open decision whose ``call_id`` is the caller's
        id; for hosts where the effect arrives in another process (hooks)."""
        ledger = self._ledger()
        if ledger is not None:
            row = ledger.find("calls", {"call_id": call_id})
            return None if row is None else self.after_action(row["id"], outcome, result=result, _trusted=True)
        with self._log_lock():
            # Only a call id the caller supplied (for example Claude Code's
            # tool_use_id); a bare decision id is not a call id.
            dec = next((d for d in self._sync().open.values()
                        if d.get("call_id") == call_id and d.get("call_id") != d.get("id")), None)
        return None if dec is None else self.after_action(dec["id"], outcome, result=result, _trusted=True)

    def _entries(self):
        if self._queue is None:
            import atexit
            import queue
            import threading
            self._queue = queue.Queue()

            def work():
                while True:
                    batch = [self._queue.get()]
                    while len(batch) < 64:  # group commit: what is queued now, in one transaction
                        try:
                            batch.append(self._queue.get_nowait())
                        except queue.Empty:
                            break
                    try:
                        self._log_batch([item for item in batch if item is not None])
                    except Exception:  # noqa: BLE001 - logged by log_action; never kill the worker
                        pass
                    finally:
                        for _ in batch:
                            self._queue.task_done()
            threading.Thread(target=work, name="attestix-entry-v2", daemon=True).start()
            atexit.register(self.flush_entries)
        return self._queue

    def _log_batch(self, items: list) -> None:
        """Background entries: several in one locked section (Postgres: one
        transaction, one commit). If that transaction cannot commit, each entry
        is written on its own (the failed batch left nothing behind)."""
        if not items:
            return
        from attestix.services.cache import get_service
        from attestix.services.provenance_service import ProvenanceService
        repo = config._repo()
        try:
            with repo.locked(get_service(ProvenanceService)._log_keys()):
                for item in items:
                    self._log_entry(*item)
            return
        except ConflictError:
            pass
        for item in items:
            self._log_entry(*item)

    def flush_entries(self) -> None:
        """Wait until every queued action log entry v2 is written."""
        if self._queue is not None:
            self._queue.join()

    @staticmethod
    def _log_entry(dec: dict, eff: dict, trace_id, span_id, parent_entry) -> dict:
        from attestix.services.cache import get_service
        from attestix.services.provenance_service import ProvenanceService
        chain = dec.get("chain")
        req = dec.get("request") or {}
        return get_service(ProvenanceService).log_action(
            agent_id=dec["parties"]["agent"], action_type="tool.call",
            output_summary=f"outcome: {eff['outcome']}",
            grant={"jti": chain["leaf_jti"], "chain_digest": chain["chain_digest"]} if chain else None,
            principal=dec["parties"].get("principal"),
            tool={"name": (req.get("resource") or {}).get("id")},
            args_digest=dec.get("args_digest"), result_digest=eff.get("result_digest"),
            decision=dec["id"], trace_id=trace_id, span_id=span_id, parent_entry=parent_entry)


class _SharedLedger:
    """The decision chains and their state in a multi-host storage backend.

    Postgres and object storage: replicas that use the same database or bucket
    share, per tenant, the decision chains (one per tenant, or one per agent or
    session within it), the used approvals, the budget totals per delegation hop,
    the handed-over approvals, revocations and effect keys, and signed tenant
    checkpoints over every chain. A record is written as one conditional
    transaction: the chain's head must be the one read (Postgres also takes a
    transaction advisory lock per chain), an approval id is inserted only if new
    (a unique index in the database), and each budget row is replaced only if
    unchanged since it was read and within its limit. Chains do not wait for
    each other; approvals and budgets stay atomic across the whole tenant.
    """

    DOC = "policy"

    def __init__(self, repo, tenant: str):
        self.repo, self.tenant = repo, tenant

    def describe(self) -> str:
        return f"{self.repo.describe()} (policy ledger, tenant {self.tenant})"

    @staticmethod
    def chain_key(chain: str) -> str:
        return f"decisions/{chain}"

    @staticmethod
    def keys_key(chain: str) -> str:
        return f"effect_keys/{chain}"

    def last(self, key: str):
        return self.repo._last(self.tenant, self.DOC, key)

    def rows_after(self, key: str, cursor: int, limit: int = 1000) -> list:
        return self.repo._scan(self.tenant, self.DOC, key, cursor, limit)

    def rows(self, key: str) -> list:
        """Every row of one ledger list (that list only, not the whole document)."""
        out, cursor = [], 0
        while True:
            page = self.repo._scan(self.tenant, self.DOC, key, cursor, 1000)
            if not page:
                return [r for r in out if isinstance(r, dict)]
            out += [r for _, r in page]
            cursor = page[-1][0]

    def find(self, key: str, match: dict):
        return self.repo._find(self.tenant, self.DOC, key, match)

    def write(self, ops: list, guards: list) -> None:
        if self.single_writer:
            self._claim_single_writer()
        self.repo.apply_ops("policy_decisions", ops, guard=guards or None, tenant_id=self.tenant)

    #: single_writer mode: a writer refreshes its claim this often, and a claim
    #: younger than CLAIM_SECONDS from another writer refuses the write.
    CLAIM_EVERY, CLAIM_SECONDS = 20.0, 90.0
    single_writer = False
    _claimed = 0.0

    def _claim_single_writer(self) -> None:
        """Object storage without conditional writes keeps exactly one writer:
        each writer stamps a claim object; a second writer that sees another's
        recent claim refuses instead of overwriting its records (whose loss
        could not be detected afterwards)."""
        now = time.time()
        if now - self._claimed < self.CLAIM_EVERY:
            return
        import socket
        repo = self.repo
        path = f"{repo._prefix}claims/policy-{_seg(self.tenant)}.json"
        got = repo._blobs.get(path)
        if got is not None:
            other = json.loads(bytes(got[0]))
            if other.get("owner") != repo._owner and now - other.get("time", 0) < self.CLAIM_SECONDS:
                raise RuntimeError(
                    f"{repo.describe()}: another decision point ({other.get('host')}, pid {other.get('pid')}) "
                    "wrote this single_writer policy ledger in the last "
                    f"{int(self.CLAIM_SECONDS)} s; refusing to write (two writers without conditional writes lose "
                    "records, and the loss cannot be detected afterwards)")
        body = json.dumps({"owner": repo._owner, "host": socket.gethostname(), "pid": os.getpid(),
                           "time": now}).encode()
        repo._blobs.put(path, body, "always")
        self._claimed = now

    def section(self, chain: str):
        """One write attempt on a chain. Postgres: a transaction on a connection
        of its own holding the chain's transaction lock (writers of one chain
        queue first come, first served; other chains do not wait; no session
        lock outlives it). Object storage: the chain's lease; each write is
        still one conditional object write."""
        from attestix.storage.partitioned import SqlRepository
        if isinstance(self.repo, SqlRepository):
            return self.repo.locked([(self.DOC, self.chain_key(chain))], tenant_id=self.tenant)
        return self.repo.transaction(f"attestix-policy:{self.tenant}:{chain}")

    def snapshot(self) -> dict:
        """The tenant's whole ledger in one read (verify, checkpoint, export)."""
        return self.repo._load(self.tenant, self.DOC)

    def budget_ops(self, charges: list, limits: dict, sign: int):
        """(ops, guards) moving each hop's total by ``sign * value``; _OverBudget
        when a charge would pass its limit (the database row is the authority)."""
        ops, guards = [], []
        for ch in charges:
            old = self.find("budgets", {"jti": ch["jti"]})
            spent = (old or {}).get("spent", 0) + sign * ch["value"]
            if sign > 0 and spent > limits.get(ch["jti"], float("inf")):
                raise _OverBudget()
            ops.append(["put_by", "budgets", {"jti": ch["jti"]}, {"jti": ch["jti"], "spent": spent}])
            guards.append({"row": "budgets", "match": {"jti": ch["jti"]}, "expected": old})
        return ops, guards


class _OverBudget(Exception):
    """The shared budget row says the charge would pass the limit."""


def _seg(name: str) -> str:
    from attestix.storage.partitioned import _segment
    return _segment(name)


def policy_checkpoint_heads(repo) -> list:
    """The newest policy-ledger checkpoint of every tenant, as anchor-tick items
    (``ProvenanceService.anchor_tick`` commits to them with the action-log
    checkpoints, so the anchoring providers pin them outside the database)."""
    out = []
    for tenant, document in repo.partitions():
        if document != _SharedLedger.DOC:
            continue
        first = (repo._scan(tenant, document, "checkpoints", 0, 1) or [(0, None)])[0][1]
        row, _ = repo._last(tenant, document, "checkpoints")
        if isinstance(row, dict) and isinstance(first, dict):
            out.append({"policy_checkpoint": {"tenant": tenant, "ledger": PolicyService._cp_hash(first),
                                              "seq": row["seq"], "hash": PolicyService._cp_hash(row)}})
    return out


def anchored_policy_checkpoint(tenant: str, ledger_id: Optional[str]) -> Optional[dict]:
    """``{"seq", "hash"}`` of this ledger's newest checkpoint committed to in an
    anchor tick (its opening verified against the tick's signed root). With
    ``ledger_id`` None: of any ledger of the tenant (did an anchor see one?)."""
    try:
        from attestix.audit import privacy
        ticks = config.load_provenance().get("anchor_ticks", [])
    except Exception:  # noqa: BLE001 - no provenance store, no anchors
        return None
    for tick in reversed(ticks):
        for o in tick.get("openings", []):
            item = (o.get("checkpoint") or {}).get("policy_checkpoint") if isinstance(o.get("checkpoint"), dict) \
                else None
            if item and item.get("tenant") == tenant and (ledger_id is None or item.get("ledger") == ledger_id):
                try:
                    if privacy.verify_anchor_opening(tick["anchor"], o):
                        return {"seq": item["seq"], "hash": item["hash"]}
                except Exception:  # noqa: BLE001 - a broken opening pins nothing
                    pass
    return None


def _ledger_for(repo, tenant: str) -> Optional[_SharedLedger]:
    """A shared ledger when the backend is shared between hosts, else None.

    Object storage must prove conditional writes (create-if-absent and version
    match) now, or the check refuses to start: several writers without them
    would overwrite each other's decisions. ``single_writer = true`` is refused
    too unless ATTESTIX_POLICY_SINGLE_WRITER=1 states that exactly one decision
    point ever writes."""
    from attestix.storage.partitioned import ObjectRepository, SqlRepository
    if isinstance(repo, ObjectRepository):
        if getattr(repo, "_single", False):
            if os.environ.get("ATTESTIX_POLICY_SINGLE_WRITER") != "1":
                raise RuntimeError(
                    f"{repo.describe()}: object storage in single_writer mode cannot hold a shared policy "
                    "ledger (no conditional writes, so several decision points would lose records). Use an "
                    "endpoint with conditional writes, or set ATTESTIX_POLICY_SINGLE_WRITER=1 if exactly one "
                    "decision point ever writes.")
        else:
            repo._probe()  # raises ValueError when conditional writes are not enforced
        ledger = _SharedLedger(repo, tenant)
        ledger.single_writer = bool(getattr(repo, "_single", False))
        return ledger
    if isinstance(repo, SqlRepository) and not repo.describe().startswith("sqlite:"):
        return _SharedLedger(repo, tenant)
    return None


CHAIN_SCOPES = ("tenant", "agent", "session")


class _Index:
    """What the stateful checks need from the log, kept up to date incrementally.

    ``open`` holds decisions that may still take an effect (allowed, or any
    record-only decision); ``closed`` the ones that have one. ``spent`` is per
    budget hop, net of calls whose effect was ``not_run``.
    """

    def __init__(self, path):
        self.path, self.size, self.seq, self.head, self.tail = path, 0, 0, GENESIS, b""
        self.cursor = 0  # shared ledger: backend position of the last record read
        self.open, self.closed, self.approvals, self.spent = {}, set(), set(), defaultdict(int)

    def tail_matches(self) -> bool:
        if not self.tail:
            return True
        with open(self.path, "rb") as f:
            f.seek(self.size - len(self.tail) - 1)
            return f.read(len(self.tail)) == self.tail

    def add(self, rec: dict, raw: bytes) -> None:
        if rec.get("seq") != self.seq or rec.get("prev") != self.head:
            raise ValueError("the decision log does not chain; run verify-log and restore it")
        self.seq += 1
        self.head = attestix_core.decision_record_hash(raw.decode("utf-8"))
        self.tail = raw
        if rec.get("kind") == "decision":
            allowed = rec.get("result") == "allow"
            if allowed or rec.get("mode") == "record_only":
                self.open[rec["id"]] = rec
            if allowed:
                if rec.get("approval"):
                    self.approvals.add(rec["approval"]["id"])
                for ch in rec.get("charges", []):
                    self.spent[ch["jti"]] += ch["value"]
        elif rec.get("kind") == "effect":
            dec = self.open.pop(rec.get("decision_id"), None)
            self.closed.add(rec.get("decision_id"))
            if dec is not None and rec.get("outcome") == "not_run":
                for ch in dec.get("charges", []):
                    self.spent[ch["jti"]] -= ch["value"]


# Policy surfaces themselves are never gated (they are how approvals arrive).
EXEMPT_TOOLS = {"evaluate_action", "record_action_effect", "verify_decision_log", "verify_delegation_chain",
                "submit_revocation", "submit_approval"}


def guard_from_env() -> Optional[PolicyService]:
    """The shared check for the MCP server, REST API and CLI, or None.

    Active when enforcement is on (``ATTESTIX_POLICY_MODE=enforce``), when a
    policy file is configured (``ATTESTIX_POLICY_FILE``, record-only unless it
    or the instance enforces), or with ``ATTESTIX_POLICY_GUARD=1``. With none
    of them set, nothing is gated and nothing changes.
    """
    if not (os.environ.get("ATTESTIX_POLICY_MODE") == "enforce" or os.environ.get("ATTESTIX_POLICY_FILE")
            or os.environ.get("ATTESTIX_POLICY_GUARD") == "1"):
        return None
    from attestix.services.cache import get_service
    return get_service(PolicyService)


def guarded_call(guard: PolicyService, subject: str, tool: str, args: dict, *, resource_type: str = "tool",
                 delegation: Optional[str] = None, context: Optional[dict] = None) -> Decision:
    """One gated call for the transports: the request for ``tool`` with ``args``."""
    req = tool_request(subject, tool, args, resource_type=resource_type, delegation=delegation)
    req["context"].update(context or {})
    return guard.before_action(req)


# --- alert sinks -----------------------------------------------------------------

def stderr_sink(event: dict) -> None:
    """One line on stderr and on the attestix.policy.alerts logger."""
    import sys
    line = (f"ATTESTIX ALERT {event['outcome'].upper()} {event['action']} for {event['agent']} "
            f"({event['reason']}, decision {event['evaluation_id']}, session {event['session']})")
    logging.getLogger("attestix.policy.alerts").warning(line)
    print(line, file=sys.stderr, flush=True)


def file_sink(path) -> Callable[[dict], None]:
    """Append each alert as one JSON line to an owner-only file."""
    path = Path(path)

    def sink(event: dict) -> None:
        fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    sink.__name__ = f"file:{path}"
    return sink


def webhook_sink(url: str, secret: bytes, timeout: float = 2.0) -> Callable[[dict], None]:
    """POST each alert as JSON with ``X-Attestix-Signature: sha256=<HMAC-SHA256 of the body>``.

    The URL is operator configuration (http or https only). A receiver checks the
    signature with the shared secret before trusting the alert.
    """
    import hashlib
    import hmac
    import urllib.request
    if not _https_or_loopback(url):
        raise ValueError("webhook url must be https (http only to localhost)")
    if not secret:
        raise ValueError("a webhook sink needs a secret (ATTESTIX_ALERT_WEBHOOK_SECRET)")

    def sink(event: dict) -> None:
        body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
        sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Attestix-Signature": f"sha256={sig}"})
        with open_operator_url(req, timeout) as resp:
            resp.read(1024)
    sink.__name__ = "webhook"
    return sink


class _RateLimit:
    """At most ``count`` alerts per ``seconds`` for one sink; the rest are dropped and counted."""

    def __init__(self, count: int, seconds: float):
        from collections import deque
        self.count, self.seconds, self.times = count, seconds, deque()

    def allow(self) -> bool:
        now = time.monotonic()
        while self.times and now - self.times[0] >= self.seconds:
            self.times.popleft()
        if len(self.times) >= self.count:
            METRICS["alert_rate_limited"] += 1
            return False
        self.times.append(now)
        return True


def _field(value, slack: bool, cap: int = 200) -> str:
    """One alert field as inert text: control characters and newlines become
    spaces (no spoofed lines), Slack's &, < and > are escaped (no <!channel> or
    disguised links), and the length is capped. Agent, tool and resource names
    come from the caller, not from Attestix."""
    text = "".join(" " if (ord(c) < 32 or 127 <= ord(c) < 160 or c in "\u2028\u2029") else c for c in str(value))
    if slack:
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text if len(text) <= cap else text[: cap - 3] + "..."


def alert_text(event: dict, title: str = "Attestix alert", slack: bool = False) -> str:
    """Plain text for chat sinks: the decision, tool, agent, session and signed record.
    Never the call arguments (the event does not carry them)."""
    rec = event.get("record") or {}
    f = lambda v: _field(v, slack)  # noqa: E731
    return (f"{f(title)}: {f(str(event.get('outcome')).upper())} {f(event.get('action'))}\n"
            f"agent: {f(event.get('agent'))}\nsession: {f(event.get('session'))}\nreason: {f(event.get('reason'))}\n"
            f"decision: {f(event.get('evaluation_id'))}\nrecord: seq {f(rec.get('seq'))} {f(rec.get('hash'))}\n"
            f"enforced: {f(event.get('enforced'))}")


def _post_json(url: str, payload: dict, timeout: float, what: str) -> bytes:
    """POST JSON; on failure raise an error that never contains the URL (it may hold a token)."""
    import urllib.error
    import urllib.request
    if not _https_or_loopback(url):
        raise ValueError(f"{what} url must be https (http only to localhost)")
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with open_operator_url(req, timeout) as resp:
            return resp.read(64 * 1024)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{what} answered HTTP {e.code}") from None
    except Exception as e:  # noqa: BLE001 - message may echo the URL; keep only the type
        raise RuntimeError(f"{what} send failed ({type(e).__name__})") from None


def telegram_sink(token: str, chat_id: str, *, title: str = "Attestix alert", per_minute: int = 20,
                  timeout: float = 5.0, api_base: str = "https://api.telegram.org") -> Callable[[dict], None]:
    """Send each alert to a Telegram chat through a bot. The token is used only in the
    request URL and never logged; failures raise a token-free error (counted, never
    changing the decision). At most ``per_minute`` messages a minute."""
    if not token or not chat_id:
        raise ValueError("a Telegram sink needs a bot token and a chat id")
    if not _https_or_loopback(api_base):
        raise ValueError("the Telegram api_base must be https (http only to localhost)")
    limit = _RateLimit(per_minute, 60)

    def sink(event: dict) -> None:
        if not limit.allow():
            return
        body = json.loads(_post_json(f"{api_base.rstrip('/')}/bot{token}/sendMessage",
                                     {"chat_id": chat_id, "text": alert_text(event, title),
                                      "disable_web_page_preview": True}, timeout, "Telegram") or b"{}")
        if not body.get("ok"):
            raise RuntimeError("Telegram did not accept the message")
    sink.__name__ = "telegram"
    return sink


def slack_sink(webhook_url: str, *, title: str = "Attestix alert", per_minute: int = 20,
               timeout: float = 5.0) -> Callable[[dict], None]:
    """Post each alert to a Slack incoming webhook (the URL is a secret; never logged)."""
    if not _https_or_loopback(webhook_url):
        raise ValueError("a Slack sink needs an https incoming-webhook URL (http only to localhost)")
    limit = _RateLimit(per_minute, 60)

    def sink(event: dict) -> None:
        if limit.allow():
            _post_json(webhook_url, {"text": alert_text(event, title, slack=True)}, timeout, "Slack")
    sink.__name__ = "slack"
    return sink


def notifiers_from_env() -> list:
    """Sinks named in ATTESTIX_ALERT_SINKS, comma-separated: ``stderr``, ``file:PATH``,
    ``webhook:URL`` (with ATTESTIX_ALERT_WEBHOOK_SECRET), ``telegram`` (ATTESTIX_ALERT_TELEGRAM_TOKEN,
    ATTESTIX_ALERT_TELEGRAM_CHAT_ID) and ``slack`` (ATTESTIX_ALERT_SLACK_WEBHOOK_URL). Secrets come
    only from their own variables, never from the sink list. Empty by default."""
    out = []
    for item in (os.environ.get("ATTESTIX_ALERT_SINKS") or "").split(","):
        item = item.strip()
        if not item:
            continue
        kind, _, arg = item.partition(":")
        if kind == "stderr":
            out.append(stderr_sink)
        elif kind == "file" and arg:
            out.append(file_sink(arg))
        elif kind == "webhook" and arg:
            out.append(webhook_sink(arg, (os.environ.get("ATTESTIX_ALERT_WEBHOOK_SECRET") or "").encode("utf-8")))
        elif kind == "telegram" and not arg:
            out.append(telegram_sink(os.environ.get("ATTESTIX_ALERT_TELEGRAM_TOKEN", ""),
                                     os.environ.get("ATTESTIX_ALERT_TELEGRAM_CHAT_ID", "")))
        elif kind == "slack" and not arg:
            out.append(slack_sink(os.environ.get("ATTESTIX_ALERT_SLACK_WEBHOOK_URL", "")))
        else:
            raise ValueError(f"ATTESTIX_ALERT_SINKS: unknown sink {kind!r} (stderr, file:PATH, webhook:URL, "
                             "telegram, slack)")
    return out
