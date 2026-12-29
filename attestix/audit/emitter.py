"""Audit event emitter: local sink + injectable external sink (FR-015…FR-018).

``AuditEventEmitter`` is the seam that turns a committed state change into exactly
one chained :class:`~audit.events.AuditEvent` (FR-015) and routes it to a sink.

- **Default (self-host)**: a local sink that appends the event to an ``audit``
  collection in the configured :class:`~storage.Repository`, computing
  ``prev_hash`` / ``chain_hash`` per tenant by reading the last event in that
  tenant's chain — preserving today's local audit behavior.
- **External (cloud)**: an integrator injects a ``sink`` callable
  (``Callable[[AuditEvent], None]``) so the hosted product can feed an external
  hash-chained log (FR-017). The emitter still computes the chain locally so the
  chain is verifiable regardless of sink.

No-op-update decision (T046): the emitter emits one event per *committed*
mutating operation, including a no-op update (an update that changes nothing). The
``change_digest`` captures before/after, so a downstream consumer can detect a
no-op without the engine having to special-case suppression in every service —
keeping "exactly one event per state-changing operation" (FR-015) simple and
uniform. A *failed* operation emits no event (FR-018): the caller only emits after
the Repository write commits.
"""

import logging
import uuid
from typing import Callable, List, Optional, Union

import attestix_core

from attestix.audit import checkpoint as cp
from attestix.audit.events import ERASURE_ACTION, GENESIS_HASH, AuditEvent, compute_change_digest, verify_chain
from attestix.storage import Repository, default_repository
from attestix.storage.repository import DEFAULT_TENANT, ConflictError

#: The collection AuditEvents are persisted to by the default local sink.
AUDIT_COLLECTION = "audit"
#: One row per tenant: the signed checkpoint of its event chain and the compact
#: range (frontier) that lets the next emit sign a new one in O(log n).
CHECKPOINT_COLLECTION = "audit_checkpoints"
_INSTANCE_KEY = object()
#: Attempts at extending a chain when another writer extends it first.
from attestix.storage.repository import CAS_RETRIES as CHAIN_RETRIES, backoff  # noqa: E402
logger = logging.getLogger(__name__)


class AuditEventEmitter:
    """Emit exactly one chained :class:`AuditEvent` per committed change.

    Construct with no arguments for the self-host default (events persisted to the
    default file Repository's ``audit`` collection). Inject ``repository`` to use a
    different backend (e.g. Postgres), and/or ``sink`` to additionally forward each
    event to an external consumer (the cloud's hash-chained log, FR-017).
    """

    def __init__(
        self,
        repository: Optional[Repository] = None,
        sink: Optional[Callable[[AuditEvent], None]] = None,
        signer=None,
    ) -> None:
        self._repo = repository or default_repository()
        self._sink = sink
        # Every emit also signs a checkpoint of the tenant chain, so a chain with
        # its newest events cut off is detected. Default store: the instance key
        # (loaded on first use). An injected repository checkpoints only when a
        # signer is given, as it may not have the checkpoint collection.
        self._signer = signer if signer is not None else (_INSTANCE_KEY if repository is None else None)

    def emit(
        self,
        *,
        action: str,
        target_id: str,
        target_collection: str,
        actor: str,
        tenant_id: str = DEFAULT_TENANT,
        before: Optional[dict] = None,
        after: Optional[dict] = None,
    ) -> AuditEvent:
        """Build, persist, and forward one chained event for a committed change.

        Returns the emitted :class:`AuditEvent`. MUST be called only after the
        underlying state change has committed (FR-018): a caller that catches a
        write failure must not call ``emit``.
        """
        # No lock: the event and its checkpoint are one write, conditional on
        # the tenant's chain head and checkpoint row being as read, so writers
        # on other tenants never wait and two writers can never fork the chain.
        for attempt in range(CHAIN_RETRIES):
            event, ops, guards = self.prepare(action=action, target_id=target_id, target_collection=target_collection,
                                              actor=actor, tenant_id=tenant_id, before=before, after=after)
            try:
                self._repo.apply_ops(AUDIT_COLLECTION, ops, guard=guards, tenant_id=tenant_id)
            except ConflictError:
                if attempt + 1 == CHAIN_RETRIES:
                    raise
                backoff(attempt)
                continue  # another writer extended the chain: re-read the head
            break
        if self._sink is not None:
            self._sink(event)
        return event

    def prepare(self, *, action: str, target_id: str, target_collection: str, actor: str,
                tenant_id: str = DEFAULT_TENANT, before: Optional[dict] = None, after: Optional[dict] = None):
        """``(event, ops, guards)`` for one event and its checkpoint, not yet
        written: for a caller that writes them in the same atomic record as its
        own change (``Repository.apply_many``), then calls :meth:`forward`."""
        for attempt in range(CHAIN_RETRIES):
            last, head = self._repo.last(AUDIT_COLLECTION, tenant_id=tenant_id)
            prev_hash = (last or {}).get("chain_hash", GENESIS_HASH)
            row = None
            if self._signer is not None:
                row = self._repo.get(CHECKPOINT_COLLECTION, tenant_id, tenant_id=tenant_id, id_field="tenant_id")
                # A writer that committed between the two reads leaves the row
                # ahead of the head read: read again rather than rebuild (O(n)).
                if row is not None and row.get("head") != prev_hash and attempt + 1 < CHAIN_RETRIES \
                        and self._repo.last(AUDIT_COLLECTION, tenant_id=tenant_id)[1] != head:
                    backoff(attempt)
                    continue
            event = AuditEvent.create(
                action=action, target_id=target_id, target_collection=target_collection, actor=actor,
                tenant_id=tenant_id, before=before, after=after, prev_hash=prev_hash,
                # An event that extends a checkpointed chain says so inside its
                # hashed body, so deleting the checkpoint reads as MISSING.
                event_id=f"{cp.EVENT_ID_PREFIX}{uuid.uuid4().hex[:12]}" if row is not None else None,
            )
            ops = [["append", "events", {**event.to_dict(), "tenant_id": tenant_id}, event.event_id]]
            if self._signer is not None:
                new_row = self._next_checkpoint(tenant_id, event, row)
                if new_row is not None:
                    ops.append(["put_by", "checkpoints", {"tenant_id": tenant_id}, new_row])
            guards = [("events", head), {"row": "checkpoints", "match": {"tenant_id": tenant_id}, "expected": row}]
            return event, ops, guards
        raise ConflictError("the audit chain kept moving while an event was prepared")

    def forward(self, event: AuditEvent) -> None:
        """Send a written event to the external sink, if any."""
        if self._sink is not None:
            self._sink(event)

    def read_chain(self, tenant_id: str = DEFAULT_TENANT) -> List[AuditEvent]:
        """Return this tenant's persisted events in chain order (verification).

        Events erased by ``purge_agent_data`` come back as their stored dict
        (links only); :func:`verify_chain` accepts both.
        """
        records = self._repo.list(
            AUDIT_COLLECTION, tenant_id=tenant_id, id_field="event_id"
        )
        return [
            r if r.get("erased") else
            AuditEvent(
                event_id=r["event_id"],
                tenant_id=r["tenant_id"],
                actor=r["actor"],
                action=r["action"],
                target_id=r["target_id"],
                target_collection=r["target_collection"],
                occurred_at=r["occurred_at"],
                change_digest=r["change_digest"],
                prev_hash=r["prev_hash"],
                chain_hash=r["chain_hash"],
            )
            for r in records
        ]

    # --- signed checkpoints ------------------------------------------------

    def _get_signer(self):
        if self._signer is _INSTANCE_KEY:
            from attestix.signing import select_signer
            self._signer = select_signer(purpose="log")
        return self._signer

    def _next_checkpoint(self, tenant_id: str, event: AuditEvent, row: Optional[dict]) -> Optional[dict]:
        """The tenant's checkpoint row after ``event``: its compact range
        extended by one leaf and a new signed head (O(log n)).

        Before extending, the stored range must match the stored signed
        checkpoint (size, root, log) and end at ``event``'s parent. Otherwise
        (first checkpoint, a lost or edited row) the range is rebuilt from the
        chain, but only when the stored checkpoint still verifies against it,
        so a cut or edited chain is never signed into validity: the event is
        then written without a new checkpoint (and the error logged).
        """
        me = self._get_signer()
        if row is not None and row.get("head") == event.prev_hash and "frontier" in row:
            old = row.get("checkpoint")
            check = cp.verify_head(old, cp.trusted_signer(old, me.did, current_key=me.public_key()),
                                   row.get("log_id"), row.get("size"), row["frontier"], current_key=me.public_key())
            if check["status"] == cp.VERIFIED:
                frontier = cp.extend(row["frontier"], row["size"], event.to_dict())
                new = {**row, "size": row["size"] + 1, "frontier": frontier, "head": event.chain_hash}
                new["checkpoint"] = cp.sign_head(me, new["log_id"], new["size"], cp.frontier_root(frontier))
                return new
            logger.error("audit checkpoint row of tenant %s does not match its signed checkpoint (%s: %s); "
                         "rebuilding from the chain", tenant_id, check["status"], check["detail"])
        # First checkpoint (cover events written before too), or recovery: O(n).
        prior = self._repo.list(AUDIT_COLLECTION, tenant_id=tenant_id, id_field="event_id")
        old = row.get("checkpoint") if row else None
        report = cp.verify_checkpoint(old, cp.trusted_signer(old, me.did, current_key=me.public_key()),
                                      cp.event_log_id_for(prior), prior, current_key=me.public_key())
        if report["status"] in cp.FAILED:
            logger.error("audit event chain of tenant %s fails its checkpoint (%s: %s); "
                         "the checkpoint is not re-signed", tenant_id, report["status"], report["detail"])
            return None
        events = [*prior, event.to_dict()]
        frontier: list = []
        for size, entry in enumerate(events):
            frontier = cp.extend(frontier, size, entry)
        new = {**(row or {}), "tenant_id": tenant_id, "log_id": cp.event_log_id_for(events),
               "size": len(events), "frontier": frontier, "head": event.chain_hash}
        new["checkpoint"] = cp.sign_head(me, new["log_id"], new["size"], cp.frontier_root(frontier))
        return new

    def latest_checkpoint(self, tenant_id: str = DEFAULT_TENANT) -> Optional[dict]:
        """The stored signed checkpoint of ``tenant_id``'s event chain, if any."""
        row = self._repo.get(CHECKPOINT_COLLECTION, tenant_id, tenant_id=tenant_id, id_field="tenant_id")
        return row.get("checkpoint") if row else None

    def verify(
        self,
        tenant_id: str = DEFAULT_TENANT,
        external_checkpoint: Optional[Union[dict, str]] = None,
        signer_did: Optional[str] = None,
        require_bound_erasure: bool = False,
    ) -> dict:
        """Verify the tenant's event chain and its signed checkpoint.

        ``external_checkpoint`` (dict or JSON text) is a copy kept off this host;
        it catches a chain cut back together with its stored checkpoint. Chains
        written before checkpoints existed report status ``none``.

        An erased event (links only) is bound when a later erasure record, covered
        by the verified checkpoint, pins its id. ``erased_unbound`` counts the rest
        (stubs written by 0.6.0, or made by hand); ``require_bound_erasure`` makes
        them a problem. Erased events on a chain without a checkpoint are a
        problem: the checkpoint may have been removed.
        """
        # Verify what is on disk, not a cached copy (an out-of-band edit must show).
        getattr(self._repo, "invalidate", lambda _c: None)(AUDIT_COLLECTION)
        records = self._repo.list(AUDIT_COLLECTION, tenant_id=tenant_id, id_field="event_id")
        chain = verify_chain(records)
        problems = [] if chain.valid else [f"Chain BROKEN: {chain.failure_reason}"]
        did = signer_did or self._get_signer().did
        log_id = cp.event_log_id_for(records)
        latest = self.latest_checkpoint(tenant_id)
        # Without an explicit signer_did, an older key is accepted per the key history.
        mine = None if signer_did else self._get_signer().public_key()
        pick = (lambda c: did) if signer_did else (lambda c: cp.trusted_signer(c, did, current_key=mine))
        result = {"checkpoint": cp.verify_checkpoint(latest, pick(latest), log_id, records, current_key=mine)}
        if external_checkpoint is not None:
            result["external_checkpoint"] = cp.verify_checkpoint(
                external_checkpoint, pick(external_checkpoint), log_id, records, current_key=mine)
        for name, report in result.items():
            if report["status"] in cp.FAILED:
                label = "Checkpoint" if name == "checkpoint" else "External checkpoint"
                problems.append(f"{label} {report['status'].upper()}: {report['detail']}")
        stubs = [r for r in records if r.get("erased")]
        signed = (result["checkpoint"].get("tree_size") or 0) if result["checkpoint"]["status"] == "verified" else 0
        bound = set()
        for i, r in enumerate(records):
            if r.get("erased") or r.get("action") != ERASURE_ACTION:
                continue
            ids = sorted(s.get("event_id") for s in stubs if s.get("erased_by") == r.get("target_id"))
            if compute_change_digest(None, {"erased": ids}) != r.get("change_digest"):
                problems.append(f"Erasure record {r.get('event_id')} does not match the events it erased")
            elif i < signed:
                bound.add(r.get("target_id"))
        unbound = sum(1 for s in stubs if s.get("erased_by") not in bound)
        if stubs and result["checkpoint"]["status"] == "none":
            problems.append(f"Checkpoint NONE on a chain with {len(stubs)} erased events: "
                            "a removed checkpoint cannot be ruled out")
        elif unbound and require_bound_erasure:
            problems.append(f"{unbound} erased events are not bound to an erasure record")
        return {"valid": not problems, "events_checked": len(records),
                "erased_events": chain.erased_events, "erased_unbound": unbound, "problems": problems, **result}
