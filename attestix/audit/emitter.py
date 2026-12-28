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
import threading
import uuid
from typing import Callable, List, Optional, Union

import attestix_core

from attestix.audit import checkpoint as cp
from attestix.audit.events import ERASURE_ACTION, GENESIS_HASH, AuditEvent, compute_change_digest, verify_chain
from attestix.config import storage_transaction
from attestix.storage import Repository, default_repository
from attestix.storage.repository import DEFAULT_TENANT

#: The collection AuditEvents are persisted to by the default local sink.
AUDIT_COLLECTION = "audit"
#: One row per tenant: the signed checkpoint of its event chain and the compact
#: range (frontier) that lets the next emit sign a new one in O(log n).
CHECKPOINT_COLLECTION = "audit_checkpoints"
_INSTANCE_KEY = object()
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
        # Serialize chain computation within this process so two threads reading
        # the same tenant's last hash cannot both append off the same prev_hash.
        # (The file Repository's own filelock guards cross-process atomicity; this
        # guards in-process emitters sharing one Repository instance.)
        self._lock = threading.Lock()

    def _last_chain_hash(self, tenant_id: str) -> str:
        """Return the chain_hash of the most recent event in ``tenant_id``'s chain.

        Falls back to :data:`GENESIS_HASH` when the tenant has no events yet. The
        Repository scopes ``list`` by tenant, so cross-tenant events never enter
        this chain (each tenant has its own chain, data-model §4).
        """
        # Performance (issue #108): use the backend's ``last_record`` fast-path
        # when available (the default FileRepository exposes it) so finding the
        # chain head is O(1)-from-tail instead of copying the entire, ever-growing
        # event list on every emit. Fall back to a full ``list`` otherwise.
        last_record = getattr(self._repo, "last_record", None)
        if callable(last_record):
            last = last_record(AUDIT_COLLECTION, tenant_id=tenant_id)
        else:
            events = self._repo.list(
                AUDIT_COLLECTION, tenant_id=tenant_id, id_field="event_id"
            )
            last = events[-1] if events else None
        if not last:
            return GENESIS_HASH
        # Events are appended in order; the last persisted is the chain head.
        return last.get("chain_hash", GENESIS_HASH)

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
        # Only the chain-head read and append hold the storage lock; a slow
        # external sink must not block every other storage operation.
        with storage_transaction(), self._lock:
            prev_hash = self._last_chain_hash(tenant_id)
            row = None
            if self._signer is not None:
                row = self._repo.get(CHECKPOINT_COLLECTION, tenant_id, tenant_id=tenant_id, id_field="tenant_id")
            event = AuditEvent.create(
                action=action,
                target_id=target_id,
                target_collection=target_collection,
                actor=actor,
                tenant_id=tenant_id,
                before=before,
                after=after,
                prev_hash=prev_hash,
                # An event that extends a checkpointed chain says so inside its
                # hashed body, so deleting the checkpoint reads as MISSING.
                event_id=f"{cp.EVENT_ID_PREFIX}{uuid.uuid4().hex[:12]}" if row is not None else None,
            )
            # Persist to the local sink (the audit collection) first so the
            # chain is durable, then forward to any external sink.
            self._repo.create(
                AUDIT_COLLECTION,
                event.to_dict(),
                tenant_id=tenant_id,
                id_field="event_id",
            )
            if self._signer is not None:
                self._checkpoint(tenant_id, event, row)
        if self._sink is not None:
            self._sink(event)
        return event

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

    def _checkpoint(self, tenant_id: str, event: AuditEvent, row: Optional[dict]) -> None:
        """Extend the tenant's compact range by ``event`` and sign a new head.

        The event and its checkpoint are two writes. If the checkpoint write was
        lost (a crash, a full disk), the stored head is not the new event's
        parent: the range is rebuilt from the chain, but only when the stored
        checkpoint still verifies against it, so a cut or edited chain is never
        signed into validity (its checkpoint is then left as it is).
        """
        # ponytail: a second write of audit.json per emit; fold into one write if
        # emit throughput matters more than the checkpoint.
        create = row is None
        if row is not None and row.get("head") == event.prev_hash:
            frontier = attestix_core.merkle_append(
                [bytes.fromhex(h) for h in row["frontier"]], row["size"], cp.leaves([event.to_dict()])[0])
            row = {**row, "size": row["size"] + 1}
        else:
            # First checkpoint (cover events written before too), or recovery.
            events = self._repo.list(AUDIT_COLLECTION, tenant_id=tenant_id, id_field="event_id")
            prior = events[:-1]
            old = row.get("checkpoint") if row else None
            report = cp.verify_checkpoint(old, cp.trusted_signer(old, self._get_signer().did),
                                          cp.event_log_id_for(prior), prior)
            if report["status"] in cp.FAILED:
                logger.error("audit event chain of tenant %s fails its checkpoint (%s: %s); "
                             "the checkpoint is not re-signed", tenant_id, report["status"], report["detail"])
                return
            frontier = []
            for size, leaf in enumerate(cp.leaves(events)):
                frontier = attestix_core.merkle_append(frontier, size, leaf)
            row = {**(row or {}), "tenant_id": tenant_id, "log_id": cp.event_log_id_for(events),
                   "size": len(events)}
        root = attestix_core.merkle_frontier_root(frontier).hex()
        row["frontier"] = [h.hex() for h in frontier]
        row["head"] = event.chain_hash
        row["checkpoint"] = cp.sign_head(self._get_signer(), row["log_id"], row["size"], root)
        if create:
            self._repo.create(CHECKPOINT_COLLECTION, row, tenant_id=tenant_id, id_field="tenant_id")
        else:
            self._repo.update(CHECKPOINT_COLLECTION, tenant_id, row, tenant_id=tenant_id, id_field="tenant_id")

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
        pick = (lambda c: did) if signer_did else (lambda c: cp.trusted_signer(c, did))
        result = {"checkpoint": cp.verify_checkpoint(latest, pick(latest), log_id, records)}
        if external_checkpoint is not None:
            result["external_checkpoint"] = cp.verify_checkpoint(
                external_checkpoint, pick(external_checkpoint), log_id, records)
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
