"""Repository contract: the persistence boundary the service layer depends on.

Every backend (local files, SQLite, Postgres, object storage, memory) passes the
same conformance suite (``tests/contract/test_repository_contract.py``).

Layout. A *document* is what the file backend keeps as one JSON file
(``identities``, ``audit``, ...). A *collection* is one list inside a document
(``audit`` = ``audit.json["events"]``, ``audit_checkpoints`` =
``audit.json["checkpoints"]``). Records are plain ``dict`` objects. A record
created under one ``tenant_id`` is never returned under another; a record with no
``tenant_id`` reads as ``"default"`` (FR-013).

Writes are record operations (``apply_ops`` with the journal operations of
``file_repository._apply_ops``), never whole-document rewrites: ``save_document``
exists for import, migration and erasure only. Hash chains use
:meth:`Repository.append` with the head returned by :meth:`Repository.last`, so a
second writer that saw the same head gets :class:`ConflictError` instead of
forking the chain.
"""

import hashlib
import json
from abc import ABC, abstractmethod
from contextlib import nullcontext
from copy import deepcopy
from typing import ContextManager, Dict, Iterable, List, Optional, Tuple

#: The default tenant. A record with no ``tenant_id`` is read as this tenant
#: (FR-013), so v0.3.0 data remains visible after upgrade with no migration.
DEFAULT_TENANT = "default"

#: Document name -> the document a fresh install starts from.
DOCUMENTS: Dict[str, dict] = {
    "identities": {"agents": []},
    "credentials": {"credentials": []},
    # 0.6.0: VC 2.0 status list indexes (ints only), so issuing appends.
    "status_list": {"allocated": [], "revoked": []},
    "delegations": {"delegations": []},
    "compliance": {"profiles": [], "assessments": [], "declarations": [], "records": []},
    "reputation": {"interactions": [], "scores": {}},
    "provenance": {"entries": [], "audit_log": []},
    "anchors": {"anchors": []},
    # v0.4.0 US2: structured audit events (hash-chained per tenant).
    "audit": {"events": []},
    # v0.4.0 US3: idempotency keys (24h TTL).
    "idempotency": {"keys": []},
    # 0.7.0: the pre-action check's shared ledger on multi-host backends
    # (Postgres, object storage): the signed decision chain, single-use approval
    # ids, budget totals, handed-over approvals, revocations and effect keys.
    "policy": {"decisions": [], "approval_uses": [], "budgets": [], "stored_approvals": [],
               "revocations": [], "effect_keys": []},
}

#: Collection -> (document, list key).
COLLECTIONS: Dict[str, Tuple[str, str]] = {
    "identities": ("identities", "agents"),
    "credentials": ("credentials", "credentials"),
    "status_list": ("status_list", "allocated"),
    "delegations": ("delegations", "delegations"),
    "compliance": ("compliance", "profiles"),
    # 0.7.0: signed EU AI Act Article 9, 72 and 73 records (regulation packs).
    "compliance_records": ("compliance", "records"),
    "reputation": ("reputation", "interactions"),
    "provenance": ("provenance", "entries"),
    # The per-agent action logs (one hash chain per agent in one list).
    "provenance_audit_log": ("provenance", "audit_log"),
    "anchors": ("anchors", "anchors"),
    "audit": ("audit", "events"),
    # 0.6.0: signed checkpoint per tenant chain, in the same audit document.
    "audit_checkpoints": ("audit", "checkpoints"),
    "idempotency": ("idempotency", "keys"),
    # 0.7.0: per-agent action-log checkpoints (with the log's compact range).
    "provenance_checkpoints": ("provenance", "checkpoints"),
    # Ids of revoked credentials kept after erasure (scalar rows).
    "credential_revoked_ids": ("credentials", "revoked_ids"),
    # Ids of revoked delegations kept after erasure (scalar rows).
    "delegation_revoked_ids": ("delegations", "revoked_ids"),
    # Revoked VC 2.0 status list indexes (scalar rows).
    "status_list_revoked": ("status_list", "revoked"),
    # 0.7.0: the pre-action check's shared ledger (multi-host backends only);
    # "policy" names the document for import and migration, like "compliance".
    "policy": ("policy", "decisions"),
    "policy_decisions": ("policy", "decisions"),
    "policy_approval_uses": ("policy", "approval_uses"),
    "policy_budgets": ("policy", "budgets"),
    "policy_stored_approvals": ("policy", "stored_approvals"),
    "policy_revocations": ("policy", "revocations"),
    "policy_effect_keys": ("policy", "effect_keys"),
}

#: (document, list key) -> the field a row is looked up by ("" = the row itself,
#: for scalar rows). SQL backends store it as the indexed ``record_id``.
ROW_IDS: Dict[Tuple[str, str], str] = {
    ("identities", "agents"): "agent_id",
    ("credentials", "credentials"): "id",
    ("credentials", "revoked_ids"): "",
    ("status_list", "allocated"): "",
    ("status_list", "revoked"): "",
    ("status_list", "urls"): "",
    ("delegations", "delegations"): "jti",
    ("delegations", "revoked_ids"): "",
    ("compliance", "profiles"): "agent_id",
    ("compliance", "assessments"): "assessment_id",
    ("compliance", "declarations"): "declaration_id",
    ("compliance", "records"): "record_id",
    ("provenance", "entries"): "entry_id",
    ("provenance", "audit_log"): "log_id",
    ("provenance", "checkpoints"): "agent_id",
    ("provenance", "payloads"): "log_id",
    ("anchors", "anchors"): "anchor_id",
    ("audit", "events"): "event_id",
    ("audit", "checkpoints"): "tenant_id",
    ("idempotency", "keys"): "key",
    ("policy", "decisions"): "id",
    ("policy", "approval_uses"): "id",
    ("policy", "budgets"): "jti",
    ("policy", "stored_approvals"): "id",
    ("policy", "revocations"): "rev",
    ("policy", "effect_keys"): "id",
}


def row_id(document: str, key: str, row) -> Optional[str]:
    """The record id of a row (see :data:`ROW_IDS`), or None."""
    field = ROW_IDS.get((document, key))
    if field is None:
        return None
    value = row if field == "" else (row.get(field) if isinstance(row, dict) else None)
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    return str(value)


def guards_of(guard) -> list:
    """Normalise ``guard`` for :meth:`Repository.apply_ops`: None, a ``(list key,
    head)`` pair, a ``{"row": key, "match": {...}, "expected": row or None}``
    dict, or a list of those."""
    if guard is None:
        return []
    if isinstance(guard, dict) or (isinstance(guard, tuple) and len(guard) == 2 and isinstance(guard[0], str)):
        guard = [guard]
    out = []
    for g in guard:
        if isinstance(g, dict):
            out.append({"guard": "row", "key": g["row"], "match": dict(g["match"]), "expected": g.get("expected")})
        else:
            out.append({"guard": "head", "key": g[0], "head": int(g[1])})
    return out

#: The field naming a record in each collection (scan cursors of the file
#: backend anchor on it, so an update in place does not move a cursor).
ID_FIELDS: Dict[str, str] = {
    "identities": "agent_id", "credentials": "id", "delegations": "jti", "compliance": "profile_id",
    "provenance": "entry_id", "provenance_audit_log": "log_id", "anchors": "anchor_id", "audit": "event_id",
    "audit_checkpoints": "tenant_id", "idempotency": "key",
}

#: Journal key the file backend keeps inside documents; never copied elsewhere.
JOURNAL_SEQ_KEY = "_journal_seq"
#: Every key the file backend keeps for itself inside documents (journal and
#: WAL positions): never records, never copied by migration.
INTERNAL_KEYS = frozenset({JOURNAL_SEQ_KEY, "_wal_seq"})


#: Attempts at a compare-and-set that keeps losing to concurrent writers.
CAS_RETRIES = 64


def backoff(attempt: int) -> None:
    """Jittered exponential wait before retrying a lost compare-and-set, so N
    writers on one chain spread out instead of colliding again (cap 50 ms)."""
    import random
    import time

    time.sleep(random.uniform(0, min(0.05, 0.0005 * (2 ** min(attempt, 10)))))


class ConflictError(RuntimeError):
    """A compare-and-set write lost: the head moved since the caller read it.

    Re-read the head (:meth:`Repository.last`) and retry. Raised instead of
    letting two writers extend the same chain head (a fork).
    """


def where(collection: str) -> Tuple[str, str]:
    """``(document, list key)`` for a collection."""
    if collection not in COLLECTIONS:
        raise KeyError(
            f"Unknown repository collection {collection!r}. "
            f"Known collections: {sorted(COLLECTIONS)}"
        )
    return COLLECTIONS[collection]


def resolve(collection: str) -> Tuple[str, str, dict]:
    """``(document, list key, default document copy)`` for a collection."""
    document, key = where(collection)
    return document, key, deepcopy(DOCUMENTS[document])


def tenant_of(record) -> str:
    """A record's tenant; a missing field (or a non-dict row) is ``"default"``."""
    return record.get("tenant_id", DEFAULT_TENANT) if isinstance(record, dict) else DEFAULT_TENANT


def record_digest(record) -> str:
    """sha256 hex of a record's RFC 8785 form (storage-independent identity)."""
    from attestix.auth.jcs import canonicalize

    return hashlib.sha256(canonicalize(record)).hexdigest()


def dumps(value) -> str:
    """The exact JSON text stored for one record."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def split_by_tenant(document: dict) -> Dict[str, dict]:
    """One document per tenant: list rows go to their tenant, other values to
    ``default``. Keeps row order within each tenant."""
    parts: Dict[str, dict] = {DEFAULT_TENANT: {}}
    for key, value in document.items():
        if key in INTERNAL_KEYS:
            continue
        if isinstance(value, list):
            parts[DEFAULT_TENANT].setdefault(key, [])
            for row in value:
                parts.setdefault(tenant_of(row), {}).setdefault(key, []).append(row)
        else:
            parts[DEFAULT_TENANT][key] = value
    return parts


def has_records(document: dict) -> bool:
    """True when a document holds any row or map entry."""
    return any(
        (isinstance(v, (list, dict)) and v) or not isinstance(v, (list, dict))
        for k, v in document.items() if k not in INTERNAL_KEYS
    )


class Repository(ABC):
    """Persistence boundary for the service layer.

    Contract invariants (asserted against every implementation by the
    conformance suite):

    - **Round-trip**: a record stored via :meth:`create` is returned unchanged
      (modulo the ``tenant_id`` tag) by :meth:`get`.
    - **Tenant isolation**: a record created under tenant A is never returned
      under tenant B (FR-012); omitting ``tenant_id`` means ``"default"``.
    - **Id integrity**: :meth:`create` rejects a record missing ``id_field`` and
      :meth:`update` rejects one whose ``id_field`` disagrees (``ValueError``).
    - **Idempotent delete**: deleting a missing id returns ``False``.
    - **Compare-and-set**: :meth:`append` with a stale ``expected_head`` raises
      :class:`ConflictError` and writes nothing.
    - **Atomicity**: one :meth:`apply_ops` call is applied whole or not at all,
      also when the writer is killed part way.
    - **Erasure**: :meth:`erase` and :meth:`erase_from_document` leave no copy
      of the erased record readable through the backend (see docs/storage.md
      for what the backend's own history, backups or versions keep).
    """

    # --- records -------------------------------------------------------------

    @abstractmethod
    def create(self, collection: str, record: dict, *, tenant_id: str = DEFAULT_TENANT,
               id_field: str = "id") -> dict:
        """Store a new record, tagged with ``tenant_id``; returns the stored copy.
        No deduplication: callers needing upsert use :meth:`update`."""

    @abstractmethod
    def get(self, collection: str, record_id: str, *, tenant_id: str = DEFAULT_TENANT,
            id_field: str = "id") -> Optional[dict]:
        """The first record whose ``id_field`` equals ``record_id``, or None."""

    @abstractmethod
    def list(self, collection: str, *, tenant_id: str = DEFAULT_TENANT,
             filters: Optional[dict] = None, limit: Optional[int] = None,
             id_field: str = "id") -> List[dict]:
        """Records of ``tenant_id`` in order, matching every ``filters`` field."""

    @abstractmethod
    def update(self, collection: str, record_id: str, record: dict, *,
               tenant_id: str = DEFAULT_TENANT, id_field: str = "id") -> Optional[dict]:
        """Replace one record in place; None when absent."""

    @abstractmethod
    def delete(self, collection: str, record_id: str, *, tenant_id: str = DEFAULT_TENANT,
               id_field: str = "id") -> bool:
        """Remove one record; False (never an error) when absent."""

    @abstractmethod
    def append(self, collection: str, record: dict, *, tenant_id: str = DEFAULT_TENANT,
               expected_head: int, id_field: str = "id") -> int:
        """Compare-and-set append: store ``record`` (tenant-tagged) as the next
        record of ``tenant_id`` only if :meth:`last` still reports
        ``expected_head``; returns the new head. Raises :class:`ConflictError`."""

    @abstractmethod
    def last(self, collection: str, *, tenant_id: str = DEFAULT_TENANT) -> Tuple[Optional[dict], int]:
        """``(last record of tenant_id or None, head)``. The head is an opaque
        position (0 when empty) to pass back to :meth:`append`."""

    @abstractmethod
    def scan(self, collection: str, *, tenant_id: str = DEFAULT_TENANT, cursor: Optional[str] = None,
             limit: int = 100) -> Tuple[List[dict], Optional[str]]:
        """One page of records in order and the cursor of the next page (None at
        the end). Cursors are positions: a delete or erasure may shift them."""

    @abstractmethod
    def erase(self, collection: str, record_id: str, *, tenant_id: str = DEFAULT_TENANT,
              id_field: str = "id") -> bool:
        """Delete every record with this id so no copy stays readable through the
        backend (journal lines, folded copies). False when none matched."""

    @abstractmethod
    def transaction(self, scope: str = "global") -> ContextManager[None]:
        """Re-entrant exclusive section across threads and processes, and across
        hosts where the backend can (Postgres advisory lock, object-store
        lease). Isolation only: writes inside are not rolled back together."""

    def locked(self, keys, *, tenant_id: Optional[str] = None) -> ContextManager[None]:
        """One transaction holding the locks of ``keys`` (``(document, list key
        [, tenant])``) for the block, where the backend has them (Postgres);
        elsewhere a plain block (writes stay compare-and-set)."""
        return nullcontext()

    # --- documents -------------------------------------------------------------

    @abstractmethod
    def load_document(self, collection: str) -> dict:
        """A copy of the whole document holding ``collection`` (default tenant)."""

    @abstractmethod
    def peek_document(self, collection: str) -> dict:
        """The document for a read-only lookup: never mutate or keep it."""

    @abstractmethod
    def save_document(self, collection: str, data: dict) -> None:
        """Replace a whole document. Import, migration and erasure only: service
        write paths use :meth:`apply_ops` (enforced by the test suite)."""

    @abstractmethod
    def apply_ops(self, collection: str, ops: list, *, guard=None, tenant_id: Optional[str] = None) -> None:
        """Apply journal operations to the document holding ``collection`` as one
        atomic write (``tenant_id`` defaults to the document tenant).

        ``guard`` (see :func:`guards_of`) makes the write conditional, raising
        :class:`ConflictError` and writing nothing when it fails: ``(list key,
        head)`` on a chain head, ``{"row": key, "match": m, "expected": row}``
        on one record being exactly as read (or still absent). The operations
        ``swap`` (replace a row only if it is exactly as read) and
        ``add_unique`` (insert unless a matching row exists) are themselves
        compare-and-set. Conditions see the document as it was before the call."""

    def consistent_reads(self) -> ContextManager:
        """Reads inside the block may share one freshness check per document
        (one point in time, as one whole-document read had). Default: no-op."""
        return nullcontext()

    @abstractmethod
    def lookup(self, collection: str, value, *, id_field: Optional[str] = "id") -> List[dict]:
        """Every row of the collection whose ``id_field`` equals ``value`` (the
        row itself when ``id_field`` is None), in the document tenant: an
        indexed read where the backend has an index, never a storage lock."""

    def peek_lookup(self, collection: str, value, *, id_field: Optional[str] = "id") -> List[dict]:
        """:meth:`lookup` for a read-only check: the rows may be live, so never
        mutate or keep them. Default: a lookup (its rows are already fresh)."""
        return self.lookup(collection, value, id_field=id_field)

    @abstractmethod
    def find_last(self, collection: str, match: dict, *, tenant_id: Optional[str] = None) -> Optional[dict]:
        """The last row of the collection whose fields equal ``match``."""

    @abstractmethod
    def append_to_document(self, collection: str, record: dict) -> dict:
        """Append ``record`` verbatim (no tenant tag) to the collection's list."""

    @abstractmethod
    def erase_from_document(self, collection: str, scrub) -> dict:
        """Apply ``scrub(document) -> (clean document, counts)`` to every tenant's
        copy of the document so erased rows stay unreadable; returns counts."""

    @abstractmethod
    def partitions(self) -> List[Tuple[str, str]]:
        """Every ``(tenant, document)`` holding data (migration)."""

    @abstractmethod
    def load_partition(self, tenant_id: str, document: str) -> dict:
        """One tenant's part of a document, exactly as stored (migration)."""

    @abstractmethod
    def import_partition(self, tenant_id: str, document: str, data: dict) -> None:
        """Write one tenant's part of a document unchanged (migration, import)."""

    #: True when :meth:`apply_many` writes several collections as one atomic,
    #: durable record (file WAL line, one SQL transaction).
    atomic_batches = False

    def apply_many(self, batch: list) -> None:
        """Several collections' operations as one atomic write: ``batch`` is a
        list of ``(collection, ops, guard, tenant_id)``; every guard holds and
        every operation applies, or nothing is written (ConflictError). Not
        available where the backend cannot do it (object storage)."""
        raise NotImplementedError(f"{self.describe()} cannot write several collections atomically")

    def last_record(self, collection: str, *, tenant_id: str = DEFAULT_TENANT) -> Optional[dict]:
        return self.last(collection, tenant_id=tenant_id)[0]

    def recovery_documents(self, collection: str) -> list:
        """Backend-held recovery copies to plan erasure over (files: ``.bak``)."""
        return []

    def invalidate(self, collection: str) -> None:
        """Drop any cached copy so the next read comes from the backend."""

    def compact(self, collection: str) -> None:
        """Fold any journal into its document (files only)."""

    def flush(self) -> None:
        """Persist deferred writes (files in fast durability mode only)."""

    def describe(self) -> str:
        """A name for reports and errors, never holding credentials."""
        return type(self).__name__


def iter_rows(document: dict, name: Optional[str] = None) -> Iterable[Tuple[str, str, int, Optional[str], str]]:
    """Rows ``(key, kind, seq, record_id, body)`` for a document (row backends);
    ``name`` (the document's name) fills in record ids."""
    for key, value in document.items():
        if key in INTERNAL_KEYS:
            continue
        if isinstance(value, list) and value:
            for seq, item in enumerate(value, 1):
                yield key, "l", seq, row_id(name, key, item) if name else None, dumps(item)
        elif isinstance(value, dict) and value:
            for seq, (sub, item) in enumerate(value.items(), 1):
                yield key, "m", seq, str(sub), dumps(item)
        else:
            yield key, "v", 0, None, dumps(value)


def assemble(rows, default: dict) -> dict:
    """The document for rows ordered by key and seq (inverse of :func:`iter_rows`)."""
    doc = default
    for key, kind, _seq, record_id, body in rows:
        value = json.loads(body)
        if kind == "v":
            doc[key] = value
        elif kind == "m":
            doc.setdefault(key, {})[record_id] = value
        else:
            doc.setdefault(key, []).append(value)
    return doc
