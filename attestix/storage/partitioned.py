"""Repositories that keep one partition per (tenant, document).

- :class:`SqlRepository`: SQLite and Postgres through ``attestix_core.storage``
  (Rust): one row per record, the unique ``(tenant, collection, key, seq)`` key
  is the compare-and-set on a chain head, Postgres scopes tenants with RLS.
- :class:`ObjectRepository`: S3, Azure Blob, GCS (and ``memory``): one object per
  partition, replaced only if its version still matches (create-if-absent for
  the first write). Supported but not the default: fine for low write rates,
  each write rewrites the partition object, listing costs one call per page.

The document API (``load_document`` and friends) reads and writes the
repository's own tenant (``default``); the record API takes ``tenant_id``.
"""

import hashlib
import json
import re
import time
import uuid
from contextlib import contextmanager
from copy import deepcopy
from threading import Lock, RLock, local
from typing import List, Optional, Tuple

from attestix.storage.file_repository import _apply_ops, _matches, check_writes
from attestix.storage.repository import (
    DEFAULT_TENANT, DOCUMENTS, ROW_IDS, ConflictError, Repository, assemble, dumps, guards_of, iter_rows,
    resolve, row_id, tenant_of,
)


class PartitionRepository(Repository):
    """Record and document API over partition primitives (see subclasses)."""

    #: Wait this long for the cross-process lock of :meth:`transaction`.
    LOCK_TIMEOUT_MS = 30_000

    def __init__(self, *, tenant_id: str = DEFAULT_TENANT) -> None:
        self._tenant = tenant_id
        self._rlock = RLock()  # guards the per-scope lock table
        self._scope_locks = {}  # scope -> RLock: different named scopes run in parallel threads
        self._depth = {}

    # --- partition primitives (subclasses) ------------------------------------

    def _load(self, tenant: str, document: str) -> dict:
        raise NotImplementedError

    def _apply(self, tenant: str, document: str, ops: list, guard) -> bool:
        """Apply atomically; False when the guard head moved or the write lost."""
        raise NotImplementedError

    def _last(self, tenant: str, document: str, key: str):
        raise NotImplementedError

    def _scan(self, tenant: str, document: str, key: str, after: int, limit: int) -> List[Tuple[int, dict]]:
        raise NotImplementedError

    def _find(self, tenant: str, document: str, key: str, match: dict) -> Optional[dict]:
        for row in self._load(tenant, document).get(key, []):
            if isinstance(row, dict) and all(row.get(k) == v for k, v in match.items()):
                return row
        return None

    def _replace(self, tenant: str, document: str, data: dict) -> None:
        raise NotImplementedError

    def _snapshot(self, tenant: str, document: str):
        """``(document, token)``: a read that :meth:`_replace_if` can be made
        conditional on."""
        raise NotImplementedError

    def _replace_if(self, tenant: str, document: str, data: dict, token) -> bool:
        """Replace only if the partition is still as read; False otherwise."""
        raise NotImplementedError

    def _partitions(self) -> List[Tuple[str, str]]:
        raise NotImplementedError

    def _lock(self, scope: str, timeout_ms: int) -> bool:
        raise NotImplementedError

    def _unlock(self, scope: str) -> None:
        raise NotImplementedError

    def _after_erase(self) -> None:
        pass

    # --- shared -----------------------------------------------------------------

    def _write(self, tenant: str, document: str, ops: list, guard=None) -> None:
        if not self._apply(tenant, document, ops, guards_of(guard)):
            raise ConflictError(f"{document}: a concurrent write moved the head; re-read and retry")

    @contextmanager
    def transaction(self, scope: str = "global"):
        """``global`` takes no lock here: every write is a compare-and-set
        (chains, records, erasure), so unrelated writes run in parallel across
        threads, processes and hosts. A named scope is a real exclusive lock
        across processes (Postgres advisory lock, SQLite lock file, object
        lease) for callers that need one."""
        if scope == "global":
            yield
            return
        with self._rlock:
            # [RLock, users]: dropped when its last user leaves, so the table
            # holds only scopes in use (callers may name unbounded scopes).
            entry = self._scope_locks.setdefault(scope, [RLock(), 0])
            entry[1] += 1
        try:
            yield from self._scoped(scope, entry[0])
        finally:
            with self._rlock:
                entry[1] -= 1
                if entry[1] == 0 and self._scope_locks.get(scope) is entry:
                    del self._scope_locks[scope]

    def _scoped(self, scope, lock):
        with lock:
            depth = self._depth.get(scope, 0)
            self._depth[scope] = depth + 1
            try:
                if depth:
                    yield
                else:
                    if not self._lock(scope, self.LOCK_TIMEOUT_MS):
                        raise TimeoutError(f"{self.describe()}: storage lock {scope!r} not acquired")
                    try:
                        yield
                    finally:
                        self._unlock(scope)
            finally:
                if depth:
                    self._depth[scope] = depth
                else:
                    self._depth.pop(scope, None)

    # --- records ----------------------------------------------------------------

    def create(self, collection, record, *, tenant_id=DEFAULT_TENANT, id_field="id"):
        if id_field not in record:
            raise ValueError(f"record must include the id field {id_field!r} on create")
        document, key, _ = resolve(collection)
        stored = deepcopy(record)
        stored["tenant_id"] = tenant_id
        self._write(tenant_id, document, [["append", key, stored, record[id_field]]])
        return deepcopy(stored)

    def get(self, collection, record_id, *, tenant_id=DEFAULT_TENANT, id_field="id"):
        document, key, _ = resolve(collection)
        return self._find(tenant_id, document, key, {id_field: record_id})

    def list(self, collection, *, tenant_id=DEFAULT_TENANT, filters=None, limit=None, id_field="id"):
        document, key, _ = resolve(collection)
        out = []
        for row in self._load(tenant_id, document).get(key, []):
            if tenant_of(row) != tenant_id:
                continue
            if filters and any(row.get(k) != v for k, v in filters.items()):
                continue
            out.append(row)
            if limit is not None and len(out) >= limit:
                break
        return out

    def update(self, collection, record_id, record, *, tenant_id=DEFAULT_TENANT, id_field="id"):
        if id_field in record and record[id_field] != record_id:
            raise ValueError(
                f"{id_field!r} in record ({record[id_field]!r}) must match "
                f"record_id {record_id!r}; update must not change identity"
            )
        document, key, _ = resolve(collection)
        if self._find(tenant_id, document, key, {id_field: record_id}) is None:
            return None
        stored = deepcopy(record)
        stored[id_field] = record_id
        stored["tenant_id"] = tenant_id
        self._write(tenant_id, document, [["put_row", key, id_field, record_id, tenant_id, stored]])
        return deepcopy(stored)

    def delete(self, collection, record_id, *, tenant_id=DEFAULT_TENANT, id_field="id"):
        document, key, _ = resolve(collection)
        if self._find(tenant_id, document, key, {id_field: record_id}) is None:
            return False
        self._write(tenant_id, document, [["del_row", key, id_field, record_id, tenant_id]])
        return True

    def append(self, collection, record, *, tenant_id=DEFAULT_TENANT, expected_head, id_field="id"):
        if id_field not in record:
            raise ValueError(f"record must include the id field {id_field!r} on append")
        document, key, _ = resolve(collection)
        stored = deepcopy(record)
        stored["tenant_id"] = tenant_id
        self._write(tenant_id, document, [["append", key, stored, record[id_field]]], (key, expected_head))
        return expected_head + 1

    def last(self, collection, *, tenant_id=DEFAULT_TENANT):
        document, key, _ = resolve(collection)
        return self._last(tenant_id, document, key)

    def scan(self, collection, *, tenant_id=DEFAULT_TENANT, cursor=None, limit=100):
        document, key, _ = resolve(collection)
        got = self._scan(tenant_id, document, key, int(cursor or 0), limit + 1)
        page = got[:limit]
        return [row for _, row in page], (str(page[-1][0]) if len(got) > limit else None)

    def erase(self, collection, record_id, *, tenant_id=DEFAULT_TENANT, id_field="id"):
        document, key, _ = resolve(collection)
        if self._find(tenant_id, document, key, {id_field: record_id}) is None:
            return False
        self._write(tenant_id, document, [["del_by", key, {id_field: record_id}]])
        self._after_erase()
        return True

    # --- documents ----------------------------------------------------------------

    def load_document(self, collection):
        return self._load(self._tenant, resolve(collection)[0])

    def peek_document(self, collection):
        return self.load_document(collection)

    def save_document(self, collection, data):
        self._replace(self._tenant, resolve(collection)[0], data)

    def apply_ops(self, collection, ops, *, guard=None, tenant_id=None):
        self._write(tenant_id or self._tenant, resolve(collection)[0], ops, guard)

    def lookup(self, collection, value, *, id_field="id"):
        document, key, _ = resolve(collection)
        return [r for r in self._load(self._tenant, document).get(key, [])
                if (r if id_field is None else (r.get(id_field) if isinstance(r, dict) else None)) == value]

    def find_last(self, collection, match, *, tenant_id=None):
        document, key, _ = resolve(collection)
        for row in reversed(self._load(tenant_id or self._tenant, document).get(key, [])):
            if _matches(row, match):
                return row
        return None

    def append_to_document(self, collection, record):
        document, key, _ = resolve(collection)
        self._write(self._tenant, document, [["append", key, record]])
        return record

    #: Attempts at an erasure scrub that keeps losing to concurrent writes.
    ERASE_RETRIES = 16

    def erase_from_document(self, collection, scrub):
        """Scrub every tenant's copy. Each rewrite is conditional on the copy the
        scrub read, so a write landing in between is never overwritten: the
        scrub runs again on the new state."""
        document = resolve(collection)[0]
        totals: dict = {}
        with self.transaction():
            for tenant, name in self._partitions():
                if name != document:
                    continue
                for _ in range(self.ERASE_RETRIES):
                    doc, token = self._snapshot(tenant, document)
                    clean, counts = scrub(doc)
                    if self._replace_if(tenant, document, clean, token):
                        break
                else:
                    raise ConflictError(f"{document}: concurrent writes kept changing it during erasure")
                for k, v in counts.items():
                    totals[k] = totals.get(k, 0) + v if isinstance(v, int) else v
            self._after_erase()
        return totals

    def partitions(self):
        return self._partitions()

    def load_partition(self, tenant_id, document):
        return self._load(tenant_id, document)

    def import_partition(self, tenant_id, document, data):
        self._replace(tenant_id, document, data)


# --- SQL -------------------------------------------------------------------------


def _filter(match: dict) -> list:
    return [[k, dumps(v)] for k, v in match.items()]


def _match_filter(match: dict) -> list:
    """A match as SQL filter pairs; ``{"": value}`` compares the whole body."""
    return [["", dumps(match[""])]] if "" in match else _filter(match)


def _sql_guards(document: str, guards: list) -> list:
    out = []
    for g in guards:
        if g["guard"] == "head":
            out.append(g)
        else:
            out.append({"guard": "row", "key": g["key"], "filter": _match_filter(g["match"]),
                        "expected": None if g["expected"] is None else dumps(g["expected"]),
                        "id": _match_id(document, g["key"], g["match"])})
    return out


def _match_id(document: str, key: str, match: dict) -> Optional[str]:
    """The record id a match pins (indexed matching), when it matches on the
    list's id field; otherwise None (match on the bodies)."""
    field = ROW_IDS.get((document, key))
    if field is None or field not in match:
        return None
    value = match[field]
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    return str(value)


def _row_ops(document: str, ops: list) -> list:
    """File journal operations as row operations for the Rust store (record ids
    filled in from ROW_IDS so lookups are indexed)."""
    out = []
    for op in ops:
        kind, key = op[0], op[1]
        if kind == "append":
            rid = op[3] if len(op) > 3 and op[3] is not None else row_id(document, key, op[2])
            out.append({"op": "append", "key": key, "body": dumps(op[2]), "id": None if rid is None else str(rid)})
        elif kind == "swap":
            out.append({"op": "swap", "key": key, "old": dumps(op[2]), "body": dumps(op[3]),
                        "id": row_id(document, key, op[2])})
        elif kind == "add_unique":
            mid = _match_id(document, key, op[2])
            out.append({"op": "add_unique", "key": key, "filter": _match_filter(op[2]), "body": dumps(op[3]),
                        "id": mid if mid is not None else None, "if_absent": bool(len(op) > 4 and op[4])})
        elif kind == "put_by":
            out.append({"op": "put_by", "key": key, "filter": _match_filter(op[2]), "body": dumps(op[3]), "upsert": True,
                        "id": _match_id(document, key, op[2])})
        elif kind == "put_row":  # the partition is the tenant
            out.append({"op": "put_by", "key": key, "filter": _filter({op[2]: op[3]}), "body": dumps(op[5]),
                        "id": _match_id(document, key, {op[2]: op[3]})})
        elif kind == "del_row":
            out.append({"op": "del_by", "key": key, "filter": _filter({op[2]: op[3]}),
                        "id": _match_id(document, key, {op[2]: op[3]})})
        elif kind == "del_by":
            out.append({"op": "del_by", "key": key, "filter": _filter(op[2]), "all": True,
                        "id": _match_id(document, key, op[2])})
        elif kind == "put_key":
            out.append({"op": "put_key", "key": key, "sub": str(op[2]), "body": dumps(op[3])})
        else:
            raise ValueError(f"unknown storage operation {kind!r}")
    return out


class SqlRepository(PartitionRepository):
    """SQLite or Postgres via a ``attestix_core.storage.SqlStore``."""

    def __init__(self, store, *, name: str, tenant_id: str = DEFAULT_TENANT) -> None:
        super().__init__(tenant_id=tenant_id)
        self._pool = store
        self._section = local()  # this thread's open locked section, if any
        self._name = name
        if store.schema_version() < 3:  # 0.7.0 pre-release stores: index the record ids
            store.backfill_ids([(doc, key, field) for (doc, key), field in ROW_IDS.items()])

    def describe(self) -> str:
        return self._name

    @property
    def _store(self):
        """The thread's locked section while one is open, else the pool."""
        return getattr(self._section, "store", None) or self._pool

    #: A lock wait in a section longer than this is a conflict (the caller retries).
    SECTION_LOCK_MS = 5000

    @contextmanager
    def locked(self, keys, *, tenant_id=None):
        """Run the block as one transaction that first takes the
        transaction-scoped locks of ``keys`` (``(collection, list key)`` or
        ``(collection, list key, tenant)``) on a connection of its own:
        reads inside see the newest committed rows and nobody else writes
        those lists until it commits. Postgres only (SQLite: a plain block,
        it writes one transaction at a time anyway). A lock wait over
        SECTION_LOCK_MS or a deadlock raises ConflictError (nothing written).
        Sections do not nest: an inner one runs inside the outer one."""
        if not hasattr(self._pool, "begin") or self._name.startswith("sqlite"):
            yield
            return
        triples = []
        for k in keys:
            collection, key = k[0], k[1]
            tenant = k[2] if len(k) > 2 and k[2] else (tenant_id or self._tenant)
            triples.append((tenant, collection, key))  # collection: the document name
        outer = getattr(self._section, "store", None)
        if outer is not None:
            # Nested: the outer transaction takes these locks now, before the block reads.
            if not outer.lock_more(triples):
                raise ConflictError(f"{self._name}: a lock of {[t[2] for t in triples]} was not acquired in time")
            yield
            return
        section = self._pool.begin(triples, self.SECTION_LOCK_MS)
        if section is None:
            raise ConflictError(f"{self._name}: a lock of {[t[2] for t in triples]} was not acquired in time")
        self._section.store = section
        try:
            yield
        except BaseException:
            self._section.store = None
            section.end(False)
            raise
        self._section.store = None
        if not section.end(True):
            raise ConflictError(f"{self._name}: the locked section could not commit; nothing was written")

    def _load(self, tenant, document):
        return assemble(self._store.load(tenant, document), deepcopy(DOCUMENTS[document]))

    def _apply(self, tenant, document, ops, guards):
        return self._store.apply(tenant, document, json.dumps(_row_ops(document, ops)),
                                 json.dumps(_sql_guards(document, guards)))

    atomic_batches = True

    def apply_many(self, batch):
        """Several collections in ONE database transaction (one commit)."""
        items = []
        for collection, ops, guard, tenant_id in batch:
            document = resolve(collection)[0]
            items.append({"tenant": tenant_id or self._tenant, "collection": document,
                          "ops": _row_ops(document, ops), "guards": _sql_guards(document, guards_of(guard))})
        if not self._store.apply_many(json.dumps(items)):
            raise ConflictError("a concurrent write moved a head; re-read and retry")

    def lookup(self, collection, value, *, id_field="id"):
        document, key, _ = resolve(collection)
        field = ROW_IDS.get((document, key))
        if field != ("" if id_field is None else id_field) or isinstance(value, bool):
            return super().lookup(collection, value, id_field=id_field)
        rows = self._store.lookup(self._tenant, document, key, str(value))
        return [r for r in (json.loads(x[4]) for x in rows)
                if (r if id_field is None else (r.get(id_field) if isinstance(r, dict) else None)) == value]

    def find_last(self, collection, match, *, tenant_id=None):
        document, key, _ = resolve(collection)
        row = self._store.find_last(tenant_id or self._tenant, document, key, [tuple(p) for p in _match_filter(match)])
        return json.loads(row[4]) if row else None

    def _last(self, tenant, document, key):
        row = self._store.last(tenant, document, key)
        return (json.loads(row[4]), row[2]) if row else (None, 0)

    def _scan(self, tenant, document, key, after, limit):
        return [(r[2], json.loads(r[4])) for r in self._store.scan(tenant, document, key, after, limit)]

    def _find(self, tenant, document, key, match):
        field = ROW_IDS.get((document, key))
        if field and list(match) == [field] and isinstance(match[field], (str, int)) and not isinstance(match[field], bool):
            for x in self._store.lookup(tenant, document, key, str(match[field])):  # indexed
                row = json.loads(x[4])
                if _matches(row, match):
                    return row
            return None
        row = self._store.find(tenant, document, key, [tuple(p) for p in _match_filter(match)])
        return json.loads(row[4]) if row else None

    def _replace(self, tenant, document, data):
        self._store.replace(tenant, document, list(iter_rows(data, document)))

    def _snapshot(self, tenant, document):
        rows = self._store.load(tenant, document)
        return assemble(rows, deepcopy(DOCUMENTS[document])), rows

    def _replace_if(self, tenant, document, data, token):
        # One write transaction: the stored rows are compared with the rows read.
        return self._store.replace(tenant, document, list(iter_rows(data, document)), token)

    def _partitions(self):
        return [tuple(p) for p in self._store.partitions()]

    def _lock(self, scope, timeout_ms):
        return self._store.lock(scope, timeout_ms)

    def _unlock(self, scope):
        self._store.unlock(scope)

    def _after_erase(self):
        self._store.after_erase()


# --- object storage ------------------------------------------------------------------

_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def _segment(name: str) -> str:
    """A path segment for a tenant or document; other names are hex-encoded
    behind a leading ``_`` (plain names never start with one)."""
    return name if _PLAIN.fullmatch(name) else "_" + name.encode("utf-8").hex()


def _unsegment(seg: str) -> str:
    return bytes.fromhex(seg[1:]).decode("utf-8") if seg.startswith("_") else seg


def _track(doc: dict, seqs: dict, op: list) -> None:
    """Apply one journal operation and keep each list row's sequence number:
    kept rows keep theirs, a row replaced in place keeps its slot's, new rows
    get the next one. Numbers are never reused, so scan cursors stay put."""
    key = op[1]
    before = doc.get(key)
    old_rows = list(before) if isinstance(before, list) else []
    rows_seq = seqs.setdefault("rows", {})
    old_seqs = rows_seq.get(key) or list(range(1, len(old_rows) + 1))
    nxt = max(seqs.setdefault("next", {}).get(key, 0), max(old_seqs, default=0))
    _apply_ops(doc, [op])
    new_rows = doc.get(key)
    if not isinstance(new_rows, list):
        return
    known = {id(r): n for r, n in zip(old_rows, old_seqs)}
    alive = {id(r) for r in new_rows}
    out = []
    for i, row in enumerate(new_rows):
        if id(row) in known:
            out.append(known[id(row)])
        elif len(new_rows) == len(old_rows) and id(old_rows[i]) not in alive:
            out.append(old_seqs[i])  # replaced in place
        else:
            nxt += 1
            out.append(nxt)
    rows_seq[key] = out
    seqs["next"][key] = nxt


def _fresh_seqs(doc: dict, old: Optional[dict] = None) -> dict:
    """Numbers for a replaced document, above every number used before."""
    old_next = (old or {}).get("next", {})
    rows, nxt = {}, {}
    for key, value in doc.items():
        if isinstance(value, list):
            base = old_next.get(key, 0)
            rows[key] = list(range(base + 1, base + len(value) + 1))
            nxt[key] = base + len(value)
    return {"rows": rows, "next": nxt}


class SealedSegmentError(ConflictError):
    """A sealed ledger segment is missing or no longer matches its digest."""


class ObjectRepository(PartitionRepository):
    """One JSON object per partition, every write conditional on its version.
    The object holds the document and a sequence number per list row (the
    scan cursor, like ``seq`` in the SQL backends)."""

    #: Conditional-write attempts before a contended write gives up.
    RETRIES = 16
    #: Append-only lists rolled into sealed segment objects (document -> list
    #: names, or prefixes ending in "/"), so the object rewritten on every write
    #: stays small. Segments are immutable, written before the index that names
    #: them, and cached once read.
    SEALED = {"policy": ("decisions/", "effect_keys/", "calls", "checkpoints")}
    #: Rows per sealed segment; a list's tail is rolled once it holds more.
    SEGMENT_ROWS = 256
    #: A lock lease left by a crashed holder is taken over after this long.
    LEASE_SECONDS = 30.0

    def __init__(self, blobs, *, prefix: str = "", single_writer: bool = False, name: str = "object",
                 tenant_id: str = DEFAULT_TENANT, probe: bool = True) -> None:
        super().__init__(tenant_id=tenant_id)
        self._blobs = blobs
        self._prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self._single = single_writer
        self._name = name
        self._owner = uuid.uuid4().hex
        self._leases = {}  # scope -> version of the lease object we wrote
        self._segments = {}  # segment path -> (rows, seqs); immutable, so cached
        if probe and not single_writer:
            self._probe()

    def describe(self) -> str:
        return self._name

    def _probe(self) -> None:
        """Refuse an endpoint that ignores create-if-absent or version match:
        two writers there would overwrite each other's appends."""
        path = f"{self._prefix}probe/{uuid.uuid4().hex}"
        try:
            v1 = self._blobs.put(path, b"1", "absent")
            dup = self._blobs.put(path, b"x", "absent")
            v2 = self._blobs.put(path, b"2", "match", *(v1 or (None, None)))
            stale = self._blobs.put(path, b"3", "match", *(v1 or (None, None)))
            ok = bool(v1) and dup is None and bool(v2) and stale is None
        except RuntimeError:
            ok = False
        finally:
            try:
                self._blobs.delete(path)
            except RuntimeError:
                pass
        if not ok:
            raise ValueError(
                f"{self._name}: the endpoint does not enforce conditional writes (create-if-absent and "
                "version match), so concurrent writers could lose records. Use an endpoint that does, or "
                "set single_writer = true if exactly one process ever writes (the pre-action check then also "
                "needs ATTESTIX_POLICY_SINGLE_WRITER=1, and refuses a second writer it can see)."
            )

    def _path(self, tenant, document):
        return f"{self._prefix}data/{_segment(tenant)}/{_segment(document)}.json"

    def _read(self, tenant, document):
        """``(document, sequence numbers, version or None)``."""
        got = self._blobs.get(self._path(tenant, document))
        if got is None:
            doc = deepcopy(DOCUMENTS[document])
            return doc, _fresh_seqs(doc), None
        obj = json.loads(bytes(got[0]))
        return obj["doc"], obj["seq"], (got[1], got[2])

    def _hold_leases(self) -> None:
        """Renew every lock lease we hold before a data write. A lease that
        expired and was taken over has another version, so the renewal fails
        and the write is refused instead of landing under the new holder."""
        for scope, version in list(self._leases.items()):
            body = dumps({"owner": self._owner, "expires": time.time() + self.LEASE_SECONDS}).encode()
            renewed = self._blobs.put(f"{self._prefix}locks/{_segment(scope)}.json", body, "match", *version)
            if renewed is None:
                self._leases.pop(scope, None)
                raise ConflictError(f"{self._name}: the storage lock {scope!r} expired and was taken over by "
                                    "another writer; this write was not made")
            self._leases[scope] = renewed

    def _put(self, tenant, document, data, seqs, version) -> bool:
        if not self._single:
            self._hold_leases()
        body = dumps({"doc": data, "seq": seqs}).encode("utf-8")
        path = self._path(tenant, document)
        if self._single:
            return self._blobs.put(path, body, "always") is not None
        if version is None:
            return self._blobs.put(path, body, "absent") is not None
        return self._blobs.put(path, body, "match", *version) is not None

    # --- sealed segments ----------------------------------------------------

    def _sealable(self, document, key) -> bool:
        return any(key == n or (n.endswith("/") and key.startswith(n)) for n in self.SEALED.get(document, ()))

    def _segment_rows(self, path):
        got = self._segments.get(path)
        if got is None:
            blob = self._blobs.get(path)
            if blob is None:
                raise SealedSegmentError(f"{self._name}: sealed segment {path} is missing")
            body = bytes(blob[0])
            # The path names the digest of what was sealed: a changed segment is
            # refused here, with its name, before any chain check runs.
            named = path.rsplit("-", 1)[-1].removesuffix(".json")
            if hashlib.sha256(body).hexdigest()[:16] != named:
                raise SealedSegmentError(f"{self._name}: sealed segment {path} does not match the digest "
                                         "in its name (changed after it was sealed)")
            obj = json.loads(body)
            got = (obj["rows"], obj["seqs"])
            if len(self._segments) >= 1024:  # ponytail: bounded cache, re-read on a miss
                self._segments.clear()
            self._segments[path] = got
        return got

    def _full(self, doc, seqs, key, after=0):
        """``(rows, seq numbers)`` of one list, sealed segments (those past
        ``after``) and tail together."""
        rows, nums = [], []
        for seg in seqs.get("sealed", {}).get(key, []):
            if seg["last"] > after:
                r, n = self._segment_rows(seg["path"])
                rows += r
                nums += n
        tail = doc.get(key, [])
        rows += tail
        nums += seqs.get("rows", {}).get(key) or list(range(1, len(tail) + 1))
        return rows, nums

    def _count(self, doc, seqs, key) -> int:
        return sum(seg["n"] for seg in seqs.get("sealed", {}).get(key, [])) + len(doc.get(key, []))

    def _seal(self, tenant, document, doc, seqs, committed) -> None:
        """Roll the oldest committed rows of long append-only lists into
        segment objects (written first; the index names them only after)."""
        for key, n_committed in committed.items():
            tail = doc.get(key)
            if not isinstance(tail, list) or n_committed <= self.SEGMENT_ROWS:
                continue
            nums = seqs.setdefault("rows", {}).get(key) or list(range(1, len(tail) + 1))
            rows, numbers = tail[:self.SEGMENT_ROWS], nums[:self.SEGMENT_ROWS]
            body = dumps({"rows": rows, "seqs": numbers}).encode("utf-8")
            digest = hashlib.sha256(body).hexdigest()[:16]
            path = (f"{self._prefix}data/{_segment(tenant)}/{_segment(document)}.seg/"
                    f"{_segment(key.replace('/', '_'))}/{numbers[0]}-{numbers[-1]}-{digest}.json")
            self._blobs.put(path, body, "absent")  # an identical one may exist already: fine
            self._segments[path] = (rows, numbers)
            seqs.setdefault("sealed", {}).setdefault(key, []).append(
                {"path": path, "n": len(rows), "first": numbers[0], "last": numbers[-1]})
            doc[key] = tail[self.SEGMENT_ROWS:]
            seqs["rows"][key] = nums[self.SEGMENT_ROWS:]

    def _load(self, tenant, document):
        doc, seqs, _ = self._read(tenant, document)
        for key in seqs.get("sealed", {}):
            doc[key] = self._full(doc, seqs, key)[0]
        return doc

    def _apply(self, tenant, document, ops, guards):
        for _ in range(self.RETRIES):
            doc, seqs, version = self._read(tenant, document)
            # The head of a partition list is its length here (see _last).
            if any(g["guard"] == "head" and self._count(doc, seqs, g["key"]) != g["head"] for g in guards):
                return False
            check_writes(doc, ops, [g for g in guards if g["guard"] == "row"], tenant)
            touched = {op[1] for op in ops}
            committed = {k: len(doc.get(k) or []) for k in touched if self._sealable(document, k)}
            for op in ops:
                _track(doc, seqs, op)
            self._seal(tenant, document, doc, seqs, committed)
            if self._put(tenant, document, doc, seqs, version):
                return True
        return False

    def _last(self, tenant, document, key):
        doc, seqs, _ = self._read(tenant, document)
        rows = doc.get(key, [])
        total = self._count(doc, seqs, key)
        if rows:
            return rows[-1], total
        sealed = seqs.get("sealed", {}).get(key)
        if sealed:
            return self._segment_rows(sealed[-1]["path"])[0][-1], total
        return None, 0

    def _scan(self, tenant, document, key, after, limit):
        doc, seqs, _ = self._read(tenant, document)
        rows, numbers = self._full(doc, seqs, key, after)
        return [(n, row) for n, row in zip(numbers, rows) if n > after][:limit]

    def _find(self, tenant, document, key, match):
        doc, seqs, _ = self._read(tenant, document)
        for row in self._full(doc, seqs, key)[0]:
            if isinstance(row, dict) and all(row.get(k) == v for k, v in match.items()):
                return row
        return None

    def _snapshot(self, tenant, document):
        doc, seqs, version = self._read(tenant, document)
        for key in seqs.get("sealed", {}):
            doc[key] = self._full(doc, seqs, key)[0]
        return doc, (seqs, version)

    def _replace_if(self, tenant, document, data, token):
        seqs, version = token
        return self._put(tenant, document, data, _fresh_seqs(data, seqs), version)

    def _replace(self, tenant, document, data):
        """Whole-document write (import, migration, save_document): last
        writer wins by design; erasure uses the conditional _replace_if."""
        for _ in range(self.RETRIES):
            _, seqs, version = self._read(tenant, document)
            if self._put(tenant, document, data, _fresh_seqs(data, seqs), version):
                return
        raise ConflictError(f"{document}: concurrent writes kept replacing the partition")

    def _partitions(self):
        root = f"{self._prefix}data"
        out = []
        for name in self._blobs.list(root):
            parts = name[len(root) + 1:].split("/")
            if len(parts) == 2 and parts[1].endswith(".json"):
                out.append((_unsegment(parts[0]), _unsegment(parts[1][:-5])))
        return sorted(out)

    def _lock(self, scope, timeout_ms):
        if self._single:
            return True  # one writer by the operator's word; threads use the RLock
        path = f"{self._prefix}locks/{_segment(scope)}.json"
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            body = dumps({"owner": self._owner, "expires": time.time() + self.LEASE_SECONDS}).encode()
            won = self._blobs.put(path, body, "absent")
            got = None if won else self._blobs.get(path)
            if got is not None and json.loads(bytes(got[0])).get("expires", 0) < time.time():
                won = self._blobs.put(path, body, "match", got[1], got[2])
            if won is not None:
                self._leases[scope] = won
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def _unlock(self, scope):
        """Release only our own lease: expire it with a write conditional on the
        version we wrote. A lease that expired and was taken over has another
        version, so the late holder leaves it alone. (Object stores have no
        portable conditional delete, so the expired lease object stays.)"""
        version = self._leases.pop(scope, None)
        if version is not None and not self._single:
            body = dumps({"owner": self._owner, "expires": 0}).encode()
            self._blobs.put(f"{self._prefix}locks/{_segment(scope)}.json", body, "match", *version)


class MemoryBlobs:
    """In-process blobs with the same conditional-write rules (``memory``)."""

    def __init__(self) -> None:
        self._data = {}
        self._n = 0
        self._lock = Lock()

    def get(self, path):
        with self._lock:
            got = self._data.get(path)
            return (got[0], got[1], None) if got else None

    def put(self, path, data, when, e_tag=None, version=None):
        with self._lock:
            current = self._data.get(path)
            if when == "absent" and current is not None:
                return None
            if when == "match" and (current is None or current[1] != e_tag):
                return None
            self._n += 1
            self._data[path] = (bytes(data), f'"{self._n}"')
            return self._data[path][1], None

    def delete(self, path):
        with self._lock:
            self._data.pop(path, None)

    def list(self, prefix):
        with self._lock:
            return [k for k in self._data if k.startswith(prefix + "/")]
