"""Default file-backed :class:`Repository` (v0.3.0 behavior, byte-for-byte).

``FileRepository`` is the OSS / self-host default. It wraps the existing
``config.py`` machinery (``_safe_load`` / ``_safe_save`` with ``filelock`` and
atomic temp-then-rename), mapping each logical *collection* to its current JSON
file under ``DATA_DIR``. The on-disk format, file locations, locking, and
atomic-write guarantees are exactly those of v0.3.0 (FR-002, SC-001/SC-002).

The module reads the ``*_FILE`` paths from ``config`` *lazily* on each call rather
than caching them at import time, so the test suite's ``conftest.py`` (which
monkeypatches ``config.IDENTITIES_FILE`` etc. onto a temp dir) keeps working
unchanged.

Tenant scoping is applied as a thin in-memory filter over the loaded list so that
the default single-tenant install behaves identically to v0.3.0: every legacy
record (no ``tenant_id``) is treated as tenant ``"default"`` (FR-013), and a caller
that never sets a tenant uses ``"default"`` throughout (FR-014).
"""

import atexit
import base64
import os
import json
from contextlib import contextmanager
from functools import wraps
from threading import RLock, local
from weakref import WeakSet
from copy import deepcopy
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from filelock import FileLock

from attestix import config
from attestix.storage.repository import (
    DEFAULT_TENANT, DOCUMENTS, ID_FIELDS, INTERNAL_KEYS, JOURNAL_SEQ_KEY, ConflictError, Repository, guards_of,
    record_digest, resolve as _layout, split_by_tenant, tenant_of as _tenant_of, where as _where,
)

# Writes go to ``<file>.journal`` (one fsynced JSON line per change) instead of
# rewriting the whole document. JOURNAL_SEQ_KEY in the document records the last
# journal line folded into the JSON file, so a crash between compaction and
# truncating the journal never applies a line twice.
#: Fold the journal into the document after this many lines (amortized O(1)).
JOURNAL_COMPACT_LINES = 4096


def _journal_path(file_path) -> Path:
    return Path(str(file_path) + ".journal")


def _apply_ops(doc: dict, ops: list) -> None:
    """Apply journal operations to ``doc`` in place (the same code writes and replays)."""
    for op in ops:
        kind, key = op[0], op[1]
        if kind == "put_key":  # one entry of a map-valued key (0.7.0)
            doc.setdefault(key, {})[op[2]] = op[3]
            continue
        rows = doc.setdefault(key, [])
        if kind == "append":
            rows.append(op[2])
        elif kind == "put_by":  # replace the first row whose fields match, else append
            match, rec = op[2], op[3]
            for i, row in enumerate(rows):
                if all(row.get(k) == v for k, v in match.items()):
                    rows[i] = rec
                    break
            else:
                rows.append(rec)
        elif kind == "del_by":  # delete every row whose fields match (0.7.0)
            rows[:] = [row for row in rows if not _matches(row, op[2])]
        elif kind == "swap":  # compare-and-swap one record (0.7.0; checked by check_writes)
            for i, row in enumerate(rows):
                if row == op[2]:
                    rows[i] = op[3]
                    break
        elif kind == "add_unique":  # insert unless a row matches (0.7.0; checked by check_writes)
            if not any(_matches(row, op[2]) for row in rows):
                rows.append(op[3])
        elif kind in ("put_row", "del_row"):  # by id field and tenant (legacy rows = default)
            id_field, record_id, tenant_id = op[2], op[3], op[4]
            for i, row in enumerate(rows):
                if row.get(id_field) == record_id and _tenant_of(row) == tenant_id:
                    if kind == "put_row":
                        rows[i] = op[5]
                    else:
                        del rows[i]
                    break
        else:
            raise config.StorageCorruptionError(f"unknown journal operation {kind!r}")


def _anchor(row, field) -> str:
    """A record's name for scan cursors: its id, else a digest of its content."""
    if field and isinstance(row, dict) and row.get(field) is not None:
        return "=" + str(row[field])
    return "#" + record_digest(row)[:32]


def _resume(rows: list, cursor, field) -> int:
    if not cursor:
        return 0
    try:
        state = json.loads(base64.urlsafe_b64decode(str(cursor).encode()))
        anchors, ahead, position = list(state["a"]), state["n"], int(state["p"])
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("invalid scan cursor") from e
    where = {}
    for i, row in enumerate(rows):
        where.setdefault(_anchor(row, field), i)
    for anchor in anchors:  # newest returned record that still exists
        if anchor in where:
            return where[anchor] + 1
    return where.get(ahead, min(position, len(rows)))


def _matches(row, match: dict) -> bool:
    if "" in match:  # scalar rows: the row itself
        return row == match[""]
    return isinstance(row, dict) and all(row.get(k) == v for k, v in match.items())


def check_writes(doc: dict, ops: list, guards: list, tenant_id: str = DEFAULT_TENANT) -> None:
    """Refuse (ConflictError) before anything is applied when a guard, a
    ``swap`` or an ``add_unique`` no longer holds against ``doc``."""
    for g in guards:
        rows = doc.get(g["key"], [])
        if g["guard"] == "head":
            ok = _head(rows if isinstance(rows, list) else [], tenant_id)[1] == g["head"]
        else:
            found = next((r for r in rows if _matches(r, g["match"])), None) if isinstance(rows, list) else None
            ok = found == g["expected"]
        if not ok:
            raise ConflictError(f"{g['key']}: changed since it was read")
    for op in ops:
        rows = doc.get(op[1], [])
        rows = rows if isinstance(rows, list) else []
        if op[0] == "swap" and not any(r == op[2] for r in rows):
            raise ConflictError(f"{op[1]}: the record changed since it was read")
        if op[0] == "add_unique" and not (len(op) > 4 and op[4]) and any(_matches(r, op[2]) for r in rows):
            raise ConflictError(f"{op[1]}: a matching record already exists")


def _head(rows: list, tenant_id: str) -> Tuple[Optional[dict], int]:
    """The tenant's last row and its position (1-based) in the whole list."""
    for i in range(len(rows) - 1, -1, -1):
        if _tenant_of(rows[i]) == tenant_id:
            return rows[i], i + 1
    return None, 0


#: Document -> the ``config`` attribute holding its file path (read at call time
#: so the test suite's monkeypatching of ``config.*_FILE`` is honoured).
_FILE_ATTRS = {
    "identities": "IDENTITIES_FILE",
    "credentials": "CREDENTIALS_FILE",
    "status_list": "STATUS_LIST_FILE",
    "delegations": "DELEGATIONS_FILE",
    "compliance": "COMPLIANCE_FILE",
    "reputation": "REPUTATION_FILE",
    "provenance": "PROVENANCE_FILE",
    "anchors": "ANCHORS_FILE",
    "audit": "AUDIT_FILE",
    "idempotency": "IDEMPOTENCY_FILE",
    "policy": "POLICY_FILE",
}

_THREAD_LOCK = RLock()
_HELD = local()

#: 0.7.0: one write-ahead log per data directory. Each line is one atomic,
#: durable record that may hold operations for several documents (an action-log
#: entry, its audit event and both checkpoints: one fsync). Documents record the
#: last line folded into them in WAL_SEQ_KEY; per-document journals from earlier
#: builds are still replayed (before the WAL) and folded, never written.
WAL_NAME = "attestix.journal"
WAL_BASE = "attestix.journal.base"
WAL_SEQ_KEY = "_wal_seq"
#: Fold the WAL into the documents once it is this large (bytes).
WAL_COMPACT_BYTES = 16 * 2**20

try:
    import fcntl
except ImportError:  # Windows: filelock (msvcrt) instead of flock
    fcntl = None

_FLOCK_FDS: Dict[Tuple[int, str], int] = {}
#: Lock fds this process keeps open (least recently used first). One per data
#: directory used; a process that opens many directories (tests, a host serving
#: several data dirs) closes the oldest idle ones instead of running out of fds.
#: ponytail: fixed bound; make it a setting if a host needs more hot data dirs.
_FLOCK_MAX = 64
_FLOCK_HELD: Dict[Tuple[int, str], int] = {}
#: WAL files this thread wrote and must fsync before its outermost storage
#: transaction returns: the fsync runs after the lock is released, so writers
#: never wait for each other's fsyncs (several fsyncs can be in flight).
_PENDING = local()
# Documents already checked fresh inside a consistent_reads() block, per thread.
_READS = local()


@contextmanager
def _flock(lock_path: str):
    """Blocking flock (no polling). Threads of one process are kept apart by
    _THREAD_LOCK; the fd is per process, so a forked child takes its own lock."""
    if fcntl is None:
        with FileLock(lock_path, timeout=30):
            yield
        return
    pid = os.getpid()
    slot = (pid, lock_path)
    fd = _FLOCK_FDS.pop(slot, None)
    if fd is None:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    _FLOCK_FDS[slot] = fd  # most recently used last
    # Callers hold _THREAD_LOCK, so the table is not changed concurrently. Only
    # this process's idle fds are closed: closing a held one would drop its lock.
    idle = [s for s in _FLOCK_FDS if s[0] == pid and s != slot and not _FLOCK_HELD.get(s)]
    for s in idle[: max(0, len(_FLOCK_FDS) - _FLOCK_MAX)]:
        os.close(_FLOCK_FDS.pop(s))
    fcntl.flock(fd, fcntl.LOCK_EX)
    _FLOCK_HELD[slot] = _FLOCK_HELD.get(slot, 0) + 1
    try:
        yield
    finally:
        _FLOCK_HELD[slot] -= 1
        if not _FLOCK_HELD[slot]:
            del _FLOCK_HELD[slot]
        fcntl.flock(fd, fcntl.LOCK_UN)


#: Windows: os.open is text mode unless O_BINARY (it would turn "\n" into
#: "\r\n" in the WAL), and fsync (_commit) needs a handle opened for writing.
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_FSYNC = os.O_RDWR if os.name == "nt" else os.O_RDONLY


def _stat(path) -> os.stat_result:
    """os.stat; on Windows from an open handle, because a path stat there can
    return directory-entry metadata that lags a write made through another
    handle, so a changed WAL or document would look unchanged."""
    if os.name != "nt":
        return os.stat(path)
    fd = os.open(path, os.O_RDONLY | _O_BINARY)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def _fsync_dir(path) -> None:
    """fsync a directory where the OS allows it (not on Windows)."""
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _pread(fd: int, n: int, offset: int) -> bytes:
    """os.pread where it exists; on Windows a seek and read (the fd is private
    to the caller, which holds the storage lock)."""
    if hasattr(os, "pread"):
        return os.pread(fd, n, offset)
    os.lseek(fd, offset, os.SEEK_SET)
    return os.read(fd, n)


def _fsync_pending() -> None:
    """Make this thread's WAL writes durable (called after the lock is released);
    a write is acknowledged only once this returns."""
    paths, _PENDING.paths = getattr(_PENDING, "paths", set()), set()
    for path in paths:
        try:
            fd = os.open(path, _O_FSYNC | _O_BINARY)
        except FileNotFoundError:
            continue  # folded meanwhile: the fold fsynced the documents
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def dir_lock(base):
    """Exclusive across threads and processes for one directory, whatever the
    storage backend (one ``.storage.lock`` per directory, re-entrant per thread).
    The file backend's ``transaction`` and the decision log both use it."""
    base = Path(base)
    lock_path = str(base.resolve() / ".storage.lock")
    outer = False
    try:
        with _THREAD_LOCK:
            held = getattr(_HELD, "held", {})
            depth = held.get(lock_path, 0)
            held[lock_path] = depth + 1
            _HELD.held = held
            outer = depth == 0
            try:
                if depth:
                    yield
                else:
                    base.mkdir(parents=True, exist_ok=True)
                    with _flock(lock_path):
                        yield
            finally:
                if depth:
                    held[lock_path] = depth
                else:
                    held.pop(lock_path, None)
    finally:
        if outer:
            _fsync_pending()  # outside every lock: durable before returning


def _locked(method):
    """Run a read-modify-write method under this repository's storage lock."""
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with self.transaction():
            return method(self, *args, **kwargs)
    return wrapped

_FILE_REPOSITORIES = WeakSet()


#: Recognized durability modes (``durability`` arg / ``ATTESTIX_DURABILITY`` env).
DURABILITY_SAFE = "safe"
DURABILITY_FAST = "fast"
_DURABILITY_MODES = (DURABILITY_SAFE, DURABILITY_FAST)


def _resolve_durability(durability: Optional[str]) -> str:
    """Resolve the effective durability mode (arg > env > ``safe`` default)."""
    choice = durability or os.environ.get("ATTESTIX_DURABILITY") or DURABILITY_SAFE
    choice = str(choice).strip().lower()
    if choice not in _DURABILITY_MODES:
        raise ValueError(
            f"Unknown durability mode {choice!r}. "
            f"Expected one of: {', '.join(_DURABILITY_MODES)}."
        )
    return choice


class FileRepository(Repository):
    """JSON-file persistence reproducing v0.3.0 on-disk behavior.

    Each collection is a single JSON document loaded/saved through the shared
    ``config._safe_load`` / ``config._safe_save`` helpers (filelock + atomic
    rename). This is the default backend: a fresh install with no configuration
    uses it, and ``config.load_*`` / ``config.save_*`` remain as thin public shims
    over the same helpers so external callers are unaffected.

    Performance (issue #108)
    ------------------------
    A write-through *document cache* keeps the parsed JSON document for each file
    in memory, validated against the file's ``(st_mtime_ns, st_size)`` so an
    out-of-band write (another process, or a direct ``config._safe_save``) is
    detected and the cache transparently reloaded. This removes the redundant
    full-file *reads* that previously happened on every ``create`` / ``list`` /
    ``_load_list`` — most importantly the audit-emit path, which read the whole
    ``audit.json`` twice per event (once to find the chain head, once to append).
    Paired with :meth:`append_to_document` (used by the credential issuance hot
    path) and :meth:`last_record` (used by the audit emitter), a pure append no
    longer copies the whole — and ever-growing — collection, so an N-append loop
    is linear in N instead of quadratic. The on-disk format, file locations,
    locking, and atomic-write guarantees are unchanged (FR-002, SC-001/SC-002).

    Durability modes (issue #108)
    -----------------------------
    - ``"safe"`` (default): every mutating call flushes to disk immediately, with
      the v0.3.0 backup + atomic-rename guarantees. No behavior change.
    - ``"fast"``: opt-in batched durability for high-throughput issuance. Mutating
      calls update the in-memory document and mark it dirty; the disk write is
      deferred until :meth:`flush` or process exit (an ``atexit`` hook). This also
      amortizes the per-write ``json.dump``, at the cost of losing at most the
      un-flushed tail on a hard crash. Speed is therefore strictly opt-in; the
      default stays crash-safe. Fast mode requires one writer instance; it must
      not be used by REST servers or multiple processes/repository instances.

    Select ``"fast"`` per instance (``FileRepository(durability="fast")``) or
    process-wide via ``ATTESTIX_DURABILITY=fast``.
    """

    def __init__(self, durability: Optional[str] = None, *, data_dir=None, read_only: bool = False) -> None:
        # data_dir: another install's files (migration); default is config.DATA_DIR.
        # read_only: never touch the files, not even to drop a torn journal line.
        self._data_dir = Path(data_dir) if data_dir is not None else None
        self._read_only = read_only
        self._durability = _resolve_durability(durability)
        _FILE_REPOSITORIES.add(self)
        # file_path(str) -> (document, stat_token). stat_token is
        # (st_mtime_ns, st_size) of the file the document was last read/written
        # from, or None when the file did not exist at read time.
        self._doc_cache: Dict[str, Tuple[dict, Optional[Tuple[int, int]]]] = {}
        # file paths with un-flushed in-memory writes (fast mode only).
        self._dirty: Set[str] = set()
        # file path -> last journal sequence applied / journal lines on disk.
        self._seq: Dict[str, int] = {}
        self._lines: Dict[str, int] = {}
        # Id indexes for lookup(), extended in place on appends; _mut counts the
        # other changes per (file, list) so an index is rebuilt only then.
        self._indexes: dict = {}
        self._mut: Dict[Tuple[str, str], int] = {}
        self._writes = 0
        # WAL position per cached document: (inode, byte offset applied, last seq
        # applied, ctime at that point); _wal_seq is the newest WAL sequence seen.
        self._wal_pos: Dict[str, Tuple] = {}
        self._wal_seq: Optional[int] = None
        self._names: Dict[str, str] = {}
        if self._durability == DURABILITY_FAST:
            # Best-effort: never lose a batched tail on a clean interpreter exit.
            atexit.register(self.flush)

    # --- layout and locking ----------------------------------------------------

    def _base(self) -> Path:
        return self._data_dir if self._data_dir is not None else config.DATA_DIR

    def _path(self, document: str) -> Path:
        path = getattr(config, _FILE_ATTRS[document])
        return self._data_dir / path.name if self._data_dir is not None else path

    def _resolve(self, collection: str):
        """``(file_path, list_key, default_doc)`` for a known collection."""
        document, key, default = _layout(collection)
        return self._path(document), key, default

    def describe(self) -> str:
        return f"file:{self._base()}"

    @contextmanager
    def transaction(self, scope: str = "global"):
        """Serialize storage operations across threads and processes (one lock
        file per data directory; ``scope`` is not split further).

        This synchronous context must never span an asynchronous await.
        It provides isolation, not rollback of writes to multiple collections.
        """
        with dir_lock(self._base()):
            yield

    # --- document cache -------------------------------------------------------

    @staticmethod
    def _stat_token(file_path) -> Optional[Tuple[int, ...]]:
        """``(mtime_ns, ctime_ns, size, inode)`` of the document and of its journal,
        or ``None``. ctime and inode catch a same-size edit with mtime restored."""
        token: Tuple[int, ...] = ()
        for path in (file_path, _journal_path(file_path)):
            try:
                st = _stat(path)
                token += (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
            except OSError:
                token += (-1, -1, -1, -1)
        return None if all(t == -1 for t in token) else token

    def _replay(self, file_path, doc: dict) -> None:
        """Apply the journal lines the document does not include yet.

        A line cut short by a crash (no newline) was never acknowledged: it is
        dropped and the file truncated to the last whole line. A whole line that
        does not parse is corruption and is reported, never guessed around.
        """
        key = str(file_path)
        seq = int(doc.get(JOURNAL_SEQ_KEY, 0))
        lines = 0
        path = _journal_path(file_path)
        if path.exists():
            raw = path.read_bytes()
            good = raw.rfind(b"\n") + 1
            if good < len(raw) and not self._read_only:
                with open(path, "r+b") as stream:
                    stream.truncate(good)
                    stream.flush()
                    os.fsync(stream.fileno())
            for n, line in enumerate(raw[:good].splitlines(), 1):
                try:
                    entry = json.loads(line)
                    line_seq = int(entry["seq"])
                except (ValueError, KeyError, TypeError) as e:
                    raise config.StorageCorruptionError(
                        f"{path} line {n} is not a valid journal entry; restore from your backup"
                    ) from e
                lines += 1
                if line_seq > seq:
                    _apply_ops(doc, entry["ops"])
                    seq = line_seq
        self._seq[key] = seq
        self._lines[key] = lines

    def _name(self, file_path) -> str:
        key = str(file_path)
        if key not in self._names:
            self._names[key] = next(d for d in _FILE_ATTRS if str(self._path(d)) == key)
        return self._names[key]

    def _wal(self) -> Path:
        return self._base() / WAL_NAME

    def _wal_stat(self):
        """``(inode, size, ctime_ns)`` of the WAL or None. ctime catches an edit
        that kept the size and restored the mtime."""
        try:
            st = _stat(self._wal())
            return st.st_ino, st.st_size, st.st_ctime_ns
        except OSError:
            return None

    @staticmethod
    def _wal_same(pos, wal) -> bool:
        return (wal is None and pos[0] is None) or (wal is not None and pos[0] == wal[0] and pos[1] == wal[1]
                                                    and pos[3] == wal[2])

    @staticmethod
    def _wal_grew(pos, wal) -> bool:
        """Only appended to since ``pos`` (same file, larger)."""
        return wal is not None and pos[0] in (None, wal[0]) and wal[1] > pos[1]

    def _note_ops(self, key: str, ops: list) -> None:
        for op in ops:
            if op[0] not in ("append", "add_unique"):
                self._mut[(key, op[1])] = self._mut.get((key, op[1]), 0) + 1

    def _wal_apply(self, key: str, doc: dict, start: int, applied: int, inode) -> Optional[Tuple]:
        """Apply WAL lines after byte ``start`` to ``doc``; None if the WAL is not
        the file ``inode`` any more (folded and recreated: reload instead)."""
        try:
            stream = open(self._wal(), "rb")
        except FileNotFoundError:
            return None if inode is not None else (None, 0, applied, None)
        with stream:
            st = os.fstat(stream.fileno())
            if inode is not None and st.st_ino != inode:
                return None
            stream.seek(start)
            raw = stream.read()
        good = raw.rfind(b"\n") + 1  # a line still being written (or torn) is not acknowledged
        name = self._name(key)
        for n, line in enumerate(raw[:good].splitlines(), 1):
            try:
                entry = json.loads(line)
                seq = int(entry["seq"])
                docs = entry["docs"]
            except (ValueError, KeyError, TypeError) as e:
                raise config.StorageCorruptionError(
                    f"{self._wal()} has an invalid entry after byte {start}; restore from your backup") from e
            if seq > applied:
                ops = docs.get(name)
                if ops:
                    _apply_ops(doc, ops)
                    self._note_ops(key, ops)
                applied = seq
            self._wal_seq = max(self._wal_seq or 0, seq)
        return st.st_ino, start + good, applied, st.st_ctime_ns

    def _commit(self, file_path, data: dict, ops: list) -> None:
        """Persist ``ops`` (already applied to ``data``) as one WAL record."""
        self._commit_wal([(file_path, data, ops)])

    def _commit_wal(self, items: list) -> None:
        """One WAL line for every document in ``items`` (``(path, document,
        ops)``, the ops already applied): one atomic record, fsynced once after
        the lock is released (see _fsync_pending)."""
        self._writes += 1
        if self._durability == DURABILITY_FAST:
            for file_path, data, _ in items:
                self._write_document(file_path, data)
            return
        if len(items) == 1 and not items[0][0].exists():
            # The first write creates the JSON file itself, so readers that only
            # check for the file (status, backups) see the collection at once.
            self._note_ops(str(items[0][0]), items[0][2])
            self._save_folded(items[0][0], items[0][1])
            return
        docs: Dict[str, list] = {}
        for file_path, _, ops in items:
            self._note_ops(str(file_path), ops)
            docs.setdefault(self._name(file_path), []).extend(ops)
        wal = self._wal()
        seq = self._next_wal_seq()
        line = (json.dumps({"seq": seq, "docs": docs}, ensure_ascii=False, allow_nan=False,
                           separators=(",", ":")) + "\n").encode("utf-8")
        fresh = not wal.exists()
        fd = os.open(wal, os.O_RDWR | os.O_APPEND | os.O_CREAT | _O_BINARY, 0o600)
        try:
            size = os.fstat(fd).st_size
            if size and _pread(fd, 1, size - 1) != b"\n":
                # A writer died mid-line (never acknowledged): drop the torn tail.
                raw = _pread(fd, size, 0)
                os.ftruncate(fd, raw.rfind(b"\n") + 1)
            view = memoryview(line)
            while view:
                view = view[os.write(fd, view):]
            st = os.fstat(fd)
        finally:
            os.close(fd)
        if fresh and hasattr(os, "O_DIRECTORY"):
            dir_fd = os.open(wal.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        if not hasattr(_PENDING, "paths"):
            _PENDING.paths = set()
        _PENDING.paths.add(str(wal))
        self._wal_seq = seq
        for file_path, data, _ in items:
            key = str(file_path)
            self._doc_cache[key] = (data, self._stat_token(file_path))
            self._wal_pos[key] = (st.st_ino, st.st_size, seq, st.st_ctime_ns)
        if st.st_size >= WAL_COMPACT_BYTES:
            self._compact_wal()

    def _current_wal_seq(self) -> int:
        """The newest sequence in the WAL (its last whole line), or the base."""
        base = self._base() / WAL_BASE
        newest = max(self._wal_seq or 0, int(base.read_text().strip() or 0) if base.exists() else 0)
        try:
            with open(self._wal(), "rb") as stream:
                size = stream.seek(0, os.SEEK_END)
                window = 1 << 16
                while True:
                    stream.seek(max(0, size - window))
                    raw = stream.read()
                    lines = raw[: raw.rfind(b"\n") + 1].splitlines()
                    if len(lines) > 1 or window >= size:
                        break
                    window *= 4
        except FileNotFoundError:
            return newest
        if lines:
            newest = max(newest, int(json.loads(lines[-1])["seq"]))
        self._wal_seq = newest
        return newest

    def _next_wal_seq(self) -> int:
        if self._wal_seq is None:
            # The base file alone is not enough: if it was lost (a restore without
            # it), restarting below the documents' _wal_seq would make every new
            # acknowledged line look already folded and vanish on restart.
            newest = self._current_wal_seq()
            for name in _FILE_ATTRS:
                path = self._path(name)
                if path.exists():
                    doc = self._cached_document(path, deepcopy(DOCUMENTS[name]))
                    newest = max(newest, int(doc.get(WAL_SEQ_KEY, 0) or 0))
            self._wal_seq = max(newest, self._wal_seq or 0)
        return self._wal_seq + 1

    def _compact_wal(self) -> None:
        """Fold the WAL into every document, record how far, delete it (under
        the lock). A crash part way leaves documents that skip the lines they
        already hold (WAL_SEQ_KEY) and the WAL still in place."""
        wal = self._wal()
        if not wal.exists():
            return
        for name in _FILE_ATTRS:
            path = self._path(name)
            if path.exists():
                self._save_folded(path, self._cached_document(path, deepcopy(DOCUMENTS[name])))
        base = self._base() / WAL_BASE
        tmp = base.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as stream:
            stream.write(str(self._wal_seq or 0))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, base)
        _fsync_dir(base.parent)  # the base is durable before the WAL it replaces goes
        wal.unlink()
        if hasattr(os, "O_DIRECTORY"):
            dir_fd = os.open(wal.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        for key, pos in list(self._wal_pos.items()):
            self._wal_pos[key] = (None, 0, pos[2], None)

    def invalidate(self, collection: str) -> None:
        """Drop the cached document, so the next read comes from disk (verify paths).
        Un-flushed fast-mode writes are kept."""
        key = str(self._resolve(collection)[0])
        if key not in self._dirty:
            self._doc_cache.pop(key, None)
            self._wal_pos.pop(key, None)

    @_locked
    def compact(self, collection: str) -> None:
        """Fold ``collection``'s journal into its JSON file (backups, erasure)."""
        file_path, _, default = self._resolve(collection)
        if _journal_path(file_path).exists():
            # Straight to disk in either durability mode: erasure relies on it.
            self._save_folded(file_path, self._cached_document(file_path, default))
        self._compact_wal()  # the shared WAL may hold this collection's records too

    @_locked
    def apply_ops(self, collection: str, ops: list, *, guard=None, tenant_id=None) -> None:
        """Apply journal operations to ``collection`` and persist them as one append,
        after the guards and compare-and-set operations hold (else ConflictError)."""
        self.apply_many([(collection, ops, guard, tenant_id)])

    atomic_batches = True

    @_locked
    def apply_many(self, batch: list) -> None:
        """Several collections' operations as ONE durable record (one WAL line,
        one fsync): every guard holds and every operation applies, or nothing
        is written. ``batch`` is a list of ``(collection, ops, guard, tenant_id)``."""
        items, by_path = [], {}
        for collection, ops, guard, tenant_id in batch:
            file_path, _, default = self._resolve(collection)
            data = self._cached_document(file_path, default)
            check_writes(data, ops, guards_of(guard), tenant_id or DEFAULT_TENANT)
            items.append((file_path, data, ops))
        for file_path, data, _ in items:
            if not file_path.exists() and str(file_path) not in by_path and self._durability != DURABILITY_FAST:
                # Write the document as it is before this record, so the record
                # itself (all its documents together) is the one atomic step.
                self._save_folded(file_path, data)
            by_path[str(file_path)] = True
        for _, data, ops in items:
            _apply_ops(data, ops)
        self._commit_wal(items)

    @contextmanager
    def consistent_reads(self):
        outer = getattr(_READS, "seen", None)
        if outer is None:
            _READS.seen = set()
        try:
            yield
        finally:
            if outer is None:
                _READS.seen = None

    def _unlocked_document(self, collection: str) -> dict:
        """The live document without the storage lock when the files are
        unchanged since the cached read (a stat call), else a locked reload.
        A write by another process changes the stat token, so it is never missed
        (inside consistent_reads(), by the next block)."""
        document, _ = _where(collection)
        file_path = self._path(document)
        key = str(file_path)
        cached = self._doc_cache.get(key)
        seen = getattr(_READS, "seen", None)
        if cached is not None and seen is not None and key in seen:
            return cached[0]
        doc = self._fresh_document(collection, file_path, key, cached)
        if seen is not None:
            seen.add(key)
        return doc

    def _fresh_document(self, collection, file_path, key, cached) -> dict:
        if cached is not None and (key in self._dirty or cached[1] == self._stat_token(file_path)):
            pos, wal = self._wal_pos.get(key), self._wal_stat()
            if key in self._dirty or (pos is not None and self._wal_same(pos, wal)):
                return cached[0]
            if pos is not None and self._wal_grew(pos, wal):
                with _THREAD_LOCK:  # in-process writers mutate the same document
                    return self._cached_document(file_path, _layout(collection)[2])
        with self.transaction():
            return self._cached_document(file_path, _layout(collection)[2])

    def lookup(self, collection: str, value, *, id_field="id"):
        """Rows whose ``id_field`` equals ``value`` (the row itself when None),
        from an id index kept per document version and extended in place on
        appends; no lock while the files are unchanged."""
        return deepcopy(self.peek_lookup(collection, value, id_field=id_field))

    def peek_lookup(self, collection: str, value, *, id_field="id"):
        doc = self._unlocked_document(collection)
        document, key = _where(collection)
        path = str(self._path(document))
        rows = doc.get(key, [])
        slot = (path, key, id_field)
        mut = self._mut.get((path, key), 0)
        index = self._indexes.get(slot)
        if index is None or index[0] is not doc or index[1] != mut or index[2] > len(rows):
            index = (doc, mut, 0, {})
        built = index[3]
        for row in rows[index[2]:]:
            k = row if id_field is None else (row.get(id_field) if isinstance(row, dict) else None)
            if isinstance(k, (str, int)) and not isinstance(k, bool):
                built.setdefault(k, []).append(row)
        self._indexes[slot] = (doc, mut, len(rows), built)
        return built.get(value, [])

    @_locked
    def find_last(self, collection: str, match: dict, *, tenant_id=None):
        for row in reversed(self._load_list(collection)[1]):
            if _matches(row, match):
                return deepcopy(row)
        return None

    def peek_document(self, collection: str) -> dict:
        """The live cached document, NOT a copy: read it, never mutate it.
        Lock-free while the files are unchanged (see _unlocked_document)."""
        return self._unlocked_document(collection)

    def _cached_document(self, file_path, default: dict) -> dict:
        """Return the *live* cached document for ``file_path`` (reload if stale).

        Returns the cache's own object (not a copy): internal callers mutate it in
        place and then commit. Public reads copy before returning. While the
        document file is unchanged, only the WAL lines written since the cached
        read are applied (an incremental read, not a re-parse).
        """
        key = str(file_path)
        cached = self._doc_cache.get(key)
        if cached is not None:
            doc, token = cached
            # A dirty (un-flushed) document is authoritative regardless of disk.
            if key in self._dirty:
                return doc
            if token == self._stat_token(file_path):
                pos, wal = self._wal_pos.get(key), self._wal_stat()
                if pos is not None and self._wal_same(pos, wal):
                    return doc
                if pos is not None and self._wal_grew(pos, wal):
                    moved = self._wal_apply(key, doc, pos[1] if pos[0] == wal[0] else 0, pos[2],
                                            pos[0] if pos[0] == wal[0] else None)
                    if moved is not None:
                        self._wal_pos[key] = moved
                        return doc
        # Cold or stale: read through the shared safe loader (filelock + recovery),
        # replay the legacy per-document journal, then the WAL. Stat first, so a
        # write racing the read leaves a stale token, not a stale doc.
        token = self._stat_token(file_path)
        doc = config._safe_load(file_path, default)
        self._replay(file_path, doc)
        moved = self._wal_apply(key, doc, 0, int(doc.get(WAL_SEQ_KEY, 0)), None)
        self._wal_pos[key] = moved if moved is not None else (None, 0, int(doc.get(WAL_SEQ_KEY, 0)), None)
        self._doc_cache[key] = (doc, token)
        self._dirty.discard(key)
        return doc

    def _write_document(self, file_path, data: dict) -> None:
        """Persist ``data`` for ``file_path`` honoring the durability mode."""
        key = str(file_path)
        self._writes += 1
        if self._durability == DURABILITY_FAST:
            # Defer the disk write; the in-memory doc is authoritative until flush.
            self._doc_cache[key] = (data, None)
            self._dirty.add(key)
            return
        self._save_folded(file_path, data)

    def _save_folded(self, file_path, data: dict) -> None:
        """Save ``data`` whole, recording the journal and WAL lines it holds, then
        drop the legacy journal (the WAL is shared and folded by _compact_wal)."""
        key = str(file_path)
        journal = _journal_path(file_path)
        if journal.exists() or key in self._seq and self._seq[key]:
            # Whole-document save: the file now holds every journal line, so
            # record how far it goes, then empty the journal.
            data[JOURNAL_SEQ_KEY] = self._seq.get(key, int(data.get(JOURNAL_SEQ_KEY, 0)))
        if self._wal().exists() or self._wal_seq:
            # Every WAL line so far is in (or, for a replacement, superseded by)
            # this document. Callers hold the lock, so the WAL cannot grow meanwhile.
            data[WAL_SEQ_KEY] = self._current_wal_seq()
        config._safe_save(file_path, data)
        if journal.exists():
            journal.unlink()
        self._lines[key] = 0
        # Refresh the stat token to the just-written file so subsequent reads hit
        # the cache instead of re-parsing.
        self._doc_cache[key] = (data, self._stat_token(file_path))
        self._dirty.discard(key)

    @_locked
    def flush(self) -> None:
        """Flush all pending in-memory writes to disk (no-op in ``safe`` mode).

        Idempotent. Call this to make a batch of ``fast``-mode writes durable
        without exiting the process (e.g. at the end of a bulk issuance run).
        """
        if not self._dirty:
            return
        for key in list(self._dirty):
            # A fast-mode document was loaded with the journal replayed into it:
            # save it with its journal sequence and drop the journal, or the
            # next load would apply those lines a second time.
            self._save_folded(Path(key), self._doc_cache[key][0])
        self._dirty.clear()

    # --- document API (public shims back FR-002 load_*/save_* helpers) --------

    @_locked
    def load_document(self, collection: str) -> dict:
        """Load the entire JSON document for ``collection`` (whole-file load).

        This is the backing for ``config.load_*`` shims: it returns the same dict
        v0.3.0 ``load_*`` returned (the full document, default-populated), so
        external callers relying on the public ``config`` functions are unaffected.
        Served from the document cache when the on-disk file is unchanged; a deep
        copy is returned so a caller mutating the result cannot corrupt the cache
        (the historical contract: each ``load_*`` returned a fresh dict).
        """
        file_path, _, default = self._resolve(collection)
        return deepcopy(self._cached_document(file_path, default))

    @_locked
    def save_document(self, collection: str, data: dict) -> None:
        """Persist the entire JSON document for ``collection`` (whole-file save)."""
        file_path, _, _ = self._resolve(collection)
        self._write_document(file_path, data)

    @_locked
    def append_to_document(self, collection: str, record: dict) -> dict:
        """Append ``record`` to ``collection``'s primary list and persist (O(1)).

        Performance (issue #108): the document API's :meth:`load_document` returns a
        deep copy for caller isolation, so the historical
        ``load -> list.append -> save`` issuance pattern paid an O(N) copy of the
        whole (growing) collection on every single append — O(N^2) over a loop.
        This appends one record directly to the *live* cached list and writes
        through, so a pure append never copies the existing records.

        Unlike :meth:`create`, the record is written **verbatim** (no ``tenant_id``
        tagging), preserving the exact on-disk shape of the legacy document
        collections (``credentials``, ``identities``, ...). Returns the stored
        record (the same object that was appended).
        """
        data, records, file_path, list_key = self._load_list(collection)
        records.append(record)
        self._commit(file_path, data, [["append", list_key, record]])
        return record

    def _load_list(self, collection: str):
        file_path, list_key, default = self._resolve(collection)
        data = self._cached_document(file_path, default)
        return data, data.setdefault(list_key, []), file_path, list_key

    def _save(self, file_path, data) -> None:
        self._write_document(file_path, data)

    @_locked
    def create(
        self,
        collection: str,
        record: dict,
        *,
        tenant_id: str = DEFAULT_TENANT,
        id_field: str = "id",
    ) -> dict:
        if id_field not in record:
            raise ValueError(
                f"record must include the id field {id_field!r} on create"
            )
        data, records, file_path, _ = self._load_list(collection)
        stored = dict(record)
        # Tag the record with its tenant. The field defaults to "default" so the
        # on-disk shape is a strict superset of v0.3.0 (Complexity Tracking item).
        stored["tenant_id"] = tenant_id
        records.append(stored)
        self._commit(file_path, data, [["append", self._resolve(collection)[1], stored]])
        # The stored dict is now owned by the cache; return a copy.
        return deepcopy(stored)

    @_locked
    def get(
        self,
        collection: str,
        record_id: str,
        *,
        tenant_id: str = DEFAULT_TENANT,
        id_field: str = "id",
    ) -> Optional[dict]:
        _, records, _, _ = self._load_list(collection)
        for rec in records:
            if rec.get(id_field) == record_id and _tenant_of(rec) == tenant_id:
                # Copy so a caller mutating the result cannot corrupt the cache.
                return deepcopy(rec)
        return None

    @_locked
    def list(
        self,
        collection: str,
        *,
        tenant_id: str = DEFAULT_TENANT,
        filters: Optional[dict] = None,
        limit: Optional[int] = None,
        id_field: str = "id",
    ) -> List[dict]:
        _, records, _, _ = self._load_list(collection)
        results: List[dict] = []
        for rec in records:
            if _tenant_of(rec) != tenant_id:
                continue
            if filters and any(rec.get(k) != v for k, v in filters.items()):
                continue
            # Copy so a caller mutating a result cannot corrupt the cache.
            results.append(deepcopy(rec))
            if limit is not None and len(results) >= limit:
                break
        return results

    @_locked
    def update(
        self,
        collection: str,
        record_id: str,
        record: dict,
        *,
        tenant_id: str = DEFAULT_TENANT,
        id_field: str = "id",
    ) -> Optional[dict]:
        if id_field in record and record[id_field] != record_id:
            raise ValueError(
                f"{id_field!r} in record ({record[id_field]!r}) must match "
                f"record_id {record_id!r}; update must not change identity"
            )
        data, records, file_path, _ = self._load_list(collection)
        for idx, rec in enumerate(records):
            if rec.get(id_field) == record_id and _tenant_of(rec) == tenant_id:
                # deepcopy so a caller mutating ``record`` after the call cannot
                # reach into the cache through the shared reference.
                stored = deepcopy(record)
                # Persist the canonical id so an id-less payload stays queryable.
                stored[id_field] = record_id
                stored["tenant_id"] = tenant_id
                records[idx] = stored
                self._commit(file_path, data, [["put_row", self._resolve(collection)[1], id_field,
                                                record_id, tenant_id, stored]])
                return deepcopy(stored)
        return None

    @_locked
    def delete(
        self,
        collection: str,
        record_id: str,
        *,
        tenant_id: str = DEFAULT_TENANT,
        id_field: str = "id",
    ) -> bool:
        data, records, file_path, _ = self._load_list(collection)
        for idx, rec in enumerate(records):
            if rec.get(id_field) == record_id and _tenant_of(rec) == tenant_id:
                del records[idx]
                self._commit(file_path, data, [["del_row", self._resolve(collection)[1], id_field,
                                                record_id, tenant_id]])
                return True
        return False

    @_locked
    def append(self, collection: str, record: dict, *, tenant_id: str = DEFAULT_TENANT,
               expected_head: int, id_field: str = "id") -> int:
        if id_field not in record:
            raise ValueError(f"record must include the id field {id_field!r} on append")
        data, records, file_path, list_key = self._load_list(collection)
        if _head(records, tenant_id)[1] != expected_head:
            raise ConflictError(f"{collection}: the head of tenant {tenant_id!r} moved")
        stored = dict(record)
        stored["tenant_id"] = tenant_id
        records.append(stored)
        self._commit(file_path, data, [["append", list_key, stored]])
        return len(records)

    @_locked
    def last(self, collection: str, *, tenant_id: str = DEFAULT_TENANT):
        """The tenant's last record (copied) and its head, walking from the tail
        so the single-tenant default is O(1) (issue #108)."""
        row, head = _head(self._load_list(collection)[1], tenant_id)
        return deepcopy(row), head

    def scan(self, collection: str, *, tenant_id: str = DEFAULT_TENANT, cursor=None, limit: int = 100):
        """Rows carry no sequence number in the file format, so the cursor names
        records instead of a position: the ids of the page just returned and
        of the next record. The next page starts after the newest of them that
        still exists, so deletes and updates between pages never skip or
        repeat a record.

        ponytail: if every record of a page and the record after it are
        deleted between two calls, the cursor falls back to the old position.
        """
        field = ID_FIELDS.get(collection)
        key = self._resolve(collection)[1]
        rows = self._unlocked_document(collection).get(key, [])  # read-only: no lock while unchanged
        mine = [r for r in rows if _tenant_of(r) == tenant_id]
        start = _resume(mine, cursor, field)
        page = mine[start:start + limit]
        if start + limit >= len(mine):
            return deepcopy(page), None
        state = {"p": start + len(page), "a": [_anchor(r, field) for r in reversed(page)],
                 "n": _anchor(mine[start + limit], field)}
        return deepcopy(page), base64.urlsafe_b64encode(json.dumps(state).encode()).decode()

    def erase(self, collection: str, record_id: str, *, tenant_id: str = DEFAULT_TENANT,
              id_field: str = "id") -> bool:
        key = self._resolve(collection)[1]

        def scrub(document):
            rows = document.get(key, [])
            kept = [r for r in rows if not (isinstance(r, dict) and r.get(id_field) == record_id
                                            and _tenant_of(r) == tenant_id)]
            document[key] = kept
            return document, {"erased": len(rows) - len(kept)}

        return self.erase_from_document(collection, scrub)["erased"] > 0

    @_locked
    def partitions(self):
        out = []
        for document in DOCUMENTS:
            path = self._path(document)
            if path.exists() or _journal_path(path).exists():
                doc = self._cached_document(path, deepcopy(DOCUMENTS[document]))
                out.extend((tenant, document) for tenant in split_by_tenant(doc))
        return out

    @_locked
    def load_partition(self, tenant_id: str, document: str) -> dict:
        doc = self._cached_document(self._path(document), deepcopy(DOCUMENTS[document]))
        return deepcopy(split_by_tenant(doc).get(tenant_id, {}))

    @_locked
    def import_partition(self, tenant_id: str, document: str, data: dict) -> None:
        """Merge one tenant's rows into the one-file document (rows after the
        rows already there, so each tenant keeps its order)."""
        path = self._path(document)
        doc = self._cached_document(path, deepcopy(DOCUMENTS[document]))
        for key, value in data.items():
            if key in INTERNAL_KEYS:
                continue
            if isinstance(value, list) and isinstance(doc.get(key, []), list):
                doc.setdefault(key, []).extend(deepcopy(value))
            elif doc.get(key) in (None, {}, []) or doc.get(key) == value:
                doc[key] = deepcopy(value)
            else:
                raise ValueError(f"{document}.{key} of tenant {tenant_id!r} cannot be merged "
                                 "into the one-file layout")
        self._save_folded(path, doc)

    @_locked
    def recovery_documents(self, collection: str):
        """Read recovery documents for erasure planning; refuse unreadable copies."""
        file_path, _, _ = self._resolve(collection)
        documents = []
        backup = file_path.with_suffix(".json.bak")
        if backup.exists():
            with backup.open("r", encoding="utf-8") as stream:
                documents.append(json.load(stream))
        for quarantined in file_path.parent.glob(file_path.stem + ".corrupted.*"):
            try:
                with quarantined.open("r", encoding="utf-8") as stream:
                    documents.append(json.load(stream))
            except (OSError, ValueError):
                continue  # unparseable by construction; erasure deletes it
        return documents

    @_locked
    def erase_from_document(self, collection: str, scrub):
        """Apply erasure to the live document and local recovery copies.

        A scrubber returns (sanitized document, live removal counts). Unreadable
        recovery copies raise an error rather than silently claiming erasure.
        """
        file_path, _, default = self._resolve(collection)
        for repository in tuple(_FILE_REPOSITORIES):
            repository.flush()
        # Fold the journal in first: it holds records the scrub must reach, and
        # deleting it with the compaction leaves no copy of erased data behind.
        self.compact(collection)
        live = config._safe_load(file_path, default)
        clean_live, counts = scrub(deepcopy(live))
        try:
            backup = file_path.with_suffix(".json.bak")
            if backup.exists():
                with backup.open("r", encoding="utf-8") as stream:
                    recovered = json.load(stream)
                clean_recovery, _ = scrub(recovered)
                config._atomic_write_json(backup, clean_recovery)
            # Quarantined copies are never read back for recovery, so removing
            # them loses nothing and is the only way to erase their contents.
            for quarantined in file_path.parent.glob(file_path.stem + ".corrupted.*"):
                quarantined.unlink()
            config._atomic_write_json(file_path, clean_live)
        finally:
            for repository in tuple(_FILE_REPOSITORIES):
                repository._doc_cache.pop(str(file_path), None)
                repository._wal_pos.pop(str(file_path), None)
                repository._dirty.discard(str(file_path))
        return counts
