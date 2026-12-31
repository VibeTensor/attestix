"""Configuration management for Attestix MCP server."""

import json
import logging
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from functools import wraps
from threading import Lock
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from filelock import FileLock

PROJECT_DIR = Path(__file__).parent

# Data directory: use ATTESTIX_DATA_DIR env var, or ~/.attestix/ by default.
# This ensures fresh installs start with empty data (no demo artifacts)
# and avoids writing into the package install location (site-packages).
_data_dir_env = os.environ.get("ATTESTIX_DATA_DIR")
if _data_dir_env:
    DATA_DIR = Path(_data_dir_env)
else:
    DATA_DIR = Path.home() / ".attestix"
DATA_DIR.mkdir(parents=True, exist_ok=True)

ENV_FILE = PROJECT_DIR / ".env"
IDENTITIES_FILE = DATA_DIR / "identities.json"
REPUTATION_FILE = DATA_DIR / "reputation.json"
DELEGATIONS_FILE = DATA_DIR / "delegations.json"
COMPLIANCE_FILE = DATA_DIR / "compliance.json"
CREDENTIALS_FILE = DATA_DIR / "credentials.json"
# VC 2.0 revocation list state (allocated and revoked indexes), kept apart from
# credentials.json so issuance appends instead of rewriting the store (#108).
STATUS_LIST_FILE = DATA_DIR / "status_list.json"
PROVENANCE_FILE = DATA_DIR / "provenance.json"
ANCHORS_FILE = DATA_DIR / "anchors.json"
# v0.4.0 extensibility layer (US2 structured audit events, US3 idempotency keys).
# Both are file-backed by default through the same FileRepository as every other
# collection, so the self-host default needs no new services.
AUDIT_FILE = DATA_DIR / "audit.json"
IDEMPOTENCY_FILE = DATA_DIR / "idempotency.json"
# 0.7.0: the pre-action check ledger document (used by multi-host backends; empty on files).
POLICY_FILE = DATA_DIR / "policy.json"
BLOCKCHAIN_CONFIG_FILE = DATA_DIR / ".blockchain_config.json"
LOG_FILE = DATA_DIR / "attestix_errors.log"
SIGNING_KEY_FILE = DATA_DIR / ".signing_key.json"

load_dotenv(ENV_FILE)


def _get_env(key: str, default: Optional[str] = None) -> Optional[str]:
    return os.getenv(key, default)


# Universal Resolver endpoint (for DID resolution)
UNIVERSAL_RESOLVER_URL = _get_env(
    "UNIVERSAL_RESOLVER_URL",
    default="https://dev.uniresolver.io/1.0/identifiers/",
)

# Public URL of this instance's signed revocation list (VC 2.0 credentials name
# it in credentialStatus). Set it to an https URL verifiers can reach; the
# default only works on the machine running the REST API.
STATUS_LIST_URL_DEFAULT = "http://127.0.0.1:8000/v1/status-lists/revocation"
# Set but empty (common in .env and compose files) means unset.
STATUS_LIST_URL = _get_env("ATTESTIX_STATUS_LIST_URL") or STATUS_LIST_URL_DEFAULT
if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/?#]+\S*", STATUS_LIST_URL):
    # ponytail: a warning in 0.6.x, as 0.6.0 took any value; 0.7.0 refuses it at startup.
    logging.getLogger(__name__).warning(
        "ATTESTIX_STATUS_LIST_URL is not an absolute URL without whitespace: outside verifiers "
        "cannot fetch the status list VC 2.0 credentials name. Set an absolute https URL; "
        "Attestix 0.7.0 will refuse this value."
    )

# UAIT defaults
UAIT_VERSION = "0.1.0"
DEFAULT_EXPIRY_DAYS = int(_get_env("DEFAULT_EXPIRY_DAYS", default="365"))

# Not-before checks (a delegation's ``nbf`` and ``iat``, a credential's
# ``issuanceDate`` and ``validFrom``) allow this much clock drift, the same in
# every Attestix SDK. Expiry has no tolerance.
CLOCK_TOLERANCE_SECONDS = 60


# --- Safe JSON storage helpers ---


@contextmanager
def storage_transaction(scope: str = "global"):
    """The configured backend's ``transaction(scope)``.

    File backend: one lock per data directory, across threads and processes
    (every read-modify-write is serialized). SQL and object backends: the
    ``global`` scope takes no lock, because every write is a compare-and-set
    (chain heads, records, erasure); a named scope is an exclusive lock across
    processes and hosts. Never span an asynchronous await; no rollback.
    """
    with _repo().transaction(scope):
        yield


@contextmanager
def data_dir_lock():
    """Exclusive across threads and processes for local files in the data
    directory (signing keys, key history), whatever the storage backend."""
    from attestix.storage.file_repository import FileRepository

    with FileRepository(data_dir=DATA_DIR).transaction():
        yield


def storage_transactional(method):
    """Keep a synchronous read-modify-write operation under one storage lock."""
    @wraps(method)
    def wrapped(*args, **kwargs):
        with storage_transaction():
            return method(*args, **kwargs)
    return wrapped


class StorageCorruptionError(RuntimeError):
    """Raised when a stored JSON document exists but cannot be parsed.

    Falling back to an older copy or to an empty document would silently drop
    the newest writes, including revocations, so the file is left in place.
    """


def _atomic_write_json(filepath: Path, data: dict):
    """Write atomically, owner-only on POSIX, without keeping a recovery copy."""
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=filepath.parent,
            prefix=filepath.name + ".", suffix=".tmp", delete=False,
        ) as stream:
            temp_path = Path(stream.name)
            json.dump(data, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, filepath)
        temp_path = None
        # Persist the rename so an erased document cannot reappear after power loss.
        if hasattr(os, "O_DIRECTORY"):
            dir_fd = os.open(filepath.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def _safe_load(filepath: Path, default: dict) -> dict:
    """Load JSON with file locking; refuse to guess when the file is corrupt."""
    lock = FileLock(str(filepath) + ".lock", timeout=5)
    with lock:
        if not filepath.exists():
            return default.copy()
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return json.load(f)
        except ValueError as e:
            raise StorageCorruptionError(
                f"{filepath} is not valid JSON. Restore it from your own backup, or "
                f"compare it with {filepath.stem}.json.bak, which is one write older "
                "and may be missing the latest revocation."
            ) from e


def _safe_save(filepath: Path, data: dict):
    """Save JSON with file locking and atomic write."""
    lock = FileLock(str(filepath) + ".lock", timeout=5)
    with lock:
        # Backup existing file
        if filepath.exists():
            backup = filepath.with_suffix(".json.bak")
            shutil.copy2(str(filepath), str(backup))
        # Write to temp file, then atomic rename
        temp = filepath.with_suffix(".json.tmp")
        with open(temp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        temp.replace(filepath)


# --- The configured Repository behind the public load_*/save_* shims ---
#
# Every service reads and writes through one Repository chosen by [storage] in
# attestix.toml or ATTESTIX_STORAGE (default: the JSON files in DATA_DIR). It is
# built lazily, so test monkeypatching of DATA_DIR and the *_FILE paths still
# applies, and storage.default_repository() returns this same instance. Service
# write paths use apply_ops (record operations); save_* rewrite a whole
# document and remain for external callers, import and migration only.

_repository = None
_repository_lock = Lock()


def _repo():
    """The configured Repository (lazy, cycle-safe)."""
    global _repository
    if _repository is None:
        with _repository_lock:
            if _repository is None:
                from attestix.storage import select_repository
                _repository = select_repository()
    return _repository


@contextmanager
def use_repository(repository):
    """Route every service through ``repository`` inside the block."""
    global _repository
    saved, _repository = _repository, repository
    try:
        yield repository
    finally:
        _repository = saved


def apply_ops(collection: str, ops: list, guard=None, tenant_id=None) -> None:
    """Record-level write: journal operations on one document, applied atomically."""
    _repo().apply_ops(collection, ops, guard=guard, tenant_id=tenant_id)




def update_record(collection: str, record_id, mutate, *, id_field: str):
    """Compare-and-swap read-modify-write of the first record whose
    ``id_field`` equals ``record_id`` (document tenant): ``mutate(copy)``
    returns the new record or None to leave it. A concurrent change makes the
    swap lose; the record is then read again and ``mutate`` runs again, so no
    update is ever lost. Returns ``(old, new)`` or None when absent."""
    from copy import deepcopy

    from attestix.storage.repository import CAS_RETRIES, ConflictError, backoff, resolve

    key = resolve(collection)[1]
    repo = _repo()
    for attempt in range(CAS_RETRIES):
        old = repo.get(collection, record_id, id_field=id_field)
        if old is None:
            return None
        new = mutate(deepcopy(old))
        if new is None:
            return old, None
        try:
            repo.apply_ops(collection, [["swap", key, old, new]])
            return old, new
        except ConflictError:
            backoff(attempt)
    raise ConflictError(f"{collection} {record_id}: kept changing during the update")


def peek_document(collection: str, read):
    """Return ``read(document)`` for the document, under the storage lock.

    For hot read-only lookups such as verifier revocation checks: ``load_*``
    deep-copies the whole document on every call. ``read`` must not mutate the
    document or keep any part of it.
    """
    with storage_transaction():
        return read(_repo().peek_document(collection))


# --- Identity storage ---

def load_identities() -> dict:
    return _repo().load_document("identities")


def save_identities(data: dict):
    _repo().save_document("identities", data)


# --- Reputation storage ---

def load_reputation() -> dict:
    return _repo().load_document("reputation")


def save_reputation(data: dict):
    _repo().save_document("reputation", data)


# --- Delegation storage ---

def load_delegations() -> dict:
    return _repo().load_document("delegations")


def save_delegations(data: dict):
    _repo().save_document("delegations", data)


# --- Compliance storage ---

def load_compliance() -> dict:
    return _repo().load_document("compliance")


def save_compliance(data: dict):
    _repo().save_document("compliance", data)


# --- Credential storage ---

def load_credentials() -> dict:
    return _repo().load_document("credentials")


def save_credentials(data: dict):
    _repo().save_document("credentials", data)


def append_credential(credential: dict) -> dict:
    """Append one credential to the store without a full load+rewrite.

    Performance shim for the issuance hot path (issue #108): a pure append avoids
    the O(N) deep copy that ``load_credentials() -> append -> save_credentials()``
    incurs on every call. The on-disk ``{"credentials": [...]}`` shape is
    unchanged (the record is written verbatim, no tenant tagging).
    """
    return _repo().append_to_document("credentials", credential)


def load_status_list() -> dict:
    return _repo().load_document("status_list")


def save_status_list(data: dict):
    _repo().save_document("status_list", data)


# --- Provenance storage ---

def load_provenance() -> dict:
    return _repo().load_document("provenance")


def save_provenance(data: dict):
    _repo().save_document("provenance", data)


# --- Anchor storage ---

def load_anchors() -> dict:
    return _repo().load_document("anchors")


def save_anchors(data: dict):
    _repo().save_document("anchors", data)
