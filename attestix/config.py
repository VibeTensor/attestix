"""Configuration management for Attestix MCP server."""

import json
import os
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
BLOCKCHAIN_CONFIG_FILE = DATA_DIR / ".blockchain_config.json"
LOG_FILE = DATA_DIR / "attestix_errors.log"
SIGNING_KEY_FILE = DATA_DIR / ".signing_key.json"

load_dotenv(ENV_FILE)

# The services always use the file store and the in-process signing key, so any
# other backend setting would be silently ignored. Refuse it at startup instead.
# ponytail: drop an entry here once the services honour select_repository /
# select_signer for that backend.
_SUPPORTED_BACKENDS = {
    "ATTESTIX_SIGNER": ("inprocess", "in_process", "in-process", "ed25519"),
}
for _name, _allowed in _SUPPORTED_BACKENDS.items():
    _value = (os.environ.get(_name) or "").strip()
    if _value and _value.lower() not in _allowed:
        raise RuntimeError(
            f"{_name}={_value!r} is not supported: this Attestix release has no such "
            f"backend and would ignore the setting. Unset {_name} or set it to "
            f"{_allowed[0]!r}. Postgres storage and KMS signing are not available; "
            "pass your own Repository or Signer to the services in code instead."
        )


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
STATUS_LIST_URL = _get_env("ATTESTIX_STATUS_LIST_URL", default=STATUS_LIST_URL_DEFAULT)

# UAIT defaults
UAIT_VERSION = "0.1.0"
DEFAULT_EXPIRY_DAYS = int(_get_env("DEFAULT_EXPIRY_DAYS", default="365"))

# Not-before checks (a delegation's ``nbf`` and ``iat``, a credential's
# ``issuanceDate`` and ``validFrom``) allow this much clock drift, the same in
# every Attestix SDK. Expiry has no tolerance.
CLOCK_TOLERANCE_SECONDS = 60


# --- Safe JSON storage helpers ---


@contextmanager
def storage_transaction():
    """Serialize storage operations across threads and processes (and hosts,
    where the configured backend can): delegates to its ``transaction()``.

    This synchronous context must never span an asynchronous await.
    It provides isolation, not rollback of writes to multiple collections.
    """
    with _repo().transaction():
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


@storage_transactional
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


@storage_transactional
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


def apply_ops(collection: str, ops: list, guard=None) -> None:
    """Record-level write: journal operations on one document, applied atomically."""
    _repo().apply_ops(collection, ops, guard=guard)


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
