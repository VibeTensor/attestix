"""Pluggable persistence for Attestix.

The services read and write through one configured :class:`Repository`
(``config._repo()`` and :func:`default_repository` return the same instance).
Select it with ``[storage]`` in ``attestix.toml`` or ``ATTESTIX_STORAGE`` /
``ATTESTIX_STORAGE_URL`` (environment wins); see docs/storage.md.

Backends: ``file`` (default, the JSON files under the data directory),
``memory``, ``sqlite``, ``postgres``, ``s3``, ``azure``, ``gcs``. Credentials are
only accepted as ``env:NAME`` references; unknown backends or keys are errors.
"""

import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from attestix.storage.repository import DEFAULT_TENANT, ConflictError, Repository
from attestix.storage.file_repository import FileRepository
from attestix.storage.memory_repository import MemoryRepository
from attestix.storage.partitioned import ObjectRepository, SqlRepository

# Submodule re-exports for `from attestix.storage.X import Y` parity.
from attestix.storage import repository
from attestix.storage import file_repository
from attestix.storage import memory_repository

__all__ = [
    "Repository",
    "FileRepository",
    "MemoryRepository",
    "SqlRepository",
    "ObjectRepository",
    "ConflictError",
    "DEFAULT_TENANT",
    "select_repository",
    "open_spec",
    "default_repository",
    "redact",
    "repository",
    "file_repository",
    "memory_repository",
]

#: Keys each backend accepts in ``[storage]`` (besides ``backend``).
BACKEND_KEYS = {
    "file": {"path"},
    "memory": set(),
    "sqlite": {"path", "url"},
    "postgres": {"url", "password", "schema", "ca_file", "pool"},
    "s3": {"url", "endpoint", "region", "access_key_id", "secret_access_key", "allow_http", "single_writer"},
    "azure": {"url", "account", "access_key", "endpoint", "use_emulator", "allow_http", "single_writer"},
    "gcs": {"url", "service_account_key", "single_writer"},
}
ALLOWED_KEYS = {"backend"}.union(*BACKEND_KEYS.values())
#: Values that may only be given as ``env:NAME`` references.
SECRET_KEYS = {"password", "access_key_id", "secret_access_key", "access_key", "service_account_key"}
_SCHEMES = {"s3": ("s3",), "azure": ("az", "azure", "abfs"), "gcs": ("gs", "gcs")}
_BOOLS = {"allow_http", "use_emulator", "single_writer"}


def default_repository() -> Repository:
    """The configured Repository shared by every service."""
    from attestix import config

    return config._repo()


#: libpq conninfo ``password=...`` / ``sslpassword=...`` (quoted or bare).
_CONNINFO_SECRET = re.compile(r"(?i)(\b\w*password\s*=\s*)('(?:[^'\\]|\\.)*'|\S+)")


def _secrets_in(url: str) -> list:
    """Every password a Postgres URL or conninfo string carries: user info,
    query parameters such as ``password`` or ``sslpassword``, conninfo pairs."""
    text = str(url)
    if "://" not in text:
        return [m.group(2).strip("'") for m in _CONNINFO_SECRET.finditer(text)]
    try:
        parts = urlsplit(text)
    except ValueError:
        return [text]
    found = [parts.password] if parts.password else []
    found += [v for k, v in parse_qsl(parts.query, keep_blank_values=True) if "password" in k.lower() and v]
    return found


def redact(url: str) -> str:
    """``url`` with every password replaced by ``***`` (user info, query
    parameters, libpq conninfo pairs), for messages, ``describe()`` and reports."""
    text = str(url)
    if "://" not in text:
        return _CONNINFO_SECRET.sub(lambda m: m.group(1) + "***", text)
    try:
        parts = urlsplit(text)
    except ValueError:
        return "(unparseable URL)"
    netloc = parts.netloc
    if parts.password is not None:
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        netloc = f"{parts.username or ''}:***@{host}"
    query = "&".join(
        pair.split("=", 1)[0] + "=***" if "password" in unquote(pair.split("=", 1)[0]).lower() else pair
        for pair in parts.query.split("&")
    ) if parts.query else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _scrubbed(message: str, url: str) -> str:
    """An error message with any password from ``url`` taken out."""
    for secret in _secrets_in(url):
        message = message.replace(secret, "***")
    return message


def _settings_error(msg: str):
    from attestix.settings import SettingsError

    return SettingsError(msg)


def _table_from_environment() -> dict:
    from attestix import settings

    table = dict(settings.section("storage", ALLOWED_KEYS))
    if os.environ.get("ATTESTIX_STORAGE", "").strip():
        table["backend"] = os.environ["ATTESTIX_STORAGE"].strip().lower()
    if os.environ.get("ATTESTIX_STORAGE_URL", "").strip():
        table["url"] = os.environ["ATTESTIX_STORAGE_URL"].strip()
        table["_url_from_env"] = True
    return table


def _bucket(backend: str, url: str):
    parts = urlsplit(url)
    if parts.scheme not in _SCHEMES[backend] or not parts.netloc:
        raise _settings_error(f"[storage] url for {backend} must look like {_SCHEMES[backend][0]}://bucket/prefix")
    return parts.netloc, parts.path.strip("/")


def select_repository(options: Optional[dict] = None, *, read_only: bool = False) -> Repository:
    """Build the Repository a ``[storage]`` table describes.

    With no ``options``, reads ``attestix.toml`` and the environment. Raises
    :class:`attestix.settings.SettingsError` for an unknown backend or key, a
    literal secret, or a URL holding a password outside the environment.
    ``read_only`` (migration sources) skips anything that writes at open: the
    file backend's torn-line repair and the object store's write probe.
    """
    from attestix import config, settings

    table = dict(_table_from_environment() if options is None else options)
    url_from_env = table.pop("_url_from_env", False)
    backend = str(table.pop("backend", "file")).strip().lower()
    if backend not in BACKEND_KEYS:
        raise _settings_error(f"unknown storage backend {backend!r}; expected one of {sorted(BACKEND_KEYS)}")
    unknown = sorted(set(table) - BACKEND_KEYS[backend])
    if unknown:
        raise _settings_error(f"[storage] key(s) {unknown} do not apply to backend {backend!r}")
    for key in SECRET_KEYS & set(table):
        table[key] = settings.resolve_ref(table[key], f"[storage] {key}")
    for key in _BOOLS & set(table):
        if not isinstance(table[key], bool):
            raise _settings_error(f"[storage] {key} must be true or false")
    url = table.get("url")
    if url is not None and not url_from_env and _secrets_in(str(url)):
        raise _settings_error(f"[storage] url {redact(str(url))} holds a password; "
                              'set password = "env:NAME" (or ATTESTIX_STORAGE_URL) instead')

    if backend == "file":
        return FileRepository(data_dir=table.get("path"), read_only=read_only)
    if backend == "memory":
        return MemoryRepository()

    from attestix_core import storage as native

    if backend == "sqlite":
        path = table.get("path")
        if url is not None:
            parts = urlsplit(url)
            if parts.scheme != "sqlite":
                raise _settings_error("[storage] url for sqlite must look like sqlite:///absolute/path.db")
            path = parts.path if not parts.netloc else f"/{parts.netloc}{parts.path}"
            if os.name == "nt" and re.match(r"/[A-Za-z]:", path):
                path = path[1:]  # sqlite:///C:/dir/a.db names C:/dir/a.db on Windows
        path = str(path or Path(config.DATA_DIR) / "attestix.sqlite3")
        return SqlRepository(native.open_sqlite(path), name=f"sqlite:{path}")
    if backend == "postgres":
        if not url:
            raise _settings_error("[storage] backend postgres needs url (or ATTESTIX_STORAGE_URL)")
        try:
            store = native.open_postgres(url, table.get("password"), table.get("schema"), table.get("ca_file"),
                                         int(table.get("pool", 4)))
        except native.StorageError as e:
            raise RuntimeError(_scrubbed(f"postgres storage at {redact(url)}: {e}", url)) from None
        repo = SqlRepository(store, name=redact(url))
        repo.store_id = f"{repo.describe()}#{table.get('schema') or ''}"  # the witness file tells schemas apart
        return repo

    if not url:
        raise _settings_error(f"[storage] backend {backend} needs url ({_SCHEMES[backend][0]}://bucket/prefix)")
    bucket, prefix = _bucket(backend, url)
    opts = {k: (str(v).lower() if isinstance(v, bool) else str(v)) for k, v in table.items()
            if k not in ("url", "single_writer")}
    opts["container" if backend == "azure" else "bucket"] = bucket
    try:
        blobs = native.open_object(backend, opts)
    except native.StorageError as e:
        raise RuntimeError(f"{backend} storage at {url}: {e}") from None
    return ObjectRepository(blobs, prefix=prefix, single_writer=bool(table.get("single_writer")),
                            name=f"{_SCHEMES[backend][0]}://{bucket}/{prefix}", probe=not read_only)


def open_spec(spec: str, *, read_only: bool = False) -> Repository:
    """A Repository from a command-line spec: a TOML file with a ``[storage]``
    table, or a URL (``file:///dir``, ``sqlite:///path``, ``postgres://...``,
    ``s3://``, ``az://``, ``gs://``). Command lines are visible to other users,
    so a URL with a password is refused: use a TOML file with ``env:`` refs."""
    from attestix import settings

    if spec.endswith(".toml"):
        return select_repository(dict(settings.section("storage", ALLOWED_KEYS, Path(spec))), read_only=read_only)
    if spec == "memory":
        return select_repository({"backend": "memory"}, read_only=read_only)
    if _secrets_in(spec):
        raise _settings_error(f"{redact(spec)}: do not put a password on the command line; "
                              'use a TOML file with password = "env:NAME"')
    parts = urlsplit(spec)
    if parts.scheme == "file":
        return select_repository({"backend": "file", "path": parts.path or parts.netloc}, read_only=read_only)
    if parts.scheme == "sqlite":
        return select_repository({"backend": "sqlite", "url": spec}, read_only=read_only)
    if parts.scheme in ("postgres", "postgresql"):
        return select_repository({"backend": "postgres", "url": spec}, read_only=read_only)
    for backend, schemes in _SCHEMES.items():
        if parts.scheme in schemes:
            return select_repository({"backend": backend, "url": spec}, read_only=read_only)
    raise _settings_error(f"{spec!r} is not a storage URL or a .toml file")
