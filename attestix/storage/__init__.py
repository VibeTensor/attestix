"""Pluggable persistence for Attestix (v0.4.0 extensibility layer).

This package introduces the :class:`Repository` seam so the service layer can
read/write through an abstraction instead of calling ``config.load_*`` /
``config.save_*`` directly. The default install resolves to the file-backed
:class:`FileRepository`, which reproduces v0.3.0 on-disk behavior exactly.

No Postgres adapter ships with Attestix: the ``[pg]`` extra installs the client
library only. The services always use the file store; to use another backend,
pass your own :class:`Repository` to them in code. ``attestix.config`` refuses
``ATTESTIX_STORAGE`` values other than ``file`` at startup, because the services
would otherwise ignore them silently.
"""

import os
from typing import Optional

from attestix.storage.repository import DEFAULT_TENANT, Repository
from attestix.storage.file_repository import FileRepository
from attestix.storage.memory_repository import MemoryRepository

# Submodule re-exports for `from attestix.storage.X import Y` parity.
from attestix.storage import repository
from attestix.storage import file_repository
from attestix.storage import memory_repository

__all__ = [
    "Repository",
    "FileRepository",
    "MemoryRepository",
    "DEFAULT_TENANT",
    "select_repository",
    "default_repository",
    "repository",
    "file_repository",
    "memory_repository",
]

# Process-wide default instance. The FileRepository is stateless (it resolves
# config paths lazily on each call) so a single shared instance is safe and keeps
# the default path allocation-free.
_DEFAULT = FileRepository()


def default_repository() -> Repository:
    """Return the shared default (file-backed) Repository."""
    return _DEFAULT


def select_repository(config: Optional[dict] = None) -> Repository:
    """Return the configured Repository, defaulting to :class:`FileRepository`.

    Selection precedence:

    1. ``config["storage"]`` if a ``config`` mapping is supplied.
    2. The ``ATTESTIX_STORAGE`` environment variable.
    3. Default: ``"file"`` -> :class:`FileRepository` (v0.3.0 behavior).

    Recognized values:

    - ``"file"`` (default) -> :class:`FileRepository`.
    - ``"memory"`` -> :class:`MemoryRepository` (volatile; tests / smoke).
    - ``"postgres"`` / ``"pg"`` -> reserved; no Postgres adapter ships yet, so this raises.
    """
    choice = None
    if config:
        choice = config.get("storage")
    if choice is None:
        choice = os.environ.get("ATTESTIX_STORAGE")
    if choice is None:
        choice = "file"
    choice = str(choice).strip().lower()

    if choice == "file":
        return default_repository()
    if choice == "memory":
        return MemoryRepository()
    if choice in ("postgres", "pg"):
        try:
            from attestix.storage.pg_repository import PgRepository  # noqa: F401
        except ImportError as exc:  # pragma: no cover - exercised only with extra
            raise ImportError(
                "No Postgres repository ships with Attestix. "
                "Implement attestix.storage.Repository, or use file storage."
            ) from exc
        return PgRepository(config or {})

    raise ValueError(
        f"Unknown ATTESTIX_STORAGE value {choice!r}. "
        "Expected one of: file, memory, postgres."
    )
