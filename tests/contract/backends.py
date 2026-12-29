"""Repository factories for the conformance suite, one per adapter.

Infrastructure adapters run when their environment variable is set and are
skipped with the variable's name otherwise:

- ``ATTESTIX_TEST_PG_URL``: libpq URL of a non-superuser, NOBYPASSRLS role.
- ``ATTESTIX_TEST_S3_ENDPOINT`` (+ ``_BUCKET``, ``_KEY``, ``_SECRET``): MinIO or S3.
- ``ATTESTIX_TEST_AZURE``: set to 1 with ``AZURITE_BLOB_STORAGE_URL`` (Azurite)
  and ``ATTESTIX_TEST_AZURE_KEY``; container ``attestix`` must exist.
- ``ATTESTIX_TEST_GCS_URL``: fake-gcs-server base URL; bucket ``attestix``. No
  GCS emulator enforces ifGenerationMatch (fake-gcs-server accepts a second
  create and returns no generation, so the adapter refuses it), so GCS runs
  with ``single_writer = true``: its I/O path is tested, its conditional
  writes are not, and the cross-writer tests skip for it.

Every factory call returns a repository over fresh, empty storage; ``reopen``
returns a second instance over the same storage (another process or host).
"""

import json
import os
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest

from attestix.storage import FileRepository, MemoryRepository, select_repository

PERSISTENT = ["file", "sqlite", "postgres", "s3", "azure", "gcs"]
ALL = ["memory", *PERSISTENT]


def _need(var):
    if not os.environ.get(var):
        pytest.skip(f"{var} is not set: start the backend container to run this adapter")


def options(name, tmp_path):
    """A ``[storage]`` table for fresh storage of adapter ``name``."""
    tag = uuid.uuid4().hex[:12]
    if name == "file":
        path = tmp_path / f"files-{tag}"
        path.mkdir()
        return {"backend": "file", "path": str(path)}
    if name == "memory":
        return {"backend": "memory"}
    if name == "sqlite":
        return {"backend": "sqlite", "path": str(tmp_path / f"db-{tag}.sqlite3")}
    if name == "postgres":
        _need("ATTESTIX_TEST_PG_URL")
        parts = urlsplit(os.environ["ATTESTIX_TEST_PG_URL"])
        os.environ["ATTESTIX_TEST_PG_PASSWORD"] = parts.password or ""
        url = urlunsplit(parts._replace(netloc=f"{parts.username}@{parts.hostname}" + (f":{parts.port}" if parts.port else "")))
        return {"backend": "postgres", "url": url, "password": "env:ATTESTIX_TEST_PG_PASSWORD", "schema": f"c_{tag}"}
    if name == "s3":
        _need("ATTESTIX_TEST_S3_ENDPOINT")
        return {"backend": "s3", "url": f"s3://{os.environ.get('ATTESTIX_TEST_S3_BUCKET', 'attestix')}/{tag}",
                "endpoint": os.environ["ATTESTIX_TEST_S3_ENDPOINT"], "region": "us-east-1", "allow_http": True,
                "access_key_id": "env:ATTESTIX_TEST_S3_KEY", "secret_access_key": "env:ATTESTIX_TEST_S3_SECRET"}
    if name == "azure":
        _need("ATTESTIX_TEST_AZURE")
        return {"backend": "azure", "url": f"az://attestix/{tag}", "use_emulator": True, "allow_http": True,
                "account": "devstoreaccount1", "access_key": "env:ATTESTIX_TEST_AZURE_KEY"}
    if name == "gcs":
        _need("ATTESTIX_TEST_GCS_URL")
        key = json.dumps({"gcs_base_url": os.environ["ATTESTIX_TEST_GCS_URL"], "disable_oauth": True,
                          "client_email": "", "private_key": "", "private_key_id": ""})
        os.environ["ATTESTIX_TEST_GCS_KEY"] = key
        return {"backend": "gcs", "url": f"gs://attestix/{tag}", "service_account_key": "env:ATTESTIX_TEST_GCS_KEY",
                "single_writer": True}
    raise KeyError(name)


def build(name, tmp_path):
    """``(repository, reopen)`` for adapter ``name``."""
    if name == "memory":
        repo = MemoryRepository()
        return repo, lambda: repo  # one process only: the same store
    opts = options(name, tmp_path)
    if name == "file":
        return FileRepository(data_dir=opts["path"]), lambda: FileRepository(data_dir=opts["path"])
    return select_repository(dict(opts)), lambda: select_repository(dict(opts))


def skip_single_writer(repo):
    if getattr(repo, "_single", False):
        pytest.skip("single_writer store (GCS emulator without conditional writes): no cross-writer guarantee")
