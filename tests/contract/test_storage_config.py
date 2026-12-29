"""ATTESTIX_STORAGE / [storage] selection: real backends, strict keys,
secrets only by env: reference and never echoed."""

from contextlib import contextmanager

import pytest

from attestix import config, storage
from attestix.settings import SettingsError
from attestix.storage import FileRepository, MemoryRepository, SqlRepository, select_repository


def test_default_is_the_file_store_shared_by_every_caller():
    repo = config._repo()
    assert isinstance(repo, FileRepository)
    assert storage.default_repository() is repo


def test_environment_selects_the_backend(monkeypatch, tmp_attestix):
    monkeypatch.setenv("ATTESTIX_STORAGE", "memory")
    assert isinstance(select_repository(), MemoryRepository)
    monkeypatch.setenv("ATTESTIX_STORAGE", "sqlite")
    repo = select_repository()
    assert isinstance(repo, SqlRepository)
    assert (tmp_attestix / "attestix.sqlite3").exists()


def test_config_file_selects_the_backend(monkeypatch, tmp_attestix):
    monkeypatch.delenv("ATTESTIX_STORAGE", raising=False)
    (tmp_attestix / "attestix.toml").write_text(f'[storage]\nbackend = "sqlite"\npath = "{(tmp_attestix / "x.db").as_posix()}"\n')
    assert config._repo().describe().endswith("x.db")
    # The environment wins; keys of the file that do not fit it are still errors.
    monkeypatch.setenv("ATTESTIX_STORAGE", "memory")
    with pytest.raises(SettingsError, match="path"):
        select_repository()
    (tmp_attestix / "attestix.toml").write_text('[storage]\nbackend = "memory"\n')
    monkeypatch.setenv("ATTESTIX_STORAGE", "sqlite")
    assert isinstance(select_repository(), SqlRepository)


@pytest.mark.parametrize("table,match", [
    ({"backend": "mongodb"}, "unknown storage backend"),
    ({"backend": "sqlite", "schema": "x"}, "do not apply"),
    ({"backend": "file", "bogus": 1}, "do not apply"),
    ({"backend": "s3", "url": "s3://b/p", "secret_access_key": "AKIAliteral"}, "env:NAME"),
    ({"backend": "s3", "url": "s3://b/p", "allow_http": "yes"}, "true or false"),
    ({"backend": "s3", "url": "http://b/p"}, "s3://bucket/prefix"),
    ({"backend": "postgres"}, "needs url"),
])
def test_invalid_settings_are_errors(table, match):
    with pytest.raises(SettingsError, match=match):
        select_repository(table)


def test_unknown_key_in_the_file_is_an_error(monkeypatch, tmp_attestix):
    (tmp_attestix / "attestix.toml").write_text('[storage]\nbackend = "file"\nnope = 1\n')
    with pytest.raises(SettingsError, match="nope"):
        select_repository()


def test_secrets_never_reach_messages(monkeypatch):
    monkeypatch.setenv("ATX_PG_PASSWORD", "s3cret-value-123")
    with pytest.raises(SettingsError) as e:
        select_repository({"backend": "postgres", "url": "postgres://u:s3cret-value-123@localhost/x"})
    assert "s3cret-value-123" not in str(e.value)
    with pytest.raises(RuntimeError) as e:  # nothing listens on port 1
        select_repository({"backend": "postgres", "url": "postgres://u@127.0.0.1:1/x?sslmode=disable",
                           "password": "env:ATX_PG_PASSWORD"})
    assert "s3cret-value-123" not in str(e.value)
    assert storage.redact("postgres://u:pw@h:5/d?x=1") == "postgres://u:***@h:5/d?x=1"


def test_storage_transaction_delegates_to_the_configured_repository():
    calls = []

    class Recording(MemoryRepository):
        @contextmanager
        def transaction(self, scope="global"):
            calls.append(scope)
            yield

    with config.use_repository(Recording()):
        with config.storage_transaction():
            pass
        config.peek_document("identities", lambda d: d["agents"])
    assert calls == ["global", "global"]


def test_postgres_tls_verify_full_needs_the_ca(monkeypatch):
    """verify-full against a server with a private CA: passes with ca_file,
    fails with the public webpki roots. Needs ATTESTIX_TEST_PG_TLS_URL
    (sslmode=verify-full, no password) and ATTESTIX_TEST_PG_CA."""
    import os

    url, ca = os.environ.get("ATTESTIX_TEST_PG_TLS_URL"), os.environ.get("ATTESTIX_TEST_PG_CA")
    if not url or not ca:
        pytest.skip("ATTESTIX_TEST_PG_TLS_URL / ATTESTIX_TEST_PG_CA not set")
    table = {"backend": "postgres", "url": url, "password": "env:ATTESTIX_TEST_PG_TLS_PASSWORD", "schema": "tls_py"}
    repo = select_repository({**table, "ca_file": ca})
    repo.create("identities", {"agent_id": "a"}, id_field="agent_id")
    assert repo.get("identities", "a", id_field="agent_id")["agent_id"] == "a"
    with pytest.raises(RuntimeError, match="(?i)certificate|tls|unknown issuer"):
        select_repository(table)


LEAK = "hunter2-leak"
PASSWORD_FORMS = [
    f"postgres://u@db.internal/x?password={LEAK}",
    f"postgres://u@db.internal/x?sslmode=disable&sslpassword={LEAK}",
    f"postgresql://u@db.internal/x?PassWord={LEAK}",
    f"postgres://u:{LEAK}@db.internal/x",
    f"host=db.internal user=u password={LEAK} dbname=x",
    f"host=db.internal password = '{LEAK} with space' dbname=x",
]


@pytest.mark.parametrize("url", PASSWORD_FORMS)
def test_literal_password_in_any_form_is_refused_and_never_echoed(url):
    with pytest.raises(SettingsError) as e:
        select_repository({"backend": "postgres", "url": url})
    assert LEAK not in str(e.value)
    assert LEAK not in storage.redact(url)
    if "://" in url:
        with pytest.raises(SettingsError) as e:
            storage.open_spec(url)
        assert LEAK not in str(e.value)


@pytest.mark.parametrize("url", PASSWORD_FORMS)
def test_password_from_the_environment_is_redacted_everywhere(url, monkeypatch):
    import attestix_core.storage as native

    monkeypatch.setenv("ATTESTIX_STORAGE", "postgres")
    monkeypatch.setenv("ATTESTIX_STORAGE_URL", url)
    monkeypatch.setattr(native, "open_postgres", lambda *a: (_ for _ in ()).throw(native.StorageError(f"bad {url}")))
    with pytest.raises(RuntimeError) as e:
        select_repository()
    assert LEAK not in str(e.value)
    monkeypatch.setattr(native, "open_postgres", lambda *a: type("Store", (), {"schema_version": lambda self: 2})())
    assert LEAK not in select_repository().describe()
