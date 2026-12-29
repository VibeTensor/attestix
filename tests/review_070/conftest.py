"""Every review test runs in its own data directory (some reviewer tests used the
default one, so a key written by one test changed the next). attestix.auth.crypto
binds the default key path at import, so it is patched too."""

import pytest


@pytest.fixture(autouse=True)
def _own_data_dir(tmp_attestix, monkeypatch):
    from attestix.auth import crypto
    monkeypatch.setenv("ATTESTIX_DATA_DIR", str(tmp_attestix))
    monkeypatch.setattr(crypto, "SIGNING_KEY_FILE", tmp_attestix / ".signing_key.json")
    yield tmp_attestix
