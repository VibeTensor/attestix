"""ATTESTIX_STATUS_LIST_URL values 0.6.0 accepted keep working in 0.6.1 (review R1).

One test per row of the review's table: the value read at startup (and its
warning), VC 2.0 issuance and verification in 0.6.1, and verification of a
credential issued the 0.6.0 way (the variable taken as is, no data-model check).
"""

import json
import os
import subprocess
import sys

import pytest

from attestix import config
from attestix.services import credential_service as cs
from attestix.services.credential_service import CredentialService

ROWS = {
    "unset": None,
    "empty": "",
    "relative": "/v1/status-lists/revocation",
    "space": "https://status.example.com/list 1",
    "absolute": "https://status.example.com/list",
}
WARNED = {"relative", "space"}


def startup(value, tmp_path):
    """Load attestix.config in a fresh process with the variable as given: (URL, stderr)."""
    env = {k: v for k, v in os.environ.items() if k != "ATTESTIX_STATUS_LIST_URL"}
    if value is not None:
        env["ATTESTIX_STATUS_LIST_URL"] = value
    env["ATTESTIX_DATA_DIR"] = str(tmp_path / "startup")
    run = subprocess.run(
        [sys.executable, "-c", "import json; from attestix import config; print(json.dumps(config.STATUS_LIST_URL))"],
        env=env, cwd=tmp_path, capture_output=True, text=True, timeout=120,
    )
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout.strip().splitlines()[-1]), run.stderr


def issue(svc):
    cred = svc.issue_credential(agent_id="did:key:z6MkSubject", credential_type="AgentIdentityCredential",
                                issuer_name="Issuer", claims={"role": "screening"}, vc_version="2.0")
    assert "error" not in cred, cred
    return cred


def assert_verifies(svc, cred):
    for result in (svc.verify_credential(cred["id"]), svc.verify_credential_external(cred)):
        assert "error" not in result, result
        assert result["valid"] is True and result["revocation_status"] == "not_revoked", result
    svc.status_list_credential()
    for url in svc.status_list_urls():
        svc.status_list_credential(url=url)


@pytest.mark.parametrize("row", list(ROWS))
def test_status_list_url_row(row, tmp_path, monkeypatch):
    raw = ROWS[row]

    # A credential issued the 0.6.0 way, in the same data dir.
    old = CredentialService()
    old.status_list_url = config.STATUS_LIST_URL_DEFAULT if raw is None else raw
    with monkeypatch.context() as m:
        m.setattr(cs, "_vc2_data_model_errors", lambda *a, **k: [])
        legacy = issue(old)
    assert legacy["credentialStatus"]["statusListCredential"] == old.status_list_url

    # 0.6.1 startup: empty means unset; a value outsiders cannot fetch is named once.
    url, stderr = startup(raw, tmp_path)
    assert url == (raw or config.STATUS_LIST_URL_DEFAULT)
    warned = "ATTESTIX_STATUS_LIST_URL" in stderr and "0.7.0" in stderr
    assert warned is (row in WARNED), stderr

    monkeypatch.setattr(config, "STATUS_LIST_URL", url)
    svc = CredentialService()
    assert_verifies(svc, issue(svc))
    assert_verifies(svc, legacy)
