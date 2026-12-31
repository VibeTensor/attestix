"""`attestix keys`: upgrade, rotate, history, show."""

import json

from click.testing import CliRunner

from attestix.cli import cli

PW = "cli keys password"


def _run(args):
    try:
        runner = CliRunner(mix_stderr=False)  # Click <8.3
    except TypeError:
        runner = CliRunner()
    return runner.invoke(cli, args, catch_exceptions=False)


def test_upgrade_rotate_history(tmp_attestix, monkeypatch):
    from attestix.signing import select_signer

    old_did = select_signer(purpose="log").did  # 0.6 plaintext key, no password
    key = tmp_attestix / ".signing_key.json"
    assert "private_key_b64" in key.read_text()

    assert _run(["keys", "upgrade"]).exit_code == 1  # needs a password
    monkeypatch.setenv("ATTESTIX_KEY_PASSWORD", PW)
    r = _run(["keys", "upgrade"])
    assert r.exit_code == 0 and "upgraded to v2" in r.output
    assert "private_key_b64" not in key.read_text()
    assert "already v2" in _run(["keys", "upgrade"]).output
    assert select_signer(purpose="log").did == old_did

    new = (tmp_attestix / "delegation_b.json").as_posix()
    r = _run(["keys", "rotate", "--purpose", "delegation", "--to", f"local:{new}", "--alg", "ES256"])
    assert r.exit_code == 0, r.output
    rows = json.loads(_run(["keys", "history", "--json"]).output)
    assert {(x["purpose"], x["alg"]) for x in rows if x["valid_to"] is None} >= {("delegation", "ES256"), ("log", "EdDSA")}

    monkeypatch.setenv("ATTESTIX_SIGNER_DELEGATION", f"local:{new}")
    shown = {x["purpose"]: x for x in json.loads(_run(["keys", "show", "--json"]).output)}
    assert shown["delegation"]["alg"] == "ES256" and shown["log"]["did"] == old_did
    assert PW not in json.dumps(shown)
