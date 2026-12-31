"""--require-anchor needs the newest tick (the current checkpoint) to be covered
by a receipt that verifies. Verified coverage from an older tick alone fails
and is reported."""

from pathlib import Path

from attestix import config
from tests.unit.test_anchoring import AGENT, _config, _log, _run, _trust, witness  # noqa: F401 (fixture)


def _files():
    f = Path(config.PROVENANCE_FILE)
    # 0.7.0: appends live in the shared WAL until it is folded.
    return [f, Path(str(f) + ".journal"), Path(config.DATA_DIR) / "attestix.journal"]


def _setup(tmp_path, witness):
    _log(3)
    url, wdid = witness
    _config(tmp_path, {"office": {"type": "witness", "url": url, "allow_private": True}})
    trust = _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')
    assert _run(["anchor", "-o", str(tmp_path / "a.json")]).exit_code == 0
    return trust


def test_rolled_back_and_reanchored_log_fails_require_anchor(tmp_path, witness):
    trust = _setup(tmp_path, witness)
    saved = {p: p.read_bytes() for p in _files() if p.exists()}
    _log(3)
    assert _run(["anchor", "-o", str(tmp_path / "b.json")]).exit_code == 0
    for p in _files():  # restore the host's data to the first tick; the witness keeps its state
        p.unlink(missing_ok=True)
    for p, b in saved.items():
        p.write_bytes(b)
    _log(2)
    assert _run(["anchor", "-o", str(tmp_path / "c.json")]).exit_code == 1, "the witness refuses the fork"
    r = _run(["audit", AGENT, "--trust", str(trust), "--require-anchor", "--strict"])
    assert r.exit_code == 3, r.output
    assert "newest tick" in r.output and "not covered" in r.output, r.output


def test_failed_newest_publish_fails_require_anchor(tmp_path, witness):
    trust = _setup(tmp_path, witness)
    assert _run(["audit", AGENT, "--trust", str(trust), "--require-anchor"]).exit_code == 0
    _log(2)
    _config(tmp_path, {"down": {"type": "witness", "url": "http://127.0.0.1:9/v1", "allow_private": True,
                                "timeout_secs": 1}})
    assert _run(["anchor", "-o", str(tmp_path / "b.json")]).exit_code == 1
    r = _run(["audit", AGENT, "--trust", str(trust), "--require-anchor"])
    assert r.exit_code == 3 and "Covers 3 of 5 entries" in r.output, r.output
    assert _run(["audit", AGENT, "--trust", str(trust)]).exit_code == 0, "without the flag only a report line"
