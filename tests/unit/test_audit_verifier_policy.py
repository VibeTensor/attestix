"""With --trust, the verify policy and the STALE interval belong to the verifier
(its trust file's [verify] table or the command line), never to the writer's
DATA_DIR/anchoring.toml. The source of the policy is printed."""

import time

from tests.unit.test_anchoring import AGENT, _config, _log, _run, _trust, witness  # noqa: F401 (fixture)

# The writer's own config asks for the laxest verdict it can.
LAX = '\n[verify]\npolicy = "any"\ntrust_file = "anchor-trust.toml"\n'


def _anchored(tmp_path, witness, interval="1h"):
    _log(3)
    url, wdid = witness
    path = _config(tmp_path, {"office": {"type": "witness", "url": url, "allow_private": True}}, LAX)
    path.write_text(path.read_text().replace('interval = "1h"', f'interval = "{interval}"'))
    assert _run(["anchor", "-o", str(tmp_path / "a.json")]).exit_code == 0
    _trust(tmp_path, f'[[witness]]\nvkey = "{wdid}"\n')  # the writer's trust file
    return wdid


def _verifier_trust(tmp_path, wdid, verify=""):
    d = tmp_path / "verifier"
    d.mkdir(exist_ok=True)
    p = d / "trust.toml"
    p.write_text(f'[[witness]]\nvkey = "{wdid}"\n' + (f"\n[verify]\n{verify}" if verify else ""))
    return p


def test_trust_file_policy_decides_not_the_writer(tmp_path, witness):
    wdid = _anchored(tmp_path, witness)
    assert _run(["audit", AGENT, "--require-anchor"]).exit_code == 0, "writer checking itself: unchanged"
    trust = _verifier_trust(tmp_path, wdid, "at_least = 2\n")
    r = _run(["audit", AGENT, "--trust", str(trust), "--require-anchor"])
    assert r.exit_code == 3, r.output
    assert "1 of at least 2 anchors verified" in r.output
    assert f"Policy from: trust file {trust}" in r.output


def test_command_line_policy_overrides(tmp_path, witness):
    wdid = _anchored(tmp_path, witness)
    trust = _verifier_trust(tmp_path, wdid)
    assert _run(["audit", AGENT, "--trust", str(trust), "--require-anchor"]).exit_code == 0
    r = _run(["audit", AGENT, "--trust", str(trust), "--require-anchor", "--require", "rfc3161"])
    assert r.exit_code == 3 and "required anchor rfc3161 is not verified" in r.output, r.output
    assert "Policy from: --require" in r.output
    assert _run(["audit", AGENT, "--trust", str(trust), "--require-anchor", "--at-least", "2"]).exit_code == 3


def test_writer_interval_does_not_hide_stale(tmp_path, witness):
    wdid = _anchored(tmp_path, witness, interval="36500d")
    trust = _verifier_trust(tmp_path, wdid, 'interval = "1s"\n')
    time.sleep(2.5)
    r = _run(["audit", AGENT, "--trust", str(trust), "--require-anchor"])
    assert r.exit_code == 3 and "Anchoring: STALE" in r.output, r.output
    r = _run(["audit", AGENT, "--trust", str(_verifier_trust(tmp_path, wdid)), "--interval", "1s", "--require-anchor"])
    assert r.exit_code == 3 and "Anchoring: STALE" in r.output, r.output


def test_writer_source_is_printed_and_bad_verify_table_is_refused(tmp_path, witness):
    wdid = _anchored(tmp_path, witness)
    r = _run(["audit", AGENT])
    assert "Policy from: writer config" in r.output, r.output
    trust = _verifier_trust(tmp_path, wdid, 'policy = "any"\ntrust_file = "x.toml"\n')
    assert _run(["audit", AGENT, "--trust", str(trust)]).exit_code == 1
