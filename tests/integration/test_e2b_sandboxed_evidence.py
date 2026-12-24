"""E2B sandbox integration: commands are logged and the evidence verifies offline.

The E2B client is faked, so these tests need no E2B key and no network.
"""

import json

import pytest

from attestix.integrations.e2b import E2BEvidenceRunner, E2BNotConfigured, verify_evidence


class _Result:
    def __init__(self, exit_code, stdout="", stderr=""):
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class _ExitError(Exception):
    """Mimics e2b.CommandExitException (raised for a non-zero exit)."""

    def __init__(self, exit_code, stdout="", stderr=""):
        super().__init__(f"exit {exit_code}")
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class _Commands:
    def __init__(self, sandbox):
        self._sandbox = sandbox

    def run(self, cmd, timeout=None):
        self._sandbox.ran.append(cmd)
        if cmd == "fail":
            raise _ExitError(1, "", "boom\n")
        if cmd == "crash":
            raise ConnectionError("sandbox unreachable")
        return _Result(0, f"out:{cmd}\n", "")


class _FakeSandbox:
    def __init__(self):
        self.sandbox_id = "sbx-test-123"
        self.ran = []
        self.killed = False
        self.commands = _Commands(self)

    def kill(self):
        self.killed = True
        return True


@pytest.fixture
def fake():
    return _FakeSandbox()


@pytest.fixture
def runner(tmp_attestix, fake):
    return E2BEvidenceRunner(sandbox_factory=lambda template, timeout: fake)


def test_each_command_is_logged_and_sandbox_killed(runner, fake):
    run = runner.run(["echo a", "fail"])

    assert fake.ran == ["echo a", "fail"]
    assert fake.killed and run.killed
    assert [c.exit_code for c in run.commands] == [0, 1]
    assert all(c.log_id.startswith("audit:") for c in run.commands)
    assert run.sandbox_id == "sbx-test-123"


def test_sandbox_killed_when_a_command_errors(runner, fake):
    with pytest.raises(ConnectionError):
        runner.run(["echo a", "crash"])
    assert fake.killed


def test_evidence_verifies_offline(runner, tmp_path):
    run = runner.run(["echo a", "fail"])
    out = tmp_path / "evidence"
    runner.export_evidence(run, out)

    report = verify_evidence(out)

    assert report["valid"], report
    assert (out / "bundle.tar.gz").exists()


def test_tampered_output_is_detected(runner, tmp_path):
    run = runner.run(["echo a"])
    out = tmp_path / "evidence"
    runner.export_evidence(run, out)
    path = out / "evidence.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["run"]["commands"][0]["stdout"] = "something else\n"
    path.write_text(json.dumps(data), encoding="utf-8")

    report = verify_evidence(out)

    assert not report["valid"]
    assert not report["checks"]["command_outputs"]


def test_tampered_log_entry_is_detected(runner, tmp_path):
    run = runner.run(["echo a", "echo b"])
    out = tmp_path / "evidence"
    runner.export_evidence(run, out)
    path = out / "evidence.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["provenance_entries"][0]["input_summary"] = "rewritten"
    path.write_text(json.dumps(data), encoding="utf-8")

    report = verify_evidence(out)

    assert not report["checks"]["provenance_chain_and_signatures"]


def test_default_factory_requires_key(tmp_attestix, monkeypatch):
    monkeypatch.delenv("E2B_API_KEY", raising=False)
    with pytest.raises(E2BNotConfigured):
        E2BEvidenceRunner().run(["echo a"])
