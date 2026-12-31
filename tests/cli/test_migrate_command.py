"""attestix migrate: lossless copy, JSON report, source untouched, exit codes."""

import hashlib
import json
from pathlib import Path

from click.testing import CliRunner

from attestix.cli import cli
from attestix.storage import FileRepository
from tests.contract.test_storage_backends import _fill


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.name.endswith(".lock"):
            h.update(p.relative_to(root).as_posix().encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


def test_migrate_file_to_sqlite_and_back(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    _fill(FileRepository(data_dir=src))
    before = _tree_hash(src)
    runner = CliRunner()

    r = runner.invoke(cli, ["migrate", "--from", f"file://{src}", "--to", f"sqlite:///{tmp_path}/a.db"])
    assert r.exit_code == 0, r.output
    report = json.loads(r.output)
    assert report["ok"] and report["mismatches"] == [] and report["records"] > 10
    assert _tree_hash(src) == before

    back = tmp_path / "back"
    r = runner.invoke(cli, ["migrate", "--from", f"sqlite:///{tmp_path}/a.db", "--to", f"file://{back}"])
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["ok"]

    # A non-empty destination is refused, and nothing is written to it.
    r = runner.invoke(cli, ["migrate", "--from", f"file://{src}", "--to", f"file://{back}"])
    assert r.exit_code == 2 and "not empty" in r.output
    assert _tree_hash(src) == before


def test_migrate_refuses_a_password_on_the_command_line(tmp_path):
    r = CliRunner().invoke(cli, ["migrate", "--from", "postgres://u:hunter2-secret@db/x", "--to", "memory"])
    assert r.exit_code == 2
    assert "hunter2-secret" not in r.output and "env:NAME" in r.output


def test_migrate_reports_mismatch_with_exit_1(tmp_path, monkeypatch):
    import attestix.storage.migrate as m

    monkeypatch.setattr(m, "compare_records", lambda s, d: ["default/audit.events: differs"])
    src = tmp_path / "src"
    src.mkdir()
    _fill(FileRepository(data_dir=src))
    r = CliRunner().invoke(cli, ["migrate", "--from", f"file://{src}", "--to", "memory"])
    assert r.exit_code == 1
    assert json.loads(r.output)["mismatches"] == ["default/audit.events: differs"]


def test_migrate_never_echoes_a_query_password():
    r = CliRunner().invoke(cli, ["migrate", "--from", "postgres://u@db/x?password=hunter2-query", "--to", "memory"])
    assert r.exit_code == 2 and "hunter2-query" not in r.output
