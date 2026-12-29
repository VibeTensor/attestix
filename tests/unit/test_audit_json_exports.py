"""`attestix audit --json` writes the export files it was asked for (0.6.0 skipped them)."""
import json

from click.testing import CliRunner

from attestix.cli import cli


def _run(*args):
    # Click 8.2+: result.stdout holds stdout alone, stderr is kept apart.
    return CliRunner().invoke(cli, ["audit", "ag", *args])


def test_json_writes_checkpoint_and_redacted_exports(provenance_service, tmp_path):
    for i in range(3):
        provenance_service.log_action("ag", "inference", input_summary=str(i))
    cp, red = tmp_path / "cp.json", tmp_path / "red.json"
    result = _run("--json", "--export-checkpoint", str(cp), "--export-redacted", str(red))
    assert result.exit_code == 0, result.output
    out = json.loads(result.stdout)  # stdout is still one JSON document
    assert out["exports"] == {"checkpoint": str(cp), "redacted": str(red)}
    assert json.loads(cp.read_text(encoding="utf-8")) == provenance_service.latest_checkpoint("ag")
    assert "leaves" in json.loads(red.read_text(encoding="utf-8"))


def test_json_export_without_checkpoint_fails(tmp_path):
    result = _run("--json", "--export-checkpoint", str(tmp_path / "cp.json"))
    assert result.exit_code == 1
    assert "No checkpoint" in json.loads(result.stdout)["exports"]["error"]
    assert not (tmp_path / "cp.json").exists()
