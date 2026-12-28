"""0.5.2 metadata and configuration fixes."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _import_config(**env):
    run_env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_")}
    run_env.update(env)
    return subprocess.run([sys.executable, "-c", "import attestix.config"],
                          env=run_env, capture_output=True, text=True, cwd=ROOT)


@pytest.mark.parametrize("name,value", [
    ("ATTESTIX_STORAGE", "postgres"), ("ATTESTIX_STORAGE", "memory"),
])
def test_unsupported_backend_refused_at_startup(tmp_path, name, value):
    r = _import_config(**{name: value, "ATTESTIX_DATA_DIR": str(tmp_path)})
    assert r.returncode != 0
    assert f"{name}={value!r} is not supported" in r.stderr


@pytest.mark.parametrize("env", [
    {}, {"ATTESTIX_STORAGE": "file"}, {"ATTESTIX_SIGNER": "inprocess"}, {"ATTESTIX_STORAGE": ""},
])
def test_supported_backend_settings_start(tmp_path, env):
    assert _import_config(**env, ATTESTIX_DATA_DIR=str(tmp_path)).returncode == 0


@pytest.mark.parametrize("value", ["kms", "nonsense"])
def test_unknown_signer_is_refused_when_selected(monkeypatch, value):
    # 0.7.0: ATTESTIX_SIGNER names a key provider; an unknown one fails at
    # selection (never a silent fallback), no longer at import.
    from attestix.signing import select_signer

    monkeypatch.setenv("ATTESTIX_SIGNER", value)
    with pytest.raises(ValueError):
        select_signer(purpose="log")


def test_mcp_server_reports_attestix_version():
    import attestix
    from attestix.main import mcp

    assert mcp._mcp_server.create_initialization_options().server_version == attestix.__version__


def test_documented_mcp_command_exists():
    from attestix.cli import cli
    import attestix.integrations.openai_agents as oa

    args = re.search(r'"args": \["([^"]+)"\]', oa.__doc__).group(1)
    assert args in cli.commands


def test_cryptography_pin_allows_windows_arm64_wheels():
    from packaging.requirements import Requirement

    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    spec = Requirement(re.search(r'"(cryptography[^"]+)"', text).group(1)).specifier
    # 51.0.0 is the first release with win_arm64 wheels, but broke Fernet.
    assert "51.0.1" in spec and "51.0.0" not in spec and "50.0.0" in spec and "49.0.0" not in spec
