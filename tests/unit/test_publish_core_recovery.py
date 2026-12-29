"""publish-core.yml: the recovery run id reaches `gh api` only when it is all digits."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "publish-core.yml"
GUARD = re.compile(r'case "\$RECOVER_RUN_ID" in .*esac')


def _guard() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    match = GUARD.search(text)
    assert match, "no digits-only check of RECOVER_RUN_ID"
    assert match.start() < text.index('gh api "repos/$GITHUB_REPOSITORY/actions/runs/$RECOVER_RUN_ID"')
    return match.group(0)


def _bash_works() -> bool:
    # On Windows, PATH may hold the WSL launcher, which cannot run without WSL.
    try:
        return subprocess.run(["bash", "-c", "exit 0"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(shutil.which("bash") is None or not _bash_works(), reason="needs a working bash")
@pytest.mark.parametrize("run_id,ok", [("52368698173", True), ("", False), ("1; echo x", False),
                                       ("1/../../x", False), ("12a", False)])
def test_recover_run_id_must_be_digits(run_id, ok):
    done = subprocess.run(["bash", "-c", _guard()], env={**os.environ, "RECOVER_RUN_ID": run_id}, capture_output=True)
    assert (done.returncode == 0) is ok
