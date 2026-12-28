"""publish-core.yml: the recovery run id reaches `gh api` only when it is all digits."""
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


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("run_id,ok", [("52368698173", True), ("", False), ("1; echo x", False),
                                       ("1/../../x", False), ("12a", False)])
def test_recover_run_id_must_be_digits(run_id, ok):
    done = subprocess.run(["bash", "-c", _guard()], env={"RECOVER_RUN_ID": run_id}, capture_output=True)
    assert (done.returncode == 0) is ok
