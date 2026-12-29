"""publish.yml uploads attestix through Trusted Publishing with PEP 740 attestations.

0.5.x and 0.6.0 went up with an API token, so PyPI has no provenance for them.
"""
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "publish.yml"


def _publish_step() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("uses: pypa/gh-action-pypi-publish@")
    end = text.find("\n      - ", start)
    return text[start:end if end != -1 else len(text)]


def test_no_api_token_and_attestations_on():
    step = _publish_step()
    assert "password:" not in step
    assert "attestations: true" in step
