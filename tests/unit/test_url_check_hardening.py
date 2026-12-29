"""_is_url is linear on any input and keeps its 0.6.1 verdicts (code-scanning hardening)."""
import time

import pytest

from attestix.services.credential_service import _is_url


@pytest.mark.parametrize("value,ok", [
    ("https://example.com/list", True), ("did:key:z6Mk", True), ("urn:uuid:1", True), ("a+b.c-d:x", True),
    ("", False), ("/v1/status-lists/revocation", False), ("https://example.com/list 1", False),
    ("1http://x", False), ("http:", False), (":x", False), (None, False), (5, False), ("x" * 9000 + ":y", False),
])
def test_verdicts(value, ok):
    assert _is_url(value) is ok


def test_linear_on_long_input():
    start = time.perf_counter()
    for value in ("A" * 200_000, "A" * 200_000 + ":", "A:" + "A" * 200_000):
        _is_url(value)
    assert time.perf_counter() - start < 1.0
