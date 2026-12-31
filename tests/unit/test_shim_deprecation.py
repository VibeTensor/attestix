"""The 14 flat compatibility modules stay in 0.7.0 and name 0.8.0 as their removal."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHIMS = ["cli", "config", "errors", "main", "api", "audit", "auth", "blockchain",
         "idempotency", "services", "signing", "storage", "tenancy", "tools"]


@pytest.mark.parametrize("name", SHIMS)
def test_shim_warns_with_removal_release(name):
    code = ("import warnings\n"
            "with warnings.catch_warnings(record=True) as w:\n"
            "    warnings.simplefilter('always')\n"
            f"    import {name}\n"
            "print('|'.join(str(x.message) for x in w if issubclass(x.category, DeprecationWarning)))\n")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    # `main` routes warnings through logging (stderr), so read both streams.
    assert "removed in Attestix 0.8.0" in out.stdout + out.stderr, (out.stdout, out.stderr)
