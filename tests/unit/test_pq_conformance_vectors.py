"""spec/verify/v1.1 PQ conformance vectors must regenerate byte-identically."""

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("dilithium_py", reason="requires the [pqc] extra (dilithium-py)")

V11 = Path(__file__).resolve().parents[2] / "spec" / "verify" / "v1.1"


def _generator():
    spec = importlib.util.spec_from_file_location("pq_vectors_gen", V11 / "generate_vectors.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_vectors_regenerate_byte_identical():
    gen = _generator()
    # read_text normalizes CRLF, so a Windows autocrlf checkout still compares equal.
    committed = (V11 / "vectors.json").read_text(encoding="utf-8")
    # build_doc() also self-checks every expected boolean via attestix.auth.pqc.
    assert gen.render(gen.build_doc()) == committed
