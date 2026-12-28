"""The Rust canonical form must be byte-identical to the Python one.

Attestix canonical JSON (auth/crypto.py) is not RFC 8785: NFC strings, keys
sorted by code point, whole floats as integers, other floats as Python repr,
raw UTF-8. Every Attestix JSON signature covers these bytes, so a single
differing byte would break verification across versions and SDKs.
"""

import base64
import json
import random
import struct
from pathlib import Path

import attestix_core
import pytest

from attestix.auth import crypto

# The pure-Python form (the reference), however crypto names it.
python_canonical = getattr(crypto, "_canonicalize_json_py", crypto.canonicalize_json)

VECTORS = json.loads(
    (Path(__file__).parents[2] / "spec" / "verify" / "v1" / "vectors.json").read_text(encoding="utf-8")
)


def _python_or_none(obj):
    try:
        return python_canonical(obj)
    except Exception:
        return None


def _signed_payload(vector):
    if vector["kind"] == "canonicalize":
        return vector["input"]
    return {k: v for k, v in vector["input"].items() if k not in ("proof", "credentialStatus")}


@pytest.mark.parametrize("vector", [v for v in VECTORS["vectors"] if "canonical_bytes_hex" in v],
                         ids=lambda v: v["id"])
def test_shared_vectors(vector):
    expected = bytes.fromhex(vector["canonical_bytes_hex"])
    payload = _signed_payload(vector)
    assert attestix_core.canonical_json(payload) == expected
    assert crypto.canonicalize_json(payload) == expected


@pytest.mark.parametrize("vector", [v for v in VECTORS["vectors"] if v["kind"] == "verify_credential"],
                         ids=lambda v: v["id"])
def test_shared_vector_signatures(vector):
    proof = vector["input"]["proof"]["proofValue"]
    key = bytes.fromhex(VECTORS["issuer_pubkey_raw_hex"])
    message = attestix_core.canonical_json(_signed_payload(vector))
    signature = base64.urlsafe_b64decode(proof)
    assert attestix_core.ed25519_verify(key, message, signature) is vector["expected"]["signature_valid"]


EDGE_CASES = [
    0, -1, 2**53 + 1, -(2**63), 2**63, 10**30, -(10**40),
    0.0, -0.0, 1.0, -1.0, 0.5, 0.1, 1e-5, 1e-7, 5e-324, 1e15 + 0.5, 1e16, 1e22, 2.0**63, 2.0**64,
    1.7976931348623157e308, -1e300, 123456789.125,
    True, False, None, "", "plain", 'q"uote', "back\\slash", "\x00\x01\x1f\x7f", "\b\f\n\r\t",
    "\u2028\u2029", "\ufeff", "e\u0301", "\u212b", "\U0001f600", "\ud800",
    [], {}, [1, [2, [3]]], {"b": 1, "a": {"d": [], "c": {}}},
    {"e\u0301": 1, "\u00e9": 2},  # keys equal after NFC: refused
    {"\u00e9": 1, "z": 2, "Z": 3, "\U0001f600": 4, "\uffff": 5, "": 6},
    (1, 2), {"t": ("x",)}, {1: "int key"}, float("nan"), float("inf"), {"x": float("-inf")},
    b"bytes", {"s": {1, 2}},
]


@pytest.mark.parametrize("obj", EDGE_CASES, ids=repr)
def test_edge_classes(obj):
    # None from Rust means "not handled": the Python path then gives the bytes or the error.
    rust = attestix_core.canonical_json(obj)
    assert rust is None or rust == _python_or_none(obj)
    if _python_or_none(obj) is None:
        assert rust is None


@pytest.mark.parametrize("obj", [
    0, 10**30, -0.0, 1e-7, 1e16, 5e-324, "e\u0301", "\x00", {"e\u0301": [1.5, None]}, [True],
])
def test_plain_json_classes_are_handled_in_rust(obj):
    assert attestix_core.canonical_json(obj) == python_canonical(obj)


def test_deep_nesting_falls_back_to_python():
    obj = []
    for _ in range(400):
        obj = [obj]
    assert attestix_core.canonical_json(obj) is None
    assert crypto.canonicalize_json(obj) == python_canonical(obj)


PIECES = ["a", "Z", "0", " ", '"', "\\", "\n", "\t", "\x00", "\x1f", "\x7f", "/", "\u00e9", "e\u0301",
          "\u212b", "\u2028", "\ufeff", "\U0001f600", "\u0130", "\ufb01", "\u1e9b\u0323", "\uac00",
          "\u1100\u1161", "\u0344", "\u00c5", "A\u030a"]


def _string(r):
    return "".join(r.choice(PIECES) for _ in range(r.randint(0, 5)))


def _number(r):
    kind = r.randrange(5)
    if kind == 0:
        return r.choice([-1, 1]) * r.getrandbits(r.choice([4, 31, 53, 63, 64, 90, 300]))
    if kind == 1:
        while True:
            value = struct.unpack("<d", r.getrandbits(64).to_bytes(8, "little"))[0]
            if value == value and abs(value) != float("inf"):
                return value
    if kind == 2:
        return r.uniform(-1e6, 1e6)
    if kind == 3:
        return r.randint(-10**6, 10**6) / r.choice([1, 2, 3, 7, 10, 1000, 10**9])
    return r.choice([0.0, -0.0, 1e16, 1e-7, 5e-324, 2.0**63, 1e300, 0.1])


def _value(r, depth=0):
    kind = r.randrange(9 if depth < 4 else 5)
    if kind == 0:
        return _string(r)
    if kind == 1:
        return _number(r)
    if kind == 2:
        return r.choice([True, False, None])
    if kind in (3, 4):
        return r.choice([_string(r), _number(r)])
    if kind in (5, 6):
        return {_string(r): _value(r, depth + 1) for _ in range(r.randint(0, 5))}
    return [_value(r, depth + 1) for _ in range(r.randint(0, 5))]


def test_generated_json_is_byte_identical():
    r = random.Random(20261229)
    handled = 0
    for _ in range(4000):
        obj = {_string(r): _value(r) for _ in range(r.randint(0, 6))}
        expected = _python_or_none(obj)
        assert attestix_core.canonical_json(obj) == expected, obj
        handled += expected is not None
    assert handled > 2000  # most generated objects are valid, not refusals
