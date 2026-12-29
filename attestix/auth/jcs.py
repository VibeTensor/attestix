"""RFC 8785 (JSON Canonicalization Scheme) form, beside the Attestix signing form.

Attestix signs ``attestix.auth.crypto.canonicalize_json`` bytes, a JCS-style form
that differs from RFC 8785 in three places: number text (``1e-07`` against
``1e-7``, ``1e-06`` against ``0.000001``, ``1000000000000000000000`` against
``1e+21``), key order outside the Basic Multilingual Plane (code points against
UTF-16 code units) and NFC normalisation of strings. Other implementations
compare against RFC 8785 bytes, so this module produces exactly those bytes for
interop checks and for any future strict signing profile. It does not change
what Attestix signs today.
"""

import json
import math

__all__ = ["canonicalize", "loads_strict", "CanonicalizationError"]

_SAFE = 2 ** 53


class CanonicalizationError(ValueError):
    """The value has no RFC 8785 form (or breaks the I-JSON rules asked for)."""


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalizationError("duplicate key %r" % key)
        out[key] = value
    return out


def loads_strict(text):
    """Parse JSON text, refusing repeated keys and the constants NaN and Infinity."""
    def bad_constant(name):
        raise CanonicalizationError("%s is not JSON" % name)
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=bad_constant)


def _number(value: float) -> str:
    """ECMAScript Number::toString of an IEEE 754 double (RFC 8785 section 3.2.2.3)."""
    if not math.isfinite(value):
        raise CanonicalizationError("NaN and Infinity have no JSON form")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    text = repr(abs(value))  # shortest text that round-trips, as ECMAScript requires
    mantissa, _, exp = text.partition("e")
    whole, _, frac = mantissa.partition(".")
    run = whole + frac
    lead = len(run) - len(run.lstrip("0"))
    digits = run.strip("0") or "0"
    k = len(digits)
    n = len(whole) - lead + (int(exp) if exp else 0)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    tail = ("e+" if e >= 0 else "e-") + str(abs(e))
    return sign + (digits if k == 1 else digits[0] + "." + digits[1:]) + tail


_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalizationError("lone surrogate in string")
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif code < 0x20:
            out.append("\\u%04x" % code)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _emit(value, reject_unsafe_integers: bool) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) <= _SAFE:
            return str(value)
        if reject_unsafe_integers:
            raise CanonicalizationError("integer outside the I-JSON range")
        return _number(float(value))
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_emit(v, reject_unsafe_integers) for v in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise CanonicalizationError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string(k) + ":" + _emit(value[k], reject_unsafe_integers) for k in keys) + "}"
    raise CanonicalizationError("%s has no JSON form" % type(value).__name__)


def canonicalize(value, *, reject_unsafe_integers: bool = False) -> bytes:
    """RFC 8785 bytes of a parsed JSON value.

    ``reject_unsafe_integers`` refuses integers beyond 2**53, as I-JSON (RFC 7493)
    profiles do; without it they are read as doubles, as RFC 8785 says.
    """
    return _emit(value, reject_unsafe_integers).encode("utf-8")
