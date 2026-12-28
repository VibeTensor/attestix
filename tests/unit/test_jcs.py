"""RFC 8785 bytes, checked where Attestix's signing form differs from them.

The divergences were found by running the NTI-Strict-JCS/1 canonicalization set in
webMethodMan/wimse-delegation-interop-profile (commit 5275325) against 0.5.2 and
0.6.0. Expected values below come from RFC 8785 section 3.2.2.3 and Appendix B.
"""

import pytest

from attestix.auth.jcs import CanonicalizationError, canonicalize, loads_strict


@pytest.mark.parametrize("number, text", [
    (0.0, "0"), (-0.0, "0"), (1.0, "1"), (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308"),
    (9007199254740992.0, "9007199254740992"), (295147905179352830000.0, "295147905179352830000"),
    (1e21, "1e+21"), (1e20, "100000000000000000000"), (1e-7, "1e-7"), (0.000001, "0.000001"),
    (333333333.3333333, "333333333.3333333"), (-1.5, "-1.5"), (0.1, "0.1"), (123.456, "123.456"),
    (4.35, "4.35"), (1.5e-6, "0.0000015"), (1.5e-7, "1.5e-7"),
])
def test_numbers_follow_ecmascript(number, text):
    assert canonicalize(number) == text.encode()


def test_keys_sort_by_utf16_code_units():
    # U+1F600 is D83D DE00 in UTF-16, so it sorts before U+FFFF; code point order says the reverse.
    assert canonicalize({"\uffff": 1, "\U0001F600": 2}) == '{"\U0001F600":2,"\uffff":1}'.encode("utf-8")


def test_strings_escape_only_what_rfc_8785_escapes():
    assert canonicalize("\u000f\n\"\\\u007f\u00e9") == b'"\\u000f\\n\\"\\\\\x7f\xc3\xa9"'


def test_strings_are_not_normalised():
    assert canonicalize("cafe\u0301") == "\"cafe\u0301\"".encode("utf-8")


def test_whole_document():
    doc = loads_strict('{"b":[1.0, 2.50, 1e2, true, null], "a": {"y": "x", "x": -0}}')
    assert canonicalize(doc) == b'{"a":{"x":0,"y":"x"},"b":[1,2.5,100,true,null]}'


@pytest.mark.parametrize("text", ['{"a":1,"a":2}', '{"a":NaN}', '[Infinity]'])
def test_strict_parse_refuses(text):
    with pytest.raises(CanonicalizationError):
        loads_strict(text)


def test_lone_surrogate_is_refused():
    with pytest.raises(CanonicalizationError):
        canonicalize("\ud800")


def test_unsafe_integer_read_as_double_or_refused():
    assert canonicalize(9007199254740993) == b"9007199254740992"
    with pytest.raises(CanonicalizationError):
        canonicalize(9007199254740993, reject_unsafe_integers=True)


def test_nan_is_refused():
    with pytest.raises(CanonicalizationError):
        canonicalize(float("nan"))
