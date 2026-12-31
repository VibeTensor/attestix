"""Work guards for delegation chain verification (benchmark P4).

Each token carries its parent inside its payload. Verification used to decode
every token twice (PyJWT, then the strict re-read for repeated keys), check
each base64 character in Python, decode the server did:key and deep-copy the
whole delegation store once per hop: about 12 ms for a 10-hop chain. These
tests count that work directly; the timing test is only a loose ceiling.
"""

import json
import sys
import time
from pathlib import Path
from statistics import median

import pytest

from attestix.auth import crypto
from attestix.storage import file_repository
from attestix.storage.file_repository import FileRepository

pytestmark = pytest.mark.perf

HOPS = 5


@pytest.fixture
def build_chain(identity_service, delegation_service):
    caps = [f"c:{i}" for i in range(12)]
    agents = [identity_service.create_identity("a0", "manual", capabilities=caps)["agent_id"]]
    agents += [identity_service.create_identity(f"a{i}", "manual")["agent_id"] for i in range(1, 11)]

    def build(hops):
        token = None
        for hop in range(hops):
            token = delegation_service.create_delegation(
                agents[hop], agents[hop + 1], caps[: 12 - hop], parent_token=token,
            )["token"]
        assert delegation_service.verify_delegation(token)["valid"]
        return token

    return build


def _count(monkeypatch, owner, name):
    calls = []
    real = getattr(owner, name)

    def counted(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, counted)
    return calls


# OpenSSL through cryptography (PyJWT), or the Rust core.
_ED25519_CHECKS = {"Ed25519PublicKey.verify", "ed25519_verify"}


def _ed25519_checks(fn):
    """Ed25519 signature checks made while fn() runs, whichever library calls them."""
    seen = []

    def profile(frame, event, arg):
        if event == "c_call" and getattr(arg, "__qualname__", "") in _ED25519_CHECKS:
            seen.append(arg)

    sys.setprofile(profile)
    try:
        result = fn()
    finally:
        sys.setprofile(None)
    return result, len(seen)


def test_each_token_is_parsed_once(monkeypatch, build_chain, delegation_service):
    token = build_chain(HOPS)
    loads = _count(monkeypatch, json, "loads")
    assert delegation_service.verify_delegation(token)["valid"]
    # A header and a payload per token, nothing parsed twice.
    assert len(loads) == 2 * HOPS


def test_each_signature_is_checked_once(build_chain, delegation_service):
    token = build_chain(HOPS)
    result, checks = _ed25519_checks(lambda: delegation_service.verify_delegation(token))
    assert result["valid"] and checks == HOPS


def test_the_store_is_read_once_and_not_copied(monkeypatch, build_chain, delegation_service):
    token = build_chain(HOPS)
    reads = _count(monkeypatch, FileRepository, "_cached_document")
    copies = _count(monkeypatch, file_repository, "deepcopy")
    assert delegation_service.verify_delegation(token)["valid"]
    assert len(reads) <= 1  # none while the store is unchanged (stat-validated cache)
    assert not any(isinstance(a[0], dict) and a[0].get("delegations") for a in copies)


def test_the_server_did_key_is_decoded_once(monkeypatch, build_chain, delegation_service):
    token = build_chain(HOPS)
    decodes = _count(monkeypatch, crypto.base58, "b58decode")
    for _ in range(3):
        assert delegation_service.verify_delegation(token)["valid"]
    assert len(decodes) <= 1


def _odd_tokens():
    """A key and tokens around the edges of what jwt.decode accepts."""
    import base64

    import jwt as pyjwt

    from attestix.auth.crypto import generate_ed25519_keypair

    key, pub = generate_ed25519_keypair()
    now = int(time.time())
    claims = {"iss": "x", "aud": "b", "sub": "b", "iat": now, "nbf": now, "exp": now + 60,
              "jti": "j", "att": ["r"], "delegator": "a", "prf": []}

    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    def raw_token(header, payload):
        signing = f"{b64(header)}.{b64(payload)}"
        return f"{signing}.{b64(key.sign(signing.encode()))}"

    good = pyjwt.encode(claims, key, algorithm="EdDSA", headers={"typ": "JWT", "ucv": "0.9.0"})
    h, p, s = good.split(".")
    return pub, [
        good,
        pyjwt.encode(claims, key, algorithm="EdDSA", headers={"kid": "k"}),
        pyjwt.encode({**claims, "exp": now - 1}, key, algorithm="EdDSA"),
        pyjwt.encode({**claims, "exp": float("inf")}, key, algorithm="EdDSA"),
        f"{h}.{p}=.{s}",
        f"{h}.{p}.{s}==",
        f"{h}.{p}.{s[:-1]}{'B' if s[-1] == 'A' else 'A'}"  # non-canonical trailing bits,
        f"{h}.{p}.{s}.x",
        raw_token(b'{"alg":"EdDSA","alg":"none"}', json.dumps(claims).encode()),
        raw_token(b'{"alg":"EdDSA","crit":["b64"],"b64":false}', json.dumps(claims).encode()),
        raw_token(b'{"alg":"EdDSA"}', b'{"jti":"a","jti":"b"}'),
        raw_token(b'{"alg":"EdDSA"}', b"[1]"),
        raw_token(b'{"alg":"EdDSA"}', b'{"exp":NaN}'),
        raw_token(b'{"alg":"none"}', json.dumps(claims).encode()),
        raw_token(b'{"alg":"EdDSA"}', json.dumps({**claims, "sub": 1}).encode()),
    ]


def test_one_pass_decoder_accepts_only_what_jwt_decode_accepts():
    import jwt as pyjwt

    from attestix.services.delegation_service import _decode_once, _malformed

    pub, tokens = _odd_tokens()
    chains = json.loads((Path(__file__).parents[1] / "fixtures" / "chain-links.json")
                        .read_text(encoding="utf-8"))
    vector_key = crypto.did_key_to_public_key(chains["issuer"])
    cases = [(t, pub) for t in tokens] + [
        (t, vector_key) for c in chains["cases"] + chains["malformed"] for t in c["chain"]
    ]
    fast_accepted = 0
    for token, key in cases:
        fast = _decode_once(token, key)
        if fast is None:
            continue
        fast_accepted += 1
        slow = pyjwt.decode(token, key, algorithms=["EdDSA"],
                            options={"verify_aud": False, "verify_nbf": False, "verify_iat": False})
        assert slow == fast and _malformed(token) is None, token
    assert fast_accepted >= 2


def test_segment_decoding_matches_pyjwt():
    """Every segment up to 2 characters, plus random longer ones (all tail bits)."""
    import itertools
    import random

    from jwt.api_jws import PyJWS

    from attestix.services.delegation_service import _BASE64URL_ALPHABET, _segment

    pyjwt_decode = getattr(PyJWS, "_decode_base64url_segment", None)
    if pyjwt_decode is None:
        pytest.skip("PyJWT without _decode_base64url_segment")
    chars = _BASE64URL_ALPHABET + "+/=.!"
    r = random.Random(7)
    samples = ["".join(p) for n in range(3) for p in itertools.product(chars, repeat=n)]
    samples += ["".join(r.choice(chars[:64]) for _ in range(r.randint(4, 40))) for _ in range(20000)]
    for text in samples:
        try:
            expected = pyjwt_decode(text.encode(), "x")
        except Exception:
            expected = None
        try:
            got = _segment(text)
        except ValueError:
            got = None
        if "=" in text:
            assert got is None  # padding is left to PyJWT
        else:
            assert got == expected, text


def test_ten_hops_verify_in_a_few_milliseconds(build_chain, delegation_service):
    # 0.6.0 took about 12 ms on a 2-CPU VM; the fix about 2 ms. 6 ms leaves
    # room for slow CI and still trips on a return to per-hop re-reads.
    token = build_chain(10)
    times = []
    for _ in range(30):
        start = time.perf_counter()
        assert delegation_service.verify_delegation(token)["valid"]
        times.append(time.perf_counter() - start)
    assert median(times) < 0.006, median(times)
