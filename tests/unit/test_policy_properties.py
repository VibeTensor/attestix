"""Property tests on chain narrowing and fuzzing of the chain, approval and
decision record parsers (through the Rust core the Python package calls)."""

import json
import time

import attestix_core
import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402

from attestix.services import chain_delegation as cd  # noqa: E402

NOW = int(time.time())
KEYS = [cd.generate_key() for _ in range(6)]
SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=list(HealthCheck))

money = st.builds(lambda v: {"value": v, "currency": "USD"}, st.integers(0, 1000))
payees = st.lists(st.sampled_from(["p1", "p2", "p3", "p4"]), min_size=1, max_size=4, unique=True)
cst = st.fixed_dictionaries({}, optional={
    "max_amount": money, "payees": payees, "not_after": st.integers(0, 10 ** 6),
    "purpose": st.sampled_from(["a", "b"]),
    "budget": st.builds(lambda v: {"id": "b", "value": v, "currency": "USD"}, st.integers(0, 1000)),
})


def model(parent, child):
    for k, pv in parent.items():
        if k not in child:
            return False
        cv = child[k]
        if k in ("max_amount", "budget") and cv["value"] > pv["value"]:
            return False
        if k == "payees" and not set(cv) <= set(pv):
            return False
        if k == "not_after" and cv > pv:
            return False
        if k == "purpose" and cv != pv:
            return False
    return True


@SETTINGS
@given(st.lists(cst, min_size=1, max_size=5))
def test_chain_verifies_iff_every_hop_narrows(csts):
    expect_bad = next((i for i in range(1, len(csts)) if not model(csts[i - 1], csts[i])), None)
    token = None
    for i, c in enumerate(csts):
        # Bypass the issuer-side check to put widening hops on the wire.
        token = cd._sign_hop(KEYS[i][0], KEYS[i + 1][1], [{"action": {"name": "x"}}], c, token, 3600, NOW)
    v = cd.verify_chain(token, [KEYS[0][1]], now=NOW)
    if expect_bad is None:
        assert v["valid"], v
    else:
        assert not v["valid"] and v["hop"] == expect_bad, (v, csts)


@SETTINGS
@given(cst, cst)
def test_issuance_refuses_exactly_what_verification_refuses(parent, child):
    problem = attestix_core.cst_problem(json.dumps(parent), json.dumps(child))
    assert (problem is None) == model(parent, child)


TOKEN = cd.delegate(KEYS[0][0], KEYS[1][1], ["x"], constraints={"max_amount": {"value": 5, "currency": "USD"}}, now=NOW)


@SETTINGS
@given(st.text(max_size=400) | st.binary(max_size=400).map(lambda b: b.decode("latin-1")))
def test_fuzz_parsers_never_raise_or_accept_junk(text):
    assert json.loads(attestix_core.chain_verify(text, [KEYS[0][1]], [text], NOW, None))["valid"] is False
    assert json.loads(attestix_core.approval_verify(text, [KEYS[0][1]], "{}", NOW))["valid"] is False
    log = json.loads(attestix_core.decision_log_verify(text, [KEYS[0][1]]))
    assert not log["valid"] or log["count"] == 0
    try:
        attestix_core.decision_record_hash(text)
    except ValueError:
        pass


@SETTINGS
@given(st.integers(0, len(TOKEN) - 1), st.sampled_from(list("AZaz09-_.{}\"")))
def test_fuzz_single_character_mutations_never_verify(at, ch):
    mutated = TOKEN[:at] + ch + TOKEN[at + 1:]
    if mutated != TOKEN:
        assert not cd.verify_chain(mutated, [KEYS[0][1]], now=NOW)["valid"]
