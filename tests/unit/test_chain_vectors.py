"""Cross-SDK vectors for multi-hop chains (spec/delegation/v2/chains.json).

The same file is checked by the Rust core (`cargo test`) and by the
independent JavaScript verifier `spec/delegation/v2/verify.mjs`.
"""

import json
from pathlib import Path

import attestix_core
import pytest

VECTORS = json.loads((Path(__file__).parents[2] / "spec/delegation/v2/chains.json").read_text())


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_vector(v):
    if v.get("request") is not None:
        out = json.loads(attestix_core.chain_check_call(
            v["token"], v["roots"], v["revocations"], v["now"], v["expected_audience"],
            json.dumps(v["request"]), json.dumps(v["call"])))
        assert out["call"]["allowed"] == v["expect"]["call_allowed"], out
        assert out["call"].get("reason_code") == v["expect"].get("call_reason"), out
    else:
        out = json.loads(attestix_core.chain_verify(
            v["token"], v["roots"], v["revocations"], v["now"], v["expected_audience"]))
    assert out["valid"] == v["expect"]["valid"], out
    assert out["reason_code"] == v["expect"]["reason_code"], out
    if "hop" in v["expect"]:
        assert out["hop"] == v["expect"]["hop"]


def test_vector_set_covers_the_cases():
    names = {v["name"] for v in VECTORS["vectors"]}
    for case in ("three_hop_valid", "p256_hop_valid", "revoked_middle_hop", "revocation_by_child_ignored",
                 "widened_amount", "dropped_constraint", "broken_link", "untrusted_root",
                 "actor_chain_swapped", "principal_swapped", "over_limit_call", "payee_not_allowed_call",
                 "expired_hop", "child_outlives_parent", "unknown_constraint", "string_capability_refused",
                 "removed_middle_hop", "hops_reordered", "leaf_without_its_chain", "nested_act_refused"):
        assert case in names, case
