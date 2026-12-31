"""Delegation v2 grows linearly: size and verify time per hop stay flat with depth
(0.6.0 v1 tokens grew about 1.4x per hop, Benchmark V2 section 4.2)."""

import time

from attestix.services import chain_delegation as cd

NOW = int(time.time())
CST = {"max_amount": {"value": 500_000, "currency": "USD"}, "payees": ["acct:vendor-1", "acct:vendor-2"],
       "purpose": "invoice-settlement", "budget": {"id": "q1-ops", "value": 800_000, "currency": "USD"}}
DEPTHS = (1, 5, 20, 50)


def _chains():
    keys = [cd.generate_key() for _ in range(max(DEPTHS) + 1)]
    chain, out = None, {}
    for i in range(max(DEPTHS)):
        chain = cd.delegate(keys[i][0], keys[i + 1][1], ["payments.send"], parent=chain,
                            constraints=CST if i == 0 else None, now=NOW)
        if i + 1 in DEPTHS:
            out[i + 1] = chain
    return keys[0][1], out


ROOT, CHAINS = _chains()


def test_size_is_linear_in_depth():
    size = {d: len(t) for d, t in CHAINS.items()}
    per_hop = (size[50] - size[20]) / 30
    # Each added hop costs the same number of bytes, within 3 percent, at every depth.
    assert abs((size[20] - size[5]) / 15 - per_hop) / per_hop < 0.03, size
    assert abs((size[5] - size[1]) / 4 - per_hop) / per_hop < 0.03, size
    # Linear bound: each later hop is the root's size plus its prv digest and separator.
    assert size[50] <= size[1] + 49 * (size[1] + 128), size
    assert size[50] < 128 * 1024, size
    # A hop's own size does not depend on its depth.
    hop_sizes = [len(h) for h in cd.hops(CHAINS[50])[1:]]
    assert max(hop_sizes) - min(hop_sizes) <= 4, (min(hop_sizes), max(hop_sizes))


def test_verify_time_per_hop_stays_flat():
    def per_hop(depth):
        token, best = CHAINS[depth], float("inf")
        for _ in range(7):
            t0 = time.perf_counter()
            for _ in range(5):
                assert cd.verify_chain(token, [ROOT], revocations=[], now=NOW)["valid"]
            best = min(best, (time.perf_counter() - t0) / 5)
        return best / depth
    p5, p50 = per_hop(5), per_hop(50)
    # Flat within 3x (timer noise at small depths); quadratic growth would be about 10x.
    assert p50 < 3 * p5, (p5, p50)
    assert p50 < 0.002, p50  # under 2 ms per hop
