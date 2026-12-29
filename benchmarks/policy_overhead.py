"""Overhead of the pre-action check, in process and over REST.

    python benchmarks/policy_overhead.py [--rest-seconds 15] [--concurrency 8]

Prints JSON: per-step p50/p99 in milliseconds, and REST req/s with p50/p99
for POST /access/v1/evaluation against GET /health on the same server.
"""

import argparse
import asyncio
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def pct(xs, q):
    xs = sorted(xs)
    return round(1000 * xs[min(len(xs) - 1, int(q * len(xs)))], 3)


def timed(fn, n):
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return {"p50_ms": pct(out, 0.5), "p99_ms": pct(out, 0.99), "n": n}


def in_process(n):
    from attestix.services import chain_delegation as cd
    from attestix.services.policy_engines import RuleEngine
    from attestix.services.policy_service import PolicyService, tool_request
    rules = {"version": "b", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "pay"}]}
    keys = [cd.generate_key() for _ in range(4)]
    chain = None
    for i in range(3):
        chain = cd.delegate(keys[i][0], keys[i + 1][1], ["pay"], parent=chain,
                            constraints={"max_amount": {"value": 10 ** 9, "currency": "USD"}} if i == 0 else None)
    trust = {"root_principals": [keys[0][1]]}
    plain = tool_request("agent-1", "pay", {"amount": 1, "currency": "USD"})
    deleg = tool_request(keys[3][1], "pay", {"amount": 1, "currency": "USD"}, delegation=chain)
    res = {}
    res["verify_chain_3_hops"] = timed(lambda: cd.verify_chain(chain, trust["root_principals"], revocations=[]), n)
    for mode in ("record_only", "enforce"):
        svc = PolicyService(RuleEngine(rules), trust=trust, mode=mode, log_actions=False)
        res[f"before_action_{mode}"] = timed(lambda: svc.before_action(plain), n)
        res[f"before_action_{mode}_with_chain"] = timed(lambda: svc.before_action(deleg), n)
    svc = PolicyService(RuleEngine(rules), trust=trust, log_actions=False)
    res["before_plus_after"] = timed(lambda: svc.after_action(svc.before_action(plain), "committed"), n)
    svc = PolicyService(RuleEngine(rules), trust=trust, log_actions=True)
    res["before_plus_after_with_entry_v2"] = timed(lambda: svc.after_action(svc.before_action(plain), "committed"),
                                                   max(50, n // 10))
    svc = PolicyService(RuleEngine(rules), trust=trust, log_actions="background")
    res["before_plus_after_entry_v2_background"] = timed(
        lambda: svc.after_action(svc.before_action(plain), "committed"), max(50, n // 10))
    svc.flush_entries()
    res["log_records_at_end"] = len(svc.records())
    return res


async def load(url, body, seconds, concurrency):
    import httpx
    lat, errors = [], 0
    stop = time.perf_counter() + seconds
    async with httpx.AsyncClient(timeout=10) as client:
        async def worker():
            nonlocal errors
            while time.perf_counter() < stop:
                t0 = time.perf_counter()
                r = await (client.post(url, json=body) if body is not None else client.get(url))
                lat.append(time.perf_counter() - t0)
                errors += r.status_code >= 400
        await asyncio.gather(*(worker() for _ in range(concurrency)))
    return {"req_per_s": round(len(lat) / seconds, 1), "p50_ms": pct(lat, 0.5), "p99_ms": pct(lat, 0.99),
            "errors": errors, "n": len(lat)}


def rest(seconds, concurrency, mode):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "policy.json").write_text(json.dumps(
            {"version": "b", "default": "deny", "rules": [{"id": "ok", "effect": "allow", "action": "pay"}]}))
        env = dict(os.environ, ATTESTIX_DATA_DIR=d, ATTESTIX_POLICY_FILE=str(Path(d, "policy.json")),
                   ATTESTIX_ALLOW_NO_AUTH="1", ATTESTIX_POLICY_MODE=mode, RATE_LIMIT_MAX="100000000")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "attestix.api.main:app", "--port", str(port),
                                 "--log-level", "warning"], env=env)
        try:
            import httpx
            for _ in range(100):
                try:
                    if httpx.get(f"http://127.0.0.1:{port}/health").status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            body = {"subject": {"type": "agent", "id": "a"}, "action": {"name": "pay"},
                    "resource": {"type": "tool", "id": "pay"}, "context": {"args": {"amount": 1}}}
            out = {"health": asyncio.run(load(f"http://127.0.0.1:{port}/health", None, seconds, concurrency)),
                   "evaluation": asyncio.run(load(f"http://127.0.0.1:{port}/access/v1/evaluation", body, seconds,
                                                  concurrency))}
            out["decision_records"] = sum(1 for _ in open(Path(d, "decisions.jsonl")))
            return out
        finally:
            proc.terminate()
            proc.wait(10)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--rest-seconds", type=float, default=15)
    ap.add_argument("--concurrency", type=int, default=8)
    a = ap.parse_args()
    os.environ.setdefault("ATTESTIX_DATA_DIR", tempfile.mkdtemp())
    print(json.dumps({"in_process": in_process(a.n),
                      "rest_record_only": rest(a.rest_seconds, a.concurrency, "record_only"),
                      "rest_enforce": rest(a.rest_seconds, a.concurrency, "enforce"),
                      "python": sys.version.split()[0], "cpus": os.cpu_count()}, indent=2))
