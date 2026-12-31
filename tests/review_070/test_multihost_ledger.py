"""Several hosts, one Postgres: one approval allows exactly one call, a budget is
never overrun, and the shared decision chain stays intact (coordinator gap after
R1: the local decision files were per host).

Each "host" is a separate process with its own data directory and local files,
sharing only the database, and forks 16 callers (48 in all) that fire at the same
moment. On b9ad34a and 3a22a32 every host had its own decisions.jsonl, so each host
allowed one use of the approval and one charge of the budget. The VM run repeats
this with each host in its own container (tests/review_070/multihost_host.py).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "multihost_host.py"

pytestmark = [pytest.mark.skipif(not os.environ.get("ATTESTIX_TEST_PG_URL"), reason="ATTESTIX_TEST_PG_URL is not set"),
              pytest.mark.skipif(not hasattr(os, "fork"), reason="forks the callers")]


def _enough_memory(n: int) -> bool:
    try:
        with open("/proc/meminfo") as f:
            avail = next(int(x.split()[1]) // 1024 for x in f if x.startswith("MemAvailable:"))
    except (OSError, StopIteration):
        return True
    return avail >= 40 * n + 300


def _run(*args, check=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_") or k == "ATTESTIX_TEST_PG_URL"}
    p = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], env=env, capture_output=True, text=True,
                       timeout=600)
    if check and p.returncode:
        raise AssertionError(p.stdout[-2000:] + p.stderr[-4000:])
    return p


@pytest.mark.parametrize("scope", ["tenant", "session"])
@pytest.mark.parametrize("kind", ["approval", "budget"])
def test_three_hosts_share_one_ledger(kind, scope, tmp_path, monkeypatch):
    monkeypatch.setenv("MH_SCOPE", scope)
    if not _enough_memory(48):
        pytest.skip("not enough memory to fork 48 callers")
    case = tmp_path / kind
    _run("setup", case, kind)
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_") or k == "ATTESTIX_TEST_PG_URL"}
    env["MH_SCOPE"] = scope
    hosts = [subprocess.Popen([sys.executable, str(SCRIPT), "host", str(case), f"h{i}", "16"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for i in range(3)]
    for h in hosts:
        out, err = h.communicate(timeout=600)
        assert h.returncode == 0, err[-3000:]
    out = json.loads(_run("verify", case).stdout.strip().splitlines()[-1])
    print(json.dumps(out))
    assert out["callers"] == 48 and not out["errors"], out
    assert out["allowed"] == 1, out  # one use of the approval, one charge of 600 against 1,000
    assert out["log_valid"], out  # every chain intact, and the signed tenant checkpoint covers them
    assert out["checkpoints"] >= 1, out
    assert out["chains"] == 1 if scope == "tenant" else out["chains"] >= 48, out  # session: one chain per caller
    if kind == "approval":
        assert out["approval_uses"] == 1 and out["reasons"] == ["approval_used"], out
    else:
        # One row per budget hop of the chain (the leaf hop keeps the root's budget), each charged once.
        assert out["budget_spent"] and set(out["budget_spent"]) == {600} and out["reasons"] == ["over_budget"], out
    assert out["next_call"] == "rule:small", out


def test_the_database_refuses_a_second_use_of_an_approval(tmp_path, monkeypatch):
    """The unique index, not only the compare-and-set check: a raw second row is refused."""
    psycopg = pytest.importorskip("psycopg")
    from urllib.parse import urlsplit
    from attestix.storage import select_repository
    schema = "once_" + os.urandom(4).hex()
    url = os.environ["ATTESTIX_TEST_PG_URL"]
    p = urlsplit(url)
    monkeypatch.setenv("ATX_ONCE_PW", p.password or "")
    bare = f"postgresql://{p.username}@{p.hostname}:{p.port or 5432}{p.path}" + (f"?{p.query}" if p.query else "")
    repo = select_repository({"backend": "postgres", "url": bare, "password": "env:ATX_ONCE_PW", "schema": schema})
    repo.apply_ops("policy_approval_uses", [["add_unique", "approval_uses", {"id": "ap-1"}, {"id": "ap-1"}]])
    dsn = (f"host={p.hostname} port={p.port or 5432} dbname={p.path.lstrip('/')} user={p.username} "
           f"password={p.password} sslmode=disable")
    with psycopg.connect(dsn) as c:
        c.execute(f"SET search_path TO {schema}")
        c.execute("SELECT set_config('attestix.tenant', 'default', true)")
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute("INSERT INTO attestix_records (tenant_id, collection, list_key, kind, seq, record_id, body) "
                      "VALUES ('default', 'policy', 'approval_uses', 'l', 999, 'ap-1', '{\"id\": \"ap-1\"}')")
