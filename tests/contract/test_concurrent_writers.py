"""Concurrent writers without a global lock (SQLite, Postgres): N processes
appending to different agents and to one agent; chains never fork, nothing is
lost, and a long storage_transaction() in one process does not stall another.

Postgres runs with ATTESTIX_TEST_PG_URL (see backends.py); the file backend is
included to show it still serializes (one lock per data directory).
"""

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]

WRITER = r"""
import json, sys, time
from attestix.services import ProvenanceService
agent, n = sys.argv[1], int(sys.argv[2])
prov, errors = ProvenanceService(), []
for i in range(n):
    r = prov.log_action(agent, "inference", input_summary=f"{agent} {i}")
    if "error" in r:
        errors.append(r["error"][:200])
print(json.dumps({"errors": errors}))
"""

HOLDER = r"""
import sys, time
from attestix import config
with config.storage_transaction():
    print("holding", flush=True)
    time.sleep(float(sys.argv[1]))
"""


def _env(backend, data_dir):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX_STORAGE")}
    env.update(ATTESTIX_DATA_DIR=str(data_dir), PYTHONPATH=str(ROOT))
    if backend == "sqlite":
        env["ATTESTIX_STORAGE"] = "sqlite"
    elif backend == "postgres":
        url = os.environ.get("ATTESTIX_TEST_PG_URL")
        if not url:
            pytest.skip("ATTESTIX_TEST_PG_URL is not set: start the backend container to run this adapter")
        parts = urlsplit(url)
        env["ATTESTIX_STORAGE"] = "postgres"
        env["ATTESTIX_STORAGE_URL"] = url  # the environment may hold the password
        (Path(data_dir) / "attestix.toml").write_text(f'[storage]\nschema = "w_{uuid.uuid4().hex[:12]}"\n')
        del parts
    return env


def _spawn(code, env, *args):
    return subprocess.Popen([sys.executable, "-c", code, *map(str, args)], env=env, cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _prepare(backend, tmp_path):
    data = tmp_path / f"data-{backend}"
    data.mkdir()
    env = _env(backend, data)
    # One signing key for every process (created once, before they start).
    out = subprocess.run([sys.executable, "-c", "from attestix.services import IdentityService; IdentityService()"],
                         env=env, cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    return env


def _verify(env, agents):
    code = ("import json, sys\nfrom attestix.services import ProvenanceService\nfrom attestix import config\n"
            "p = ProvenanceService()\n"
            "out = {a: (p.verify_audit_trail(a)['valid'], p.verify_audit_trail(a)['entries_checked']) for a in sys.argv[1:]}\n"
            "out['_events'] = p._emitter.verify()['valid']\nprint(json.dumps(out))")
    r = subprocess.run([sys.executable, "-c", code, *agents], env=env, cwd=ROOT, capture_output=True, text=True,
                       timeout=600)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("backend", ["sqlite", "postgres", "file"])
def test_many_writers_different_and_same_agent(backend, tmp_path):
    env = _prepare(backend, tmp_path)
    own = [f"agent:own{i}" for i in range(4)]
    procs = [_spawn(WRITER, env, a, 15) for a in own] + [_spawn(WRITER, env, "agent:shared", 15) for _ in range(4)]
    outs = [p.communicate(timeout=900) for p in procs]
    failed = [(p.returncode, o[1][-1200:]) for p, o in zip(procs, outs) if p.returncode != 0]
    assert not failed, failed
    errors = [e for o in outs for e in json.loads(o[0].strip().splitlines()[-1])["errors"]]
    assert errors == [], errors[:5]
    result = _verify(env, [*own, "agent:shared"])
    for a in own:
        assert result[a] == [True, 15], (a, result[a])
    assert result["agent:shared"] == [True, 60], result["agent:shared"]
    assert result["_events"] is True


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_a_long_global_transaction_does_not_stall_other_writers(backend, tmp_path):
    env = _prepare(backend, tmp_path)
    holder = _spawn(HOLDER, env, 8)
    assert holder.stdout.readline().strip() == "holding", holder.stderr.read()
    started = time.monotonic()
    writer = subprocess.run([sys.executable, "-c", WRITER, "agent:free", "3"], env=env, cwd=ROOT,
                            capture_output=True, text=True, timeout=120)
    took = time.monotonic() - started
    holder.wait(60)
    assert writer.returncode == 0, writer.stderr[-2000:]
    assert took < 6, f"a write waited {took:.1f} s for an unrelated storage_transaction()"
