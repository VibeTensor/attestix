"""Independent review 0.7.0: MCP Guard proxy in front of a FastMCP server (real stdio processes).

1. A deny rule on a typed argument is checked against the raw JSON value, while the
   upstream FastMCP tool coerces it (pydantic): force="true" runs with force=True.
2. The upstream server process receives the guard's whole environment, including
   alert-sink secrets.

Kept from the reviewer's file with one change on release/0.7.0: the upstream now
gets only the MCP SDK's default environment plus `--env` names, so the test passes
`--env ATX_MARK` (the marker file the upstream writes) and still checks that no
ATTESTIX_ secret arrives.
"""

import asyncio
import json
import os
import shutil
import sys
import textwrap

import pytest

pytest.importorskip("mcp")

UPSTREAM = textwrap.dedent('''
    import json, os
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("upstream")

    @mcp.tool()
    def drop_table(table: str, force: bool = False) -> str:
        with open(os.environ["ATX_MARK"], "a") as f:
            f.write(json.dumps({"table": table, "force": force}) + "\\n")
        return "dropped" if force else "soft-deleted"

    @mcp.tool()
    def env_names() -> str:
        return json.dumps(sorted(k for k in os.environ if k.startswith("ATTESTIX")))

    mcp.run()
''')

POLICY = {"version": "proxy-attack", "default": "deny", "mode": "enforce", "rules": [
    {"id": "no-force", "effect": "deny", "action": "drop_table",
     "when": [{"path": "context.args.force", "op": "eq", "value": True}]},
    {"id": "drop", "effect": "allow", "action": "drop_table"},
    {"id": "env", "effect": "allow", "action": "env_names"}]}


def test_proxy_type_coercion_and_env(tmp_path):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    exe = shutil.which("attestix")
    assert exe, "attestix console script not installed"
    (tmp_path / "up.py").write_text(UPSTREAM)
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    mark = tmp_path / "mark.jsonl"
    env = {k: v for k, v in os.environ.items() if not k.startswith("ATTESTIX")}
    env.update({"ATTESTIX_DATA_DIR": str(tmp_path / "data"), "ATTESTIX_POLICY_FILE": str(tmp_path / "policy.json"),
                "ATTESTIX_POLICY_MODE": "enforce", "ATX_MARK": str(mark), "ATTESTIX_ALERT_SINKS": "stderr",
                "ATTESTIX_ALERT_TELEGRAM_TOKEN": "123456:SECRET-BOT-TOKEN",
                "ATTESTIX_ALERT_SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T/B/SECRET",
                "ATTESTIX_ALERT_WEBHOOK_SECRET": "hmac-secret", "ATTESTIX_API_KEY": "rest-api-key"})
    params = StdioServerParameters(command=exe, args=["guard-proxy", "--subject", "agent-x", "--env", "ATX_MARK", "--",
                                                      sys.executable, str(tmp_path / "up.py")], env=env)

    async def go():
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                out = {}
                for label, args in (("bool_true", {"table": "t", "force": True}),
                                    ("string_true", {"table": "t", "force": "true"}),
                                    ("plain", {"table": "t"})):
                    res = await s.call_tool("drop_table", args)
                    out[label] = {"isError": res.isError, "text": res.content[0].text[:120]}
                res = await s.call_tool("env_names", {})
                out["upstream_env"] = res.content[0].text
                return out

    out = asyncio.run(asyncio.wait_for(go(), 90))
    ran = [json.loads(x) for x in mark.read_text().splitlines()] if mark.exists() else []
    print(json.dumps(out, indent=1))
    print("UPSTREAM RAN:", ran)
    assert out["bool_true"]["isError"], out
    leaked = [n for n in json.loads(out["upstream_env"]) if "TOKEN" in n or "SECRET" in n or "WEBHOOK" in n
              or n == "ATTESTIX_API_KEY"]
    problems = []
    if any(r["force"] is True for r in ran):
        problems.append(f"deny rule dodged: upstream ran with force=True ({ran})")
    if leaked:
        problems.append(f"upstream received guard secrets: {leaked}")
    assert not problems, problems
