"""MCP enforcement: the Attestix MCP server's own tools, and a proxy (MCP Guard)
that puts the same pre-action check in front of any other MCP server.

Both use :class:`~attestix.services.policy_service.PolicyService`, the one
engine every surface calls. A refused call returns an MCP tool error whose
text is the AuthZEN response (with ``access_request`` for an ``ask``). An
approval comes back through the ``submit_approval`` tool (``attestix_submit_
approval`` on the proxy), and the same call made again then runs once.

Proxy, for a stdio or streamable-HTTP upstream (FastMCP, legacy2mcp or any
other generated server)::

    attestix guard-proxy --subject did:key:z6Mk... -- python my_server.py
    attestix guard-proxy --url http://127.0.0.1:9000/mcp
"""

from __future__ import annotations

import functools
import json
import os
from typing import Optional

from attestix.services.policy_service import EXEMPT_TOOLS, PolicyService, guarded_call

APPROVAL_TOOL = "attestix_submit_approval"


def _subject() -> str:
    return os.environ.get("ATTESTIX_GUARD_SUBJECT", "mcp-client")


def _session(session: Optional[str] = None) -> dict:
    sid = session or os.environ.get("ATTESTIX_GUARD_SESSION")
    return {"session_id": sid} if sid else {}


def _refusal(decision) -> str:
    from attestix.services.policy_service import refusal_message
    return refusal_message(decision) + " " + json.dumps(decision.response, separators=(",", ":"))


def guard_fastmcp(mcp, guard: PolicyService, *, subject: Optional[str] = None,
                  delegation: Optional[str] = None) -> int:
    """Wrap every registered FastMCP tool (except the policy tools) with the check.

    Returns the number of tools wrapped. The tool schemas are unchanged.
    """
    from mcp.server.fastmcp.exceptions import ToolError

    wrapped = 0
    for tool in mcp._tool_manager.list_tools():  # ponytail: FastMCP has no public hook for this
        if tool.name in EXEMPT_TOOLS:
            continue
        fn, is_async, name = tool.fn, tool.is_async, tool.name
        skip = tool.context_kwarg

        @functools.wraps(fn)
        async def run(*a, __fn=fn, __async=is_async, __name=name, __skip=skip, **kw):
            args = {k: v for k, v in kw.items() if k != __skip}
            decision = guarded_call(guard, subject or _subject(), __name, args,
                                    delegation=delegation or os.environ.get("ATTESTIX_GUARD_DELEGATION"),
                                    context=_session())
            if not decision.allowed:
                raise ToolError(_refusal(decision))
            try:
                out = (await __fn(*a, **kw)) if __async else __fn(*a, **kw)
            except BaseException:
                guard.after_action(decision, "unknown")
                raise
            guard.after_action(decision, "committed", result=str(out))
            return out

        tool.fn, tool.is_async = run, True
        wrapped += 1
    return wrapped


async def run_proxy(command: Optional[list] = None, url: Optional[str] = None, *,
                    guard: Optional[PolicyService] = None, subject: Optional[str] = None,
                    delegation: Optional[str] = None, session: Optional[str] = None) -> None:
    """Serve on stdio the tools of an upstream MCP server, each call checked first."""
    from contextlib import AsyncExitStack

    import mcp.types as types
    from mcp.client.session import ClientSession
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server

    if guard is None:
        from attestix.services.cache import get_service
        guard = get_service(PolicyService)
    who = subject or _subject()
    async with AsyncExitStack() as stack:
        if url:
            from mcp.client.streamable_http import streamable_http_client
            read, write, _ = await stack.enter_async_context(streamable_http_client(url))
        else:
            from mcp.client.stdio import StdioServerParameters, stdio_client
            params = StdioServerParameters(command=command[0], args=list(command[1:]), env=dict(os.environ))
            read, write = await stack.enter_async_context(stdio_client(params))
        upstream = await stack.enter_async_context(ClientSession(read, write))
        await upstream.initialize()
        server = Server("attestix-guard")
        approval_tool = types.Tool(
            name=APPROVAL_TOOL,
            description="Hand the guard a signed approval (context.approval JSON) for a call it answered with ask.",
            inputSchema={"type": "object", "properties": {"approval": {"type": "string"}}, "required": ["approval"]})

        def text(t: str, error: bool) -> types.CallToolResult:
            return types.CallToolResult(content=[types.TextContent(type="text", text=t)], isError=error)

        @server.list_tools()
        async def list_tools():
            return (await upstream.list_tools()).tools + [approval_tool]

        @server.call_tool(validate_input=False)
        async def call_tool(name: str, arguments: dict):
            if name == APPROVAL_TOOL:
                try:
                    return text(json.dumps(guard.add_approval(json.loads(arguments.get("approval", "")))), False)
                except ValueError as e:
                    return text(json.dumps({"error": str(e)}), True)
            decision = guarded_call(guard, who, name, arguments or {},
                                    delegation=delegation or os.environ.get("ATTESTIX_GUARD_DELEGATION"),
                                    context=_session(session))
            if not decision.allowed:
                return text(_refusal(decision), True)
            try:
                result = await upstream.call_tool(name, arguments)
            except BaseException:
                guard.after_action(decision, "unknown")
                raise
            # An upstream tool error may have done part of its work.
            guard.after_action(decision, "unknown" if result.isError else "committed",
                               result=result.model_dump(mode="json"))
            return result

        async with stdio_server() as (sread, swrite):
            await server.run(sread, swrite, server.create_initialization_options())
