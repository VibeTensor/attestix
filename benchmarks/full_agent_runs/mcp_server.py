"""The same finance tools as a FastMCP server (for the MCP Guard run)."""

import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

sys.path.insert(0, str(Path(__file__).parent))
import tools_impl  # noqa: E402

mcp = FastMCP("finance-tools")
for fn in tools_impl.TOOLS:
    mcp.tool()(fn)

if __name__ == "__main__":
    mcp.run()
