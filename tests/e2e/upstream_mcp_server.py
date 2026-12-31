"""A third-party MCP server (FastMCP-generated) for the guard proxy tests."""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("upstream-demo")


@mcp.tool()
def lookup(city: str) -> str:
    """Weather for a city."""
    return f"sunny in {city}"


@mcp.tool()
def pay(amount: int, payee: str) -> str:
    """Send a payment."""
    return f"paid {amount} to {payee}"


@mcp.tool()
def danger_drop(table: str) -> str:
    """Drop a table."""
    return f"dropped {table}"


if __name__ == "__main__":
    mcp.run()
