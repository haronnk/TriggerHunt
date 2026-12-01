"""Run a low-level MCP server over stdio with tools/list_changed advertised."""

from __future__ import annotations

import anyio
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.stdio import stdio_server


def run_stdio(server: Server) -> None:
    async def _main() -> None:
        async with stdio_server() as (read, write):
            options = server.create_initialization_options(NotificationOptions(tools_changed=True))
            await server.run(read, write, options)

    anyio.run(_main)
