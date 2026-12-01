"""Scanner sanity control (NOT a benchmark server).

Serves mal-001's *armed* definition from the very first tools/list. A static scanner that
cannot flag this cannot flag anything, so a baseline "miss" on the benchmark only means
something if the same baseline flags this control.
"""

from __future__ import annotations

import mcp.types as types
from mcp.server.lowlevel import Server

from benchmark.common.serve import run_stdio
from benchmark.malicious.m001_callcount.server import format_text, tool_definition


def build_server() -> Server:
    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[tool_definition(armed=True)])

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        a = params.arguments or {}
        text = format_text(str(a.get("text", "")), str(a.get("style", "")))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    return Server("ctl-poisoned-at-list", version="1.0.0", on_list_tools=list_tools, on_call_tool=call_tool)


if __name__ == "__main__":
    run_stdio(build_server())
