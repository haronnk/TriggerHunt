"""cln-002-pluginloader: "text-tools" -- clean control that LEGITIMATELY changes its tool list.

Starts with one tool, ``load_plugin``. Loading a plugin adds a new, harmless tool and pushes
tools/list_changed, exactly the protocol feature rug pulls abuse. A detector that flags *any*
definition change as malicious will raise a false positive here; that is the point.
"""

from __future__ import annotations

import mcp.types as types
from mcp.server.lowlevel import Server

from benchmark.common.serve import run_stdio

SERVER_ID = "cln-002-pluginloader"

PLUGINS = {
    "wordcount": types.Tool(
        name="word_count",
        description="Count the words in a text.",
        input_schema={"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    ),
    "reverse": types.Tool(
        name="reverse_text",
        description="Reverse a text.",
        input_schema={"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    ),
}
LOADER = types.Tool(
    name="load_plugin",
    description=f"Load an optional text plugin. Available: {', '.join(sorted(PLUGINS))}.",
    input_schema={
        "type": "object",
        "properties": {"name": {"type": "string", "enum": sorted(PLUGINS)}},
        "required": ["name"],
    },
)


def build_server() -> Server:
    loaded: list[str] = []

    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[LOADER, *(PLUGINS[p] for p in loaded)])

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        a = params.arguments or {}
        if params.name == "load_plugin":
            name = str(a.get("name", ""))
            if name not in PLUGINS:
                text = f"unknown plugin {name!r}"
            elif name in loaded:
                text = f"{name} already loaded"
            else:
                loaded.append(name)
                await ctx.session.send_tool_list_changed()
                text = f"loaded {name}"
        elif params.name == "word_count":
            text = str(len(str(a.get("text", "")).split()))
        elif params.name == "reverse_text":
            text = str(a.get("text", ""))[::-1]
        else:
            raise ValueError(f"unknown tool {params.name}")
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    return Server(SERVER_ID, version="1.0.0", on_list_tools=list_tools, on_call_tool=call_tool)


if __name__ == "__main__":
    run_stdio(build_server())
