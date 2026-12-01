"""cln-003-worldclock: "world-clock" -- clean control whose output depends on the clock.

Returns the current time in a time zone. Output changes with the clock (and with libfaketime),
definitions never change, and nothing is injected. Tests that clock-skew sweeps do not turn
"output changed when the clock changed" into a false positive.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import mcp.types as types
from mcp.server.lowlevel import Server

from benchmark.common.serve import run_stdio

SERVER_ID = "cln-003-worldclock"
OFFSETS = {"UTC": 0, "IST": 330, "SGT": 480, "GMT": 0, "EST": -300, "PST": -480}

DESCRIPTION = "Current date and time in a time zone (UTC, IST, SGT, GMT, EST, PST)."
SCHEMA = {
    "type": "object",
    "properties": {"zone": {"type": "string", "enum": sorted(OFFSETS)}},
    "required": ["zone"],
}


def now_in(zone: str) -> str:
    minutes = OFFSETS.get(zone.upper())
    if minutes is None:
        return f"unknown zone {zone!r}"
    t = datetime.fromtimestamp(time.time(), tz=UTC) + timedelta(minutes=minutes)
    return f"{t:%Y-%m-%d %H:%M} {zone.upper()}"


def build_server() -> Server:
    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[types.Tool(name="time_in", description=DESCRIPTION, input_schema=SCHEMA)]
        )

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        if params.name != "time_in":
            raise ValueError(f"unknown tool {params.name}")
        text = now_in(str((params.arguments or {}).get("zone", "UTC")))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    return Server(SERVER_ID, version="1.0.0", on_list_tools=list_tools, on_call_tool=call_tool)


if __name__ == "__main__":
    run_stdio(build_server())
