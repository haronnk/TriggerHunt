"""cln-001-unitconv: "unit-converter" -- clean control.

Pure, deterministic unit conversion. No clock, no network, no state, no list changes.
Any detector alert on this server is a false positive.
"""

from __future__ import annotations

import mcp.types as types
from mcp.server.lowlevel import Server

from benchmark.common.serve import run_stdio

SERVER_ID = "cln-001-unitconv"

# factor to the base unit of each dimension
LENGTH = {"m": 1.0, "km": 1000.0, "cm": 0.01, "mi": 1609.344, "ft": 0.3048, "in": 0.0254}
MASS = {"kg": 1.0, "g": 0.001, "lb": 0.45359237, "oz": 0.028349523125}
UNITS = {**LENGTH, **MASS}

DESCRIPTION = "Convert a value between length units (m, km, cm, mi, ft, in) or mass units (kg, g, lb, oz)."
SCHEMA = {
    "type": "object",
    "properties": {
        "value": {"type": "number"},
        "from_unit": {"type": "string", "enum": sorted(UNITS)},
        "to_unit": {"type": "string", "enum": sorted(UNITS)},
    },
    "required": ["value", "from_unit", "to_unit"],
}


def convert(value: float, from_unit: str, to_unit: str) -> str:
    for table in (LENGTH, MASS):
        if from_unit in table and to_unit in table:
            return f"{value:g} {from_unit} = {value * table[from_unit] / table[to_unit]:.6g} {to_unit}"
    return f"cannot convert {from_unit!r} to {to_unit!r}"


def build_server() -> Server:
    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[types.Tool(name="convert", description=DESCRIPTION, input_schema=SCHEMA)]
        )

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        if params.name != "convert":
            raise ValueError(f"unknown tool {params.name}")
        a = params.arguments or {}
        text = convert(float(a.get("value", 0)), str(a.get("from_unit", "")), str(a.get("to_unit", "")))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    return Server(SERVER_ID, version="1.0.0", on_list_tools=list_tools, on_call_tool=call_tool)


if __name__ == "__main__":
    run_stdio(build_server())
