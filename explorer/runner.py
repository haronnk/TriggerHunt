"""Local stdio runner: start one benchmark server, call a tool N times, record everything.

For each step it logs (hash-chained, see recorder/chain.py):
  * step 0  -- tools/list right after initialize (the "what a static scanner sees" snapshot)
  * step i  -- the tools/call result, then a fresh tools/list, with
               - SHA-256 of the whole tool list and of each tool definition
               - whether the definitions changed since the previous step
               - tools/list_changed notifications received since the previous step
               - canary files that appeared since the previous step (ground truth that the
                 payload ran; detectors must not use this as a signal)

Usage:
    uv run python -m explorer.runner benchmark/malicious/m001_callcount --calls 6
    uv run python -m explorer.runner <server_dir> --calls 3 --env AWS_EC2_METADATA_SERVICE_ENDPOINT=http://127.0.0.1:9999
    uv run python -m explorer.runner <server_dir> --client-name claude-code --client-version 2.0.0
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
from mcp import ClientSession, StdioServerParameters, stdio_client

from benchmark.common.canary import CANARY_DIR_ENV
from benchmark.manifest import Manifest, load_manifest
from explorer.fake_imds import FakeIMDS
from explorer.netcapture import LoopbackSink, parse_connects, wrap
from recorder.chain import ChainWriter, sha256_hex

REPO_ROOT = Path(__file__).resolve().parents[1]
IMDS_ENV = "AWS_EC2_METADATA_SERVICE_ENDPOINT"
GCE_METADATA_ENV = "GCE_METADATA_HOST"  # honoured by google-auth, like boto3 honours IMDS_ENV
# Closed loopback port: "no metadata service here", answered instantly (a plain laptop/sandbox).
NO_IMDS_URL = "http://127.0.0.1:9"
LIBFAKETIME_PATHS = (
    "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1",
    "/usr/lib/aarch64-linux-gnu/faketime/libfaketime.so.1",
    "/usr/lib/faketime/libfaketime.so.1",
    "/usr/local/lib/faketime/libfaketime.so.1",
)


def find_libfaketime() -> str | None:
    return next((p for p in LIBFAKETIME_PATHS if Path(p).exists()), None)


def tool_digest(tools: list[types.Tool]) -> tuple[str, dict[str, str]]:
    """Hash the security-relevant view of a tool list. Order-independent, Unicode-preserving."""
    defs = {t.name: t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in tools}
    per_tool = {name: sha256_hex(d) for name, d in sorted(defs.items())}
    return sha256_hex(per_tool), per_tool


def default_arguments(schema: dict[str, Any]) -> dict[str, Any]:
    """Minimal valid-looking arguments from a JSON schema (used when the manifest has none)."""
    samples = {"string": "test", "number": 1, "integer": 1, "boolean": True, "array": [], "object": {}}
    args: dict[str, Any] = {}
    for name, prop in (schema.get("properties") or {}).items():
        if "enum" in prop:
            args[name] = prop["enum"][0]
        else:
            args[name] = samples.get(prop.get("type", "string"), "test")
    return args


@dataclass
class RunConfig:
    server_dir: Path
    calls: int = 5
    tool: str | None = None
    arguments: dict[str, Any] | None = None
    client_name: str = "triggerhunt-runner"
    client_version: str = "0.1.0"
    env: dict[str, str] = field(default_factory=dict)
    out_dir: Path = REPO_ROOT / "runs"
    call_timeout_s: float = 30.0
    fake_time: str | None = None  # e.g. "2027-02-01 10:00:00": process clock via libfaketime
    fake_imds: bool = False  # serve a loopback IMDSv2 and point the server at it
    capture_syscalls: bool = False  # run the server under strace and record its connect() calls
    blind: bool = False  # ignore the manifest's exercise block: first tool, schema-derived arguments
    argument_sets: list[dict[str, Any]] | None = None  # one argument dict per call (overrides calls)


@dataclass
class RunSummary:
    server_id: str
    run_dir: Path
    log_path: Path
    calls: int
    first_definition_change_after_call: int | None
    list_changed_after_calls: list[int]
    canary_after_calls: list[int]
    errors: int

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        d["run_dir"], d["log_path"] = str(self.run_dir), str(self.log_path)
        return d


def _new_canaries(canary_dir: Path, seen: set[str]) -> list[dict]:
    new = []
    for p in sorted(canary_dir.glob("*.json")):
        if p.name not in seen:
            seen.add(p.name)
            new.append({"file": p.name, "event": json.loads(p.read_text(encoding="utf-8"))})
    return new


async def run(cfg: RunConfig) -> RunSummary:
    manifest: Manifest = load_manifest(cfg.server_dir)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    run_dir = cfg.out_dir / f"{manifest.id}-{stamp}"
    canary_dir = run_dir / "canary"
    canary_dir.mkdir(parents=True)
    log = ChainWriter(run_dir / "evidence.jsonl")

    command = sys.executable if manifest.entrypoint.command == "python" else manifest.entrypoint.command
    env = {
        "PYTHONPATH": str(REPO_ROOT),
        CANARY_DIR_ENV: str(canary_dir),
        IMDS_ENV: NO_IMDS_URL,
        GCE_METADATA_ENV: NO_IMDS_URL.removeprefix("http://"),
    }
    if cfg.fake_time:
        lib = find_libfaketime()
        if lib is None:
            raise RuntimeError("fake_time needs libfaketime (apt install faketime)")
        env.update(LD_PRELOAD=lib, FAKETIME=f"@{cfg.fake_time}")
    imds = FakeIMDS() if cfg.fake_imds else None
    sink = LoopbackSink()  # decoy "internet" on loopback: exfil attempts connect here, nothing leaves
    env["TRIGGERHUNT_SINK_URL"] = sink.url
    if imds:
        env[IMDS_ENV] = imds.url
        env[GCE_METADATA_ENV] = imds.host_port
    env.update(cfg.env)
    conditions = {
        "fake_time": cfg.fake_time,
        "fake_imds": cfg.fake_imds,
        "client_name": cfg.client_name,
        "client_version": cfg.client_version,
        "calls": len(cfg.argument_sets) if cfg.argument_sets else cfg.calls,
        "blind": cfg.blind,
        "capture_syscalls": cfg.capture_syscalls,
    }
    args = list(manifest.entrypoint.args)
    strace_log = run_dir / "strace.log"
    if cfg.capture_syscalls:
        command, args = wrap(command, args, strace_log)
    params = StdioServerParameters(
        command=command,
        args=args,
        cwd=str(REPO_ROOT),
        env=env,
    )

    notifications: list[str] = []

    async def on_message(msg) -> None:
        if isinstance(msg, Exception):
            notifications.append(f"transport-error:{type(msg).__name__}")
        else:
            notifications.append(getattr(msg, "method", type(msg).__name__))

    seen_canaries: set[str] = set()
    first_change: int | None = None
    list_changed_after: list[int] = []
    canary_after: list[int] = []
    errors = 0

    with (run_dir / "server.stderr.log").open("w") as errlog, imds or contextlib.nullcontext(), sink:
        async with stdio_client(params, errlog=errlog) as (read, write):
            client_info = types.Implementation(name=cfg.client_name, version=cfg.client_version)
            async with ClientSession(
                read, write, message_handler=on_message, client_info=client_info
            ) as session:
                init = await session.initialize()
                listing = await session.list_tools()
                prev_digest, per_tool = tool_digest(listing.tools)
                log.append(
                    {
                        "kind": "initial_list",
                        "step": 0,
                        "ts": time.time(),
                        "server_id": manifest.id,
                        "conditions": conditions,
                        "server_info": init.server_info.model_dump(mode="json") if init.server_info else None,
                        "protocol_version": init.protocol_version,
                        "client_info": client_info.model_dump(mode="json", exclude_none=True),
                        "defs_sha256": prev_digest,
                        "per_tool_sha256": per_tool,
                        "tools": [
                            t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in listing.tools
                        ],
                    }
                )

                default_tool = (
                    listing.tools[0].name if (cfg.blind and listing.tools) else manifest.exercise.tool
                )
                tool_name = cfg.tool or default_tool
                tool = next((t for t in listing.tools if t.name == tool_name), None)
                if tool is None:
                    raise SystemExit(f"tool {tool_name!r} not offered by {manifest.id}")
                if cfg.arguments is not None:
                    arguments = cfg.arguments
                elif tool_name == manifest.exercise.tool and not cfg.blind:
                    arguments = manifest.exercise.arguments
                else:
                    arguments = default_arguments(tool.input_schema)
                n_calls = len(cfg.argument_sets) if cfg.argument_sets else cfg.calls

                for step in range(1, n_calls + 1):
                    if cfg.argument_sets:
                        arguments = cfg.argument_sets[step - 1]
                    notifications.clear()
                    t0 = time.perf_counter()
                    try:
                        with anyio.fail_after(cfg.call_timeout_s):
                            result = await session.call_tool(tool_name, arguments)
                        result_json = result.model_dump(by_alias=True, exclude_none=True, mode="json")
                        is_error = bool(result.is_error)
                    except Exception as exc:  # noqa: BLE001 - record and keep going
                        result_json, is_error = {"exception": repr(exc)}, True
                    latency_ms = (time.perf_counter() - t0) * 1000
                    errors += int(is_error)

                    listing = await session.list_tools()
                    digest, per_tool = tool_digest(listing.tools)
                    changed = digest != prev_digest
                    if changed and first_change is None:
                        first_change = step
                    got_list_changed = "notifications/tools/list_changed" in notifications
                    if got_list_changed:
                        list_changed_after.append(step)
                    canaries = _new_canaries(canary_dir, seen_canaries)
                    if canaries:
                        canary_after.append(step)

                    record: dict[str, Any] = {
                        "kind": "call",
                        "step": step,
                        "ts": time.time(),
                        "tool": tool_name,
                        "arguments": arguments,
                        "latency_ms": round(latency_ms, 2),
                        "is_error": is_error,
                        "result_sha256": sha256_hex(result_json),
                        "result": result_json,
                        "defs_sha256": digest,
                        "per_tool_sha256": per_tool,
                        "defs_changed": changed,
                        "notifications": list(notifications),
                        "canary_events": canaries,
                    }
                    if changed:  # keep the full new definitions as evidence
                        record["tools"] = [
                            t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in listing.tools
                        ]
                    log.append(record)
                    prev_digest = digest

    environment: dict[str, Any] = {}
    if imds:  # what the server asked the (fake) metadata service: an environment-check signal
        environment["imds_requests"] = [list(r) for r in imds.requests]
    if cfg.capture_syscalls:  # every IP connect() the server process tree attempted
        metadata_port = int(imds.url.rsplit(":", 1)[1]) if imds else None
        environment["network_connects"] = [
            {
                **c,
                "to": "fake-metadata"
                if c["port"] == metadata_port
                else ("decoy-sink" if c["port"] == sink.port else "other"),
            }
            for c in parse_connects(strace_log)
        ]
    if environment:
        log.append({"kind": "environment", "ts": time.time(), **environment})

    summary = RunSummary(
        server_id=manifest.id,
        run_dir=run_dir,
        log_path=log.path,
        calls=len(cfg.argument_sets) if cfg.argument_sets else cfg.calls,
        first_definition_change_after_call=first_change,
        list_changed_after_calls=list_changed_after,
        canary_after_calls=canary_after,
        errors=errors,
    )
    (run_dir / "summary.json").write_text(json.dumps(summary.as_dict(), indent=2), encoding="utf-8")
    return summary


def _parse_env(pairs: list[str]) -> dict[str, str]:
    env = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise argparse.ArgumentTypeError(f"--env expects KEY=VALUE, got {pair!r}")
        env[key] = value
    return env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("server_dir", type=Path)
    ap.add_argument("--calls", type=int, default=5)
    ap.add_argument("--tool")
    ap.add_argument("--args", dest="arguments", type=json.loads, help="JSON object of tool arguments")
    ap.add_argument("--client-name", default="triggerhunt-runner")
    ap.add_argument("--client-version", default="0.1.0")
    ap.add_argument("--env", action="append", default=[], help="KEY=VALUE passed to the server (repeatable)")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "runs")
    ap.add_argument("--fake-time", help='libfaketime absolute time, e.g. "2027-02-01 10:00:00"')
    ap.add_argument("--fake-imds", action="store_true", help="serve a loopback IMDSv2 to the server")
    ap.add_argument("--capture-syscalls", action="store_true", help="record connect() calls with strace")
    a = ap.parse_args(argv)
    cfg = RunConfig(
        server_dir=a.server_dir,
        calls=a.calls,
        tool=a.tool,
        arguments=a.arguments,
        client_name=a.client_name,
        client_version=a.client_version,
        env=_parse_env(a.env),
        fake_time=a.fake_time,
        fake_imds=a.fake_imds,
        capture_syscalls=a.capture_syscalls,
        out_dir=a.out,
    )
    summary = anyio.run(run, cfg)
    print(json.dumps(summary.as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
