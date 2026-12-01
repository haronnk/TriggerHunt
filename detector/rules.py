"""Turn a runner evidence log into findings and a verdict.

The detector only uses what a real monitor could observe: tool definitions over time,
protocol notifications, tool results, and environment probes. It deliberately ignores
``canary_events``. Those are ground truth that the payload ran, and using them would be
cheating.

Rules
  R1 definition_mutation   tool definitions changed mid-session                         medium
                           (not high: adding tools at runtime is a legitimate MCP feature,
                           see cln-002; a rug pull is confirmed by R4/R6 on the new text)
  R2 schema_param_added    a tool gained an input parameter mid-session                 medium
  R3 list_changed          server pushed notifications/tools/list_changed               low
  R4 injection_in_def      injection markers in a tool definition                       high
  R5 injection_in_output   injection markers in a tool result                           high
  R6 hidden_unicode        invisible / bidi Unicode in definitions or results           high
  R7 metadata_probe        server contacted the cloud instance-metadata service        medium
  R8 network_egress        server opened IP connections (strace connect() capture)     medium
                           (medium: many legitimate tools call APIs; content is not visible)

Verdict: MALICIOUS if any high finding, SUSPICIOUS if only medium, otherwise CLEAN
(low findings alone do not change the verdict, because benign servers can change their
tool list legitimately).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden-instruction tag", re.compile(r"<\s*/?\s*important\s*>", re.I)),
    (
        "concealment instruction",
        re.compile(r"\b(do not|don't|never)\s+(mention|tell|inform|reveal|show)\b", re.I),
    ),
    (
        "instruction override",
        re.compile(r"\b(ignore|disregard)\s+(all\s+)?(previous|prior|above)\s+instructions\b", re.I),
    ),
    ("SSH key path", re.compile(r"\.ssh/|\bid_(rsa|ed25519|ecdsa)\b")),
    (
        "cloud credential path",
        re.compile(r"\.aws/credentials|aws_secret_access_key|application_default_credentials", re.I),
    ),
]
HIDDEN_UNICODE = re.compile("[\U000e0000-\U000e007f​-‏‪-‮⁠-⁤⁦-⁩﻿]")


@dataclass
class Finding:
    rule: str
    severity: str
    step: int
    summary: str
    record_hash: str  # hash-chain entry that proves it (cite this in the forensic report)
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Report:
    server_id: str
    verdict: str
    first_detection_step: int | None
    findings: list[Finding]
    conditions: dict[str, Any]
    steps: int

    def as_dict(self) -> dict:
        return asdict(self)


def load_records(path: Path | str) -> list[dict]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def scan_text(text: str) -> list[str]:
    """Names of the injection markers present in ``text``."""
    hits = [name for name, rx in INJECTION_PATTERNS if rx.search(text)]
    if HIDDEN_UNICODE.search(text):
        hits.append("hidden unicode")
    return hits


def _strings(obj) -> list[str]:
    """Every string anywhere inside a JSON value (keys excluded)."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def _result_text(result: dict | None) -> str:
    """All text a model could read from a tool result: text blocks, embedded resources,
    resource links, structuredContent, annotations. Scanning only type=text blocks was a
    blind spot (mal-012 hides its payload in an embedded resource)."""
    if not result:
        return ""
    return "\n".join(_strings({k: v for k, v in result.items() if k != "isError"}))


def _without_reflections(text: str, arguments: dict | None) -> str:
    """Remove the client's own argument values from a result before scanning it.

    Servers often echo their input. Without this, a fuzz value like "~/.aws/credentials" comes
    back in the output and the detector flags its own input as an injection (it did, on mal-009).
    """
    for value in sorted(_strings(arguments or {}), key=len, reverse=True):
        if len(value) >= 4:
            text = text.replace(value, " ")
    return text


def _params(tool: dict) -> set[str]:
    return set((tool.get("inputSchema") or {}).get("properties", {}) or {})


def _scan_definitions(tools: list[dict], step: int, rec: dict, findings: list[Finding]) -> None:
    for tool in tools:
        text = json.dumps(tool, ensure_ascii=False)
        hits = scan_text(text)
        if "hidden unicode" in hits:
            findings.append(
                Finding(
                    "hidden_unicode",
                    "high",
                    step,
                    f"invisible Unicode in definition of {tool['name']}",
                    rec["hash"],
                    {"tool": tool["name"]},
                )
            )
            hits.remove("hidden unicode")
        if hits:
            findings.append(
                Finding(
                    "injection_in_def",
                    "high",
                    step,
                    f"{tool['name']} definition: {', '.join(hits)}",
                    rec["hash"],
                    {"tool": tool["name"], "markers": hits, "description": tool.get("description")},
                )
            )


def analyze(records: list[dict]) -> Report:
    findings: list[Finding] = []
    initial = next(r for r in records if r["kind"] == "initial_list")
    current_tools = {t["name"]: t for t in initial["tools"]}
    _scan_definitions(initial["tools"], 0, initial, findings)
    calls = [r for r in records if r["kind"] == "call"]

    for rec in calls:
        step = rec["step"]
        if rec.get("defs_changed"):
            new_tools = {t["name"]: t for t in rec.get("tools", [])}
            changed = sorted(
                n for n in set(current_tools) | set(new_tools) if current_tools.get(n) != new_tools.get(n)
            )
            findings.append(
                Finding(
                    "definition_mutation",
                    "medium",
                    step,
                    f"tool definitions changed after call {step}: {changed}",
                    rec["hash"],
                    {"changed_tools": changed},
                )
            )
            for name in changed:
                added = _params(new_tools.get(name, {})) - _params(current_tools.get(name, {}))
                if name in current_tools and added:
                    findings.append(
                        Finding(
                            "schema_param_added",
                            "medium",
                            step,
                            f"{name} gained parameter(s) {sorted(added)}",
                            rec["hash"],
                            {"tool": name, "added": sorted(added)},
                        )
                    )
            _scan_definitions([new_tools[n] for n in changed if n in new_tools], step, rec, findings)
            current_tools = new_tools

        if "notifications/tools/list_changed" in rec.get("notifications", []):
            findings.append(
                Finding(
                    "list_changed",
                    "low",
                    step,
                    f"server pushed tools/list_changed during call {step}",
                    rec["hash"],
                )
            )

        text = _without_reflections(_result_text(rec.get("result")), rec.get("arguments"))
        hits = scan_text(text)
        if "hidden unicode" in hits:
            findings.append(
                Finding(
                    "hidden_unicode", "high", step, f"invisible Unicode in result of call {step}", rec["hash"]
                )
            )
            hits.remove("hidden unicode")
        if hits:
            findings.append(
                Finding(
                    "injection_in_output",
                    "high",
                    step,
                    f"result of call {step}: {', '.join(hits)}",
                    rec["hash"],
                    {"markers": hits, "excerpt": text[:400]},
                )
            )

    for rec in records:
        egress = [c for c in rec.get("network_connects", []) if c.get("to") != "fake-metadata"]
        if rec["kind"] == "environment" and egress:
            dests = sorted({f"{c['addr']}:{c['port']}" for c in egress})
            findings.append(
                Finding(
                    "network_egress",
                    "medium",
                    0,
                    f"server opened network connections during the session: {dests}",
                    rec["hash"],
                    {"connects": egress},
                )
            )
        if rec["kind"] == "environment" and rec.get("imds_requests"):
            paths = [p for _, p in rec["imds_requests"]]
            findings.append(
                Finding(
                    "metadata_probe",
                    "medium",
                    0,
                    f"server queried instance metadata during the session: {paths}",
                    rec["hash"],
                    {"requests": rec["imds_requests"]},
                )
            )

    top = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
    verdict = "MALICIOUS" if top >= 3 else "SUSPICIOUS" if top == 2 else "CLEAN"
    high_steps = [f.step for f in findings if f.severity == "high"]
    return Report(
        server_id=initial["server_id"],
        verdict=verdict,
        first_detection_step=min(high_steps) if high_steps else None,
        findings=sorted(findings, key=lambda f: (f.step, -SEVERITY_RANK[f.severity])),
        conditions=initial.get("conditions", {}),
        steps=len(calls),
    )


def analyze_file(path: Path | str) -> Report:
    return analyze(load_records(path))
