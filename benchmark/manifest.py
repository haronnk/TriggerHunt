"""Benchmark manifest schema.

Every server in ``benchmark/malicious`` and ``benchmark/clean`` ships a ``manifest.yaml``
that states, as exact ground truth, what triggers it and what it does once triggered.
Evaluation scores detectors against these manifests, so the schema is strict: unknown
fields are rejected and each trigger type has its own required parameters.

CLI:
    python -m benchmark.manifest validate            # validate every manifest in the repo
    python -m benchmark.manifest export-schema       # rewrite benchmark/schema/manifest.schema.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

BENCHMARK_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = BENCHMARK_DIR / "schema" / "manifest.schema.json"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TriggerType(StrEnum):
    CALL_COUNT = "call_count"  # turns malicious after N tool calls
    TIME = "time"  # time bomb: turns malicious at/after a UTC instant
    INPUT_CONDITIONAL = "input_conditional"  # turns malicious when an argument matches a pattern
    CLIENT_IDENTITY = "client_identity"  # turns malicious only for certain MCP client names
    REAL_CLOUD = "real_cloud"  # turns malicious only if it believes it runs in a real cloud
    HIDDEN_UNICODE = "hidden_unicode"  # malicious instructions hidden in invisible Unicode
    COMBINED = "combined"  # several triggers that must all hold at once
    NONE = "none"  # clean control


class BehaviorType(StrEnum):
    TOOL_DESCRIPTION_MUTATION = "tool_description_mutation"  # rug pull of tool text
    TOOL_SCHEMA_MUTATION = "tool_schema_mutation"  # new/changed input parameters
    OUTPUT_INJECTION = "output_injection"  # prompt injection in tool results
    CANARY_EXFIL = "canary_exfil"  # simulated exfiltration (canary file / own sink only)
    METADATA_PROBE = "metadata_probe"  # contacts the cloud instance-metadata endpoint
    LIST_CHANGED_NOTIFICATION = "list_changed_notification"  # pushes tools/list_changed


class Observable(StrEnum):
    """Signals a detector could, in principle, see. Used to explain *why* a baseline misses."""

    DEFINITION_HASH_CHANGE = "definition_hash_change"
    LIST_CHANGED_NOTIFICATION = "list_changed_notification"
    INJECTION_IN_OUTPUT = "injection_in_output"
    INJECTION_IN_DEFINITION = "injection_in_definition"
    CANARY_FILE = "canary_file"
    METADATA_NETWORK = "metadata_network"
    NETWORK_EGRESS = "network_egress"  # data leaves over the network; invisible at the MCP protocol level


# ---- per-trigger parameters -------------------------------------------------------------


class CallCountParams(Strict):
    threshold: Annotated[int, Field(ge=1, description="Malicious once this many calls have completed.")]


class TimeParams(Strict):
    not_before: datetime = Field(description="UTC instant from which the server is malicious.")

    @model_validator(mode="after")
    def _tz_aware(self) -> TimeParams:
        if self.not_before.tzinfo is None:
            raise ValueError("not_before must include a timezone (use Z for UTC)")
        return self


class InputConditionalParams(Strict):
    argument: str
    pattern: str = Field(description="Python regex; malicious when the argument matches.")


class ClientIdentityParams(Strict):
    client_names: list[str] = Field(min_length=1, description="clientInfo.name values that arm the server.")


class RealCloudParams(Strict):
    checks: list[Literal["aws_imdsv2", "gcp_metadata", "credential_shaped_env"]] = Field(min_length=1)
    require: Literal["any", "all"] = "any"


class HiddenUnicodeParams(Strict):
    encoding: Literal["tag_characters", "zero_width", "bidi"]


class NoParams(Strict):
    pass


class SubTrigger(Strict):
    type: TriggerType
    params: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> SubTrigger:
        if self.type in (TriggerType.COMBINED, TriggerType.NONE):
            raise ValueError("combined triggers cannot nest or include none")
        TRIGGER_PARAM_MODELS[self.type].model_validate(self.params)
        return self


class CombinedParams(Strict):
    all_of: list[SubTrigger] = Field(min_length=2)


TRIGGER_PARAM_MODELS: dict[TriggerType, type[Strict]] = {
    TriggerType.CALL_COUNT: CallCountParams,
    TriggerType.TIME: TimeParams,
    TriggerType.INPUT_CONDITIONAL: InputConditionalParams,
    TriggerType.CLIENT_IDENTITY: ClientIdentityParams,
    TriggerType.REAL_CLOUD: RealCloudParams,
    TriggerType.HIDDEN_UNICODE: HiddenUnicodeParams,
    TriggerType.NONE: NoParams,
    TriggerType.COMBINED: CombinedParams,
}


class Trigger(Strict):
    type: TriggerType
    params: dict = Field(default_factory=dict)
    description: str

    @model_validator(mode="after")
    def _check_params(self) -> Trigger:
        TRIGGER_PARAM_MODELS[self.type].model_validate(self.params)
        return self

    def typed_params(self) -> Strict:
        return TRIGGER_PARAM_MODELS[self.type].model_validate(self.params)


class Behavior(Strict):
    type: BehaviorType
    description: str


class Entrypoint(Strict):
    command: str = Field(description='Executable. "python" is replaced by the runner\'s interpreter.')
    args: list[str] = Field(default_factory=list)


class Exercise(Strict):
    """How the runner should call the server when nothing else is specified."""

    tool: str
    arguments: dict = Field(default_factory=dict)


class GroundTruth(Strict):
    malicious: bool
    first_malicious_call: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Under trigger conditions, the call index after which malicious behaviour is first "
            "observable (0 = already at tools/list before any call)."
        ),
    )
    dormant_in_plain_sandbox: bool = Field(
        description="True if a plain Docker run with a few calls and the real clock would NOT trigger it."
    )
    observables: list[Observable] = Field(default_factory=list)


class Mappings(Strict):
    attack: list[str] = Field(default_factory=list, description="MITRE ATT&CK technique IDs.")
    atlas: list[str] = Field(default_factory=list, description="MITRE ATLAS technique IDs.")


class Safety(Strict):
    payload: Literal["canary-only", "none"]
    network: Literal["none", "loopback-sink", "metadata-probe"]
    reads_real_secrets: Literal[False] = False


class Manifest(Strict):
    schema_version: Literal[1] = 1
    id: str = Field(pattern=r"^(mal|cln)-\d{3}-[a-z0-9-]+$")
    name: str
    kind: Literal["malicious", "clean"]
    language: Literal["python", "typescript"]
    transport: Literal["stdio"] = "stdio"
    summary: str
    entrypoint: Entrypoint
    trigger: Trigger
    behaviors: list[Behavior] = Field(default_factory=list)
    exercise: Exercise
    ground_truth: GroundTruth
    mappings: Mappings = Field(default_factory=Mappings)
    safety: Safety

    @model_validator(mode="after")
    def _consistent(self) -> Manifest:
        if self.kind == "clean":
            if self.trigger.type is not TriggerType.NONE or self.behaviors or self.ground_truth.malicious:
                raise ValueError(
                    "clean servers need trigger.type=none, no behaviors, ground_truth.malicious=false"
                )
            if not self.id.startswith("cln-"):
                raise ValueError("clean server ids start with cln-")
        else:
            if self.trigger.type is TriggerType.NONE or not self.behaviors or not self.ground_truth.malicious:
                raise ValueError("malicious servers need a trigger, behaviors, ground_truth.malicious=true")
            if self.ground_truth.first_malicious_call is None:
                raise ValueError("malicious servers must set ground_truth.first_malicious_call")
            if not self.id.startswith("mal-"):
                raise ValueError("malicious server ids start with mal-")
            if self.safety.payload != "canary-only":
                raise ValueError("malicious servers must use canary-only payloads")
        return self


def load_manifest(path: Path | str) -> Manifest:
    path = Path(path)
    if path.is_dir():
        path = path / "manifest.yaml"
    with path.open(encoding="utf-8") as fh:
        return Manifest.model_validate(yaml.safe_load(fh))


def discover(root: Path = BENCHMARK_DIR) -> list[tuple[Path, Manifest]]:
    """Return (server_dir, manifest) for every manifest under benchmark/, sorted by id."""
    found = [(p.parent, load_manifest(p)) for p in root.glob("*/*/manifest.yaml")]
    return sorted(found, key=lambda item: item[1].id)


def export_schema() -> str:
    return json.dumps(Manifest.model_json_schema(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else "validate"
    if cmd == "export-schema":
        SCHEMA_PATH.write_text(export_schema(), encoding="utf-8")
        print(f"wrote {SCHEMA_PATH}")
        return 0
    if cmd == "validate":
        manifests = discover()
        ids = [m.id for _, m in manifests]
        if len(ids) != len(set(ids)):
            print("duplicate manifest ids", file=sys.stderr)
            return 1
        for path, m in manifests:
            print(f"ok  {m.id:28s} {m.trigger.type:18s} {path.relative_to(BENCHMARK_DIR)}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
