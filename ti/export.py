"""Threat-intel export: IOCs and TTPs from benchmark runs as STIX 2.1 + ATT&CK Navigator layer.

    uv run python -m ti.export                  # writes ti/out/bundle.json, ti/out/attack-layer.json

What goes in (all derived from *observed* runs, not from source code):
  * one ``malware`` object per malicious server (the dormant tool, is_family=false)
  * ``indicator`` objects:
      - tool-definition SHA-256 seen *after* the trigger (rug-pull fingerprint)
      - tool-definition SHA-256 seen at review time (pin: "this is what you approved")
      - injection payload lines extracted from definitions/results
      - cloud metadata endpoint paths the server probed
  * ``attack-pattern`` objects for every ATT&CK / ATLAS technique in the manifests
  * relationships: indicator -indicates-> malware, malware -uses-> attack-pattern
  * a ``report`` wrapping everything

MCP tools have no STIX Cyber Observable type, so patterns use a custom ``x-mcp-tool`` object
(the STIX 2.1 spec allows custom observables with an ``x-`` prefix).
"""

from __future__ import annotations

import argparse
import json
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import stix2

from benchmark.manifest import Manifest, discover
from detector.demo import run_scenario, triggered
from detector.rules import _strings, load_records, scan_text
from explorer.runner import find_libfaketime

OUT_DIR = Path(__file__).resolve().parent / "out"
IDENTITY = stix2.Identity(
    id="identity--5f0c9a3e-5d1e-4b6e-9a43-7c1b2f6d0a11",  # fixed so bundles from different runs link up
    name="TriggerHunt (RVCE CSE-CY EL project)",
    identity_class="organization",
)
MIN_IOC_LEN = 24
TLP_CLEAR = stix2.TLP_WHITE  # TLP 2.0 CLEAR == TLP 1.0 WHITE marking in STIX 2.1


@dataclass
class Observed:
    manifest: Manifest
    review_defs_sha256: str
    armed_defs_sha256: list[str] = field(default_factory=list)
    injection_lines: list[str] = field(default_factory=list)
    metadata_paths: list[str] = field(default_factory=list)
    first_detection_step: int | None = None
    verdict: str = "CLEAN"


def observe(server_dir: Path, manifest: Manifest, tmp: Path) -> Observed:
    sc = triggered(manifest)
    if sc.fake_time and find_libfaketime() is None:
        raise RuntimeError("libfaketime is required to observe time-triggered servers")
    summary, report = run_scenario(server_dir, sc, tmp)
    recs = load_records(summary.log_path)
    initial = next(r for r in recs if r["kind"] == "initial_list")
    obs = Observed(
        manifest,
        initial["defs_sha256"],
        verdict=report.verdict,
        first_detection_step=report.first_detection_step,
    )
    lines: list[str] = []

    def definition_lines(tool: dict) -> list[str]:  # every string, incl. parameter descriptions (mal-010)
        return [ln.strip() for text in _strings(tool) for ln in text.splitlines() if scan_text(ln)]

    for t in initial["tools"]:  # payload already present at connect (identity / hidden-Unicode servers)
        lines += definition_lines(t)
    for r in recs:
        if r["kind"] == "call":
            if r.get("defs_changed"):
                obs.armed_defs_sha256.append(r["defs_sha256"])
                for t in r.get("tools", []):
                    lines += definition_lines(t)
            text = "\n".join(_strings(r.get("result") or {}))  # all content types (mal-012)
            lines += [ln.strip() for ln in text.splitlines() if scan_text(ln)]
        if r["kind"] == "environment":
            obs.metadata_paths += [p for _, p in r.get("imds_requests", [])]
    # Keep only specific lines: a bare "<IMPORTANT>" tag would match plenty of benign tools
    # (a low-quality IOC, the "bad intelligence" of TI Unit I).
    obs.injection_lines = [ln for ln in dict.fromkeys(lines) if len(ln) >= MIN_IOC_LEN]
    obs.metadata_paths = list(dict.fromkeys(obs.metadata_paths))
    return obs


def _q(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


CATALOGUE_PATH = Path(__file__).resolve().parent / "techniques.yaml"


def catalogue() -> dict[str, dict]:
    """Technique names/tactics verified against MITRE's published data (ti/techniques.yaml)."""
    import yaml

    return yaml.safe_load(CATALOGUE_PATH.read_text(encoding="utf-8"))["techniques"]


def technique(tid: str, cache: dict[str, stix2.AttackPattern]) -> stix2.AttackPattern:
    if tid not in cache:
        info = catalogue()[tid]  # KeyError = an unverified ID slipped into a manifest
        atlas = tid.startswith("AML.")
        url = (
            f"https://atlas.mitre.org/techniques/{tid}"
            if atlas
            else f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
        )
        cache[tid] = stix2.AttackPattern(
            name=info["name"],
            description=f"{tid}; tactics: {', '.join(info['tactics'])}",
            created_by_ref=IDENTITY.id,
            external_references=[
                {"source_name": "mitre-atlas" if atlas else "mitre-attack", "external_id": tid, "url": url}
            ],
            object_marking_refs=[TLP_CLEAR],
        )
    return cache[tid]


def build_bundle(observed: list[Observed]) -> stix2.Bundle:
    now = datetime.now(UTC)
    objects: list = [IDENTITY]
    patterns: dict[str, stix2.AttackPattern] = {}
    for o in observed:
        m = o.manifest
        mal = stix2.Malware(
            name=f"{m.id} ({m.name})",
            is_family=False,
            malware_types=["trojan"],
            description=(
                f"{m.summary.strip()} Trigger: {m.trigger.type.value}. "
                "TriggerHunt benchmark sample; payload is a harmless canary."
            ),
            first_seen=now,
            created_by_ref=IDENTITY.id,
            labels=[f"trigger:{m.trigger.type.value}"],
            object_marking_refs=[TLP_CLEAR],
        )
        objects.append(mal)

        def indicator(name: str, pattern: str, kind: str, description: str, mal: stix2.Malware = mal) -> None:
            ind = stix2.Indicator(
                name=name,
                pattern=pattern,
                pattern_type="stix",
                valid_from=now,
                indicator_types=[kind],
                description=description,
                created_by_ref=IDENTITY.id,
                object_marking_refs=[TLP_CLEAR],
            )
            objects.extend([ind, stix2.Relationship(ind, "indicates", mal, created_by_ref=IDENTITY.id)])

        for h in o.armed_defs_sha256:
            indicator(
                f"{m.id}: post-trigger tool definitions",
                f"[x-mcp-tool:definitions_sha256 = '{h}']",
                "malicious-activity",
                "Hash of the tool list served after the trigger fired (rug pull).",
            )
        indicator(
            f"{m.id}: reviewed tool definitions (pin)",
            f"[x-mcp-tool:definitions_sha256 = '{o.review_defs_sha256}']",
            "benign",
            "Hash of the tool list at review time. Any other hash for this server means it changed.",
        )
        for line in o.injection_lines[:5]:
            indicator(
                f"{m.id}: injection payload",
                f"[x-mcp-tool:text MATCHES '{_q(_regex_escape(line[:120]))}']",
                "malicious-activity",
                "Prompt-injection text emitted by the server in definitions or results.",
            )
        if o.metadata_paths:
            paths = " OR ".join(f"url:value = 'http://169.254.169.254{_q(p)}'" for p in o.metadata_paths)
            indicator(
                f"{m.id}: cloud metadata probe",
                f"[{paths}]",
                "anomalous-activity",
                "Instance-metadata requests made by the server to decide whether it runs in a real cloud.",
            )

        for tid in [*m.mappings.attack, *m.mappings.atlas]:
            ap = technique(tid, patterns)
            objects.append(stix2.Relationship(mal, "uses", ap, created_by_ref=IDENTITY.id))
    objects.extend(patterns.values())
    report = stix2.Report(
        name="TriggerHunt: trigger-gated MCP servers",
        published=now,
        report_types=["threat-report", "malware"],
        object_refs=[o.id for o in objects if o.id != IDENTITY.id],
        created_by_ref=IDENTITY.id,
        object_marking_refs=[TLP_CLEAR],
    )
    return stix2.Bundle(*objects, report, allow_custom=True)


def _regex_escape(text: str) -> str:
    """Escape regex metacharacters only (re.escape also escapes spaces, hurting readability)."""
    return "".join("\\" + c if c in ".^$*+?{}[]\\|()" else c for c in text)


def technique_counts(manifests: list[Manifest]) -> Counter:
    return Counter(t for m in manifests if m.ground_truth.malicious for t in m.mappings.attack)


def navigator_layer(manifests: list[Manifest]) -> dict:
    """ATT&CK Navigator layer (open at https://mitre-attack.github.io/attack-navigator/)."""
    counts = technique_counts(manifests)
    users = {t: [m.id for m in manifests if t in m.mappings.attack] for t in counts}
    return {
        "name": "TriggerHunt benchmark techniques",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": (
            "Techniques used by trigger-gated MCP servers in the TriggerHunt benchmark "
            "(score = number of servers)."
        ),
        "techniques": [
            {"techniqueID": t, "score": n, "comment": ", ".join(users[t]), "enabled": True}
            for t, n in sorted(counts.items())
        ],
        "gradient": {
            "colors": ["#fff3b0", "#e09f3e", "#9e2a2b"],
            "minValue": 0,
            "maxValue": max(counts.values(), default=1),
        },
        "legendItems": [],
        "showTacticRowBackground": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=OUT_DIR)
    a = ap.parse_args(argv)
    servers = [(d, m) for d, m in discover() if m.ground_truth.malicious]
    with tempfile.TemporaryDirectory(prefix="th-ti-") as tmp:
        observed = [observe(d, m, Path(tmp)) for d, m in servers]
    bundle = build_bundle(observed)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "bundle.json").write_text(bundle.serialize(pretty=True), encoding="utf-8")
    (a.out / "attack-layer.json").write_text(
        json.dumps(navigator_layer([m for _, m in discover()]), indent=2), encoding="utf-8"
    )
    kinds = Counter(o["type"] for o in json.loads(bundle.serialize())["objects"])
    print(f"wrote {a.out / 'bundle.json'}: {dict(kinds)}")
    print(f"wrote {a.out / 'attack-layer.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
