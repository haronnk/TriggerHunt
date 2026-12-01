# ti: threat-intelligence export

```bash
uv run python -m ti.export     # -> ti/out/bundle.json (STIX 2.1), ti/out/attack-layer.json (ATT&CK Navigator)
```

Also available in the dashboard's **Threat intel** tab (heat map + downloads).

## What is exported

The IOCs come from **observed runs**: each malicious server is run under its trigger conditions, and
we export what a defender could actually see, not what we know from the source.

| STIX object | Content |
|---|---|
| `malware` (is_family=false) | one per malicious server; trigger type as label |
| `indicator` malicious-activity | tool-definition SHA-256 after the trigger fired; prompt-injection lines (≥ 24 chars) |
| `indicator` benign | tool-definition SHA-256 at review time: the *pin*. Any other hash means it changed |
| `indicator` anomalous-activity | instance-metadata paths probed |
| `attack-pattern` | every ATT&CK and ATLAS technique in the manifests, with MITRE references |
| `relationship` | indicator → indicates → malware; malware → uses → attack-pattern |
| `report` | wraps everything; TLP:CLEAR marking |

MCP tools have no STIX Cyber Observable type, so patterns use a custom `x-mcp-tool` object
(custom `x-` objects are allowed by STIX 2.1).

## IOC quality (TI Unit I and III talking points)

- **Hash IOCs are brittle.** Change one character of a description and the hash changes. They are
  exact (no false positives) but trivially evaded. That is why the *pin* is more useful than the
  *bad* hash: "anything other than the reviewed hash" catches every variant.
- **Bare tags are bad intelligence.** `<IMPORTANT>` alone appears in benign tools too, so we drop
  lines shorter than 24 characters.
- **Behaviour beats indicators.** The detector's rules (definition changed mid-session, injection
  markers in output, metadata probe) catch variants that no static IOC would. This is the TTP level
  of the Pyramid of Pain.

## Caveat

ATT&CK and ATLAS IDs in the manifests still need checking against the current matrices before the
report is submitted (ATLAS IDs especially).
