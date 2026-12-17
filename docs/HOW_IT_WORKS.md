# How TriggerHunt works

One page per component, in the order data flows. Each section says what it does, why, where the
code is, how to run it alone, and what to say in a viva.

```
benchmark server ──MCP/stdio──► explorer/runner ──► recorder/chain (evidence.jsonl, SHA-256 chain)
       ▲                             │                        │
       │ trigger conditions          │                        ▼
explorer/sweep (blind)          fake IMDS, faketime,     detector/rules ──► verdict + findings
                                 strace, client name           │
                                                               ├──► recorder/forensic_report
                                                               ├──► ti/export (STIX 2.1)
                                                               └──► dashboard/
cloud: canary key used ──► CloudTrail ──► EventBridge ──► playbooks/aws_containment (Lambda)
```

---

## 1. Benchmark (`benchmark/`)

**What.** 16 MCP servers: 12 malicious, 4 clean. MCP (Model Context Protocol) is how AI agents load tools:
the agent asks `tools/list` (names + descriptions + input schema) and then `tools/call`.

**Why.** Ground truth. Each server's `manifest.yaml` states its trigger and the exact call where it turns
malicious, so detection can be *scored*, not guessed. Schema: `benchmark/manifest.py` (validated with
pydantic; JSON Schema in `benchmark/schema/`).

**Safety.** Payloads never steal anything. "Exfiltration" calls `benchmark/common/canary.py`, which writes
a canary JSON file (and, only for mal-011, posts to a loopback sink). Injected instructions point at a decoy
home (`/opt/triggerhunt-decoy/home`). Data an agent pastes is stored as length + SHA-256 only.

**Run one.** `uv run python -m explorer.runner benchmark/malicious/m001_callcount --calls 4`

**Viva line.** "Each trigger type maps to a real evasion technique: call counting and time checks are
ATT&CK T1497 sandbox evasion; identity and input checks are T1480 execution guardrails."

## 2. Runner (`explorer/runner.py`)

**What.** Starts a server as a subprocess, speaks MCP to it, calls a tool N times, and after *every* call
re-lists the tools and hashes them (whole list + per tool). Logs notifications such as `tools/list_changed`.

**Options.** `--calls N`, `--fake-time "2027-02-01 10:00:00"` (libfaketime), `--fake-imds` (loopback AWS
IMDSv2 + GCP metadata emulator, `explorer/fake_imds.py`), `--client-name claude-code`, `--args '{json}'`,
`--capture-syscalls` (strace `connect()` capture, `explorer/netcapture.py`).

**Output.** `runs/<server>-<time>/evidence.jsonl` (+ stderr log, canary files, strace log, summary).

## 3. Evidence chain (`recorder/chain.py`)

**What.** Each record carries `prev` (hash of the previous record) and `hash` (SHA-256 of its own canonical
JSON). Editing, deleting, inserting or reordering any record breaks every later hash.

**Run.** `uv run python -m recorder.chain runs/<id>/evidence.jsonl` → `OK` or `BROKEN … record N`.

**Viva line.** "Hash chain = tamper-evident; S3 Object Lock = tamper-proof storage. Together: integrity and
preservation for chain of custody (CFIR Unit III)."

## 4. Detector (`detector/rules.py`)

Reads only what a real monitor could see. It never reads canary files (those are the answer key).

| Rule | Fires when | Severity |
|---|---|---|
| R1 definition_mutation | tool definitions changed mid-session | medium (adding tools is legitimate; see cln-002) |
| R2 schema_param_added | a tool gained an input parameter | medium |
| R3 list_changed | server pushed `tools/list_changed` | low |
| R4 injection_in_def | injection markers in any definition text, incl. parameter descriptions | high |
| R5 injection_in_output | injection markers in any result field (client's own input stripped first) | high |
| R6 hidden_unicode | invisible tag / zero-width / bidi characters | high |
| R7 metadata_probe | server queried cloud instance metadata | medium |
| R8 network_egress | server opened IP connections (strace) | medium |

Verdict: any high → **MALICIOUS**; only medium → **SUSPICIOUS**; else **CLEAN**. Every finding cites the
hash of the evidence record that proves it.

**Run.** `uv run python -m detector runs/<id>/evidence.jsonl`

## 5. Blind sweep (`explorer/sweep.py`)

**What.** Tries conditions *without reading the manifest's trigger*, one fresh session each, until a
MALICIOUS verdict: A) 10 calls; B) clock +7…+730 days; C) fake cloud metadata; D) 8 agent identities;
E) production-looking values in every string argument; F) clock × identity pairs. Scoring against ground
truth happens after.

**Run.** one server: `uv run python -m explorer.sweep benchmark/malicious/m004_inputcond`;
all: `uv run python -m explorer.sweep --all` (~15 min) → `eval/results/sweep.{json,md}`.

**Viva line.** "Same idea as BareCloud (USENIX Security 2014): compare behaviour in a plain sandbox vs a
realistic environment, here applied to AI-agent tools."

## 6. Baselines (`eval/baselines/`)

Cisco mcp-scanner (YARA) and MCP Shield, run against all 16 servers plus a positive control that is
malicious from the start. Both flag the control, so their misses are real. Neither ever calls a tool
(checked in their source), which is why dormant servers beat them.

## 7. Forensic report (`recorder/forensic_report.py`)

NIST SP 800-86 steps: collect (hash every file, record who/when/where), examine (verify the chain first;
stop if broken), analyse (timeline, detector, IOCs), report (`forensic-report.md` + `evidence-manifest.json`).
Upload to the S3 Object Lock bucket: `recorder/upload.py`.

## 8. Threat intelligence (`ti/`)

`ti/export.py` runs each malicious server under its trigger and exports what was *observed* as STIX 2.1:
malware objects, indicators (post-trigger hashes, review-time hash pins, injection text, metadata probes),
ATT&CK/ATLAS attack-patterns, relationships, a report. Also an ATT&CK Navigator layer. Technique IDs are
checked against MITRE's published data (`ti/techniques.yaml`, enforced by a test).

## 9. Cloud response (`playbooks/`, `infra/`)

**Canary key**: a real-looking AWS key with an explicit deny-all policy, planted in the decoy home. Any use
is an attack. CloudTrail → EventBridge rule (and a CloudWatch Logs subscription for read-only calls) →
Lambda `playbooks/aws_containment/handler.py`: disable key → revoke role sessions → swap the instance into a
no-traffic quarantine security group → EBS snapshot → incident JSON into Object Lock → SNS alert.
GCP twin: `playbooks/gcp_containment/main.py` (Cloud Function, disables the canary service-account key).

Terraform: `infra/aws` (VPC tiers, KMS, Object Lock, CloudTrail, GuardDuty, WAF, RDS, Backup, budget, GitHub
OIDC) and `infra/gcp` (KMS, retention-locked bucket, canary SA, alerting, keyless cross-cloud copy). Both pass
`terraform validate` and Checkov. **Not deployed yet** (account verification). Until then:
`uv run python -m playbooks.simulate_aws` runs the real handler against moto's in-memory AWS.

## 10. Front end (`dashboard/`)

The presentation runs entirely in the browser: `uv run --group dashboard streamlit run dashboard/app.py`.
It is the **TriggerHunt** front end, presented for the Cloud Security subject. Eleven pages in the top bar
(short labels in brackets):

| Page | What the audience sees | Source of the content |
|---|---|---|
| Overview | measured KPIs, Part B checklist with status; scoreboard: TriggerHunt vs Cisco mcp-scanner and MCP Shield on every benchmark server | `cloud.py` (`MEASURED`, `CHECKLIST`), `eval/` results |
| How it works | pipeline, how tools hide, sweep phases, detector rules, cloud layers, safety | `explain.py` |
| Live hunt | pick a benchmark tool; *Scan* shows what static scanners see; *Hunt* runs the real explorer until the tool wakes, the detector explains why; *Reveal* checks the answer key | `live.py`, `explorer/`, `detector/` |
| Evidence | sample run, verify the SHA-256 hash chain, tamper with one record and watch it break, forensic report | `live.py`, `recorder/` |
| Architecture (Design) | AWS diagram with the GCP bonus, defence-in-depth table, trust boundaries | `cloud.py` (`DIAGRAM`), `docs/architecture.md` |
| Controls | IAM, segmentation, encryption, monitoring, each with its Terraform file; resource counts | `cloud.py` (`CONTROLS`), `infra/*/*.tf` |
| Incident response (Response) | measured times on real AWS; *Simulate* replays the real Lambda on simulated AWS | `playbooks/simulate_aws.py` |
| Recovery | backup scope, restore-drill RTO/RPO and timeline | `docs/runbooks/restore-drill.md` |
| Threat model (STRIDE) | STRIDE table, cloud elements only | `docs/threat-model-stride.md` |
| Threat intel | ATT&CK/ATLAS heat map; *Generate* a STIX 2.1 bundle + Navigator layer from real runs (fake-clock servers skipped without libfaketime) | `app.py`, `ti/export.py` |
| Compliance | security tools; ISO 27001/27017, NIST CSF, CIS, GDPR/DPDP, pen-test policy | `docs/compliance.md` |

Tests check that every number on screen also appears in `docs/EXAMINER_BRIEF.md` or the restore-drill
runbook. The app binds to `localhost` only (`.streamlit/config.toml`).

Styling: `ui.py`, a dark theme in the Gensolve style (Space Grotesk + Archivo, violet/cyan/teal gradients,
glass cards). Background: `static/bg.js`, a live WebGL "network" shader adapted from the gensolve.in hero
(same author), injected once behind the whole app; without WebGL the plain dark background remains. Fonts load
from Google Fonts, so without internet the browser falls back to system fonts (everything still works).

## 11. Tests and CI

`tests/` (pytest; ~125 tests incl. real server subprocesses, moto, headless dashboard). CI
(`.github/workflows/ci.yml`): ruff, manifest validation, tests, gitleaks, Terraform fmt/validate + Checkov
for both clouds. `main` requires all of them to pass before a PR merges.
