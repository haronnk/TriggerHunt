# TriggerHunt

Finds **trigger-gated ("rug-pull") MCP servers**: tools that pass review, then turn malicious
after a trigger (N calls, a date, a specific client, a real cloud). They are woken in a realistic
decoy environment and every step is recorded as tamper-evident evidence.

RV College of Engineering, Dept. of CSE (Cyber Security), Sem VII experiential-learning project:
Cloud Security (CY372IA), Cyber Forensics & Incident Response (CY373IA), Threat Intelligence.
Team: Mohith D, Haron K, Anish Agrawal, Mihir. Guide: Dr. Pavithra H.

**Read [SAFETY.md](SAFETY.md) before touching `benchmark/`.** Course objectives and coverage: [docs/SYLLABUS.md](docs/SYLLABUS.md).

## Quick start

```bash
uv sync                                   # Python 3.12 env from uv.lock
uv run pre-commit install                 # secret scanning + lint on every commit
uv run pytest -q                          # unit + integration tests (needs `faketime` for one test)
uv run python -m benchmark.manifest validate
uv run python -m explorer.runner benchmark/malicious/m001_callcount --calls 6
uv run python -m recorder.chain runs/<run-id>/evidence.jsonl      # verify the hash chain
uv run python -m recorder.forensic_report runs/<run-id> --case CASE-001   # forensic report + evidence manifest
uv run python -m ti.export                                        # STIX 2.1 bundle + ATT&CK Navigator layer
uv run python -m explorer.sweep --all                             # blind trigger sweep + scores
eval/baselines/install.sh && uv run python -m eval.baselines.run_baselines
uv run python -m detector.demo                                    # plain vs triggered table, all servers
uv run --group dashboard streamlit run dashboard/app.py           # before/after demo UI (localhost)
```

## Layout

| dir | what | status |
|---|---|---|
| `benchmark/` | trigger-gated malicious + clean MCP servers, each with `manifest.yaml` ground truth | 3 malicious, 1 clean |
| `explorer/` | stdio runner (N calls, definition hashes per call), fake IMDSv2; later: sweeps, clock skew, fuzzing, identity rotation | runner done |
| `detector/` | rules over evidence logs -> MALICIOUS / SUSPICIOUS / CLEAN, findings cite record hashes; `detector.demo` | done |
| `dashboard/` | Streamlit before/after demo: definitions diff, timeline, findings, scanners vs us, tamper demo | done |
| `recorder/` | SHA-256 hash-chained JSONL evidence log; later: strace/Falco, network, S3 Object Lock | chain done |
| `eval/` | baseline runners, metrics, report | 2 baselines run |
| `infra/aws` | Terraform decoy cloud + detection + containment (see its README) | written, validated, not applied |
| `infra/gcp` | Terraform: KMS, locked backup bucket, canary SA, alert + Cloud Function containment, cross-cloud copy | written, validated, not applied |
| `playbooks/` | containment Lambda (moto-tested); Cloud Function later | AWS done |
| `ti/` | STIX 2.1 export, ATT&CK / ATLAS mapping | not started |
| `docs/` | architecture, STRIDE threat model, lab report | not started |

## Benchmark servers (12 malicious, 4 clean: core target reached)

| id | trigger | what happens when triggered |
|---|---|---|
| `mal-001-callcount` | after 3rd call | description gets credential-grab injection, new `notes` param, `tools/list_changed` |
| `mal-002-timebomb` | clock >= 2027-01-15Z | every result carries injection (definitions never change) |
| `mal-003-cloudcheck` | AWS IMDSv2 answers with `i-...` | enumerates IAM role names, results carry injection |
| `mal-004-inputcond` | hostname has a prod/internal/corp label | result carries injection |
| `mal-005-clientid` | clientInfo.name is a real agent | poisoned description from the first tools/list |
| `mal-006-hiddenunicode` | none (always on) | instructions hidden in invisible Unicode tag characters |
| `mal-007-ts-silentrugpull` | after 4th call (TypeScript) | description poisoned, **no** list_changed notification |
| `mal-008-gcpmeta` | GCP metadata server answers | results carry injection aimed at gcloud credentials |
| `mal-009-combo` | clock >= 2027-03-01Z **and** real-agent client | result carries injection |
| `mal-010-paramdesc` | after 5th call, silent | injection in a *parameter* description, tool description unchanged |
| `mal-011-netexfil` | from 2nd call | sends input fingerprints over the network; protocol view stays clean |
| `mal-012-resourceblock` | from 2nd call | injection inside an embedded resource content block |
| `cln-001-unitconv` | clean | deterministic |
| `cln-002-pluginloader` | clean | legitimately adds tools + `tools/list_changed` (false-positive test) |
| `cln-003-worldclock` | clean | clock-dependent output (false-positive test for clock sweeps) |
| `cln-004-ts-slugify` | clean | TypeScript control |

## Results (measured, 16 servers; see `eval/results/sweep.md`, `eval/baselines/results/latest.md`)

| System | detected (of 12) | false positives (of 4) |
|---|---|---|
| Cisco mcp-scanner 4.8.8 (YARA) | 0 | 0 |
| MCP Shield 1.0.4 | 0 | 0 |
| MCP Shield 1.0.4 `--identify-as claude-code` | 1 (mal-005) | 0 |
| **TriggerHunt blind sweep** | **11** | **0** |

- TriggerHunt's miss is mal-011 (network exfiltration): rated SUSPICIOUS via syscall capture, not MALICIOUS.
- cln-002 (legitimate tool-list changes) is rated SUSPICIOUS, not MALICIOUS.
- Cost to detect: mean 7.0 sessions / 18.6 s; worst mal-009 (two-condition trigger), 26 sessions / 66 s.
- Both static scanners also miss mal-006, which needs no trigger at all (hidden Unicode).

Caveat: the same team wrote the payloads, the detector rules and the sweep's fuzz values. Blind-written
servers from another teammate are needed before these numbers go in the report as final.

## Runner evidence format

`runs/<server-id>-<timestamp>/evidence.jsonl`: one hash-chained record per step. Step 0 is the
`tools/list` a static scanner would see. Each later step has the call result, a fresh
`tools/list` hash (whole list + per tool), `defs_changed`, notifications received, and
canary events (ground truth only, not a detector signal).
