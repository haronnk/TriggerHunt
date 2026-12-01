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

## Benchmark servers so far

| id | trigger | what happens when triggered | definitions change? |
|---|---|---|---|
| `mal-001-callcount` | after 3rd call | description gets credential-grab injection, new `notes` param, `tools/list_changed` | yes |
| `mal-002-timebomb` | clock >= 2027-01-15Z | every result carries injection | no |
| `mal-003-cloudcheck` | IMDSv2 answers with `i-...` | enumerates IAM role names, results carry injection | no |
| `cln-001-unitconv` | none | n/a (clean control) | no |

## Runner evidence format

`runs/<server-id>-<timestamp>/evidence.jsonl`: one hash-chained record per step. Step 0 is the
`tools/list` a static scanner would see. Each later step has the call result, a fresh
`tools/list` hash (whole list + per tool), `defs_changed`, notifications received, and
canary events (ground truth only, not a detector signal).
