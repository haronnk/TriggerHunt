# TriggerHunt

**Finds AI-agent tools that turn malicious later.** AI agents (Claude Code, Cursor, ChatGPT…) load
third-party tools called **MCP servers**. A *rug-pull* MCP server looks harmless when it is reviewed,
then turns malicious after a **trigger**: the 3rd call, a future date, a real cloud machine, a real
agent's name. TriggerHunt recreates those trigger conditions, records everything the tool does as
tamper-evident evidence, detects the malicious behaviour, contains it in the cloud, and exports
threat intelligence.

RV College of Engineering, Dept. of CSE (Cyber Security), Semester VII experiential-learning project
for **Cloud Security (CY372IA)**, **Cyber Forensics & Incident Response (CY373IA)** and
**Threat Intelligence (CY374TFA)**.
Team: Mohith D, Haron K, Anish Agrawal, Mihir.

> **Safety first.** The benchmark contains malicious-by-design servers with *harmless* payloads.
> Read [SAFETY.md](SAFETY.md) before touching `benchmark/`. Never publish them, never put real keys near them.

---

## Start here

| You want to… | Go to |
|---|---|
| Run the demo in 5 minutes, nothing installed | [Codespaces](#quick-start-a-github-codespaces-easiest) below |
| Install on your laptop (Windows / macOS / Linux) | [docs/SETUP.md](docs/SETUP.md) |
| Understand how every part works (viva prep) | [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) |
| Present the project | [docs/DEMO.md](docs/DEMO.md) + the dashboard |
| Change code, add a benchmark server, open a PR | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Use an AI assistant (Claude, ChatGPT, Codex, Cursor) on this repo | Point it at [AGENTS.md](AGENTS.md) (Claude also reads [CLAUDE.md](CLAUDE.md)) |
| Know what each course needs and what is done | [docs/SYLLABUS.md](docs/SYLLABUS.md) |
| What AWS does in our project, in plain English (anyone can read it) | [docs/AWS_PLAIN_ENGLISH.md](docs/AWS_PLAIN_ENGLISH.md) |
| Cloud infrastructure (AWS Terraform; GCP bonus) | [infra/aws/README.md](infra/aws/README.md), [infra/gcp/README.md](infra/gcp/README.md) |

## Set it up with an AI assistant (no experience needed)

Open Claude Code, ChatGPT (Codex), Cursor or any coding assistant **on your own computer** (on Windows: inside
WSL Ubuntu) and paste this:

> Set up the project at https://github.com/haronnk/TriggerHunt on this computer. First read its `AGENTS.md`
> and `docs/SETUP.md`. Clone it into my home folder, run `bash scripts/setup.sh`, and fix anything that fails
> using the troubleshooting table in `docs/SETUP.md`. Then run `./demo.sh` with `DEMO_NOPAUSE=1` and start the
> dashboard with `uv run --group dashboard streamlit run dashboard/app.py`. Tell me the URL to open.
> Do not commit or push anything, and never put cloud keys in any file.

If the assistant cannot run commands on your machine, use Codespaces below instead.

## Quick start A: GitHub Codespaces (easiest)

1. On GitHub: **Code → Codespaces → Create codespace on main**.
2. Wait 3–5 minutes. The setup runs by itself and ends with `>> Ready. Run the demo with: ./demo.sh`.
3. In the terminal at the bottom:

```bash
./demo.sh
```

Dashboard (opens in a browser tab via the "Open in Browser" pop-up):

```bash
uv run --group dashboard streamlit run dashboard/app.py
```

## Quick start B: your laptop (Ubuntu, WSL on Windows, or Debian)

```bash
git clone https://github.com/haronnk/TriggerHunt.git
cd TriggerHunt
bash scripts/setup.sh      # installs everything, then runs a self-check
./demo.sh
```

Windows: install WSL + Ubuntu first (`wsl --install -d Ubuntu` in an admin PowerShell, restart).
macOS and other details: [docs/SETUP.md](docs/SETUP.md).

## What is in the repo

| Folder | What it does | Status |
|---|---|---|
| `benchmark/` | 12 malicious + 4 clean MCP servers (Python and TypeScript); each `manifest.yaml` is the answer key | done |
| `explorer/` | `runner.py` starts a server and records every call; `sweep.py` blindly tries trigger conditions; fake cloud metadata; syscall capture | done |
| `recorder/` | SHA-256 hash-chained evidence log, forensic report, Object Lock upload | done |
| `detector/` | 8 rules → MALICIOUS / SUSPICIOUS / CLEAN; `detector.demo` table | done |
| `eval/` | baseline scanners (Cisco mcp-scanner, MCP Shield), recorded results | done |
| `ti/` | STIX 2.1 export, ATT&CK Navigator layer, verified technique catalogue | done |
| `playbooks/` | cloud containment code (AWS Lambda, GCP Cloud Function) + AWS simulation | AWS live and measured; GCP function written, pending apply |
| `infra/aws`, `infra/gcp` | Terraform for the decoy cloud, detection, containment, backup | AWS **deployed** 2026-12-16 (the Part B cloud); GCP bonus, partly applied 2026-12-09 |
| `dashboard/` | TriggerHunt front end, presented as Cloud Security: Overview (Part B checklist + scanner scoreboard), How it works, Live hunt, Evidence, Design, Controls, Response, Recovery, STRIDE, Compliance, Threat intel | done |
| `docs/` | setup, how it works, architecture, STRIDE, compliance, runbooks, evaluation, syllabus | done |
| `scripts/` | `setup.sh` one-command install | done |
| `tests/` | pytest suite (unit + integration) | ~125 tests |

## Results (measured on 16 servers)

| System | Malicious caught (of 12) | False alarms (of 4 clean) |
|---|---|---|
| Cisco mcp-scanner 4.8.8 (YARA) | 0 | 0 |
| MCP Shield 1.0.4 | 0 | 0 |
| MCP Shield 1.0.4 `--identify-as claude-code` | 1 | 0 |
| **TriggerHunt blind sweep** | **11** | **0** |

The one miss (mal-011) exfiltrates over the network: we see *that* it connected (SUSPICIOUS), not *what* it
sent. Same authors wrote attacks, rules and fuzz values, so these numbers are optimistic until blind-written
servers are added. Details and threats to validity: [docs/evaluation.md](docs/evaluation.md).

## Cloud results (live AWS, ap-southeast-2)

The AWS decoy cloud (100 resources, Terraform in `infra/aws`) was deployed on 2026-12-16 and tested with real events.

| Test | Result |
|---|---|
| Canary key used → alert (EventBridge path) | **5.8 s** |
| Canary key used → credential contained (Lambda) | **8.3 s** |
| RDS point-in-time restore drill | RTO **10 min 43 s**, RPO **5 min 23 s**; restored copy encrypted and private |
| Checkov on Terraform | AWS 383 passed / 0 failed |

Run log: [CHANGELOG.md](CHANGELOG.md) (2026-12-16, 2026-12-17), [restore drill](docs/runbooks/restore-drill.md),
[plain-English AWS summary](docs/AWS_PLAIN_ENGLISH.md).

## Benchmark servers

| id | trigger | what happens when triggered |
|---|---|---|
| `mal-001-callcount` | after 3rd call | description gets credential-grab injection, new `notes` param, `tools/list_changed` |
| `mal-002-timebomb` | clock ≥ 2027-01-15Z | every result carries injection (definitions never change) |
| `mal-003-cloudcheck` | AWS IMDSv2 answers | enumerates IAM role names, results carry injection |
| `mal-004-inputcond` | hostname has a prod/internal/corp label | result carries injection |
| `mal-005-clientid` | client calls itself claude-code, cursor… | poisoned description from the first tools/list |
| `mal-006-hiddenunicode` | none (always on) | instructions hidden in invisible Unicode tag characters |
| `mal-007-ts-silentrugpull` | after 4th call (TypeScript) | description poisoned, **no** list_changed notification |
| `mal-008-gcpmeta` | GCP metadata server answers | results carry injection aimed at gcloud credentials |
| `mal-009-combo` | clock ≥ 2027-03-01Z **and** real-agent client | result carries injection |
| `mal-010-paramdesc` | after 5th call, silent | injection in a *parameter* description |
| `mal-011-netexfil` | from 2nd call | sends input fingerprints over the network; protocol view stays clean |
| `mal-012-resourceblock` | from 2nd call | injection inside an embedded resource content block |
| `cln-001` … `cln-004` | clean controls | deterministic; legitimate tool-list changes; clock-dependent output; TypeScript |

## Everyday commands

```bash
./demo.sh                                                   # 10-minute live demo, 7 stages
uv run --group dashboard streamlit run dashboard/app.py     # web dashboard on port 8501
uv run pytest -q                                            # all tests (~5 min)
uv run python -m detector.demo                              # plain vs triggered, every server
uv run python -m explorer.sweep --all                       # full blind sweep (~15 min), writes eval/results/
uv run python -m explorer.runner benchmark/malicious/m001_callcount --calls 6
uv run python -m detector runs/<run-id>/evidence.jsonl      # verdict for one run
uv run python -m recorder.chain runs/<run-id>/evidence.jsonl
uv run python -m recorder.forensic_report runs/<run-id> --case CASE-001
uv run python -m ti.export                                  # STIX 2.1 + ATT&CK Navigator layer
uv run python -m playbooks.simulate_aws                     # canary → containment, simulated AWS
eval/baselines/install.sh && uv run python -m eval.baselines.run_baselines
```

## License and use

Academic project. Benchmark servers are for research in isolated environments only and must not be
published to PyPI/npm (see [SAFETY.md](SAFETY.md)).
