# AGENTS.md: instructions for AI coding assistants

For Codex, ChatGPT, Cursor, Gemini, Claude and any other assistant working in this repository.
Claude Code also reads `CLAUDE.md`, which says the same in short.

## What this project is

TriggerHunt detects **trigger-gated ("rug-pull") MCP servers**: AI-agent tools that behave well during
review and turn malicious after a trigger (call count, date, cloud environment, client identity, input,
hidden Unicode). It is a university project (RVCE, Cyber Security, Sem VII) presented in three courses.
Read `README.md` for the overview and `docs/HOW_IT_WORKS.md` for every component.

## Priorities (from `docs/SYLLABUS.md`)

1. **Cloud Security (CY372IA)**: lab finals judged by an external examiner. Needs one cloud deployed: AWS
   (GCP is a bonus; Terraform in `infra/`), incident detection + recovery drill, architecture diagram, STRIDE, compliance.
2. **CFIR (CY373IA)** and **Threat Intelligence (CY374TFA)**: internal presentations.
Every change must map to a syllabus unit; update the Coverage status table in `docs/SYLLABUS.md`.

## Hard rules: never break these

- **Safety (`SAFETY.md`)**: benchmark payloads stay canary-only (`benchmark/common/canary.py`). Never write
  code that reads real credentials, sends data off the machine (except the loopback sink), or targets
  systems we don't own. Never publish benchmark servers to PyPI/npm (`pyproject.toml` has `package = false`).
- **No secrets in git**: no cloud keys, tokens, `.tfvars`, `.tfstate`. Pre-commit runs gitleaks. Test keys
  must be constructed at runtime, never written as literals.
- **Detector integrity**: `detector/` must never use canary files or `canary_events` as a signal; they are
  ground truth for scoring only.
- **Honest results**: never edit recorded results (`eval/results/`, `eval/baselines/results/`) by hand;
  regenerate them with the commands below. Report misses as misses.
- **Git**: never push to `main` (protected). Work on a branch, open a pull request, wait for CI.
- **Technique IDs**: every ATT&CK/ATLAS ID in a manifest must exist in `ti/techniques.yaml`
  (verified against MITRE data); do not invent IDs.

## Environment

Linux (Ubuntu/WSL/Codespaces). Setup: `bash scripts/setup.sh` (installs faketime, strace, Node 22, uv,
Python 3.12 deps, TypeScript deps, then self-checks). Details and troubleshooting: `docs/SETUP.md`.

## Commands

```bash
uv sync --group dashboard                    # Python deps
npm install --prefix benchmark               # TypeScript server deps
uv run pre-commit run --all-files            # ruff, format, gitleaks, manifest validation
uv run pytest -q                             # full suite (~5 min); subset: uv run pytest -q tests/test_<area>.py
uv run python -m benchmark.manifest validate
uv run python -m detector.demo               # plain vs triggered verdicts, every server
uv run python -m explorer.sweep --all        # regenerate eval/results/ (~15 min)
uv run python -m eval.baselines.run_baselines   # after eval/baselines/install.sh
uv run python -m ti.export                   # STIX bundle
uv run python -m playbooks.simulate_aws      # containment on simulated AWS
./demo.sh                                    # presentation demo
uv run --group dashboard streamlit run dashboard/app.py
```

Terraform (only with real accounts): see `infra/aws/README.md`, `infra/gcp/README.md`. Validate with
`terraform -chdir=infra/aws init -backend=false && terraform -chdir=infra/aws validate` and Checkov.

## Repository map

| Path | Purpose |
|---|---|
| `benchmark/` | MCP servers + `manifest.yaml` ground truth; `manifest.py` schema |
| `explorer/` | `runner.py` (one session), `sweep.py` (blind trigger search), `fake_imds.py`, `netcapture.py` |
| `recorder/` | `chain.py` hash chain, `forensic_report.py`, `upload.py` |
| `detector/` | `rules.py` (R1–R8), `demo.py`, CLI `python -m detector` |
| `eval/` | baselines + recorded results |
| `ti/` | STIX export, `techniques.yaml` |
| `playbooks/` | AWS Lambda + GCP Function containment, `simulate_aws.py` |
| `infra/` | Terraform for AWS and GCP |
| `dashboard/` | Streamlit UI (`app.py`, theme in `ui.py`) |
| `docs/` | setup, how it works, syllabus, architecture, STRIDE, compliance, runbooks, evaluation, demo |
| `tests/` | pytest |

## When you finish a change

1. Tests pass, pre-commit passes.
2. `docs/SYLLABUS.md` coverage table and `CHANGELOG.md` updated if behaviour changed.
3. README / `docs/HOW_IT_WORKS.md` updated if commands or components changed.
4. Pull request with a clear description; mention anything not tested.
