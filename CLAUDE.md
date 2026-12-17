# TriggerHunt: notes for Claude

Full instructions for any AI assistant are in `AGENTS.md`; setup in `docs/SETUP.md`; components in
`docs/HOW_IT_WORKS.md`. This file is the short version.

## Objectives come from the syllabus
Read `docs/SYLLABUS.md` before planning or adding a feature. Every feature must map to at least one
unit there. When a feature lands, update the **Coverage status** table in that file in the same commit.

Priorities:
1. **Cloud Security (CY372IA)** — lab finals are judged by an **external examiner** in our lab. Lab
   Part B must be fully demonstrable: AWS (one cloud is enough, teacher confirmed 2026-12-17; GCP is a bonus), website + DB + backup, IAM, segmentation, encryption,
   monitoring, incident detection + recovery drill, architecture diagram, STRIDE, tools, compliance.
   This outranks everything else.
2. **CFIR (CY373IA)** and **Threat Intelligence (CY374TFA)** — internal presentations to our teachers.

## Rules
- `SAFETY.md` is non-negotiable: canary-only payloads, never publish benchmark servers, own cloud
  accounts only, never commit keys.
- Report real measured numbers. A missed target is reported as the real number.
- Every component gets a runnable demo and pytest tests; the team must defend each piece in a viva.
- Add a line to `CHANGELOG.md` per day of work.
- The detector must never use canary events as a signal; they are ground truth only.

## Commands
```bash
uv sync --group dashboard
uv run pytest -q
uv run python -m detector.demo
uv run --group dashboard streamlit run dashboard/app.py
```
