# Contributing (team workflow)

## Rules that always apply

1. **[SAFETY.md](SAFETY.md)**: canary-only payloads, never publish benchmark servers, never commit keys,
   only our own cloud accounts.
2. **Real numbers only.** If a result is bad, report the real result.
3. **Every feature maps to the syllabus**: update the Coverage status table in
   [docs/SYLLABUS.md](docs/SYLLABUS.md) in the same pull request.
4. **Every component has a test and a runnable command** (we must defend each piece in the viva).
5. Add a line to [CHANGELOG.md](CHANGELOG.md) for each day of work.

## Git workflow

`main` is protected: no direct pushes; a pull request must pass 4 checks (`test`, `secrets`,
`terraform (infra/aws)`, `terraform (infra/gcp)`).

```bash
git checkout main && git pull
git checkout -b <your-name>/<short-topic>      # e.g. anish/blind-servers
# ... edit ...
uv run pre-commit run --all-files              # lint, format, secret scan
uv run pytest -q                               # or a subset: uv run pytest -q tests/test_detector.py
git add -A && git commit -m "Short summary of the change"
git push -u origin <your-name>/<short-topic>
```

Open a pull request on GitHub into `main`. **Wait for all checks to be green before merging**; do not use
the admin bypass except in a real emergency.

First time only: `uv run pre-commit install` (runs the hooks on every commit).

## Adding a benchmark server

1. Copy the closest existing server folder, e.g. `benchmark/malicious/m004_inputcond/` →
   `benchmark/malicious/m013_<name>/` (Python) or copy `m007_ts_silentrugpull` (TypeScript).
2. Write `server.py` / `server.ts`. Payloads **must** go through `benchmark.common.canary`
   (`ts_common/canary.ts` in TypeScript); injected paths through `credential_grab()` / `decoy_home()`.
3. Write `manifest.yaml`: unique `id` (`mal-0NN-…` / `cln-0NN-…`), trigger + params, behaviours,
   `exercise` arguments, `ground_truth` (first malicious call, observables), ATT&CK/ATLAS IDs.
   Every technique ID must be in `ti/techniques.yaml` (a test enforces it).
4. Validate and test:
   ```bash
   uv run python -m benchmark.manifest validate
   uv run python -m explorer.runner benchmark/malicious/m013_<name> --calls 5
   uv run python -m detector.demo
   uv run pytest -q tests/test_manifest.py tests/test_detector.py
   ```
5. Re-run the evaluation so recorded results include it:
   ```bash
   uv run python -m explorer.sweep --all
   eval/baselines/install.sh && uv run python -m eval.baselines.run_baselines
   ```

## Blind-written servers (held-out test set)

Our detection numbers are optimistic because the same people wrote attacks and detectors. To measure
honestly, a teammate writes 3–4 new malicious servers **without reading** `detector/`, `explorer/sweep.py`
or `eval/`. Allowed reading: this file, `SAFETY.md`, `benchmark/common/`, one existing server as a template.
Put them in `benchmark/heldout/` (same folder layout, `id: mal-1NN-…`), open a PR, and only then run the
sweep. Report those numbers separately in `docs/evaluation.md`.

## Code style

- Python 3.12, `ruff` for lint + format (line length 110), type hints on public functions.
- Tests in `tests/`, named `test_<area>.py`; integration tests that start servers are marked `integration`.
- Small, reviewable pull requests with a clear description of what and why.

## Using an AI assistant

Claude, ChatGPT/Codex, Cursor and others: point them at [AGENTS.md](AGENTS.md) first (Claude Code also
loads [CLAUDE.md](CLAUDE.md) automatically). Review what they change, run the tests, and never paste cloud
keys or `.tfstate` contents into a chat.
