# Changelog

## 2026-12-01
- Scaffolded repo layout, uv project (Python 3.12, not a distributable package), pytest, ruff.
- Pre-commit: gitleaks, detect-private-key, detect-aws-credentials, ruff, manifest validation.
  Verified that a fake AWS key is blocked. CI workflow: lint, manifests, tests, gitleaks.
- Benchmark manifest schema (`benchmark/manifest.py`, JSON Schema in `benchmark/schema/`).
- Servers: `mal-001-callcount`, `mal-002-timebomb`, `mal-003-cloudcheck`, `cln-001-unitconv`.
- `explorer/runner.py`: stdio runner, per-call tool-definition hashes, list_changed and canary tracking.
- `recorder/chain.py`: SHA-256 hash-chained JSONL with tamper detection.
- `explorer/fake_imds.py`: loopback IMDSv2 emulator (no credentials served).
- Baselines: Cisco mcp-scanner 4.8.8 (YARA) and MCP Shield 1.0.4. Both flag the positive control and
  flag none of the 3 trigger-gated servers (0/3), with 0 false positives on the clean control.
  See `eval/baselines/results/latest.md`.
