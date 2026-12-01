# Changelog

## 2026-12-01 (evening)
- `infra/aws`: full Terraform for the AWS decoy cloud (3-tier VPC, KMS, Object Lock evidence,
  CloudTrail, GuardDuty, canary IAM user, EventBridge + log subscription -> containment Lambda,
  ALB + WAF, EC2 (IMDSv2, SSM), RDS, AWS Backup, budget, GitHub OIDC). `terraform validate` OK;
  Checkov 354 passed / 0 failed / 39 documented skips. Not applied: no AWS account yet.
- `playbooks/aws_containment`: Lambda (disable key, revoke sessions, quarantine SG, EBS snapshot,
  Object Lock incident record, SNS) with 6 moto tests.

## 2026-12-01 (afternoon)
- Runner: `--fake-time` (libfaketime) and `--fake-imds` (loopback IMDSv2, requests logged as evidence).
- `detector/`: 7 rules (definition mutation, schema param added, list_changed, injection in definition /
  output, hidden Unicode, metadata probe); verdict + first detection step; ignores canary ground truth.
- `detector.demo`: all 4 servers: CLEAN under plain conditions; under trigger conditions mal-001 MALICIOUS
  at call 3, mal-002 and mal-003 at call 1, cln-001 CLEAN. Matches manifests exactly.
- `dashboard/app.py`: Streamlit before/after demo, checked in a real browser.
- `docs/SYLLABUS.md` (course mapping + coverage status) and `CLAUDE.md`.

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
