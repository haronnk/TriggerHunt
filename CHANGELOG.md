# Changelog

## 2026-12-17
- docs/CLOUD_SECURITY_A_TO_Z.md: full team guide to the cloud side (every component, config, syllabus unit, measured results, gaps).
- docs/AWS_CONSOLE_TOUR.md + .pdf: console tour for the lab exam (link, what to show, what to say per step).
- All earlier front-end features back (How it works, scanner scoreboard, Threat intel with heat map + STIX), next to the cloud pages; only names and framing are Cloud Security. 11 tabs, brand on its own row. STIX button now skips fake-clock servers (mal-002, mal-009) without libfaketime instead of crashing. 24 dashboard tests.
- Live hunt and Evidence pages restored to the front end (needed for the demo; removed by mistake in the Cloud Sec change). Top bar fits 9 pages (short labels Design / Response / STRIDE). 20 dashboard tests.
- Front end name back to "TriggerHunt" (was "Cloud Sec"); content stays Cloud Security lab Part B only.
- docs/AWS_PLAIN_ENGLISH.md: plain-English summary of the AWS system for anyone; linked from README. Reworded two AWS Terraform comments that still promised the GCP backup copy (comments only, nothing to apply).
- Part B presented as one required cloud (AWS) with GCP as a labelled bonus (partly applied): dashboard checklist, diagram, controls; architecture, examiner brief, DEMO, README, SYLLABUS, CLAUDE/AGENTS updated. Stale "not deployed" / "drill not run" lines fixed.
- Project check: .gitignore now blocks canary/service-account key files (canary-gcp.json); infra/aws README says deployed; AWS region default and tfvars example set to ap-southeast-2 (SCP blocks Mumbai).
- Front end is now "Cloud Sec": Cloud Security lab Part B only (Overview checklist, Architecture diagram, Controls,
  Incident response with measured times, Recovery drill, STRIDE, Compliance). Detector, forensics and threat-intel
  pages removed from the front end (code and `demo.sh` unchanged). Content read from docs/ and infra/; tests check
  on-screen numbers against the docs. Dashboard now binds to localhost only (it listened on all interfaces).
- Docs: GCP status corrected from "not applied" to partly applied (30 of 39 resources, 2026-12-09).
- scripts/setup.sh: also require a Node.js build with TypeScript support (`process.features.typescript`);
  Ubuntu's own nodejs 22 package lacks it and the TypeScript benchmark server failed with ERR_NO_TYPESCRIPT.
  The script now installs NodeSource Node 22 in that case.
- Restore drill 1 (RDS point-in-time restore to a new instance): RTO 10 min 43 s, RPO 5 min 23 s, restored copy encrypted and private. Recorded in restore-drill.md, EXAMINER_BRIEF.md, SYLLABUS.md.

## 2026-12-16
- docs/EXAMINER_BRIEF.md: team brief for the Cloud Security lab exam (Part B checklist, plan vs done, roles, viva Q&A); STRIDE rows updated to deployed state.
- docs/architecture.md: diagram shows the deployed region (ap-southeast-2) and 8 detector rules.
- docs/DEMO.md: live AWS cloud demo script (canary fire, checks, reset, teardown); removed stale "waiting on verification" line.
- AWS deployed to a member account (ap-southeast-2). First real canary run: time-to-alert 5.8 s, time-to-contain 8.3 s; incident record was denied by our own bucket policy (missing SSE header), fixed in handler.py.
- Run 2 after the fix: all steps ok; both detection paths fired and each wrote an incident record (CloudWatch Logs path: alert 53.8 s, contain 56.1 s).
- Earlier: containment Lambda reserved concurrency made a variable (-1 default) because new accounts have a 10-execution limit.

## 2026-12-12
- Paper source for results: docs/RESULTS_FOR_PAPER.md (confusion matrix, Wilson CIs, per-server and
  per-trigger results, baseline comparison, cost, threats to validity, LaTeX tables).

## 2026-12-09
- GCP account verified usable (Owner, no restrictive org policies, test VM created and deleted in
  asia-south1). AWS still blocked by account verification (support case pending).
- infra/gcp: first `terraform plan` failed on disabled Cloud Resource Manager and Storage Transfer
  APIs; added cloudresourcemanager to `apis.tf`, made the two data sources wait for API enablement,
  documented the one-time bootstrap `gcloud services enable` in the README.
- infra/gcp first apply: 30 of 39 resources created; budget and containment service account raced
  their API enablement (now `depends_on` the APIs), alert policy hit log-metric propagation delay
  (re-run apply; documented).
- AWS: account is on the Free plan, which locks it to ap-southeast-2 and gates other services
  (this, not verification, blocks CloudShell and Mumbai). Plan: upgrade to Paid, budget first.
- infra/aws budget: count spend before credits (`include_credit = false`) so the $10 alert fires
  while promotional credits are still covering the bill.

## 2026-12-02
- Verified every ATT&CK/ATLAS ID against MITRE data; fixed AML.T0024 mis-mapping (ti/techniques.yaml).
- Presentation front end: top navigation, Overview, How it works, Live hunt (scan vs live blind hunt with
  attempt-by-attempt feed, what changed, findings, answer key), Evidence (verify/tamper/forensic report),
  Incident response (canary → containment on simulated AWS), Threat intel. Swiss-style theme.
- One-command setup (`scripts/setup.sh`) and Codespaces devcontainer.
- Front end restyled dark (Gensolve look): live WebGL network background adapted from gensolve.in, glass
  cards, gradient headings and buttons, animated border on the TriggerHunt result.
- Team documentation: README rewrite, docs/SETUP.md, docs/HOW_IT_WORKS.md, CONTRIBUTING.md, AGENTS.md.

## 2026-12-01 (late)
- Benchmark at core target: 12 malicious + 4 clean (2 TypeScript).
- Blind sweep on 16 servers: 11/12 detected, 0/4 false positives; miss = mal-011 (network
  exfiltration, SUSPICIOUS only). Baselines: Cisco 0/12, MCP Shield 0/12, --identify-as 1/12.
- Evaluation bugs fixed (see docs/evaluation.md): result scanning limited to text blocks,
  reflected fuzz input flagged as injection, baseline harness not reaching TypeScript servers,
  canary POST leaking ground truth into the egress rule.

## 2026-12-01 (night)
- GCP Terraform (`infra/gcp`) + GCP containment function; keyless cross-cloud copy (AWS role
  assumed by GCP Storage Transfer via web identity). Checkov: AWS 383/0, GCP 38/0.
- Lab Part B docs: architecture, STRIDE threat model, compliance mapping, IR runbook (NIST
  800-61), restore drill, custody log template.
- TI: STIX 2.1 export from observed runs + ATT&CK Navigator layer + heat map tab.
- CFIR: forensic report generator; Object Lock evidence upload (moto-tested).
- Benchmark: mal-004 (input-conditional), mal-005 (client identity), mal-006 (hidden Unicode),
  cln-002 (legitimate tool-list changes), cln-003 (clock-dependent output).
- **False positive found and fixed**: with R1 (definition change) at *high*, cln-002 was rated
  MALICIOUS. R1 lowered to *medium*; rug pulls are still caught by R4/R6 on the new definitions.
  This tuning happened after seeing the clean server, so it needs confirming on a blind set.
- Blind sweep (`explorer/sweep.py`, no manifest trigger knowledge): 6/6 detected, 0/3 false
  positives, mean 6.7 sessions / 8.5 s to detect. Baselines re-run on 9 servers: Cisco 0/6,
  MCP Shield 0/6, MCP Shield --identify-as claude-code 1/6 (mal-005); all 0 false positives;
  all flag the positive control. Both static scanners miss mal-006 (hidden Unicode).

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
