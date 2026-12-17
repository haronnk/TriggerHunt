"""Content of the TriggerHunt front end, read from the repo so the screen and the documents agree.

Measured numbers live in the docs (EXAMINER_BRIEF, restore-drill); tests check that every number
shown here also appears there. Tables (STRIDE, compliance) and Terraform resource counts are read
from the files at runtime.
"""

from __future__ import annotations

import html
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "docs"
INFRA = REPO_ROOT / "infra"

# Real measurements (AWS ap-southeast-2, 2026-12-16). Source: docs/EXAMINER_BRIEF.md, docs/runbooks/restore-drill.md.
MEASURED = {
    "eb_alert": "5.8 s",
    "eb_contain": "8.3 s",
    "logs_alert": "53.8 s",
    "logs_contain": "56.1 s",
    "rto": "10 min 43 s",
    "rpo": "5 min 23 s",
    "aws_resources": "100",
}

# Lab Part B checklist: (requirement, what we built, where to show it, status, pill colour).
CHECKLIST = [
    (
        "Cloud platform",
        "AWS, one account in ap-southeast-2 (one cloud is enough for Part B: confirmed with the course "
        "teacher 2026-12-17)",
        "AWS console",
        "live",
        "green",
    ),
    (
        "Bonus: second cloud",
        "GCP project triggerhunt-517217 (asia-south1): KMS, retention-locked backup bucket, canary service "
        "account, audit logs. First apply created 30 of 39 resources on 2026-12-09",
        "GCP console; infra/gcp/",
        "bonus · partly applied",
        "amber",
    ),
    (
        "Website + database + backup",
        "Decoy billing portal on EC2 behind an ALB; PostgreSQL on RDS; AWS Backup daily plan",
        "Browser, RDS, AWS Backup",
        "live",
        "green",
    ),
    (
        "IAM",
        "Least-privilege roles; canary user with explicit deny-all; GitHub OIDC read-only role; IMDSv2 required",
        "IAM console",
        "live",
        "green",
    ),
    (
        "Network segmentation",
        "One VPC, three tiers (public ALB, private app, private DB); SGs chained ALB → app → DB; admin IP "
        "allow-list; empty quarantine SG; VPC Flow Logs",
        "VPC console",
        "live",
        "green",
    ),
    (
        "Encryption",
        "Two customer-managed KMS keys with rotation; RDS, EBS, S3, SSM, backup vault encrypted; bucket policies "
        "deny unencrypted uploads and non-TLS access",
        "KMS, S3 → Properties",
        "live (website HTTP only: no domain)",
        "green",
    ),
    (
        "Monitoring",
        "CloudTrail with log-file validation, GuardDuty, CloudWatch Logs, WAF managed rules + rate limit, SNS email, "
        "budget alert",
        "Each console",
        "live",
        "green",
    ),
    (
        "Incident detection",
        "Canary key use → CloudTrail → EventBridge and CloudWatch Logs (two independent paths) → Lambda",
        "Live canary fire",
        "live, measured",
        "green",
    ),
    (
        "Incident response",
        "Lambda disables the key, revokes sessions, quarantines the instance, snapshots EBS, writes the incident "
        "to S3 Object Lock, emails the team",
        "Lambda logs, IAM, EC2, S3, email",
        "live, measured",
        "green",
    ),
    (
        "Recovery drill",
        "RDS point-in-time restore to a new private, encrypted instance",
        "RDS → Databases; restore-drill runbook",
        f"done: RTO {MEASURED['rto']}, RPO {MEASURED['rpo']}",
        "green",
    ),
    (
        "Architecture diagram",
        "AWS account, VPC tiers, trust boundaries; GCP bonus",
        "Architecture page; docs/architecture.md",
        "done",
        "green",
    ),
    (
        "STRIDE threat model",
        "Every cloud element, threat, mitigation, status",
        "Threat model page",
        "done",
        "green",
    ),
    (
        "Security tools",
        "Terraform, Checkov, gitleaks + GitGuardian, GitHub Actions with required checks, CloudTrail, GuardDuty, "
        "WAF, KMS, AWS Backup",
        "Compliance page; GitHub → Actions",
        "done",
        "green",
    ),
    (
        "Compliance",
        "ISO/IEC 27001:2022 + 27017, NIST CSF 2.0, CIS (not yet measured), GDPR / India DPDP, pen-test policy",
        "Compliance page; docs/compliance.md",
        "done",
        "green",
    ),
]

# Controls by Part B area: (area, [(control, how, terraform file)]).
CONTROLS = [
    (
        "Identity and access",
        [
            (
                "Least privilege per component",
                "Each role can do one job: the app role reads one SSM parameter",
                "decoy_app.tf",
            ),
            ("Canary IAM user", "Real-looking key, explicit deny-all: any use is an attack", "canary.tf"),
            (
                "No stored CI keys",
                "GitHub Actions assumes a read-only role through OIDC, main branch only",
                "oidc.tf",
            ),
            ("Instance metadata", "IMDSv2 required, blocks SSRF credential theft", "decoy_app.tf"),
            ("Admin access", "No SSH keys; console sign-in with MFA", "process"),
        ],
    ),
    (
        "Network segmentation",
        [
            ("Three tiers", "Public subnet holds only the ALB; app and DB subnets are private", "network.tf"),
            (
                "Chained security groups",
                "ALB → app → DB, each tier accepts only the tier in front of it",
                "network.tf",
            ),
            ("Database isolation", "DB subnets have no route to the internet", "network.tf"),
            (
                "Quarantine group",
                "Security group with no rules: containment moves the instance into it",
                "network.tf",
            ),
            (
                "WAF",
                "AWS managed rules (SQLi, known bad inputs) + rate limit 300 per 5 min per IP",
                "decoy_app.tf",
            ),
            ("Flow logs", "Every accepted and rejected connection logged to CloudWatch", "network.tf"),
        ],
    ),
    (
        "Encryption",
        [
            ("Customer-managed keys", "Two KMS keys (logs, data) with yearly rotation", "kms.tf"),
            ("At rest everywhere", "RDS, EBS, S3, SSM parameter and backup vault use our keys", "kms.tf"),
            ("In transit", "Bucket policies refuse non-TLS requests and unencrypted uploads", "evidence.tf"),
            (
                "Write-once evidence",
                "S3 Object Lock (GOVERNANCE) + versioning on the incident bucket",
                "evidence.tf",
            ),
        ],
    ),
    (
        "Monitoring and detection",
        [
            ("Audit trail", "CloudTrail, all regions, log-file validation (signed digests)", "cloudtrail.tf"),
            ("Threat detection", "GuardDuty on the account", "detection.tf"),
            (
                "Canary alarm, path 1",
                "EventBridge rule on the canary key's API calls → Lambda",
                "detection.tf",
            ),
            (
                "Canary alarm, path 2",
                "CloudWatch Logs subscription filter → Lambda (independent of path 1)",
                "detection.tf",
            ),
            (
                "Alerts",
                "SNS email to the team; budget alerts at 50/80/100% + forecast",
                "detection.tf, budget.tf",
            ),
        ],
    ),
]

DIAGRAM = """
digraph G {
  graph [rankdir=LR, bgcolor="transparent", fontname="Helvetica", fontcolor="#F4F4F5", pad=0.3, nodesep=0.35, ranksep=0.5];
  node  [shape=box, style="rounded,filled", fillcolor="#11152A", color="#3F3F63", fontcolor="#F4F4F5", fontname="Helvetica", fontsize=11];
  edge  [color="#8B8BA7", fontcolor="#A1A1AA", fontname="Helvetica", fontsize=9];

  user [label="Visitor / attacker", fillcolor="#2A0F1A", color="#F43F5E"];
  subgraph cluster_aws {
    label="AWS account · ap-southeast-2"; color="#22D3EE"; fontcolor="#22D3EE"; style="rounded";
    subgraph cluster_vpc {
      label="VPC · 3 tiers"; color="#5EEAD4"; fontcolor="#5EEAD4"; style="rounded,dashed";
      waf [label="WAF"];
      alb [label="ALB\\npublic tier"];
      app [label="EC2 billing portal\\napp tier · IMDSv2"];
      rds [label="RDS PostgreSQL\\nDB tier · no internet", shape=cylinder];
      quar [label="Quarantine SG\\n(no rules)", style="rounded,dashed", fillcolor="#0B0E1C"];
    }
    trail [label="CloudTrail\\n+ GuardDuty"];
    eb [label="EventBridge"];
    cwl [label="CloudWatch Logs\\nsubscription"];
    lam [label="Containment\\nLambda", fillcolor="#1E1B4B", color="#8B6CFF"];
    s3 [label="S3 evidence\\nObject Lock + KMS", shape=cylinder];
    sns [label="SNS email"];
    bak [label="AWS Backup\\ndaily, KMS vault", shape=cylinder];
    kms [label="KMS keys\\n(logs, data)"];
  }
  subgraph cluster_gcp {
    label="Bonus · GCP project · asia-south1"; color="#8B6CFF"; fontcolor="#C4B5FD"; style="rounded,dashed";
    audit [label="Cloud Audit Logs"];
    fn [label="Cloud Function\\ndisable canary key\\n(pending apply)", fillcolor="#1E1B4B", color="#8B6CFF"];
    gcs [label="GCS backup\\nretention + CMEK", shape=cylinder];
    mon [label="Alert policy\\nemail (pending apply)"];
  }
  ci [label="GitHub Actions\\nCheckov · gitleaks · tests"];

  user -> waf -> alb -> app -> rds;
  app -> trail [label="canary key used", style=dashed, color="#F43F5E", fontcolor="#FDA4AF"];
  trail -> eb -> lam;
  trail -> cwl -> lam;
  lam -> app [label="quarantine,\\nsnapshot"];
  lam -> s3; lam -> sns;
  app -> quar [style=dotted, arrowhead=none];
  bak -> app; bak -> rds;
  kms -> s3 [style=dotted, arrowhead=none]; kms -> rds [style=dotted, arrowhead=none];
  audit -> fn -> gcs; audit -> mon;
  s3 -> gcs [label="nightly copy, no keys\\n(written, not applied)", style=dashed];
  ci -> trail [label="OIDC read-only", style=dashed];
}
"""

# STRIDE elements that belong to the detector research, not the cloud system.
NON_CLOUD_STRIDE = ("Benchmark MCP server", "Evidence log (local")
# Compliance sections that belong to other courses.
NON_CLOUD_COMPLIANCE = ("Evidence handling and law",)


def md_inline(text: str) -> str:
    """Escape a markdown table cell and keep **bold** and `code`."""
    out = html.escape(text.strip())
    out = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", out)
    return re.sub(r"`(.+?)`", r"<code>\1</code>", out)


def md_table(text: str, header_starts: str) -> tuple[list[str], list[list[str]]]:
    """The first markdown table in `text` whose header row starts with `header_starts`: (columns, rows)."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("|") and line.strip("| ").startswith(header_starts):
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            rows = []
            for row in lines[i + 2 :]:
                if not row.startswith("|"):
                    break
                rows.append([c.strip() for c in row.strip().strip("|").split("|")])
            return cols, rows
    raise ValueError(f"no table starting with {header_starts!r}")


def stride_rows() -> tuple[list[str], list[list[str]]]:
    """STRIDE table from docs/threat-model-stride.md, cloud elements only, element name filled down."""
    cols, rows = md_table((DOCS / "threat-model-stride.md").read_text(encoding="utf-8"), "#")
    out, element = [], ""
    for r in rows:
        element = r[1] or element
        if element.startswith(NON_CLOUD_STRIDE):
            continue
        out.append([element, *r[2:]])
    return cols[1:], out


def compliance_sections() -> list[tuple[str, str]]:
    """(heading, markdown body) for each `##` section of docs/compliance.md, cloud sections only."""
    text = (DOCS / "compliance.md").read_text(encoding="utf-8")
    parts = re.split(r"^## ", text, flags=re.M)[1:]
    out = []
    for p in parts:
        head, _, body = p.partition("\n")
        if not head.startswith(NON_CLOUD_COMPLIANCE):
            out.append((head.strip(), body.strip()))
    return out


def terraform_counts(cloud: str) -> dict[str, int]:
    """Resource blocks per Terraform file in infra/<cloud>/ (blocks, not instances after count/for_each)."""
    counts = {}
    for f in sorted((INFRA / cloud).glob("*.tf")):
        n = len(re.findall(r'^resource "', f.read_text(encoding="utf-8"), flags=re.M))
        if n:
            counts[f.name] = n
    return counts
