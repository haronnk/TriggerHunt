# AWS console tour for the lab exam

Go top to bottom. Each step has a button that opens the right page, what to point at, and the line to say. About 12 minutes, then the live canary fire.

**Before you start**

- Top right: **Haron-Team Identity Delegated Admin (747462816873)**, not the management account.
- Region: **Asia Pacific (Sydney)**. IAM and Budgets show "Global", which is normal.
- If a page is empty, check the region. If a link fails, use the search bar (Alt+S) and type the service name.

The same guide as a page: https://claude.ai/artifact/LVibjwZ7m4VPPotfZCRZ7o (private to its owner unless shared).

## 1. Network segmentation

### 1. VPC

**Open:** https://ap-southeast-2.console.aws.amazon.com/vpcconsole/home?region=ap-southeast-2#vpcs:

**Show:**
- Click the VPC named `triggerhunt`.
- IPv4 CIDR `10.20.0.0/16`.
- Bottom panel, **Flow logs** tab: one flow log, Active.

**Say:** "This is our private network. All traffic in and out is recorded by VPC Flow Logs."

### 2. Subnets

**Open:** https://ap-southeast-2.console.aws.amazon.com/vpcconsole/home?region=ap-southeast-2#subnets:

**Show:**
- Type `triggerhunt` in the filter.
- Three tiers, each in 2 zones: **public** (10.20.0.x, 10.20.1.x), **app** (10.20.10.x, 10.20.11.x), **db** (10.20.20.x, 10.20.21.x).

**Say:** "Three tiers. Only the load balancer sits in the public tier. The web server and database are private."

### 3. Route tables

**Open:** https://ap-southeast-2.console.aws.amazon.com/vpcconsole/home?region=ap-southeast-2#RouteTables:

**Show:**
- Open the **db** route table, **Routes** tab.
- Only one route: `10.20.0.0/16 → local`. No internet gateway.

**Say:** "The database tier has no route to the internet at all, so data can't be sent out from there."

### 4. Security groups

**Open:** https://ap-southeast-2.console.aws.amazon.com/ec2/home?region=ap-southeast-2#SecurityGroups:

**Show:**
- Filter `triggerhunt`.
- `triggerhunt-alb` inbound: only our admin IP.
- `triggerhunt-app` inbound: only from the ALB group.
- `triggerhunt-db` inbound: port 5432, only from the app group.
- `triggerhunt-quarantine`: no rules at all.

**Say:** "Each tier only accepts traffic from the tier in front of it. Quarantine has no rules, so when we isolate a machine it is completely cut off."

## 2. Website and database

### 5. Load balancer

**Open:** https://ap-southeast-2.console.aws.amazon.com/ec2/home?region=ap-southeast-2#LoadBalancers:

**Show:**
- `triggerhunt-decoy`, Internet-facing, 2 zones.
- Copy the **DNS name** into a new tab to show the website.

**Say:** "The only public entry point. It forwards to the web server in the private tier."

### 6. EC2 instance

**Open:** https://ap-southeast-2.console.aws.amazon.com/ec2/home?region=ap-southeast-2#Instances:

**Show:**
- Select the decoy instance.
- **Details** tab: **IMDSv2: Required**.
- **Security** tab: group `triggerhunt-app`, IAM role `triggerhunt-decoy-app`.

**Say:** "IMDSv2 blocks the classic SSRF attack that steals the server's cloud credentials."

### 7. RDS database

**Open:** https://ap-southeast-2.console.aws.amazon.com/rds/home?region=ap-southeast-2#databases:

**Show:**
- Click `triggerhunt-decoy-db`.
- **Connectivity**: Publicly accessible **No**, security group `triggerhunt-db`.
- **Configuration**: Encryption **Enabled** with our KMS key; automated backups on.

**Say:** "Postgres in a private subnet, encrypted with our own key, not reachable from the internet."

## 3. Identity and access (IAM)

### 8. Canary user

**Open:** https://console.aws.amazon.com/iam/home#/users/details/svc-backup-sync

**Show:**
- Permissions tab: one inline policy, `deny-all`.

**Say:** "This is our canary. The name looks like a real backup service account, but the key can do nothing. Any use of it means an attacker, so there are no false alarms."

### 9. Roles

**Open:** https://console.aws.amazon.com/iam/home#/roles

**Show:**
- Search `triggerhunt`.
- `triggerhunt-decoy-app`: policy `read-canary-only`.
- `triggerhunt-github-ci-readonly`, **Trust relationships**: GitHub OIDC, main branch only.

**Say:** "Least privilege everywhere. The web server can read one parameter. Our CI has no stored keys: GitHub gets a short-lived token through OIDC."

## 4. Encryption and evidence

### 10. KMS keys

**Open:** https://ap-southeast-2.console.aws.amazon.com/kms/home?region=ap-southeast-2#/kms/keys

**Show:**
- Two customer-managed keys: `alias/triggerhunt-data` and `alias/triggerhunt-logs`.
- Open one, **Key rotation** tab: enabled.

**Say:** "We use our own keys, one for data and one for logs, with automatic rotation."

### 11. Evidence bucket

**Open:** https://s3.console.aws.amazon.com/s3/buckets/triggerhunt-evidence-02b898f464fea5feaee998efb1?region=ap-southeast-2

**Show:**
- **Properties**: default encryption SSE-KMS; **Object Lock** enabled, Governance, 7 days.
- **Permissions**, bucket policy: `DenyUnencryptedUploads` and the non-TLS deny.
- **Objects**, `incidents/`: the JSON records from our real runs.

**Say:** "Incident evidence goes here and cannot be changed or deleted for 7 days. This policy even blocked our own Lambda once, until we fixed it to send the encryption header."

## 5. Monitoring

### 12. CloudTrail

**Open:** https://ap-southeast-2.console.aws.amazon.com/cloudtrailv2/home?region=ap-southeast-2#/trails

**Show:**
- Trail `triggerhunt`: logging on, **Log file validation: Enabled**, KMS encrypted.

**Say:** "Every API call in the account is recorded, with signed digests so the log itself can't be tampered with unnoticed."

### 13. GuardDuty

**Open:** https://ap-southeast-2.console.aws.amazon.com/guardduty/home?region=ap-southeast-2#/summary

**Show:**
- Summary page, enabled.

**Say:** "AWS's managed threat detection. Its findings also feed our response Lambda."

### 14. WAF

**Open:** https://us-east-1.console.aws.amazon.com/wafv2/homev2/web-acls?region=ap-southeast-2

**Show:**
- Web ACL `triggerhunt-decoy`.
- **Rules**: AWS managed rules (SQL injection, known bad inputs) and a rate limit.

**Say:** "A web firewall in front of the site, blocking SQL injection and request floods before they reach the app."

### 15. CloudWatch logs

**Open:** https://ap-southeast-2.console.aws.amazon.com/cloudwatch/home?region=ap-southeast-2#logsV2:log-groups

**Show:**
- Filter `triggerhunt`: `/triggerhunt/cloudtrail`, `/triggerhunt/vpc-flow-logs`, `aws-waf-logs-triggerhunt`, `/aws/lambda/triggerhunt-containment`.

**Say:** "All logs land in one place, encrypted, with set retention."

### 16. SNS alerts

**Open:** https://ap-southeast-2.console.aws.amazon.com/sns/v3/home?region=ap-southeast-2#/topics

**Show:**
- Topic `triggerhunt-alerts`, email subscription confirmed.

**Say:** "This is how the team gets an email the moment something happens."

## 6. Detection and response

### 17. EventBridge rules

**Open:** https://ap-southeast-2.console.aws.amazon.com/events/home?region=ap-southeast-2#/rules

**Show:**
- The canary rule and the GuardDuty rule, both targeting the Lambda.

**Say:** "Path one: CloudTrail sees the canary key, EventBridge fires the Lambda in about 6 seconds. A CloudWatch Logs subscription is the backup path."

### 18. Containment Lambda

**Open:** https://ap-southeast-2.console.aws.amazon.com/lambda/home?region=ap-southeast-2#/functions/triggerhunt-containment

**Show:**
- **Monitor** tab, **View CloudWatch logs**, latest stream.
- Steps: deactivate_key, revoke_sessions, quarantine, snapshot, record, alert, all ok.

**Say:** "Automatic containment following NIST 800-61: disable the key, revoke sessions, isolate the server, preserve the disk, lock the evidence, alert. Measured on real AWS: alert in 5.8 s, contained in 8.3 s."

### 19. Live canary fire

**Open:** https://github.com/haronnk/TriggerHunt/blob/main/docs/DEMO.md#cloud-part-live-aws-about-5-minutes

**Show:**
- Run the commands from DEMO.md in CloudShell. Never show the secret.
- After about 15 s: key **Inactive**, instance in **quarantine**, new snapshot, new incident JSON, email arrives.

**Say:** "Now I'll use the stolen key like an attacker would, and you can watch it get contained."

## 7. Backup, recovery and cost

### 20. Backup vault

**Open:** https://ap-southeast-2.console.aws.amazon.com/backup/home?region=ap-southeast-2#/backupvaults

**Show:**
- `triggerhunt-vault`, KMS encrypted, recovery points listed.
- **Backup plans**: `triggerhunt-daily`, 7-day retention.

**Say:** "Everything tagged Backup=daily is backed up every night to an encrypted vault. Recovery of the whole setup is one terraform apply."

### 21. Restore drill (done)

**Open:** https://ap-southeast-2.console.aws.amazon.com/rds/home?region=ap-southeast-2#databases:

**Show:**
- Two databases: `triggerhunt-decoy-db` (original) and `triggerhunt-restore-test` (restored copy).
- Open the copy: Publicly accessible **No**, Encryption **Enabled**, same subnet group.
- Optional: **Logs & events** tab shows "Restored from DB instance triggerhunt-decoy-db".

**Say:** "We ran a restore drill: point-in-time restore of the database to a new private, encrypted instance. Requested 20:30:47, available 20:41:30, so recovery time 10 minutes 43 seconds. It restored data up to 20:25:24, so at most 5 minutes 23 seconds of data lost. Both within our targets of 30 minutes and 24 hours."

### 22. Budgets

**Open:** https://us-east-1.console.aws.amazon.com/billing/home#/budgets

**Show:**
- $10 monthly budget, status OK.

**Say:** "A cost alert, so a forgotten lab can't run up a bill."

### 23. The code behind it

**Open:** https://github.com/haronnk/TriggerHunt/tree/main/infra/aws

**Show:**
- Show the `.tf` files, then a green run under **Actions**.

**Say:** "None of this was clicked together. It's about 100 resources in Terraform, scanned by Checkov in CI before anything is applied. The console only shows what the code created."

## If the examiner asks

**Why only AWS, where is GCP?** The GCP Terraform is written and passes the same CI checks, but we didn't get a GCP billing account in time, so it isn't deployed.

**Did you test recovery?** Yes, for the database: RTO 10 min 43 s, RPO 5 min 23 s, restored copy encrypted and private. Not yet done: restoring the EC2 disk and switching the app to the restored database.

**Why HTTP, not HTTPS?** No domain name, so no certificate. The load balancer only accepts our admin IP.

**Why Sydney, not Mumbai?** Our organization's policy (SCP) blocks EC2 in Mumbai. That is a governance control doing its job.

**Can an admin delete the evidence?** A normal delete is refused. Governance mode lets a privileged admin bypass it; Compliance mode would stop that but then we couldn't tear the lab down. That trade-off is in our STRIDE table.

**Where are your access keys?** There are none. We deployed from CloudShell using the console session, and CI uses GitHub OIDC.

**Where does the sandbox run?** Off-cloud, on purpose: it runs untrusted servers, so they never get near real credentials. AWS is the production side that catches a stolen key.
