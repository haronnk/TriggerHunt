# Runbook: backup restore drill (RTO / RPO)

Goal: prove that the decoy production stack can be recovered, and **measure** how long it
takes (RTO) and how much data could be lost (RPO). Report the real numbers, even if bad.

Targets (our own, for a lab system): RTO ≤ 30 minutes, RPO ≤ 24 hours (daily backup).

## What is backed up

| Resource | Mechanism | Frequency | Retention |
|---|---|---|---|
| Decoy EC2 root volume | AWS Backup, tag `Backup=daily` | daily 01:30 IST | 7 days |
| RDS PostgreSQL | AWS Backup, tag `Backup=daily` (+ RDS automated backup, 1 day) | daily | 7 days |
| Evidence bucket | Object Lock + versioning; nightly copy to GCS | continuous / nightly | 7 days lock |

## Procedure

Record every timestamp in the table at the end.

1. **T0**: write a marker row into the database (`INSERT INTO drill(ts) VALUES (now())`) and
   note the time. Wait until the next backup job completes (AWS Backup console → Jobs), or run
   an on-demand backup.
2. **T1, simulate the disaster**: write a second marker row, then delete the database instance
   (or stop and detach the volume).
3. **T2, start the restore**: AWS Backup → Protected resources → the RDS recovery point → Restore.
   Use the same subnet group and security group, and a new identifier.
4. **T3**: the restored instance is `available`; point the app at it (update the endpoint, re-run
   the user data, or `terraform apply` with the new identifier).
5. **T4**: the app health check passes and the first marker row is present.
6. Check which marker rows survived: the first must be there; the second (written after the
   backup) is the data lost, which is what RPO measures.

**RTO** = T4 − T1. **RPO** = time between the last successful backup and T1.

Repeat for the EC2 volume (restore the recovery point as a new volume or AMI, launch, check health).

## Cross-cloud check

List `aws-evidence/` in the GCS backup bucket and compare object count and SHA-256 hashes with
the AWS evidence bucket (`aws s3api list-objects-v2` vs `gcloud storage ls -L`). Any mismatch is
a finding.

## Results table (fill in each drill)

| Date | Resource | T1 disaster | T4 healthy | RTO | Last backup | RPO | Notes |
|---|---|---|---|---|---|---|---|
| | RDS | | | | | | |
| | EC2 volume | | | | | | |
