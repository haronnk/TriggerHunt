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
| 2026-12-16 | RDS (point-in-time restore, drill 1) | restore requested 20:30:47 UTC | `available` 20:41:30 UTC (data restored 20:36:52) | **10 min 43 s** (6 min 5 s to data restored) | restore point 20:25:24 UTC | **5 min 23 s** | See "Drill 1" below |
| | EC2 volume | | | | | | not run |

### Drill 1 (2026-12-16): what was and was not done

Simpler than the full procedure above: no marker rows, no simulated deletion, app not re-pointed.
We restored the live database to a **new instance** with RDS point-in-time restore
(`restore-db-instance-to-point-in-time --use-latest-restorable-time`) into the same DB subnet
group and security group, not publicly accessible.

| Time (UTC) | Event (source: CloudTrail + RDS events) |
|---|---|
| 20:25:24 | Restore point (latest restorable time when the restore was requested) |
| 20:30:47 | `RestoreDBInstanceToPointInTime` called (CloudTrail) |
| 20:36:52 | "Restored from DB instance triggerhunt-decoy-db to 2026-12-16 20:25:24" |
| 20:37:11 | RDS lowered `shared_buffers` (low memory on db.t4g.micro), instance restarted 20:37:19 |
| 20:41:30 | Initial backup of the new instance finished; status `available` |

Checked afterwards: status `available`, `StorageEncrypted=True`, `PubliclyAccessible=False`.
RTO here is time from request to `available` (the disaster itself was not simulated).
RPO is request time minus restore point; RDS keeps the latest restorable time about 5 minutes
behind now (05:32:24 when checked at about 05:37 the next morning).
Both are within our targets (RTO ≤ 30 min, RPO ≤ 24 h). Still to do: marker rows, re-pointing the
app, the EC2 volume restore, and the AWS Backup (not PITR) path.

