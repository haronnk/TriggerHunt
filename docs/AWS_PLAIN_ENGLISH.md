# What AWS does in our project, in plain English

For anyone: teammates, teachers, the examiner. No cloud knowledge needed.

## In one sentence

We built a small **fake company website** on Amazon's cloud (AWS), locked it down in layers, and
hid a **fake key** inside it as a trap. If a hacker ever uses that key, the cloud **notices in
about 6 seconds** and **locks the hacker out in about 8 seconds**, all by itself.

## The parts, one by one

**1. The website (the thing we protect).**
A fake "billing portal" runs on a cloud computer (EC2) and keeps its data in a cloud database
(RDS PostgreSQL). It looks like a real company system, but no real people or real data are in it.

**2. The walls (network segmentation).**
Think of three rooms, one behind the other:
- the **front door**: a load balancer with a web firewall (WAF) that blocks common attacks and
  people who send too many requests;
- the **server room**: the website's computer;
- the **database room**: it has no way to reach the internet at all.

Each room only accepts visitors from the room in front of it. Only our lab's internet address can
open the website.

**3. The ID cards (IAM: identity and access).**
Every part gets a pass that opens only the doors it needs, nothing more. Nobody shares passwords.
Our automatic checks on GitHub get a short-lived, read-only pass instead of a stored key.

**4. The locks on data (encryption).**
Everything stored (database, disks, files, backups) is locked with encryption keys that we own
(KMS). Storage refuses any file sent without encryption.

**5. The cameras (monitoring).**
- **CloudTrail** writes down every action anyone takes in the account, like a CCTV recording that
  cannot be secretly edited.
- **GuardDuty** watches for known attack behaviour.
- **Flow logs** record every network connection.
- **Budget alerts** email us if spending goes up.

**6. The trap (canary key).**
We put a fake access key on the server, exactly where a hacker would look for one. The key has
**zero permissions**: it cannot do anything. No honest person ever uses it. So if anyone uses it,
it is an attack. No guessing, no false alarms.

**7. The alarm and the automatic response.**
When the fake key is used, two separate alarms go off. We built two in case one fails. Both
start a small program (a Lambda function) that, with no human needed:
1. turns the key off;
2. kicks out anyone already logged in with it;
3. moves the server into an empty "isolation room" with no network;
4. takes a photo of the server's disk (a snapshot) as evidence;
5. saves an incident report in locked storage that **nobody can edit or delete**, not even us
   (S3 Object Lock);
6. emails the team.

**8. Backups and recovery.**
Every night, AWS Backup copies the database and the server disk, encrypted, and keeps each copy
for 7 days. We tested a real restore of the database: it was back in **10 min 43 s**, and at most
**5 min 23 s** of data would have been lost.

**9. Everything is built from code.**
The whole setup (100 cloud resources) is written as code (Terraform), not clicked together by
hand. Every change is checked automatically on GitHub before it is accepted: a security scan of
the code (Checkov), a scan for leaked passwords and keys, and our tests.

## What happens during an attack (real timeline, measured 2026-12-16)

| Time | What happens |
|---|---|
| 0 s | Hacker finds the fake key on the server and tries to use it |
| ~6 s (5.8 s) | AWS notices and the alarm fires |
| ~8 s (8.3 s) | Key off, hacker kicked out, server isolated, disk photo taken, report locked, team emailed |
| (backup alarm) | The second alarm path fired at 53.8 s and finished at 56.1 s in its own test run |

## Honest limits (what we did not do, and why)

- **No HTTPS on the website**: we have no domain name, so no certificate. Only our lab can reach it.
- **Database in one zone**: a standby copy in a second zone costs more.
- **Backups in one region**: next step is a copy to a second region, with a lock so nobody can
  delete backups early.
- **Restore tested for the database only**, not yet for the server disk.
- **No CIS benchmark scan yet** (Prowler); Checkov checks the code instead.
- **GCP** (Google's cloud) is a **bonus**: partly built. Part B needs one cloud, and AWS is it.

## Where to see each part

Live in the AWS console (region Sydney, `ap-southeast-2`), and in our front end:
`uv run --group dashboard streamlit run dashboard/app.py`. Full detail for the examiner:
`docs/EXAMINER_BRIEF.md`.
