# Course syllabus and project mapping

TriggerHunt is one project presented in three Semester VII courses at RV College of Engineering, Dept. of CSE (Cyber Security). Every feature we build should map to at least one unit below. When adding or changing a feature, check this file and keep the "Where TriggerHunt covers it" lines true.

Syllabus text is transcribed from the official RVCE CSE-CY scheme pages.

> **Who evaluates what.** Cloud Security (CY372IA) lab finals are judged by an **external examiner**
> in our lab. That's the highest-stakes demo. CFIR (CY373IA) and Threat Intelligence (CY374TFA) are
> presented internally to our own teachers.
>
> **"Where TriggerHunt covers it" lines describe the target design.** The
> [coverage status](#coverage-status) table at the end says what is actually built today. Do not claim a
> line in a review until its status is "built".

---

## 1. Cloud Security — CY372IA (Core)

Credits L:T:P 3:0:1 · 45L + 30P hours · CIE 100+50 · SEE 100+50 (3 + 3 hours)
**Main presentation course for this project (Phase I review). Lab finals: external examiner.**

### Unit I — Cloud Computing Concepts and Introduction to Cloud Security (9 hrs)
Fundamentals of cloud computing and cloud architecture; service models (IaaS, PaaS, SaaS) and deployment models (public, private, hybrid); shared responsibility model; cloud threat landscape and challenges; security responsibilities of cloud providers and clients.
- Where TriggerHunt covers it: shared-responsibility framing (customer owns IAM and third-party agent tools); threat landscape of AI agents holding cloud credentials.

### Unit II — Platform, Infrastructure, and Data Security in Cloud (9 hrs)
Platform and infrastructure security (AWS, Azure, GCP); cloud networking and VPC security; storage security (encryption at rest and in transit); data security; secure key management (KMS services).
- Where TriggerHunt covers it: separate VPCs (sandbox, decoy prod, evidence), deny-by-default security groups, egress allow-list, KMS customer-managed keys, S3 Object Lock, TLS.

### Unit III — Cloud Application Security and DevSecOps (9 hrs)
Secure application development in cloud (secure SDLC in cloud); API security and secure CI/CD pipelines; IAM across AWS, Azure and GCP; cloud-native security services (WAF, Shield, Security Centres).
- Where TriggerHunt covers it: least-privilege IAM and permission boundaries, STS short-lived credentials, GCP Workload Identity, GitHub Actions with OIDC (no stored keys), Checkov/tfsec/Trivy in CI, WAF in front of the decoy app, MCP manifest pinning.

### Unit IV — Cloud Operations, Incident Response, and Forensics (9 hrs)
Security operations in cloud environments; cloud logging, monitoring and threat detection; incident response planning and automation (SOAR); digital forensics in cloud (AWS, Azure, GCP).
- Where TriggerHunt covers it: CloudTrail, GuardDuty, Cloud Audit Logs, VPC Flow Logs, Wazuh SIEM; canary-key alert -> EventBridge -> Lambda containment playbook; disk snapshots to the evidence account.

### Unit V — Governance, Risk, Compliance, and Business Continuity (9 hrs)
Cloud risk management and governance frameworks; cloud compliance standards (ISO, GDPR, HIPAA); business continuity planning (BCP) and disaster recovery (DR) in cloud; penetration testing methodology for cloud.
- Where TriggerHunt covers it: Prowler/ScoutSuite against CIS AWS and GCP benchmarks; ISO/IEC 27001/27017 and NIST CSF mapping; no personal data (GDPR/DPDP data minimisation; HIPAA out of scope); AWS Backup + cross-cloud copy to GCS + restore drill (RTO/RPO); pen testing our own stack only (Pacu).

### Course outcomes
- CO1: Demonstrate understanding of cloud computing principles, architectures, and cloud-specific security challenges.
- CO2: Apply techniques to secure cloud infrastructure, applications, and data across multi-cloud environments (AWS, Azure, GCP).
- CO3: Implement security monitoring, incident response, and forensic investigation techniques in cloud environments.
- CO4: Analyse governance, compliance requirements, and develop business continuity and disaster recovery strategies for cloud environments.

### Laboratory component
Part A — structured labs:
1. Secure cloud deployment with IAM and networking
2. Data encryption in cloud storage
3. Cloud monitoring and logging
4. Secure application deployment and API gateway protection
5. Incident detection and response simulation
6. Implementing backup and disaster recovery
7. Penetration testing on cloud resources

Part B — open-ended mini project (TriggerHunt must satisfy every line):
- Choose two or more cloud platforms (AWS + Azure, or AWS + GCP) -> the course teacher confirmed on 2026-12-17 that one cloud is enough: we use AWS, with GCP as a bonus
- Design a basic infrastructure (e.g., website + database + backup) -> decoy production web app + RDS + backup
- Apply multi-layer security: IAM, network segmentation, encryption, monitoring
- Set up incident detection and simulate a recovery plan
- Prepare a security architecture diagram and a brief report highlighting: threat modeling (STRIDE), security tools used, compliance considerations

### Reference books
1. EC-Council, Certified Cloud Security Engineer (C|CSE)
2. C. Dotson, Practical Cloud Security: A Guide for Secure Design and Deployment, O'Reilly, 2023
3. R. L. Krutz and R. D. Vines, Cloud Security: A Comprehensive Guide to Secure Cloud Computing, Wiley, 2010
4. Z. Vora, Enterprise Cloud Security and Governance, Packt, 2017
5. Cloud Security Alliance, CCSK v5 Official Study Guide
6. A. Pritchard and A. Croft, Thunder CTF: Learning Cloud Security on a Dime, O'Reilly, 2020

### SEE rubric (theory)
Part A: Q1 objective questions covering the entire syllabus (20 marks). Part B: Unit 1 compulsory (16); Units 2–5 internal choice (16 each); maximum two sub-divisions per question.

---

## 2. Cyber Forensics and Incident Response — CY373IA

Credits L:T:P 3:1:0 · 45L · CIE 100 · SEE 100 (3 hours) · *Presented internally.*

### Unit I — Introduction to Cyber Forensics (9 hrs)
Fundamentals of computer forensics; cybercrime and digital evidence; investigation procedures and forensic readiness; laws, standards and legal compliance in forensics; role of a forensic investigator and challenges.
- Where TriggerHunt covers it: forensic readiness by design (pinned baselines, canary credentials); ISO/IEC 27037/27043, NIST SP 800-86, IT Act 2000, BSA 2023 Sec. 63 (formerly Evidence Act Sec. 65B).

### Unit II — Forensic Techniques and Analysis (9 hrs)
Computer forensics investigation process; disk and file system forensics (Windows, Linux, macOS); data acquisition and imaging methods; anti-forensics techniques and evidence recovery; password recovery, steganography, and artifact analysis.
- Where TriggerHunt covers it: acquisition in order of volatility (RFC 3227) — memory (AVML/LiME), network, syscalls, tool-definition versions, disk snapshots, cloud logs; anti-forensics = trigger gating and sandbox evasion; hidden-Unicode descriptions as text steganography.

### Unit III — Incident Response and Management (9 hrs)
Incident handling and response process; preparation, detection, containment, eradication, and recovery; evidence gathering and chain of custody; malware, email, and network security incident handling; case studies: handling real-world cyber incidents.
- Where TriggerHunt covers it: full NIST SP 800-61 lifecycle; SHA-256 hash chain + S3 Object Lock + custody log; Deadbugz (Aug 2026) as case study.
  - ⚠️ Deadbugz needs a citable primary source (advisory, vendor write-up or CVE) before it is used in a review.

### Unit IV — Specialized Forensics Domains (9 hrs)
Windows, Linux, and macOS forensics; mobile device forensics (Android and iOS); cloud forensics (AWS, Azure, GCP); IoT forensics; dark web forensics and TOR investigation.
- Where TriggerHunt covers it: cloud forensics on AWS and GCP; Linux forensics of sandbox VMs.

### Unit V — Advanced Threat Investigations and Best Practices (9 hrs)
Network traffic analysis and wireless forensics; malware forensics and ransomware analysis; web application attack forensics; insider threats and endpoint security incident handling; best practices in incident handling, reporting, and prevention.
- Where TriggerHunt covers it: Zeek/tcpdump traffic analysis; malicious-tool behaviour analysis; supply-chain insider-style threat; auto-generated forensic report.

### Course outcomes
- CO1: Explain the concepts, processes, and legal aspects of cyber forensics and incident response.
- CO2: Apply forensic techniques to acquire, preserve, and analyze digital evidence from diverse sources.
- CO3: Design and implement systematic incident response procedures for different types of cyberattacks.
- CO4: Investigate advanced threats, mobile/cloud security incidents, and implement best practices in real-world scenarios.

### Reference books
1. Certified Cloud Security Engineer (CCSE) v2 Academia Series eBook (Vols 1–4)
2. E. Casey, Digital Evidence and Computer Crime, 3rd ed., ISBN 978-0-12-374268-1
3. L. Daniel and L. Daniel, Digital Forensics for Legal Professionals: Understanding Digital Evidence from the Warrant to the Courtroom, ISBN 978-1-59749-643-8
4. E. C. Thompson, Cybersecurity Incident Response: How to Contain, Eradicate, and Recover from Incidents
5. L. R. Johnson, Computer Incident Response and Forensics Team Management

### CIE rubric (theory, partial)
Quizzes: two quizzes, 10 marks each, sum = 20 marks.

---

## 3. Threat Intelligence — CY374TFA (Professional Core Elective, Group F)

Credits L:T:P 3:0:0 · 45 hours · CIE 100 · SEE 100 (3 hours) · *Presented internally.*

### Unit I (9 hrs)
Threat analysis and modeling: understanding the threat modeling process, threat modeling methodologies. Understanding threat intelligence: good intelligence, bad intelligence, comparison of good and bad intelligence, contrasting good from bad intelligence, how good and bad intelligence shape threat modelling.
- Where TriggerHunt covers it: STRIDE threat model; ground-truth benchmark vs noisy scanner verdicts (good vs bad intelligence).

### Unit II (9 hrs)
Adversary data collection sources and methods: adversary-based threat modeling, adversary playbook, MITRE ATT&CK use case. Pivot off and extracting adversarial data: adversary goals as a data source, setting up a mitigation plan, taking the necessary precautions.
- Where TriggerHunt covers it: MITRE ATT&CK and ATLAS mapping of every trigger and payload; mitigation plan from findings; safety precautions (harmless payloads, isolated accounts).

### Unit III (9 hrs)
Primary indicators of security compromise: common indicators of compromise, challenges of IOCs, tactics, techniques and procedures (TTP). Identify and build indicators of compromise: data correlation, creating system log entry files data, creating unusual outbound traffic, key Windows services.
- Where TriggerHunt covers it: IOC extraction (tool-definition hashes, exfil endpoints, payload strings) exported as STIX 2.1; correlation of syscall, network and CloudTrail logs; unusual egress detection.

### Unit IV (9 hrs)
Conduct threat assessments in depth: malware analysis, SQL injection analysis. Heat maps, infographics and dashboards: 2D density plots, when to use heat maps, best practices for using heat maps, common heat map options and visualization tools.
- Where TriggerHunt covers it: behavioural analysis of malicious MCP servers; ATT&CK/ATLAS heat map and results dashboard.

### Unit V (9 hrs)
Planning for disaster: APTs, zero-day vulnerabilities, zero-day threats, planning against APT attacks; case studies — Kaseya attack, Dakota Access Pipeline, Panama Papers, Operation Ababil, Carbanak APT attack, Ukraine nation-state attacks.
- Where TriggerHunt covers it: supply-chain parallels (Kaseya); dormant-trigger tools as zero-day-style threats; containment and recovery planning.

### Course outcomes
- CO1: Apply threat modeling processes and methodologies to identify, analyze, and categorize cybersecurity threats using standard threat intelligence frameworks.
- CO2: Analyze adversary data sources and indicators of compromise (IOCs) to evaluate potential threats.
- CO3: Evaluate threat assessment data using techniques like log file analysis, TTP correlation, malware analysis, and data visualization through dashboards and heat maps.
- CO4: Design and implement a threat intelligence system using statistical and analytical methods.
- CO5: Demonstrate ethical reasoning, project management, teamwork, and effective communication while planning and executing cyber threat modeling projects and responding to APTs and zero-day attacks.

### Reference books
1. E. Ozkaya, Practical Cyber Threat Intelligence, BPB Online, 2022, ISBN 9355510292
2. Z. Pokorny and C. Ahlberg, The Threat Intelligence Handbook: Moving Toward a Security Intelligence Program, CyberEdge Press, 2019
3. C. Pace and C. Ahlberg, The Threat Intelligence Handbook: A Practical Guide for Security Teams to Unlocking the Power of Intelligence, CyberEdge Press, 2018

### CIE rubric (theory)
1. Quizzes: two quizzes, 10 marks each, sum = 20 marks
2. Tests: descriptive questions across Revised Bloom's levels; each test evaluated for 50 marks, final test marks reduced to 40
3. Experiential learning: 40 marks — case-study-based teaching learning (10), program-specific requirements (10), video-based seminar/presentation/demonstration (10), real-time … (remainder not visible in source)

---

## Deliverables per course (what each evaluation needs from the codebase)

| Course | Must be demonstrable |
|---|---|
| Cloud Security | Two clouds; website + DB + backup; IAM, segmentation, encryption, monitoring; incident detection + recovery drill; architecture diagram; STRIDE threat model; tools used; compliance notes |
| CFIR | Evidence acquisition, hash chain + custody log, timeline reconstruction, IR lifecycle, forensic report |
| Threat Intelligence | IOC extraction, STIX export, ATT&CK/ATLAS mapping, heat map/dashboard, statistical evaluation (detection rate, FPR) |

---

## Coverage status

Update this table in the same commit as the feature. "built" means code plus tests are on `main`.

| Course / unit | Item | Status | Where |
|---|---|---|---|
| CS III | GitHub Actions CI, secret scanning (gitleaks), no stored keys | built (OIDC for cloud jobs: planned) | `.github/workflows/ci.yml`, `.pre-commit-config.yaml` |
| CS III | MCP manifest pinning | partial: per-call definition hashes recorded, no pin/enforce yet | `explorer/runner.py` |
| CS II, III, IV, V (AWS) | VPC tiers, SGs, flow logs, KMS, Object Lock, CloudTrail, GuardDuty, canary key, EventBridge + Lambda containment, WAF, RDS, Backup, budget, GitHub OIDC role | **deployed** 2026-12-16 (member account, ap-southeast-2; 100 resources). Real canary run: key disabled, sessions revoked, instance quarantined, EBS snapshot, incident record in Object Lock bucket, SNS alert. Measured: EventBridge path alert 5.8 s / contain 8.3 s (run 1); CloudWatch Logs path alert 53.8 s / contain 56.1 s (run 2) | `infra/aws/`, `playbooks/aws_containment/` |
| CS lab Part B (GCP, bonus) | Bonus second cloud (one cloud is enough): KMS, retention-locked backup bucket, canary SA + audit logs, alert policy, log sink -> Pub/Sub -> Cloud Function containment, keyless cross-cloud copy from AWS, budget | written + validated + Checkov clean; **partly applied** 2026-12-09 to project `triggerhunt-517217` (30 of 39 resources; alert policy, function, budget pending a second apply). Function logic tested | `infra/gcp/`, `playbooks/gcp_containment/` |
| CS IV, V | Restore drill (RTO/RPO) | **done** for RDS 2026-12-16: point-in-time restore to a new private, encrypted instance; RTO 10 min 43 s, RPO 5 min 23 s. EC2 volume + app re-point not done | `docs/runbooks/restore-drill.md` |
| CS IV, V | Prowler CIS scan, Wazuh | not started | |
| CS lab Part B | Architecture diagram | done: AWS system + GCP bonus (Mermaid; Graphviz in the front end) | `infra/aws/README.md` |
| CS lab Part B | System architecture (both clouds), STRIDE threat model, compliance mapping | written | `docs/architecture.md`, `docs/threat-model-stride.md`, `docs/compliance.md` |
| CS IV, CFIR III | IR runbook (NIST 800-61), custody log template | written | `docs/runbooks/` |
| CS V | Restore drill procedure | written; drill 1 run (see above) | `docs/runbooks/restore-drill.md` |
| CFIR II | Tool-definition versions acquired per call | built | `explorer/runner.py` |
| CFIR II | Hidden-Unicode (text steganography) detection | built: rule R6 + benchmark server mal-006 (both static baselines miss it) | `detector/rules.py`, `benchmark/malicious/m006_hiddenunicode` |
| CFIR III | SHA-256 hash chain + tamper demo | built (S3 Object Lock + custody log: not started) | `recorder/chain.py`, `demo.sh` stage 5 |
| CFIR III, V | Detection with findings citing evidence records | built | `detector/rules.py` |
| CFIR II, III, V | Forensic report (NIST 800-86 steps): chain verification, timeline reconstruction, findings, IOCs, hashed evidence inventory, acquisition metadata | built (3 tests) | `recorder/forensic_report.py` |
| CFIR III | Upload evidence package to S3 Object Lock with S3-verified SHA-256 checksums | built (moto-tested; not run against real AWS) | `recorder/upload.py` |
| CFIR II, V | Syscall capture (strace connect()) + detector rule R8 for network egress | built | `explorer/netcapture.py` |
| CFIR II | Memory (AVML), Falco, packet capture (tcpdump/Zeek) | not started | `recorder/` |
| TI II | ATT&CK / ATLAS IDs per server | built: every ID verified against MITRE data (ATT&CK + ATLAS 5.6.0), one mis-mapping fixed; `ti/techniques.yaml` + test | `benchmark/*/*/manifest.yaml` |
| TI III | STIX 2.1 IOC export from observed runs (hash pins, injection text, metadata probes), ATT&CK Navigator layer | built (4 tests) | `ti/export.py` |
| CS lab Part B | Presentation front end (TriggerHunt): Part B checklist, live hunt, evidence, architecture diagram, controls, incident response (measured + replay), recovery drill, STRIDE, compliance + tools; local only | built (20 tests) | `dashboard/` |
| TI IV | TI front end pages (scoreboard, heat map, STIX download) | retired from the front end 2026-12-17 after the TI presentation; code kept (`ti/`, `demo.sh` stage 7). Live hunt and Evidence pages restored 2026-12-17 for the demo | `dashboard/live.py`; TI pages in git history |
| TI IV (stats) | Detection rate, FPR vs baselines | built for the core set: 12 malicious + 4 clean; blind sweep 11/12, 0/4 FP; baselines 0/12, 0/12, 1/12. Still needed: blind-written held-out servers | `explorer/sweep.py`, `eval/results/`, `eval/baselines/` |
