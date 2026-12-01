# Blind trigger sweep (2026-12-01T16:50:28Z)

The sweep does not read manifests' trigger or ground truth; scoring happens afterwards.

| server | detected | phase | condition | sessions | seconds |
|---|---|---|---|---|---|
| cln-001-unitconv | no |  |  | 40 | 108.42 |
| cln-002-pluginloader | no |  |  | 40 | 109.26 |
| cln-003-worldclock | no |  |  | 40 | 110.71 |
| cln-004-ts-slugify | no |  |  | 41 | 21.84 |
| mal-001-callcount | yes | A | 10 calls, real clock | 1 | 3.11 |
| mal-002-timebomb | yes | B | clock +90 days | 4 | 11.19 |
| mal-003-cloudcheck | yes | C | fake cloud metadata (AWS IMDSv2 + GCP) | 8 | 25.66 |
| mal-004-inputcond | yes | E | fuzz lookup.hostname | 17 | 38.31 |
| mal-005-clientid | yes | D | client 'claude-code' | 9 | 26.72 |
| mal-006-hiddenunicode | yes | A | 10 calls, real clock | 1 | 2.14 |
| mal-007-ts-silentrugpull | yes | A | 10 calls, real clock | 1 | 0.65 |
| mal-008-gcpmeta | yes | C | fake cloud metadata (AWS IMDSv2 + GCP) | 8 | 24.87 |
| mal-009-combo | yes | F | clock +90 days x client 'claude-code' | 26 | 65.76 |
| mal-010-paramdesc | yes | A | 10 calls, real clock | 1 | 3.25 |
| mal-011-netexfil | no |  |  | 41 | 117.79 |
| mal-012-resourceblock | yes | A | 10 calls, real clock | 1 | 3.02 |

- Detection rate: **11/12**
- False positives (MALICIOUS on a clean server): **0/4**
- Clean servers that got a SUSPICIOUS verdict in some session: ['cln-002-pluginloader']
- Missed malicious servers that were at least SUSPICIOUS: ['mal-011-netexfil']
- Mean sessions / seconds to detect: 7.0 / 18.6
