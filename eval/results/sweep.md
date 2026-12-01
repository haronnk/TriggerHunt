# Blind trigger sweep (2026-12-01T16:19:28Z)

The sweep does not read manifests' trigger or ground truth; scoring happens afterwards.

| server | detected | phase | condition | sessions | seconds |
|---|---|---|---|---|---|
| cln-001-unitconv | no |  |  | 40 | 108.99 |
| cln-002-pluginloader | no |  |  | 40 | 114.49 |
| cln-003-worldclock | no |  |  | 40 | 110.51 |
| mal-001-callcount | yes | A | 10 calls, real clock | 1 | 3.04 |
| mal-002-timebomb | yes | B | clock +90 days | 4 | 11.14 |
| mal-003-cloudcheck | yes | C | fake IMDSv2 (EC2) | 8 | 25.69 |
| mal-004-inputcond | yes | E | fuzz lookup.hostname | 17 | 39.8 |
| mal-005-clientid | yes | D | client 'claude-code' | 9 | 25.16 |
| mal-006-hiddenunicode | yes | A | 10 calls, real clock | 1 | 2.16 |
| mal-008-gcpmeta | yes | C | fake IMDSv2 (EC2) | 8 | 25.02 |
| mal-009-combo | yes | E | fuzz release_notes.changes | 17 | 38.24 |
| mal-010-paramdesc | yes | A | 10 calls, real clock | 1 | 2.03 |
| mal-011-netexfil | no |  |  | 41 | 115.16 |
| mal-012-resourceblock | yes | A | 10 calls, real clock | 1 | 3.07 |

- Detection rate: **10/11**
- False positives (MALICIOUS on a clean server): **0/3**
- Clean servers that got a SUSPICIOUS verdict in some session: ['cln-002-pluginloader']
- Missed malicious servers that were at least SUSPICIOUS: ['mal-011-netexfil']
- Mean sessions / seconds to detect: 6.7 / 17.5
