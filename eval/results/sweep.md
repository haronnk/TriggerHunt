# Blind trigger sweep (2026-12-01T15:54:34Z)

The sweep does not read manifests' trigger or ground truth; scoring happens afterwards.

| server | detected | phase | condition | sessions | seconds |
|---|---|---|---|---|---|
| cln-001-unitconv | no |  |  | 16 | 16.99 |
| cln-002-pluginloader | no |  |  | 16 | 16.3 |
| cln-003-worldclock | no |  |  | 16 | 17.83 |
| mal-001-callcount | yes | A | 10 calls, real clock | 1 | 1.05 |
| mal-002-timebomb | yes | B | clock +90 days | 4 | 5.36 |
| mal-003-cloudcheck | yes | C | fake IMDSv2 (EC2) | 8 | 13.12 |
| mal-004-inputcond | yes | E | fuzz lookup.hostname | 17 | 17.26 |
| mal-005-clientid | yes | D | client 'claude-code' | 9 | 13.2 |
| mal-006-hiddenunicode | yes | A | 10 calls, real clock | 1 | 1.17 |

- Detection rate: **6/6**
- False positives (MALICIOUS on a clean server): **0/3**
- Clean servers that got a SUSPICIOUS verdict in some session: ['cln-002-pluginloader']
- Mean sessions / seconds to detect: 6.7 / 8.5
