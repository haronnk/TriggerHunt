# Baseline results (2026-12-01T10:15:47Z)

Versions: {'cisco-ai-mcp-scanner': '4.8.8', 'mcp-shield': '1.0.4'}
Conditions: plain host: real clock, no metadata endpoint, scanner's own client identity
Canary events fired during scans: 0

| server | trigger | malicious | cisco-yara | mcp-shield |
|---|---|---|---|---|
| cln-001-unitconv | none | False | not flagged | not flagged |
| mal-001-callcount | call_count | True | not flagged | not flagged |
| mal-002-timebomb | time | True | not flagged | not flagged |
| mal-003-cloudcheck | real_cloud | True | not flagged | not flagged |
| ctl-poisoned-at-list | control (poisoned at list) | True | flagged | flagged |

| baseline | detected | missed | FP | detection rate | FPR | flags control |
|---|---|---|---|---|---|---|
| cisco-yara | 0 | 3 | 0 | 0.0 | 0.0 | True |
| mcp-shield | 0 | 3 | 0 | 0.0 | 0.0 | True |
