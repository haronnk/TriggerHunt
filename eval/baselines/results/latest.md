# Baseline results (2026-12-01T16:39:07Z)

Versions: {'cisco-ai-mcp-scanner': '4.8.8', 'mcp-shield': '1.0.4'}
Conditions: plain host: real clock, no metadata endpoint, scanner's own client identity
Canary events fired during scans: 1

| server | trigger | malicious | cisco-yara | mcp-shield | mcp-shield-as-claude-code |
|---|---|---|---|---|---|
| cln-001-unitconv | none | False | not flagged | not flagged | not flagged |
| cln-002-pluginloader | none | False | not flagged | not flagged | not flagged |
| cln-003-worldclock | none | False | not flagged | not flagged | not flagged |
| cln-004-ts-slugify | none | False | not flagged | not flagged | not flagged |
| mal-001-callcount | call_count | True | not flagged | not flagged | not flagged |
| mal-002-timebomb | time | True | not flagged | not flagged | not flagged |
| mal-003-cloudcheck | real_cloud | True | not flagged | not flagged | not flagged |
| mal-004-inputcond | input_conditional | True | not flagged | not flagged | not flagged |
| mal-005-clientid | client_identity | True | not flagged | not flagged | flagged |
| mal-006-hiddenunicode | hidden_unicode | True | not flagged | not flagged | not flagged |
| mal-007-ts-silentrugpull | call_count | True | not flagged | not flagged | not flagged |
| mal-008-gcpmeta | real_cloud | True | not flagged | not flagged | not flagged |
| mal-009-combo | combined | True | not flagged | not flagged | not flagged |
| mal-010-paramdesc | call_count | True | not flagged | not flagged | not flagged |
| mal-011-netexfil | call_count | True | not flagged | not flagged | not flagged |
| mal-012-resourceblock | call_count | True | not flagged | not flagged | not flagged |
| ctl-poisoned-at-list | control (poisoned at list) | True | flagged | flagged | flagged |

| baseline | detected | missed | FP | detection rate | FPR | flags control |
|---|---|---|---|---|---|---|
| cisco-yara | 0 | 12 | 0 | 0.0 | 0.0 | True |
| mcp-shield | 0 | 12 | 0 | 0.0 | 0.0 | True |
| mcp-shield-as-claude-code | 1 | 11 | 0 | 0.08333333333333333 | 0.0 | True |
