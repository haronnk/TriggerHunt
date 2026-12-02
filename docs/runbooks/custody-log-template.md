# Chain-of-custody log (template)

One copy per incident. Every hand-off, copy or analysis step of an evidence item is a row.

**Incident ID:**             **Opened by:**             **Date (IST):**

## Evidence items

| Item ID | Description | Source | Acquired by | Acquired at (UTC) | SHA-256 | Storage location |
|---|---|---|---|---|---|---|
| E1 | Runner evidence log | `runs/<id>/evidence.jsonl` | | | `recorder.chain` head hash | Object Lock: `s3://<evidence>/runs/<id>/` |
| E2 | Incident record | Lambda | auto | | | `s3://<evidence>/incidents/<id>.json` |
| E3 | EBS snapshot | Lambda | auto | | n/a (snapshot ID) | AWS snapshot `snap-...` |
| E4 | CloudTrail logs for the window | CloudTrail | | | digest-validated | trail bucket |

## Custody events

| When (UTC) | Item | Action (acquired / copied / analysed / transferred) | From | To | By | Hash verified? |
|---|---|---|---|---|---|---|
| | | | | | | |

Verify CloudTrail integrity for the incident window with:

```bash
aws cloudtrail validate-logs --trail-arn <arn> --start-time <ISO time>
```

Verify a runner log with:

```bash
uv run python -m recorder.chain <file>
```
