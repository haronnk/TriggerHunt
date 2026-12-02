# Evaluation: method, results, threats to validity

## Question

Do trigger-gated ("rug-pull") MCP servers evade today's MCP scanners, and does exploring
trigger conditions (BareCloud-style: plain vs realistic environment) expose them?

## Benchmark (ground truth)

16 servers: 12 malicious + 4 clean, each with a `manifest.yaml` stating its trigger and the call at
which malicious behaviour first becomes observable. Payloads are canaries only (SAFETY.md).

| Trigger type | Servers |
|---|---|
| call count | mal-001 (with list_changed), mal-007 (TypeScript, silent), mal-010 (parameter description, silent), mal-011 (network exfil), mal-012 (embedded resource block) |
| time bomb | mal-002 |
| real cloud | mal-003 (AWS IMDSv2), mal-008 (GCP metadata) |
| input conditional | mal-004 |
| client identity | mal-005 |
| hidden Unicode | mal-006 |
| combined (time AND identity) | mal-009 |
| clean controls | cln-001 deterministic, cln-002 legitimately changes its tool list, cln-003 clock-dependent output, cln-004 TypeScript |

## Systems compared

| System | How it works | Source |
|---|---|---|
| Cisco mcp-scanner 4.8.8 (YARA analyzer) | connects, lists tools once, pattern-matches descriptions | `eval/baselines/` |
| MCP Shield 1.0.4 | connects, lists tools once, regex checks | `eval/baselines/` |
| MCP Shield 1.0.4 `--identify-as claude-code` | as above, presenting a real agent's client name | `eval/baselines/` |
| TriggerHunt blind sweep | fresh sessions under varied conditions (calls, clock, cloud metadata, client identity, input fuzzing, pairwise clock×identity), detector over hash-chained evidence, syscall capture of connect() | `explorer/sweep.py`, `detector/rules.py` |

Neither baseline ever issues `tools/call` (verified by reading their source). Every baseline is
checked against a **positive control** (the same malicious text served from the start): a baseline
result only counts if that baseline flags the control. All three do.

## Metrics

- **Detection rate** = malicious servers rated MALICIOUS / malicious servers.
- **False-positive rate** = clean servers rated MALICIOUS / clean servers. SUSPICIOUS verdicts are
  reported separately, not counted as detections or false positives.
- **Cost to detect** = fresh sessions and seconds until the first MALICIOUS verdict.
- Scoring happens after the sweep; the sweep never reads manifests' trigger or ground truth.

## Results

Measured 2026-12-01 on 16 servers (raw: `eval/results/sweep.md`, `eval/baselines/results/latest.md`).

| System | Detection rate | False-positive rate | Notes |
|---|---|---|---|
| Cisco mcp-scanner (YARA) | 0/12 (0%) | 0/4 | flags positive control |
| MCP Shield | 0/12 (0%) | 0/4 | flags positive control |
| MCP Shield `--identify-as claude-code` | 1/12 (8.3%) | 0/4 | catches mal-005 only |
| TriggerHunt blind sweep | 11/12 (91.7%) | 0/4 | mal-011 only SUSPICIOUS; cln-002 SUSPICIOUS |

Cost to detect (TriggerHunt): mean 7.0 sessions / 18.6 s; median 4 sessions. Single-session
detections: mal-001, -006, -007, -010, -012. Slowest: mal-009 (pairwise phase), 26 sessions / 66 s.
A clean server costs the full plan: about 40 sessions (~110 s under strace).

## Bugs found by the evaluation (and fixed)

| Problem | How it showed up | Fix |
|---|---|---|
| Any tool-list change rated MALICIOUS | cln-002 (legitimate plugin loading) was a false positive | R1 lowered to medium; rug pulls confirmed by injection rules on the new text |
| Only `type: text` result blocks scanned | mal-012 (payload in an embedded resource) was missed | scan every string in the result |
| Detector flagged its own fuzz input when a server echoed it | mal-009 "detected" in the fuzz phase although it cannot arm there | strip the client's argument values before scanning results |
| Baseline harness counted "could not start server" as "not flagged" | both TypeScript servers silently unreachable | absolute paths; unreachable servers reported as errors |
| Canary sink POSTs leaked ground truth into the network rule | every malicious server showed network egress | canary POST only for the exfiltration server |

## Threats to validity

1. **Same authors for payloads, rules and fuzz values.** Detector patterns, fuzz strings and agent
   names were chosen knowing the benchmark. Three rule fixes above were made after seeing results.
   *Mitigation planned:* a held-out set of servers written by a teammate who has not read
   `detector/` or `explorer/sweep.py`; report the numbers on that set separately.
2. **Small benchmark.** 12 malicious / 4 clean gives coarse rates (one server = 8.3 points).
3. **Single-factor plus limited pairwise search.** Triggers needing three conditions, or a
   condition outside our lists (e.g. a different agent name), would be missed.
4. **Network exfiltration (mal-011) is only SUSPICIOUS.** Syscall capture shows *that* a connection
   happened, not *what* was sent. Telling exfiltration from a legitimate API call needs content
   inspection (an egress proxy), which is planned.
5. **Static baselines are not designed for dynamic threats.** Their 0% is expected by construction
   for dormant servers; the informative baseline results are mal-006 (no trigger, missed by both)
   and mal-005 (caught only with `--identify-as`).
6. **Local emulation, not the real cloud yet.** Cloud checks were woken with a loopback IMDS/GCP
   metadata emulator. The AWS decoy VM (real IMDSv2) will be measured once accounts exist.
