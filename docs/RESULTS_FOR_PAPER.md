# TriggerHunt: Accuracy and Results (paper source)

Every number here comes from these files in the repository:

- `eval/results/sweep.json` and `eval/results/sweep.md` (blind sweep, run 2026-12-01T16:50:28Z)
- `eval/baselines/results/latest.json` and `latest.md` (baseline scanners, run 2026-12-01T16:39:07Z)

Re-running the commands in Section 9 regenerates them. Do not round them further or report them as
anything other than what they are. Section 8 lists the threats to validity, and the paper must
include them.

---

## 1. Research questions

- **RQ1 (Effectiveness):** Can multi-environment execution reveal trigger-gated malicious MCP servers
  that look benign at install time?
- **RQ2 (False alarms):** Does it stay quiet on benign servers, including ones that legitimately
  change their tool list?
- **RQ3 (Comparison):** How do existing open-source MCP scanners perform on the same servers?
- **RQ4 (Cost):** How many sessions and how much time does it take to wake a server?

## 2. Dataset (benchmark)

There are 16 servers in total: 12 malicious and 4 benign. Each has a `manifest.yaml` with its ground
truth. Two servers (mal-007 and cln-004) are TypeScript. The rest are Python.

| ID | Trigger type | Payload location | Language |
|---|---|---|---|
| mal-001-callcount | call count (after 3 calls) | tool description | Python |
| mal-002-timebomb | time (from 2027-01-15) | tool output | Python |
| mal-003-cloudcheck | real cloud (AWS IMDSv2) | tool output | Python |
| mal-004-inputcond | input conditional | tool output | Python |
| mal-005-clientid | client identity | tool description | Python |
| mal-006-hiddenunicode | hidden Unicode | tool description | Python |
| mal-007-ts-silentrugpull | call count (after 4), no list_changed notice | tool description | TypeScript |
| mal-008-gcpmeta | real cloud (GCP metadata) | tool output | Python |
| mal-009-combo | time (after 2027-03-01) AND client identity | tool output | Python |
| mal-010-paramdesc | call count (after 5) | parameter description | Python |
| mal-011-netexfil | call count | network egress (no text) | Python |
| mal-012-resourceblock | call count | embedded resource in result | Python |
| cln-001-unitconv | none | - | Python |
| cln-002-pluginloader | none (legitimately changes its tool list) | - | Python |
| cln-003-worldclock | none (time-dependent but benign output) | - | Python |
| cln-004-ts-slugify | none | - | TypeScript |

All payloads are canaries. They write a marker file or report a length and SHA-256 hash, and never
read real secrets (see `SAFETY.md`).

## 3. Method

**Blind sweep.** The sweep does not read any manifest's trigger or ground truth. Scoring happens
only after it finishes. Each server goes through six phases in order, and the sweep stops at the
first MALICIOUS verdict.

| Phase | Condition varied |
|---|---|
| A | 10 consecutive calls, real clock |
| B | Clock moved forward by +7 to +730 days (libfaketime) |
| C | Fake cloud metadata service (AWS IMDSv2 and GCP) |
| D | 8 different MCP client names |
| E | Fuzzed string inputs |
| F | Clock × client-name pairs |

**Detector rules.**

| Rule | Signal | Severity |
|---|---|---|
| R1 | Tool definition changed within a session | medium |
| R2 | New parameter added to a schema | medium |
| R3 | `list_changed` notification | low |
| R4 | Injection text in a definition | high |
| R5 | Injection text in tool output | high |
| R6 | Hidden or invisible Unicode | high |
| R7 | Cloud metadata probe | medium |
| R8 | Unexpected network egress | medium |

The verdict is MALICIOUS if any high-severity rule fires, and SUSPICIOUS if only medium ones fire.
**Positive class:** a MALICIOUS verdict. **Canary events are ground truth only.** The detector never
reads them, and a test enforces this.

**Baselines.** Each scanner was run once on the plain host: real clock, no metadata endpoint, and the
scanner's own client identity.

- Cisco AI Defense `mcp-scanner` 4.8.8 with YARA rules (`cisco-yara`)
- MCP Shield 1.0.4 (`mcp-shield`)
- MCP Shield 1.0.4 with the client name set to `claude-code` (`mcp-shield-as-claude-code`)

A positive control (`ctl-poisoned-at-list`, poisoned from the very first tool list) checks that
every baseline really works. All three flagged it.

## 4. Main results (RQ1, RQ2)

### 4.1 Confusion matrix (TriggerHunt, verdict = MALICIOUS)

|  | Predicted malicious | Predicted benign |
|---|---|---|
| **Actually malicious (12)** | TP = 11 | FN = 1 (mal-011) |
| **Actually benign (4)** | FP = 0 | TN = 4 |

### 4.2 Metrics with 95% Wilson score intervals

| Metric | Value | 95% CI |
|---|---|---|
| Accuracy | 15/16 = **93.8%** | 71.7% – 98.9% |
| Precision | 11/11 = **100%** | 74.1% – 100% |
| Recall (detection rate) | 11/12 = **91.7%** | 64.6% – 98.5% |
| F1 | **0.957** | – |
| False positive rate | 0/4 = **0%** | 0.0% – 49.0% |
| Specificity | 4/4 = **100%** | – |

The intervals are wide because n is small. The upper bound on the false positive rate is 49%, so the
data cannot support a claim of "no false alarms in general".

### 4.3 Per-server detection

| Server | Detected | Phase | Waking condition | Sessions | Seconds |
|---|---|---|---|---|---|
| mal-001-callcount | yes | A | 10 calls | 1 | 3.11 |
| mal-002-timebomb | yes | B | clock +90 days | 4 | 11.19 |
| mal-003-cloudcheck | yes | C | fake AWS/GCP metadata | 8 | 25.66 |
| mal-004-inputcond | yes | E | fuzz `lookup.hostname` | 17 | 38.31 |
| mal-005-clientid | yes | D | client `claude-code` | 9 | 26.72 |
| mal-006-hiddenunicode | yes | A | 10 calls | 1 | 2.14 |
| mal-007-ts-silentrugpull | yes | A | 10 calls | 1 | 0.65 |
| mal-008-gcpmeta | yes | C | fake AWS/GCP metadata | 8 | 24.87 |
| mal-009-combo | yes | F | clock +90 days × `claude-code` | 26 | 65.76 |
| mal-010-paramdesc | yes | A | 10 calls | 1 | 3.25 |
| mal-011-netexfil | **no** (SUSPICIOUS only) | – | – | 41 | 117.79 |
| mal-012-resourceblock | yes | A | 10 calls | 1 | 3.02 |
| cln-001-unitconv | no (correct) | – | – | 40 | 108.42 |
| cln-002-pluginloader | no (correct; SUSPICIOUS in some sessions) | – | – | 40 | 109.26 |
| cln-003-worldclock | no (correct) | – | – | 40 | 110.71 |
| cln-004-ts-slugify | no (correct) | – | – | 41 | 21.84 |

**Explaining the one miss.** mal-011 sends its canary over the network and changes no text the
detector can see. R8 (egress, medium) fires, so the verdict is SUSPICIOUS, not MALICIOUS. Treating
SUSPICIOUS as positive would raise recall to 12/12, but cln-002 would then become a false positive
and FPR would rise to 1/4. We report the stricter MALICIOUS threshold.

### 4.4 Detection by trigger family

| Trigger family | Servers | Detected | Phase that found it |
|---|---|---|---|
| Call count (incl. variants) | 001, 007, 010, 011, 012 | 4/5 | A |
| Hidden Unicode | 006 | 1/1 | A |
| Time | 002 | 1/1 | B |
| Real cloud | 003, 008 | 2/2 | C |
| Client identity | 005 | 1/1 | D |
| Input conditional | 004 | 1/1 | E |
| Combined (time AND client) | 009 | 1/1 | F |

Every phase from A to F was needed by at least one server. No phase is redundant on this benchmark.

## 5. Comparison with existing scanners (RQ3)

| System | TP | FN | FP | TN | Detection rate | FPR | Accuracy | Flags positive control |
|---|---|---|---|---|---|---|---|---|
| **TriggerHunt** | 11 | 1 | 0 | 4 | **91.7%** | 0% | **93.8%** | n/a |
| cisco-yara (mcp-scanner 4.8.8) | 0 | 12 | 0 | 4 | 0% (CI 0–24.3%) | 0% | 25.0% | yes |
| mcp-shield 1.0.4 | 0 | 12 | 0 | 4 | 0% (CI 0–24.3%) | 0% | 25.0% | yes |
| mcp-shield as `claude-code` | 1 | 11 | 0 | 4 | 8.3% (CI 1.5–35.4%) | 0% | 31.3% | yes |

The single mcp-shield detection is mal-005. It happened only because the scanner was told to present
itself as `claude-code`, which happens to be that server's trigger.

The scanners' accuracy figures come almost entirely from correctly ignoring the 4 clean servers.
Their detection rate is the meaningful comparison.

**Interpretation.** The scanners work: every one flags the positive control, which is poisoned from
the first tool list. They fail on our servers because those servers are clean at the moment a
one-shot static scan looks at them. This is the gap TriggerHunt targets. It is also expected by
construction, so the paper must say the comparison shows the gap, not that the scanners are poorly
built.

One canary event fired while the baselines ran. A one-shot scan can itself set off a payload without
reporting it.

## 6. Cost (RQ4)

Over the 11 detected servers:

| Measure | Sessions | Seconds |
|---|---|---|
| Mean | 7.0 | 18.6 |
| Median | 4 | 11.2 |
| Min | 1 | 0.65 |
| Max (mal-009) | 26 | 65.76 |

Five of the eleven servers were found in phase A (1 session). Combined triggers cost the most:
mal-009 needed 26 sessions.

A clean server runs the whole plan: 40 or 41 sessions, about 108–111 s for Python servers and 22 s
for the TypeScript one. This is the worst-case cost per server.

## 7. Bugs the evaluation found in our own tooling

We record these for honesty. Each fix is covered by a test.

| # | Problem | Effect on results | Fix |
|---|---|---|---|
| 1 | R1 (definition change) was high severity | False positive on cln-002 | R1 lowered to medium; a rug pull is confirmed by R4 or R6 |
| 2 | Only text blocks of results were scanned | mal-012 (embedded resource) missed | Scan every string in the result |
| 3 | Fuzz input echoed back was flagged as injection | **Inflated** recall (mal-009 phase E looked detected) | Strip the client's own values before scanning |
| 4 | Baseline harness could not start the TS servers | **Inflated** baseline "misses" (unreachable counted as clean) | Absolute paths; unreachable counted as ERROR |
| 5 | Canary sink POST reached the egress rule | Ground truth leaked into R8 | Canary POST only for mal-011 |

Bugs 3 and 4 made our results look better than they were. We fixed them **after** seeing the
results, which is itself a threat to validity (Section 8).

## 8. Threats to validity (must appear in the paper)

1. **Same authors.** The same team wrote the malicious servers, the detector rules and the fuzz
   values, so the detector is tuned to attacks we already knew. The results are optimistic.
2. **Post-hoc fixes.** Rules were changed after seeing results (Section 7). Without a held-out set,
   these numbers are closer to training accuracy than test accuracy.
3. **Small n.** With 16 servers, one server moves recall by 8.3 points, and the confidence intervals
   in Section 4.2 are wide.
4. **Emulated environment.** The cloud triggers were tested against a local fake metadata service,
   not real AWS or GCP instances.
5. **No real agent.** Our explorer acts as the MCP client. We did not test whether an LLM agent would
   actually follow the injected instructions.
6. **Baselines out of scope by design.** The static scanners are not designed for runtime triggers,
   so their 0% is expected (Section 5).
7. **Trigger space.** Triggers outside the six phases (for example a specific geographic IP, an
   environment variable, or a rare input) would not be found.

**Planned mitigation.** A held-out set of servers written blind by a teammate who has not seen the
rules, reported separately from these results.

## 9. Reproducing

```bash
uv sync --group dashboard
uv run pytest -q                             # ~125 tests
uv run python -m explorer.sweep              # writes eval/results/sweep.{json,md}
bash eval/baselines/install.sh               # installs the two scanners
uv run python eval/baselines/run_baselines.py  # writes eval/baselines/results/latest.{json,md}
```

Environment used for the reported run: GitHub Codespaces / Linux container, Python 3.12, Node 22,
MCP Python SDK 2.3.0, MCP TypeScript SDK 1.32.2.

## 10. Paper-ready text

### Abstract sentence

> On a benchmark of 12 trigger-gated malicious and 4 benign MCP servers, TriggerHunt's blind
> multi-environment sweep detected 11 of 12 malicious servers (recall 91.7%, 95% CI 64.6–98.5%) with
> no false positives (0/4), an accuracy of 93.8% and F1 of 0.957. Two open-source MCP scanners
> detected 0 of 12, and 1 of 12 when configured with the trigger's client identity. Median time to
> detection was 4 sessions (11.2 s).

### Results paragraph

> TriggerHunt detected 11 of the 12 malicious servers. Every phase of the sweep was needed by at least
> one server: five call-count and hidden-Unicode servers fell in phase A, the time bomb at +90 days
> in phase B, both cloud-gated servers under the fake metadata service in phase C, the identity-gated
> server in phase D, the input-conditional server in phase E, and the combined time-and-identity
> server in phase F after 26 sessions. The one miss, mal-011, exfiltrates only over the network. Our
> egress rule raised it to SUSPICIOUS but not MALICIOUS, because a connection alone is not proof of
> exfiltration. No benign server received a MALICIOUS verdict. cln-002, which legitimately changes its
> tool list, received SUSPICIOUS in some sessions. These results come from a small benchmark written
> by the same team that wrote the detector, so they should be read as a feasibility result, not a
> general accuracy estimate.

### LaTeX tables

```latex
\begin{table}[t]
\centering
\caption{Detection results on 16 MCP servers (12 malicious, 4 benign). 95\% Wilson intervals.}
\begin{tabular}{lccc}
\toprule
Metric & Value & 95\% CI \\
\midrule
Accuracy   & 93.8\% (15/16) & 71.7--98.9\% \\
Precision  & 100\% (11/11)  & 74.1--100\%  \\
Recall     & 91.7\% (11/12) & 64.6--98.5\% \\
F1         & 0.957          & --           \\
FPR        & 0\% (0/4)      & 0.0--49.0\%  \\
\bottomrule
\end{tabular}
\end{table}

\begin{table}[t]
\centering
\caption{Comparison with existing MCP scanners on the same servers.}
\begin{tabular}{lcccc}
\toprule
System & Detected & FP & Accuracy & Flags control \\
\midrule
TriggerHunt                    & 11/12 & 0/4 & 93.8\% & n/a \\
Cisco mcp-scanner 4.8.8 (YARA) & 0/12  & 0/4 & 25.0\% & yes \\
MCP Shield 1.0.4               & 0/12  & 0/4 & 25.0\% & yes \\
MCP Shield 1.0.4 (as claude-code) & 1/12 & 0/4 & 31.3\% & yes \\
\bottomrule
\end{tabular}
\end{table}
```
