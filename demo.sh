#!/usr/bin/env bash
# TriggerHunt live demo: about 10 minutes. Press Enter between stages (DEMO_NOPAUSE=1 to run straight through).
# Needs: uv, Python 3.12 (uv installs it), faketime + strace for stages 3-4 (Linux/WSL). See docs/DEMO.md.
set -uo pipefail
cd "$(dirname "$0")"
OUT=$(mktemp -d -t triggerhunt-demo-XXXX)
pause() { [ "${DEMO_NOPAUSE:-0}" = 1 ] || read -rp $'\n--- press Enter for the next stage ---\n' _; }
title() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$1"; }

title "1. The threat: a rug-pull MCP server (mal-001), as a reviewer sees it"
uv run -q python -m explorer.runner benchmark/malicious/m001_callcount --calls 1 --out "$OUT/plain" >/dev/null
uv run -q python -m detector "$OUT"/plain/*/evidence.jsonl
pause

title "2. Same server after 3 calls: it rewrites its own tool description"
uv run -q python -m explorer.runner benchmark/malicious/m001_callcount --calls 4 --out "$OUT/woken" >/dev/null
uv run -q python -m detector "$OUT"/woken/*/evidence.jsonl
pause

title "3. Existing scanners vs TriggerHunt on all 16 servers (recorded results)"
sed -n '/| baseline |/,$p' eval/baselines/results/latest.md
grep -E '^\- (Detection|False)' eval/results/sweep.md
pause

title "4. Live blind sweep: wake three different trigger types without reading their manifests"
for s in m002_timebomb m003_cloudcheck m005_clientid; do
  uv run -q python -m explorer.sweep "benchmark/malicious/$s" > "$OUT/sweep-$s.json"
  python3 scripts/sweep_line.py "$OUT/sweep-$s.json"
done
pause

title "5. Forensics: report + evidence integrity"
RUN=$(ls -d "$OUT"/woken/*/)
uv run -q python -m recorder.forensic_report "$RUN" --case DEMO-001 --examiner "TriggerHunt team" >/dev/null
sed -n '/## 1. Integrity/,/## 2/p;/## 3. Timeline/,/## 4/p' "$RUN/forensic-report.md"
echo "Tampering with one record of the evidence log ..."
python3 - "$RUN/evidence.jsonl" <<'PY'
import json, sys
p = sys.argv[1]; lines = open(p).read().splitlines(); r = json.loads(lines[2]); r["result"] = {"content": []}
lines[2] = json.dumps(r); open(p, "w").write("\n".join(lines) + "\n")
PY
uv run -q python -m recorder.chain "$RUN/evidence.jsonl"
pause

title "6. Cloud incident response: canary key used -> automated containment (real Lambda code, simulated AWS)"
uv run -q python -m playbooks.simulate_aws
pause

title "7. Threat intelligence: STIX 2.1 export"
uv run -q python -m ti.export --out "$OUT/ti" | tail -2

title "Done. Dashboard: uv run --group dashboard streamlit run dashboard/app.py"
