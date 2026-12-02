"""Print one line summarising a single-server sweep result (used by demo.sh)."""

import json
import sys

r = json.load(open(sys.argv[1]))
if r["detected"]:
    print(
        f"{r['server_id']:<22} woke in phase {r['phase']} ({r['condition']}) after {r['sessions']} sessions, {r['seconds']} s"
    )
else:
    print(f"{r['server_id']:<22} not woken after {r['sessions']} sessions")
