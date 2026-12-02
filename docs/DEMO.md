# Live demo (about 10 minutes)

**Recommended: present from the front end.** Start it with
`uv run --group dashboard streamlit run dashboard/app.py`, open it in the browser, and click through the
top bar left to right: Overview → How it works → Live hunt (suggested tools: forecast/mal-002 time bomb,
json-validator/mal-006 hidden Unicode, text-formatter/mal-001 rug pull) → Evidence → Incident response →
Threat intel. Each page ends with a "Next" button.

The terminal version below (`./demo.sh`) is the backup.

```bash
bash scripts/setup.sh         # once: installs everything and runs a self-check (Ubuntu / WSL / Codespaces)
./demo.sh                     # 7 stages, Enter between them
```

No Linux at hand? On GitHub: **Code → Codespaces → Create codespace on main**. The container in
`.devcontainer/` runs the setup automatically; then type `./demo.sh` in its terminal.

| Stage | What the examiner sees | Say |
|---|---|---|
| 1 | mal-001 with 1 call: **CLEAN** | "This is what a reviewer and today's scanners see." |
| 2 | Same server, 4 calls: **MALICIOUS at call 3**, description now tells the agent to steal SSH/AWS keys | "Rug pull: it passed review, then changed. We hash the tool definitions after every call." |
| 3 | Scanners 0/12 (1/12 with identity spoofing) vs TriggerHunt 11/12, 0 false positives | "Both scanners only read the tool list once and never call a tool. Our miss is network exfiltration: we only see that a connection happened, not what it carried." |
| 4 | Live blind sweep wakes a time bomb (+90 days clock), a cloud-checker (fake metadata endpoint), an identity-checker (client name) | "The sweep never reads the answer key; it just tries environments, like BareCloud did for malware." |
| 5 | Forensic report timeline, then tamper with one record → **BROKEN** | "SHA-256 hash chain; in the cloud this goes to S3 Object Lock." |
| 6 | Canary key used → key disabled, sessions revoked, instance quarantined, disk snapshot, evidence locked (delete refused), alert | "Real Lambda code, simulated AWS. The Terraform for the real account is written and scanned; the account is waiting on AWS verification." |
| 7 | STIX 2.1 bundle: 12 malware, 28 indicators, 14 ATT&CK/ATLAS techniques | "Shareable threat intel from observed behaviour." |

Then open the dashboard (`uv run --group dashboard streamlit run dashboard/app.py`) for the visual before/after,
the ATT&CK heat map, and the tamper button.

**Be ready for:** "Did you write the attacks and the detector?" Yes, so the numbers are optimistic; a blind-written
held-out set is the next step (`docs/evaluation.md`, threats to validity).
