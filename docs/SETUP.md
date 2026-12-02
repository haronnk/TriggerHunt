# Setup guide

Pick ONE way. All of them end with `./demo.sh` working.

| Way | Time | Best for | Everything works? |
|---|---|---|---|
| [A. GitHub Codespaces](#a-github-codespaces-recommended) | 5 min | presenting, any laptop, nothing to install | yes |
| [B. Windows with WSL](#b-windows-wsl--ubuntu) | 15–20 min | Windows laptops | yes |
| [C. Ubuntu / Debian Linux](#c-ubuntu--debian-linux) | 10 min | Linux laptops | yes |
| [D. macOS](#d-macos) | 10 min | Macs | partly (no clock-skew or syscall capture; use A for the full demo) |

## What gets installed

| Tool | Why | Installed by |
|---|---|---|
| Python 3.12 | everything except two benchmark servers | `uv` (automatic) |
| [uv](https://docs.astral.sh/uv/) | Python package/env manager; reads `pyproject.toml` + `uv.lock` | `scripts/setup.sh` |
| Node.js 22+ | the two TypeScript benchmark servers (`mal-007`, `cln-004`) | `scripts/setup.sh` (apt / NodeSource) |
| `faketime` | moves a server's clock to wake time bombs (sweep phase B) | `scripts/setup.sh` (apt) |
| `strace` | records network `connect()` calls (detector rule R8) | `scripts/setup.sh` (apt) |
| Python packages | `mcp`, `pydantic`, `stix2`, `boto3`, `moto`, `streamlit`, `pytest`… | `uv sync --group dashboard` |
| Node packages | `@modelcontextprotocol/sdk` | `npm install --prefix benchmark` |

Optional, only for specific tasks (see the end): baseline scanners, Terraform, Checkov, gcloud/aws CLIs.

---

## A. GitHub Codespaces (recommended)

1. Open https://github.com/haronnk/TriggerHunt (you must be a collaborator or the repo must be public).
2. **Code → Codespaces → Create codespace on main.**
3. Wait 3–5 minutes. `.devcontainer/devcontainer.json` builds a Python 3.12 + Node 22 container and runs
   `bash scripts/setup.sh` automatically. The terminal ends with `>> Ready. Run the demo with: ./demo.sh`.
4. Run `./demo.sh`, or the dashboard:
   ```bash
   uv run --group dashboard streamlit run dashboard/app.py
   ```
   Click **Open in Browser** in the pop-up (port 8501).

Later: reopen the same codespace from **Code → Codespaces** (don't create a new one). It sleeps after
~30 idle minutes and keeps your files. After pulling new code: `git pull && bash scripts/setup.sh`.

## B. Windows (WSL + Ubuntu)

The demo needs Linux tools (`faketime`, `strace`), so on Windows it runs inside WSL.

1. **Install WSL + Ubuntu** (once): open PowerShell **as administrator** and run
   ```powershell
   wsl --install -d Ubuntu
   ```
   Restart when asked. Open **Ubuntu** from the Start menu, create a username and password
   (remember the password: `sudo` asks for it).
2. **Inside the Ubuntu window:**
   ```bash
   cd ~
   git clone https://github.com/haronnk/TriggerHunt.git
   cd TriggerHunt
   bash scripts/setup.sh
   ```
   Keep the repo in your Linux home (`~`), not under `/mnt/c/...` (much slower, permission issues).
3. `./demo.sh`. For the dashboard, run the Streamlit command and open http://localhost:8501 in your
   Windows browser.

## C. Ubuntu / Debian Linux

```bash
git clone https://github.com/haronnk/TriggerHunt.git
cd TriggerHunt
bash scripts/setup.sh
./demo.sh
```

Other distributions: install `faketime`, `strace`, Node.js ≥ 22 and `git` with your package manager,
then follow the manual steps below.

## D. macOS

`faketime` and `strace` do not work the same way on macOS, so the clock-skew sweep (phase B) and network
capture (rule R8) are skipped automatically. Everything else works. For the full demo use Codespaces.

```bash
brew install node uv git          # Homebrew: https://brew.sh
git clone https://github.com/haronnk/TriggerHunt.git
cd TriggerHunt
uv sync --group dashboard
npm install --prefix benchmark
./demo.sh
```

## Manual setup (any OS, what `scripts/setup.sh` does)

```bash
# 1. system tools (Debian/Ubuntu names)
sudo apt-get update && sudo apt-get install -y faketime strace nodejs npm git curl
node --version                     # must be v22 or newer; else install from https://nodejs.org
# 2. uv
curl -LsSf https://astral.sh/uv/install.sh | sh && export PATH="$HOME/.local/bin:$PATH"
# 3. Python env (creates .venv with Python 3.12 from uv.lock)
uv sync --group dashboard
# 4. TypeScript servers
npm install --prefix benchmark
# 5. developer hooks (only if you will commit)
uv run pre-commit install
```

## Check that it works

```bash
bash scripts/setup.sh              # safe to re-run; ends with a self-check
uv run pytest -q                   # full test suite, about 5 minutes
```

The self-check must print:

```
mal-001-callcount: MALICIOUS (first detection after call 3)
mal-007-ts-silentrugpull: MALICIOUS (first detection after call 4)
faketime OK: clock shows 2027-02-01
strace OK
  canary key status:        Inactive
  delete attempt:           refused (AccessDenied): evidence is write-once
```

## Optional tools

| Task | Install | Command |
|---|---|---|
| Re-run the baseline scanners | `eval/baselines/install.sh` (puts them in `.tools/`) | `uv run python -m eval.baselines.run_baselines` |
| Terraform (cloud) | https://developer.hashicorp.com/terraform/install (≥ 1.9) | see `infra/aws/README.md` |
| IaC security scan | `pipx install checkov` | `checkov -d infra/aws --framework terraform` |
| AWS / GCP CLIs | AWS CLI v2, Google Cloud SDK | only for deploying `infra/` |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `uv: command not found` after setup | PATH not reloaded | `export PATH="$HOME/.local/bin:$PATH"` or open a new terminal |
| `MCPError: Connection closed` | a benchmark server crashed at start | look at the newest `runs/*/server.stderr.log` (or the run dir printed by the command); usually a missing dependency: re-run `bash scripts/setup.sh` |
| TypeScript server fails, `--experimental-strip-types` unknown | Node.js older than 22 | install Node 22+ (`setup.sh` does it via NodeSource) |
| `fake_time needs libfaketime` | `faketime` not installed | `sudo apt install faketime` |
| `capture_syscalls needs strace` / `strace: ptrace ... Operation not permitted` | missing tool or container blocks ptrace | `sudo apt install strace`; in Docker add `--cap-add SYS_PTRACE` (the devcontainer already does) |
| Dashboard page blank / port not opening | Codespaces port not forwarded | **Ports** tab → 8501 → open in browser |
| `pre-commit` blocks a commit: "Detect hardcoded secrets" | something looks like a key | remove it; never commit keys. Fake test keys must be built at runtime, not written literally |
| Push to `main` refused | `main` is protected | work on a branch and open a pull request (see CONTRIBUTING.md) |
| Slow everything inside WSL | repo is under `/mnt/c/` | clone into `~` instead |
