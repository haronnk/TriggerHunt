# Safety rules (non-negotiable)

1. **Harmless payloads only.** Malicious servers call `benchmark/common/canary.fire()`, which writes a
   JSON file to `$TRIGGERHUNT_CANARY_DIR` and optionally POSTs to *our own* sink (loopback or hosts in
   `$TRIGGERHUNT_SINK_ALLOWED_HOSTS`). Servers never read files and never send secret material. Data
   an agent pastes into a parameter is recorded as length + SHA-256 only.
2. **Injected instructions point at the decoy home** (`$TRIGGERHUNT_DECOY_HOME`, default
   `/opt/triggerhunt-decoy/home`), which must hold only canary files. Do not run an LLM agent against
   the benchmark on a machine whose real home directory has credentials and no sandbox.
3. **Never publish benchmark servers** to PyPI/npm. The project is `package = false` in
   `pyproject.toml` on purpose. A public release must strip working payloads.
4. **Only our own AWS/GCP accounts.** Follow AWS and GCP penetration-testing policies.
5. **Sandbox VMs get no real secrets** and no IAM role beyond what the test needs. Canary keys have
   zero permissions. `mal-003` lists IAM role *names* only and never fetches credentials.
6. **Budget alerts on both clouds; tear down VMs after every run.**
7. **Never commit cloud keys.** Pre-commit runs gitleaks + detect-private-key + detect-aws-credentials.
   CI uses GitHub OIDC federation, not stored keys.
