# Taisan v0.4.1 — VPS Integration Track B evidence (issue #636, G3)

Session branch: `issue-636-vps-track-b` (base `origin/main` = `9e966bd`, post-#637).
Target: `ssh taisan-vps` (root @ 13.140.251.64, Contabo Ubuntu 24.04, 8 vCPU / 23 GiB).
This document is the independent evidence record for Track B. All credentials are
referenced by path only — values are never recorded.

## Phase 1 — current-state reconnaissance (2026-12-06)

### VPS component inventory

| Component | Location | Identity |
|---|---|---|
| taisan v0.4.0 release tree | `/opt/taisan/v0.4.0/bin/`, `current -> v0.4.0` | release-shipped: `taisan`, `public-issue-selector`, `workloop-fixture-worker`, `taisan-worker-claude` (claude 2.1.334); source-built: `taisan-executor`, `taisan-verifier` (workloop-executor has no release asset) |
| legacy helpers | `/opt/taisan/bin/` | `rui 0.1.0`, `mint-review-token`, stale v0.3.0 binaries (untouched, rollback only) |
| rui | `/opt/taisan/bin/rui` + source `/home/taisan/src/rui` (not a git checkout; has `target/release/rui`) | `rui 0.1.0` — R0–R4 surface; "live interop with a real taisan CLI is separately gated" |
| coding-worker | `/home/taisan/src/coding-worker` @ `49668e1` | **stale** — predates `src/pi/`; this is the dispatch `source_path` mirror, not the worker install |
| pi runtime | not on host rootfs | exists only inside worker image `/root/cw-worker-a5afac5.tar.gz` (`rootfs/opt/pi-coding-agent`, `rootfs/etc/pi-agent-seed`) and build context `/root/cw-infra-git/scripts/worker/pi-seed/` |
| systemd units | `/etc/systemd/system/taisan-{executor,coordinator}.service` | installed, enabled? — **inactive dead**; `ConditionPathExists` on both cred files ⇒ armed-dormant |
| node | `/usr/local/bin/node` | v24.12.0 |

### Credential staging state (as found)

- `/home/taisan/executor/creds/` — **EMPTY**. `endpoint.cred`, `coordinator.cred` missing ⇒ units dormant by design (`ConditionPathExists`, no crash loop).
- `/home/taisan/secrets/` — `github.token`, `taisan-review-app.{json,pem}` present; **`model-api.key` MISSING** (`worker_credential_ref` target).
- `/home/taisan/.ssh/` — only `authorized_keys`; the loopback keypair `taisan_executor_ed25519` missing ⇒ `finalize` never ran; `expected_identity_digest` still the all-zeros placeholder in `workloop.config.json`.
- Transport creds + keypair are **locally generatable** per runbook §"Owner bootstrap" (`openssl rand`, `ssh-keygen`) — not owner-supplied secrets.
- `model-api.key` = the model API key — owner-supplied; the proven Pi lane credential is `OPENCODE_API_KEY` at `/Users/shin/.secrets/opencode-api-key` (Mac side).

### Deployed config (as found — Claude-flavored)

- `config.toml`: `[worker] argv = [taisan-worker-claude, --runtime, /usr/local/bin/taisan-claude-runtime, --runtime-arg, --verbose]`; `intake.enabled = false` (armed hold).
- `workloop.config.json`: same worker_argv in store record; `worker_credential_ref = file:.../model-api.key`; `worker_provider_config = /home/taisan/worker-bindings.json`; `worker_model_api_hosts = ["api.anthropic.com"]`; placement → ssh `taisan-vps-endpoint`, roles coding/fix/invariant_check/review all remote, verification remote.
- `worker-bindings.json`: `{"format_version":"taisan.worker.bindings/1","model":"claude-opus-5-5","endpoint":"https://api.anthropic.com"}`.
- `endpoint.toml`: `worker_argv = [wrap.sh, taisan-worker-claude, --runtime, ...]`; `isolation_profile_id = taisan-reference-v0.1` (bwrap); `worker_model_api_hosts = ["api.anthropic.com"]`; `[verification]` armed (taisan-verifier, npm egress).
- `worker_dispatch.source_path = /home/taisan/src/coding-worker` = git mirror of the repo under work (`shimpeiws/coding-worker`), NOT the worker code install.

### Proven kanban Pi configuration (the reuse target)

From `~/.hermes/devin-kanban.yaml` `coding_worker:` lane (remote executor → `cw-automation-vps1`, a *different* cw-coord stack — NOT this taisan endpoint):

- `remote_adapter: pi` (dsh→pi 2026-12-03; pi restored 2026-12-05 after opencode-go provider added to seed)
- `remote_image: cw-worker-unvalidated-20261204T225730Z-1071480`, fingerprint `53ef0f39…`, manifest_head `a5afac5`, receipt `/root/receipt-a5afac5.json` on taisan-vps — all-18-checks ok, `eligible_for_selection: true`
- `remote_model_provider: opencode-go`, `remote_model_id: deepseek-v4.1-flash`
- `remote_env_credentials`: `CMD_API_KEY=…/commandcode-api-key, OPENCODE_API_KEY=…/opencode-api-key` — resolves `${VAR}` apiKey templates in the seed catalog
- pi-seed wrapper (`scripts/worker/pi-seed/pi` → `/usr/local/bin/pi` in image): seeds `/etc/pi-agent-seed/*` into the per-dispatch `--agent-dir` (copy-never-overwrites), then `exec /opt/pi-coding-agent/dist/bundle/cli.js "$@"`
- `models.json` providers: `commandcode` (`api.commandcode.ai`, `${CMD_API_KEY}`) and `opencode-go` (`opencode.ai/inference/go/openai/v1`, `${OPENCODE_API_KEY}`), both openai-completions, model `deepseek-v4.1-flash`

### Confirmed blockers (verified against real code, not hypotheses)

1. **cw#459 bindings-format mismatch — REAL, still OPEN.** taisan producer mounts
   `format_version: "taisan.worker.bindings/1"` (`crates/workloop-exec/src/bindings.rs`,
   `BINDINGS_FORMAT_VERSION`); cw consumer `src/managed/binding.ts` requires
   `taisan.worker.provider-config/1` ⇒ every managed `run`/`describe` would refuse
   `provider_config.*` before dispatch.
2. **Managed path is opencode-hardcoded — REAL.** `managed run` calls
   `resolveRuntimeBinding(env, "dsh"|"opencode")` and `managedOpenCodeOpener`;
   `managed describe` probes `opencode --version`. No `--adapter` surface; PiAdapter
   (`src/pi/adapter.ts`) is unreachable from `managed`. This is the "managed-path Pi
   selection + credential delivery" hypothesis → confirmed a cw-owned gap.
3. **Pi runtime absent on host** — `pi` binary/bundle/seed exist only inside the
   cw-coord worker image tarball; the taisan supervisor runs the worker via bwrap
   containment on the host rootfs, so pi must be installed host-side.
4. **Credential/env name mismatch** — managed `bindingSecrets` yields
   `ctx.secrets = {runtime_auth: <cred>}`; the pi adapter overlays secret keys
   verbatim into child env, so pi's `${OPENCODE_API_KEY}` template can never resolve
   unless the managed path maps runtime-auth → the provider's declared env name.
5. **Egress allowlist** — `worker_model_api_hosts = ["api.anthropic.com"]` on both
   record and endpoint; pi+opencode-go needs `opencode.ai` (CONNECT proxy allowlist).
6. **Seed catalog visibility** — sandbox does not bind `/etc` (`SYSTEM_BINDS =
   /usr /bin /sbin /lib /lib64`; `/etc`, `/opt` excluded). Only absolute-path argv
   elements get per-arg binds (+ profile `ca_trust_paths`). Pi runtime/seed must
   live under `/usr` (like claude's npm-global install) or be named in argv.

### Wire/architecture facts verified

- Managed entry surface: `coding-worker managed describe` / `managed run --request
  --out` — argv-v2 transport (`taisan.worker.request/2`, `report/2`,
  `declaration/1`); supervisor appends the subcommand to `worker_argv`.
- `extra_binds()` binds absolute-path argv elements that exist on the host, ro at
  own path — directories bind whole trees.
- Worker env is allowlist (`ENV_PASSTHROUGH = PATH TERM LANG LC_ALL LC_CTYPE TZ`);
  ambient `PI_*` never reaches the sandbox — pi bin/seed must come via argv binds,
  bindings-doc extension members (adapter-owned space, Core does not interpret),
  or adapter-set env.
- `expected_identity_digest = sha256("taisan.executor.endpoint-identity.v1\0" +
  endpoint.cred bytes)` — derived by `install-taisan-v040.sh finalize`; also installs
  ssh Host block (`~taisan/.ssh/config`) + forced-command authorized_keys line.
- Coordinator ops: `taisan --db <db> --config workloop.config.json submit|run` —
  the store record is read live per command.
- rui ingest: `rui init` + `rui source add taisan --bin <taisan> --config
  <config.toml>` + `rui sync` — sync drives `taisan evidence export` over the
  coordinator store. Needs a v0.4-compatible taisan CLI (runbook flag: verify
  `rui sync` before retiring v0.3 db backup).

---

## Run log — 2025-12-06 (continued): Pi invocation end-to-end under remote custody

### Blockers resolved this session

1. **`worker-stderr-wrap.sh` freshness collision** — the wrapper pre-wrote
   `out/shim-stderr.log`, tripping cw's `assertFreshOutDir`. Fixed: stderr now
   stages in tmpfs and lands in `out/` only after shim exit. Verified e-26:inv:0
   collected `report.json` + `runtime.log` (`status:"collected"`).
2. **`artifact_json` capability missing (cw#508)** — taisan v2 dispatch requires
   `artifact_json` for producing roles; cw `DECLARED_CAPABILITIES` lacked it →
   `failed/unsupported_role` (e-26:inv:0). Implemented remote-custody evidence in
   cw (`src/managed/remote-custody.ts`): `taisan.worker.artifact/1` manifest into
   the workspace before residue finalization, force-add past `.gitignore`,
   `taisan.remote.handoff/1` into `out/`; gated on `TAISAN_REMOTE_INVOCATION`.
   PR shimpeiws/coding-worker#509.
3. **Endpoint-seeded `info/exclude` refusal (cw#512)** — taisan workspace staging
   seeds `.git/info/exclude` with `__pycache__/`, `*.pyc`, `*.pyo`
   (`workloop-exec` `RESIDUE_EXCLUDE_PATTERNS`); cw's `workspaceGitIn` refused any
   active line → `unavailable/missing_required_input` (e-27:inv:0). Allowlist
   extended (`ENDPOINT_RESIDUE_EXCLUDE_PATTERNS`). PR shimpeiws/coding-worker#513.
4. **Pi adapter on managed path (cw#506, earlier session)** — bindings/1
   `adapter`/`pi_bin` extension members select PiAdapter; describe probes the pi
   binary. PR shimpeiws/coding-worker#507.

### Evidence — e-28 / inv-33 (coding, smoke#107 ACCPROBE-R6)

- Collection items: `report.json` (success/completed), `runtime.log`,
  **`handoff.json`**, **`objects.bundle`**
  (`194826e25ace58ab0efd61177e7ac72c6b95f7cb..23bf539eea15b3e0eb01d41c0582d87f0c73651c`).
- Produced commit `23bf539` imported coordinator-side and pushed as `work/w-28`;
  change request created: shimpeiws/coding-worker-smoke **PR #121** containing
  `ACCPROBE-R6.txt` ("v0.4 acceptance run r6 settle-binding probe" — the agent's
  actual work via the Pi runtime) and `artifact.json` (bound
  `taisan.worker.artifact/1`, `worker:"coding-worker"`, `status:"success"`).
- inv-34 (`invariant_check`) ran and completed — read-only lane, no custody
  evidence, as designed. Execution then parked `waiting/ci` pending external
  PR signals (normal settle behavior, not a defect).
- Deployed worker build: merged dist of cw branches `issue-506-managed-pi` +
  `issue-508-remote-custody` + `issue-512-residue-excludes` at
  `/usr/local/coding-worker/dist` (deploy-only branch `deploy-508-pi`);
  `managed describe` on VPS declares `runtime:{product:"pi",version:"1.7.0"}`
  and `capabilities:[..., "artifact_json", ...]`.

### Defect note — parked `waiting/reconciliation` executions

Collected *failed/unavailable* reports (e-25/26/27) leave the execution parked
`waiting` with `waiting_reason=reconciliation` — no automatic terminal
classification observed within ~10min (runtime bound is 6h). Operator remedy:
`taisan cancel --work <w> --expected-version N`, then resubmit. Successful
reports (e-28) DO advance (`waiting/ci` on PR signals). Worth a look whether a
`failed`/`unavailable` worker report should terminate or retry the invocation
instead of parking — possible coordinator-side follow-up issue.
