# Taisan v0.4.1 — VPS Integration Track B evidence (issue #636, G3)

Session branch: `issue-636-vps-track-b` (base `origin/main` = `9e966bd`, post-#637).
Target: the VPS endpoint host over the `taisan-vps` ssh alias (x86_64,
Ubuntu 24.04). Provider, network address, sizing, and login detail live
in the operator's private run record — this document names hosts by
role only, per the Track A convention.
This document is the independent evidence record for Track B. All credentials are
referenced by path only — values are never recorded.
Private repositories and owner-local paths are cited by role, not by
name: "the worker repo" (abbreviated `cw`) and "the private acceptance
repository" (abbreviated `smoke`) are owner-only private repositories —
the issue/PR numbers cited with them are owner-verifiable evidence
locators that 404 publicly (AGENTS.md §Source references,
docs/provenance.md). Owner-local file paths are likewise cited as
operator-private locators, and owner-recorded runtime identities (the
`actor-*` id quoted from store output below) remain verbatim as
owner-run record data.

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
- `model-api.key` = the model API key — owner-supplied; the proven Pi lane credential is `OPENCODE_API_KEY` at an owner-local secrets path on the Mac control host (owner-local locator — operator's private record).

### Deployed config (as found — Claude-flavored)

- `config.toml`: `[worker] argv = [taisan-worker-claude, --runtime, /usr/local/bin/taisan-claude-runtime, --runtime-arg, --verbose]`; `intake.enabled = false` (armed hold).
- `workloop.config.json`: same worker_argv in store record; `worker_credential_ref = file:.../model-api.key`; `worker_provider_config = /home/taisan/worker-bindings.json`; `worker_model_api_hosts = ["api.anthropic.com"]`; placement → ssh `taisan-vps-endpoint`, roles coding/fix/invariant_check/review all remote, verification remote.
- `worker-bindings.json`: `{"format_version":"taisan.worker.bindings/1","model":"claude-opus-5-5","endpoint":"https://api.anthropic.com"}`.
- `endpoint.toml`: `worker_argv = [wrap.sh, taisan-worker-claude, --runtime, ...]`; `isolation_profile_id = taisan-reference-v0.1` (bwrap); `worker_model_api_hosts = ["api.anthropic.com"]`; `[verification]` armed (taisan-verifier, npm egress).
- `worker_dispatch.source_path = /home/taisan/src/coding-worker` = git mirror of the worker repo under work (`cw`, private — owner-only), NOT the worker code install.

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
  <workloop.config.json>` + `rui sync` — sync drives `taisan evidence export`
  over the coordinator store. `--config` names the taisan JSON installation
  record, not the TOML profile; the spawned `taisan` resolves `workloop.db`
  relative to rui's working directory, so sync runs from `/home/taisan`
  (verified in the run log below). Needs a v0.4-compatible taisan CLI
  (runbook flag: verify `rui sync` before retiring v0.3 db backup).

---

## Run log — 2026-12-06 (continued): Pi invocation end-to-end under remote custody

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
   Worker-repo PR #509 (private — owner-only).
3. **Endpoint-seeded `info/exclude` refusal (cw#512)** — taisan workspace staging
   seeds `.git/info/exclude` with `__pycache__/`, `*.pyc`, `*.pyo`
   (`workloop-exec` `RESIDUE_EXCLUDE_PATTERNS`); cw's `workspaceGitIn` refused any
   active line → `unavailable/missing_required_input` (e-27:inv:0). Allowlist
   extended (`ENDPOINT_RESIDUE_EXCLUDE_PATTERNS`). Worker-repo PR #513 (private — owner-only).
4. **Pi adapter on managed path (cw#506, earlier session)** — bindings/1
   `adapter`/`pi_bin` extension members select PiAdapter; describe probes the pi
   binary. Worker-repo PR #507 (private — owner-only).

### Evidence — e-28 / inv-33 (coding, smoke#107 ACCPROBE-R6)

- Collection items: `report.json` (success/completed), `runtime.log`,
  **`handoff.json`**, **`objects.bundle`**
  (`194826e25ace58ab0efd61177e7ac72c6b95f7cb..23bf539eea15b3e0eb01d41c0582d87f0c73651c`).
- Produced commit `23bf539` imported coordinator-side and pushed as `work/w-28`;
  change request created on the private acceptance repository — **PR #121**
  (private — owner-only) — containing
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

---

## Run log — 2026-12-06 (continued): rui ingest against the live v0.4 store

Runbook item "rui ingest — v0.4 store への rui sync 未実施" (G3) —
executed this session. **Result: FAIL — a contract-strictness divergence
between the producer and rui 0.1.0's wire validator, recorded verbatim
below.** Nothing was committed to the rui index and no logical writes were
issued against the coordinator store — every command ran a read-path query.
The store is still opened read-write by `SqliteStore::open` (whose `init`
runs `PRAGMA journal_mode=WAL`), so `-wal`/`-shm` sidecars and journal-mode
stamps are possible filesystem effects of the open itself:
`workloop.db-wal`/`-shm` are present on the host post-run, owned
`taisan:taisan` like the store (whether this run created or merely updated
them is not distinguishable — coordinator ops share the same open path).
Running all probes as the `taisan` user keeps any such sidecar
owner-consistent with the store.

### Binary surface

- `evidence export` is exposed by `/opt/taisan/current/bin/taisan`
  (`current -> v0.4.0`, the v0.4.1-candidate dist redeployed Dec 5).
  `taisan` has no `--version` flag; the export surface itself
  (`taisan evidence export --help`, and a live `--limit 2` probe below)
  confirms the candidate.
- `/opt/taisan/bin/` (the legacy dir named in the runbook example)
  contains **no `taisan-cli`** — `fixture-worker-diff`,
  `mint-review-token`, `public-issue-selector`, `rui` (= `rui 0.1.0`),
  `taisan` (stale v0.3.0), `workloop-fixture-worker`. The runbook's
  `--bin /opt/taisan/bin/taisan-cli` and `--config
  /home/taisan/config/coordinator.toml` paths both do not exist on this
  host.
- rui adapter invocation shape (`/home/taisan/src/rui/src/source.rs`,
  `ProcessSource::call`): `<bin> --config <config> evidence export
  --limit N [--after A | --cursor C]`, plus `evidence artifact --id I
  --sha256 D --output P` per `available` descriptor. Consequences
  confirmed against the deployed CLI:
  - `--config` is the taisan **JSON installation config**
    (`workloop.config.json`), not the TOML profile — the coordinator ops
    convention `taisan --db <db> --config workloop.config.json` applies.
  - rui never passes `--db`; the spawned `taisan` resolves the default
    `workloop.db` relative to rui's **working directory** ⇒ `rui sync`
    must be run with cwd `/home/taisan` (the store's directory).
- Probe (cwd `/home/taisan`, user `taisan`): `taisan --config
  /home/taisan/workloop.config.json evidence export --limit 2` →
  `status: accepted`, `command.actor: "human:actor-shimpeiws-vps"`,
  `snapshot_seq 9974`, `installation_id
  store-6fd56751-d931-4af1-a4f8-1b6a2254c80c`, `store_epoch
  epoch-1869be2e-d198-4723-99f5-85aad3b478f9`.

### Setup and sync attempt

- `rui init --home /home/taisan/rui` → `answered` (home layout created).
- `rui source add taisan --home /home/taisan/rui --id taisan --bin
  /opt/taisan/current/bin/taisan --config
  /home/taisan/workloop.config.json` → `answered`; registration recorded
  in `/home/taisan/rui/config.toml`.
- `rui sync --home /home/taisan/rui --source taisan` (cwd `/home/taisan`,
  user `taisan`): **exit 2**, stdout empty, stderr verbatim:

  ```
  error: source response failed wire validation: InvalidField
  ```

- Staging retained six raw page receipts under
  `/home/taisan/rui/staging/1796533581750-1383480-0/pages/0000..0005.json`:
  all `status: accepted`, one snapshot `ev-snap-b642a5568e49276d` at
  `snapshot_seq 9974`, `retained_from_seq 1`, `after_seq null`,
  entities+links per page 100/100/100/100/100/95 (595 records total);
  page 0005 is terminal (`checkpoint` set, `next_cursor` null). The
  `receipts/` dir is empty ⇒ every per-page fetch passed
  `decode_and_validate_export` and was staged; the abort landed in the
  post-fetch batch check (`sync.rs` → `protocol::validate_page_sequence`
  → `classify_validation`), before `promote_pages`, artifact fetch, and
  commit.
- `rui status --home /home/taisan/rui --source taisan` after the failure
  (verbatim, abridged): `"synced": false`, `"checkpoint": null`,
  `"coverage": {"rows": []}`, warning `"committed index has content but
  no source state — checkpoint unavailable"`. No `item_count` exists —
  nothing was ingested.

### Failing rule — revision-gap vs emitted-record contradiction

The whole export contains exactly two declared gaps, both on page 0004,
both scoped to `finding:occ-round-29293cbe-5787-4c3f-b0e2-714ae783361f-000000`
revision `r1` (verbatim):

```json
[
  {
    "code": "not_recorded",
    "evidence_class": "body",
    "reason": "the sealed occurrence records no severity classification",
    "scope": {"kind": "revision", "record": {"revision": "r1", "source_id": "finding:occ-round-29293cbe-5787-4c3f-b0e2-714ae783361f-000000"}}
  },
  {
    "code": "not_recorded",
    "evidence_class": "relation",
    "reason": "no invariant binding is recorded for finding occurrences; a finding_violates_invariant link is never inferred",
    "scope": {"kind": "revision", "record": {"revision": "r1", "source_id": "finding:occ-round-29293cbe-5787-4c3f-b0e2-714ae783361f-000000"}}
  }
]
```

The same page emits that exact revision as a `finding_occurrence` entity
whose `payload.body` is non-null (`"finding(fixture): unversioned marker
file — content is a raw timestamp and cannot be reviewed for intent; pin
it to a deterministic value"`), `category: null`, `invariants: []`,
`work_id: w-23`.

- rui 0.1.0 (`/home/taisan/src/rui/src/protocol/validate.rs`
  `validate_page_sequence`): a revision-scope gap on an **emitted**
  record is valid only when the gap's class equals
  `absent_evidence_class(body)`, which yields `body` (finding
  `payload.body` null) or `intent` (work `intent` null) — `relation`
  never qualifies. The emitted r1 lacks neither → `require(... ==
  Some(class), InvalidField)` fails → the sequence is rejected.
- Producer (`crates/workloop-store/src/evidence.rs` `finding_gaps`):
  deliberately declares, on each finding's `r1`, a `body`-class gap when
  severity is unrecorded ("the sealed occurrence records no severity
  classification") and an unconditional `relation`-class gap ("no
  invariant binding is recorded for finding occurrences; a
  finding_violates_invariant link is never inferred") — declared
  coverage, not absent-field gaps.
- The repo's own frozen semantic validator
  (`crates/workloop-evidence-protocol/src/validate.rs`) only *requires*
  the mandatory gap when the field is absent (`MissingEvidenceGap`) and
  treats `relation`-class revision gaps as unresolved-endpoint markers —
  it does **not** reject extra declared gaps on emitted revisions, so
  this export passes the in-repo contract check.
- Net effect: any export containing at least one finding occurrence is
  un-ingestible by rui 0.1.0 — the store's single finding occurrence
  (w-23's sealed review) aborts every full export. Which side owns the
  fix is a contract-reading question for the owner: the producer emits
  gaps the freeze does not require (and `body` arguably misnames a
  `category` absence; `relation` gaps are contractually for missing
  endpoints, of which an empty `invariants` list has none), while rui
  enforces a contrapositive the in-repo validator does not. Recorded as
  a real interop defect, not a missing prerequisite — no fix attempted
  per task constraints.

### Item counts — exported wire vs store

The wire (6 accepted pages, never committed to the index):

| Entity | revisions | distinct ids |
|---|---|---|
| work | 118 | 28 (w-1..w-28) |
| execution | 239 | 28 (e-1..e-28) |
| invocation | 93 | 33 (inv-1..inv-34, **inv-29 absent**) |
| review_round | 11 | — |
| repair_attempt | 4 | — |
| outcome | 27 | — |
| finding_occurrence | 2 | 1 |
| links | 101 | — |
| artifact descriptors | 479 entries | 477 distinct `event:N` ids |

Store reconciliation: `taisan work-list` = 28 works — matches the
export's 28 distinct work_ids.

Identity spot-checks (export ↔ store/`work-list`):

- e-28 (w-28, the Pi-custody execution): highest exported revision `r14`
  state `pending`; store shows w-28 `phase: paused` (parked
  `waiting/ci`, a non-terminal state ⇒ `pending` in the export state
  space). inv-33/inv-34 exported `pending r1 → passed r2` — consistent
  with the run log (coding collected, invariant_check completed).
- e-23 (w-23): terminal exported revision `r26` `passed`; store shows
  `outcome.state: succeeded` at `recorded_seq 9222`.
- `execution_has_invocation` links: e-28 → inv-33, inv-34; e-23 →
  inv-24..inv-28; e-24 has **no** invocation link and only `pending`
  revisions — consistent with inv-29's absence from the export (id
  plausibly allocated to a never-launched invocation), recorded as an
  observation; the store's raw records were not enumerated further.

Disposition: the rui ingest item is **EXERCISED and FAILING** — the
read-only export surface works end-to-end over the real store (6 pages,
595 records, 477 artifact descriptors), and the abort is a specified,
reproducible contract failure at rui's batch validator, not an
environmental or missing-prereq failure. Owner adjudication: the defect
is rui-side — tracked as **ttbc-dev/rui#79**.

### Downstream reachability — agent-level rui use

The intended consumer is "a human or an agent" invoking
`rui history|recall|explain` during investigation/repair
(`docs/proposal-rui-evidence-export.md`; the proposal explicitly adds no
callback from ship/review/converge, and no taisan crate invokes rui).
coding-worker carries no rui references anywhere — `origin/main`, the
deployed dist at `/usr/local/coding-worker/dist`, and the VPS source
mirror all searched clean — so agent-level use is the only path, and it
is doubly unreachable today:

1. **Empty index** — with sync failing, the committed index is zero and
   every rui query answers `unanswerable` by design.
2. **Binary unreachable** — `/opt/taisan/bin/rui` sits on the host
   rootfs; the contained worker's mount plan binds `/usr /bin /sbin
   /lib /lib64` plus argv-derived paths only, so `/opt` is invisible
   inside the sandbox and the binary cannot be invoked from a contained
   launch at all.
