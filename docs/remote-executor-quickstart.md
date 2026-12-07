# Remote executor quickstart — one static Linux endpoint (v0.4)

Status: reference quickstart for #385. It packages the environment
recipe pinned by #373
([remote-execution-environment-selection.md](remote-execution-environment-selection.md)),
the reference endpoint of #377
([remote-executor-endpoint.md](remote-executor-endpoint.md)), and the
placement contract of #379/#380
([remote-executor.md](remote-executor.md),
[executor-transport-contract.md](executor-transport-contract.md)) into a
runnable minimal remote setup: one coordinator host driving one static
Linux executor endpoint over restricted SSH. No Docker, no paid
infrastructure, no cloud account, no private repository.

Evidence boundary: every configuration key, refusal class, and wire
behavior named here is read from the shipped tree. The composed remote
path is proven in-process by
`crates/workloop-cli/tests/executor_interchange.rs`. On the revision
this document was written against, the following were additionally
exercised live on a macOS arm64 coordinator: the example record parses
and `submit`/`run` dispatch the remote-bound request; `endpoint.toml`
boots a real `serve` (incarnation + socket); the §4.5 derivation
reproduces `endpoint_identity_digest` byte-for-byte; and a real
authenticated session over the forced-command's local twin reached
`prepare` and the endpoint's typed `start` refusal
(`capability_missing`, no bwrap on macOS) and `configuration_mismatch`
under a deliberately mismatched profile. Not exercised live: the ssh
hop itself, a Linux contained launch, collect/acknowledge, and the
Lima provisioning — the interchange test covers the protocol in
process; the rest is marked documented-not-run (§2, §11). Audience: an
operator on a memory-constrained Mac or Linux host.

## 1. What this sets up

```
coordinator host (macOS or Linux)              endpoint (Linux)
┌───────────────────────────────┐   ssh -T    ┌──────────────────────────────┐
│ taisan (workloop-cli)          │  -o Batch  │ authorized_keys forced cmd:  │
│   workloop.config.json         │  Mode=yes  │   taisan-executor connect    │
│   placement {endpoint, roles}  │ ─────────► │     │ (stdio↔unix socket)      │
│   endpoint/coordinator .cred   │   framed   │     ▼                        │
│   ssh client + dedicated key   │   channel  │   taisan-executor serve      │
└───────────────────────────────┘            │     state_root, one slot,    │
                                             │     worker_argv, bwrap       │
                                             └──────────────────────────────┘
```

Two independent filesystems and two independent transports: the only
bytes that cross are the framed executor channel inside the ssh session
— a mutual-MAC handshake, `hello` binding, then the fixed operations
(`prepare`, `start`, `observe`, `request_stop`, `collect`,
`acknowledge`). `mounts: []` in the guest recipe and the absence of any
mount/share flag in the ssh invocation keep the no-shared-filesystem
postcondition: artifacts and inputs move over the transport, never an
ambient mount or shared store. Forced-command SSH is the reference
transport — the only `kind` the placement contract admits — precisely
because it adds no new remote command surface (contract §3).

Nothing else runs: no daemon beyond the single `serve` helper, no
broker, no container runtime.

## 2. Platforms and resource cost

| Coordinator host | Endpoint | Status |
| --- | --- | --- |
| macOS, Apple Silicon (arm64) | Lima `vz` guest, Ubuntu 24.04 minimal, 1 CPU / 1 GiB / 10 GiB | **Tested** — recipe and memory figures measured on macOS 26.7.1 (#373) |
| macOS, Apple Silicon | native Linux machine B (§9) | Documented — same ssh transport; unverified end-to-end |
| macOS Intel | any | **Unverified** — vz is arm64-only; no recipe is pinned |
| Linux | Lima/QEMU or native Linux endpoint | Documented, not measured — `kind: "ssh"` transport is identical |

Measured cost of the guest endpoint on the tested host (per #373):
idle guest ≈100 MB resident plus compressed pressure; 1 GiB is the
measured floor (512 MiB OOM-kills a 400 MB working set), and under vz
the configured memory is a cap, not a reservation — an idle 1 GiB guest
costs far less than 1 GiB. `serve` itself is one small static binary;
the guest filesystem holds only the binaries, two credential files, the
endpoint TOML, and its `state_root`. The coordinator's footprint is
unchanged from the local-only installation.

The vz guest shares the host's CPU and memory: it moves work inside the
same budget rather than offloading it — the transport semantics, not the
compute, are what the Mac recipe exercises (see §9 for the second
machine).

## 3. Preflight

Run before bootstrap; every failure here is cheaper than a
mid-bootstrap abort.

| Check | Command / condition |
| --- | --- |
| Coordinator: `taisan` built or installed | `"$TAISAN" --help` (`TAISAN` set in §4.2) exits 0 and prints usage; record the version with `"$TAISAN" --version` |
| Coordinator: ssh client | `ssh -V` (OpenSSH; `BatchMode` required) |
| Coordinator: python3 (digest derivation) | `python3 --version` |
| macOS coordinator: Lima installed | `limactl --version` (`brew install lima`) |
| Guest/endpoint: `git` | needed for managed workspace materialization |
| Guest/endpoint: `bubblewrap` + AppArmor profile | only for `taisan-reference-v0.1` (§7) |
| Endpoint: `taisan-executor` (+ worker binary) built for linux/aarch64 or linux/x86_64 | §4.1–4.2 |
| Both: credential files staged, mode 0600, owner = the account that reads them | §4.3 |
| Coordinator: `worker_dispatch` section present | remote dispatch requires it; absent = `placement_unavailable` (§4.6) |

## 4. Bootstrap

One time per installation. Placeholders: `<guest-user>` is the endpoint
account (Lima's default is the host username); `<operator>` is the
coordinator account. Example files live in `docs/examples/v0.4/`.

### 4.1 Environment recipe (macOS coordinator)

The packaged recipe is `docs/examples/v0.4/lima-taisan-exec.yaml` — the
#373-pinned `vz` recipe plus `git` in the provision script (the endpoint
materializes `work/<id>` from a git bundle; the minimal cloud image
ships no git). The pinned values that matter: `mounts: []` (no ambient
share), 1 CPU / 1 GiB / 10 GiB, no containerd, no rosetta, headless.

```bash
brew install lima
limactl create --name taisan-exec docs/examples/v0.4/lima-taisan-exec.yaml
limactl start taisan-exec          # first boot ≈60 s after provisioning
limactl shell taisan-exec          # all guest-side commands run here
```

The recipe's AppArmor profile is the scoped fix for Ubuntu 24.04's
default userns restriction — required for `bwrap`, which the contained
`taisan-reference-v0.1` profile launches under.

On a native Linux endpoint or Linux coordinator host, skip Lima
entirely: the rest of this section is identical (§9).

### 4.2 Build and stage the binaries

Coordinator host (this machine):

```bash
cargo build --release -p workloop-cli --bin taisan
# smoke only:
cargo build --release -p workloop-fixture-worker
# real recipe only:
cargo build --release -p taisan-worker-claude
```

Pin the freshly-built coordinator binary for the rest of this run —
later commands must exercise *this* revision, not whatever `taisan`
may already sit on `PATH` (e.g. a package-manager install):

```bash
export TAISAN="$PWD/target/release/taisan"
"$TAISAN" --help    # preflight: usage prints, exit 0
```

Endpoint binaries — build for the endpoint's architecture
(aarch64-linux for the Lima guest; cross-build or build inside the
guest/`limactl shell`):

```bash
cargo build --release -p workloop-executor          # taisan-executor, taisan-verifier
cargo build --release -p workloop-fixture-worker    # smoke
cargo build --release -p taisan-worker-claude       # real recipe
```

Stage on the endpoint under the endpoint account — no root required:

```bash
install -d ~/taisan/{bin,creds,state}
install -m 0755 taisan-executor   ~/taisan/bin/
install -m 0755 taisan-verifier   ~/taisan/bin/   # only for remote verification
install -m 0755 workloop-fixture-worker ~/taisan/bin/   # or taisan-worker-claude
```

The coordinator also stages its `worker_argv` binary locally (the
example record names `/home/operator/bin/workloop-fixture-worker`) — it
is the `describe` probe argv and the local-role launch path.

### 4.3 Bootstrap credentials

Two directional secrets, generated once, staged on **both** sides — the
endpoint reads them from its configured files; the coordinator resolves
them through the `file:` credential references in its placement
descriptor. They never appear in argv, env, logs, or the config itself.

```bash
umask 077
mkdir -p ~/.config/taisan/executor            # coordinator side
openssl rand -hex 32 | tr -d '\n' > ~/.config/taisan/executor/endpoint.cred
openssl rand -hex 32 | tr -d '\n' > ~/.config/taisan/executor/coordinator.cred
chmod 600 ~/.config/taisan/executor/*.cred
```

Copy both files to the endpoint (`~/taisan/creds/`, mode 0600, owned by
`<guest-user>`).

**Byte-identity rule:** the coordinator's `file:` provider reads the
raw bytes; the endpoint's loader trims surrounding ASCII whitespace.
A trailing newline therefore produces a *different* credential on each
side and every session dies at the handshake's MAC check with
`endpoint_auth_failed` — generate without trailing whitespace (the
`tr -d '\n'` above), keep content ≤4096 bytes. A `file:` credential
reference also requires a regular file owned by the effective user with
`mode & 0o077 == 0`; anything looser is a typed provider refusal, not a
silent read.

### 4.4 Endpoint configuration

Copy `docs/examples/v0.4/endpoint.toml` to `~/taisan/endpoint.toml` on
the endpoint and substitute `<guest-user>`. Every key is mandatory
unless commented; unknown keys are refused (`deny_unknown_fields`).
`installation_id`, `endpoint_id` are operator-chosen identity strings
that must match the coordinator's placement descriptor verbatim.
`isolation_profile_id` must equal the coordinator's
`worker_isolation_profile` — the pairing rule every remote dispatch is
checked against (§7.3). The example ships the deterministic fixture
Worker and the contained `taisan-reference-v0.1` profile — the only
production-legal profile id; the contract-harness `fixture-worker-v0.1`
is refused at the coordinator's run boundary, and a coordinator pinned to
it is refused at the run boundary — the pairing is unreachable in
practice.

### 4.5 Restricted SSH and the identity digest

On the coordinator, mint a dedicated key and a Host block
(`ssh-config.example`):

```bash
ssh-keygen -t ed25519 -f ~/.ssh/taisan_executor_ed25519 -N ''
```

Append `authorized_keys.example` (with the pubkey substituted) to the
endpoint account's `~/.ssh/authorized_keys`. The line pins
`restrict,command="... taisan-executor connect --config
~/taisan/endpoint.toml"`: the key may run exactly the stdio↔socket
bridge, nothing else.

For the Lima guest the sshd peer is `127.0.0.1` on the instance's
forwarded port — read it from `limactl list` or `limactl show-ssh
taisan-exec` — and put it in both the ssh `Port` and the placement
`port`. For a native Linux endpoint, `host`/`port` are its sshd address
(or another `Host` alias).

Derive the endpoint identity digest — the authenticated principal the
placement descriptor pins — from the endpoint credential:

```bash
python3 - <<'PY'
import hashlib
data = open("endpoint.cred", "rb").read().strip()
print(hashlib.sha256(b"taisan.executor.endpoint-identity.v1\0" + data).hexdigest())
PY
```

This is byte-exact `endpoint_identity_digest` (`ENDPOINT_IDENTITY_DIGEST_TAG`
+ trimmed credential bytes, lowercase hex — contract §2). A wrong value
is not subtle: every session dies at the hello check with
`endpoint_mismatch`. Keep the credential itself out of the
digest's derivation — the file's *bytes* go in, the digest is all the
descriptor holds.

### 4.6 Coordinator installation record

The installation record (`--config`, JSON) gains a `placement` section;
the remote path also requires `worker_dispatch` — the complete
bound-request transport is the only remote dispatch path, and a
remote-bound role without it refuses `placement_unavailable`.

```json
"worker_isolation_profile": "taisan-reference-v0.1",
"worker_dispatch": {
  "source_path": "/abs/path/to/local-checkout",
  "budget": { "max_turns": 200, "max_report_bytes": 1048576,
              "max_log_bytes": 33554432, "max_verification_commands": 8,
              "max_continuation_refs": 4 }
},
"placement": {
  "schema_version": 1,
  "endpoint": {
    "installation_id": "inst-quickstart",
    "endpoint_id": "ep-linux-1",
    "kind": "ssh",
    "host": "taisan-exec",
    "port": 60022,
    "expected_identity_digest": "<digest from §4.5>",
    "endpoint_credential_ref": "file:/home/operator/.config/taisan/executor/endpoint.cred",
    "coordinator_credential_ref": "file:/home/operator/.config/taisan/executor/coordinator.cred",
    "allowed_protocols": ["taisan.executor/1"]
  },
  "roles": { "coding": "remote" }
}
```

`docs/examples/v0.4/workloop.config.json` is the full deterministic
record (fixture adapter — no model, no GitHub). Notes:

- `host` is passed verbatim to `ssh -p <port> <host>` — a `~/.ssh/config`
  Host alias (recommended), a DNS name, or an IPv4 literal. IPv6 is
  refused.
- `endpoint_credential_ref`/`coordinator_credential_ref` are provider
  references (`env:`/`file:`/`command:`), never values.
- `worker_dispatch.source_path` must be a local git checkout — the
  remote workspace is seeded from its exported source bundle. For the
  smoke, `git init` a directory and make one commit (§6 step 3 — a
  base revision must resolve).
- Unknown keys anywhere in `placement` are refused at the dispatch
  boundary with a bounded config error — a misspelled role never
  silently degrades the policy.
- The `selector` section in the example enables deterministic
  `propose --snapshot` admission (§6); omit it to refuse selector
  admission.

## 5. Start, check, status, stop

**Guest lifecycle** (macOS coordinator): `limactl start|shell|stop
taisan-exec`; `limactl list` shows the forwarded ssh port.

**Endpoint service** — `serve` is the durable helper; it must outlive
every ssh session (incarnation identity and receipts live in its state
root). Foreground for the first boot:

```bash
taisan-executor serve --config ~/taisan/endpoint.toml
# stderr: "taisan-executor serve: incarnation <id> on <socket path>"
```

For durability install `taisan-executor.service` as a systemd *user*
unit (`systemctl --user enable --now taisan-executor`, plus
`loginctl enable-linger <guest-user>` for boot persistence). A `serve`
restart mints a new incarnation — in-flight remote work survives as
durable records; reconnects rebind honestly (contract §5).

**Check** (endpoint side): `test -S ~/taisan/state/executor.sock`;
`systemctl --user status taisan-executor` or the serve stderr line for
the incarnation. There is no standalone ping — the real check is the
first remote dispatch's handshake, which surfaces typed refusals on
failure (`endpoint_mismatch`, `configuration_mismatch`, …).

**Check** (coordinator side): `"$TAISAN" --db <db> --config <record>
work-list` validates the record parses; the first `run` pass exercises
the session.

**Stop**: coordinator first — let passes finish collecting (§10);
endpoint — `systemctl --user stop taisan-executor` or interrupt the
foreground `serve`; guest — `limactl stop taisan-exec`. Stopping is
safe mid-flight: stop intents and receipts are durable before effects.

## 6. The deterministic smoke

No model, no network, no GitHub write: the `fixture` host adapter plus
`workloop-fixture-worker` — deterministic reports, and the Worker runs
*contained* under `taisan-reference-v0.1` (the only profile a
coordinator `run` accepts; the contract-harness `fixture-worker-v0.1`
is refused there). Both sides must have `bwrap` — on a macOS
coordinator the endpoint side inside the Lima guest has it and only
remote-bound roles ever launch on the coordinator, so no local
containment primitive is needed.

1. Coordinator record: `docs/examples/v0.4/workloop.config.json`
   (`roles.coding = "remote"`).
2. Endpoint: `endpoint.toml` as shipped — fixture `worker_argv`,
   `taisan-reference-v0.1`.
3. `git init /abs/path/to/local-checkout` then give the scratch repo a
   committer identity *inside that repo* and commit:
   `git -C <it> config user.name smoke && git -C <it> config
   user.email smoke@localhost && git -C <it> commit --allow-empty
   -m init` — `source_path` must resolve a base revision, or dispatch
   refuses `request.base_unavailable` before any session is attempted.
   The repo-local `git config` calls are required on a clean machine:
   `git commit` fails without an identity and you should not rely on a
   global one existing.
4. `"$TAISAN" --db smoke.db --config workloop.config.json submit
   --intent "remote smoke"` → a `work_id`.
5. `"$TAISAN" --db smoke.db --config workloop.config.json run --ticks 4
   --interval 5` — one pass dispatches remote Coding (session open →
   `prepare` → `start`), later passes collect the report and artifacts
   (`observe`/`collect`/`acknowledge`).
6. Observe: `"$TAISAN" ... work-detail --work <id>` shows the request's
   `executor`, endpoint binding, and liveness — `refused` rows carry
   the typed refusal class (coordinator-side `request.*` classes, or
   the endpoint's typed reason such as `configuration_mismatch` /
   `capability_missing`); a completed run shows the collected report
   and the produced commit. The endpoint's `state_root` drains its
   records after acknowledge.

Expected outcome: the Coding Invocation runs on the endpoint and its
report/artifacts are collected back to the coordinator. Honest negative
rows to probe deliberately:

- pin `verification: "remote"` while the endpoint omits
  `[verification]` → `verify-task/1` refuses `capability_missing`;
- pin a different `worker_isolation_profile` on either side → every
  remote dispatch returns terminal `configuration_mismatch` (§7.3);
- stop `serve` or point `host` at nothing → `placement_unavailable`
  (session open fails before any operation).

Selector composition, deterministic: `"$TAISAN" ... propose --snapshot
docs/examples/v0.4/selector-snapshot.json` admits the snapshot's
proposal through the same `submit` path (the `selector` section must be
present). The admitted Work then waits on the fixture adapter's
source-refresh read — the fixture host answers only issues it has been
seeded with, so admission is the deterministic part of this exercise.

For the all-remote smoke — every role plus verification remote under
containment — pair `workloop.config-all-remote.json` with
`endpoint.toml`'s `[verification]` section uncommented. Review and
InvariantCheck launch read-only under real containment, still
deterministic (the fixture Worker emits its report, no model call).

### 6.1 A second smoke: fresh-db placement rules

Two operational rules apply whenever a new coordinator database runs
against an installation or endpoint that already served a run. Both
were hit live during the v0.4 acceptance runs; neither is a defect,
but the published procedure must name them.

**One database per directory (the custody root is the db's parent).**
The coordinator's store-backed state root — workspaces, artifact
custody, collected bodies — always resolves to the db file's parent
directory. `--state-dir` does not relocate it; it steers only
intake/init/check path resolution. Placing a second `--db` beside an
earlier one (e.g. `--db /tmp/p1.db` next to `/tmp/acc-b.db`) makes the
two runs share custody: the second run's first artifact collection
fails `invalid/ref_conflict` because the produced artifact ref is
already claimed. Keep every smoke db inside its own directory:

```bash
mkdir -p /tmp/smoke-2
"$TAISAN" --db /tmp/smoke-2/smoke.db --config workloop.config.json run
```

**Archive endpoint request records between fresh databases.** A fresh
coordinator db re-mints request ids from `e-1:inv:0`. The endpoint's
durable `requests/` records from earlier runs survive, so the first
remote `prepare` is refused `conflicting_replay` and the execution
parks `paused` on `request.placement_unavailable` pending an operator
decision. Move the stale records aside on the endpoint, then resume:

```bash
# on the endpoint host — records are sealed evidence, archive, don't delete
mkdir -p ~/taisan/state/requests-archived-$(date +%Y%m%d)
mv ~/taisan/state/requests/* ~/taisan/state/requests-archived-$(date +%Y%m%d)/

# on the coordinator
"$TAISAN" --db <db> --config <config> resume \
  --work <w> --execution <e> --expected-version <v>
```

Only archive records whose owning runs have settled — every record in
`requests/` is an acknowledged/terminal leftover from a finished
coordinator db. Never move a record that could still be in flight
(uncollected work, a live `--interval` run on another db): archiving an
in-flight record orphans its durable receipt and the collection replay
loses its binding. When in doubt, leave it — a stale record only costs
one `conflicting_replay` pause.

The same collision fires between two *live* databases dispatching to
one endpoint — a second concurrent coordinator re-mints the same
request ids. Run concurrent live arcs against separate endpoints, or
accept the `conflicting_replay` pause and resume after archiving.

**Related operational notes** (also observed live; `resume` recovers
each):

- A remote `start` can be refused `input_invalid` or `limit_exceeded`
  on first dispatch — the endpoint's describe-probe has a ~5 s bound
  and the endpoint holds a single execution slot whose release can lag
  the collection acknowledgement. `resume` redispatches cleanly.
- The coordinator's local git mirror must observe a produced head
  before review mints; a `placement_unavailable`/`stale` pause on the
  review mint is cured by `git -C <mirror> fetch origin` + `resume`.
- On Endpoint A (the Lima guest) the executor is a manual process —
  restart `taisan-executor serve` on the staged binary before any
  guest-bound dispatch and note the fresh incarnation id.

## 7. Placement profiles

`placement.roles` maps `coding | fix | invariant_check | review` to
`local` (default) or `remote`; `placement.verification` is the separate
verification target (#379). Two shapes cover the milestone's modes;
both ship as complete records under `docs/examples/v0.4/`.

### 7.1 Review-first (Mode A)

`workloop.config-review-first.json`: `roles.review = "remote"`, the
other roles local. Remote Review requires the endpoint's
`workspace_read_only` capability — the contained profile
`taisan-reference-v0.1` on both sides, with `bwrap` present on the
endpoint **and** on the coordinator (the local roles launch contained
too). On a Linux coordinator host this is the full mixed mode.

**On macOS there is no bwrap** — a local role under
`taisan-reference-v0.1` refuses at the containment gate, so the mixed
shape cannot run: a Mac coordinator drives either the smoke (§6 —
remote-bound roles only; a Work whose lifecycle reaches a local role
stops there on the gate's typed refusal) or all-remote (§7.2). This is
a structural constraint of the shipped profile registry, not a recipe
limitation.

### 7.2 All-remote (Mode B)

`workloop.config-all-remote.json`: all four roles remote plus
`"verification": "remote"`. The endpoint needs
`endpoint.toml` — the contained profile for the read-only
roles — and its `[verification]` section (`verifier_argv`,
`egress_allowlist`, optional `toolchain`/`caches`) or every
`verify-task/1` refuses `capability_missing`. This mode needs no local
containment primitive on the coordinator, so it is the only
contained-profile mode a macOS host can drive. `invariant_set` must be
declared or InvariantCheck refuses `request.invariant_set_missing`
before any session.

### 7.3 Profile pinning — the `configuration_mismatch` refusal

The coordinator stamps every remote launch with its own resolved
profile (`worker_isolation_profile` → `launch_config.profile_id`); the
endpoint's `prepare` refuses `configuration_mismatch` — terminal, every
dispatch — when that differs from its configured
`isolation_profile_id`. The pairing rule is therefore load-bearing:

| Refusal | Cause | Fix |
| --- | --- | --- |
| `configuration_mismatch` — "launch profile differs from the endpoint's configured profile" | `worker_isolation_profile` ≠ endpoint `isolation_profile_id` | Make the two strings equal; the endpoint-side fix is a config re-bind (restart `serve`), the coordinator side is a record edit. Either is fine — a re-bind keeps identity, credentials, and state root. |
| `configuration_mismatch` — "launch_config_digest does not cover the launch_config" | tampered/stale launch config | not reachable through honest config; investigate |
| `endpoint_mismatch` (session) | `installation_id`/`endpoint_id` differ, or digest ≠ `endpoint_identity_digest(endpoint.cred)` | match the identity strings; re-derive per §4.5 |
| `endpoint_auth_failed` / `coordinator_auth_failed` (session) | credential bytes differ between the two sides | re-stage byte-identical files (§4.3 byte-identity rule) |
| `capability_missing` | role needs `workspace_read_only`/`artifact_verification` the endpoint doesn't declare, or the endpoint's profile primitive (`bwrap`) isn't installed there | contained profile / `[verification]` section / install bwrap |
| `placement_unavailable` | no endpoint descriptor, `worker_dispatch` absent, cred ref unresolvable, or session open fails | §4.6, §4.3, §5 |

A coordinator whose local isolation profile *cannot* match the
endpoint's (e.g. a coordinator record left at one profile after the endpoint's
config was re-bound to the other) gets this refusal on every remote
dispatch — diagnose the pair, not the transport.

## 8. The separately-authorized real recipe

The smoke above proves the transport end-to-end. The real recipe —
real host adapter, real Worker — requires separate authorization (real
model calls, real repository writes) and belongs to the acceptance
scope of #386. What changes:

| Knob | Smoke | Real |
| --- | --- | --- |
| Coordinator `adapter`, `host_actors`, `host_credentials` | `fixture` | `github` + real actors + `credential_ref`s |
| Coordinator `worker_argv` | fixture worker | `taisan-worker-claude --runtime claude` |
| Coordinator worker fields | absent | `worker_credential_ref`, `worker_provider_config`, `worker_model_api_hosts` |
| Coordinator `source_path` | scratch git repo | real repository checkout |
| Coordinator `allowed_effects` | `host_write: false` | per policy |
| Endpoint `worker_argv` | fixture worker | `taisan-worker-claude` |
| Endpoint `isolation_profile_id` | `taisan-reference-v0.1` | `taisan-reference-v0.1` (unchanged) |
| Endpoint `worker_model_api_hosts` | absent | `["api.anthropic.com"]` — the launch's declared hosts must be a subset |
| Selector | `propose --snapshot` / omitted | `public-issue-selector` via `[intake.selector]` |

**The §7 boundary path (#562):** when the coordinator's worker egress
is configured, a remote launch declares `runtime_auth_mount: true` and
the `model_api_hosts` set in its launch configuration. The coordinator
resolves `worker_credential_ref` at dispatch and delivers the secret
as a `credential/1` session message between `prepare` and `start`; the
endpoint stages it mode-0600 bound to `launch_config_digest` and
mounts it read-only — the secret never enters argv, receipts, or logs.
The provider contract (`taisan.worker.bindings/1`) crosses as a
digested `provider` prepare item and is re-validated endpoint-side at
launch. Declared hosts must be a subset of the endpoint's
`worker_model_api_hosts` allowlist — an unlisted host refuses at
prepare with `capability_missing`, and the `worker_model_egress`
capability is only declared when the allowlist is configured and the
profile carries a sandbox primitive. A granted launch gets a
per-Invocation CONNECT proxy plus the in-sandbox `__sandbox-relay`;
egress and the runtime-auth mount are containment mechanisms — a
profile without a sandbox primitive refuses a launch declaring either
at prepare with `capability_missing`. Deploy-time requirements on the
endpoint host:
the `taisan-worker-claude` binary and the `claude` runtime must be
present, and the endpoint's `worker_model_api_hosts` must list the
model API host the runtime calls.

Preflight the boundary as a pair before relying on it: a partially
configured boundary fails closed, but at prepare time, not at install
time. `worker_credential_ref` without a contained endpoint profile, or
declared hosts the endpoint's `worker_model_api_hosts` does not list,
both refuse `capability_missing` at prepare — so check the endpoint
profile carries a sandbox primitive and the allowlists line up on both
sides. Hosts-only configuration (egress without a runtime credential)
is legal: `runtime_auth_mount` simply stays false.

## 9. Pointing at a second Linux machine

The same executor setup serves any ssh-reachable Linux host — the Mac
recipe is a stand-in, not a special case. On machine B:

1. Stage `~/taisan/` exactly as §4.2–4.4 (binaries built for B's arch,
   the *same* two credential files, the same `endpoint.toml` shape —
   identity values may stay identical because identity is the
   credential+config pair, not the host).
2. Append the coordinator's dedicated pubkey to B's
   `~/.ssh/authorized_keys` with the same forced-command line.
3. Coordinator: change only `placement.endpoint.host`/`port` (or add a
   second `Host` alias and name it). `expected_identity_digest` is
   unchanged while the endpoint credential is unchanged.
4. Profile pinning applies identically (§7.3).

Retargeting back and forth is a two-field edit; endpoint state roots
are per-machine and independent — each endpoint's receipts and WIP live
in its own `state_root`.

## 10. Teardown and cleanup — WIP-preserving order

Never destroy the endpoint while it might hold uncollected work. The
order is load-bearing:

1. **Drain the coordinator**: run `"$TAISAN" ... run` passes until
   `work-list`/`attention` show no remote-bound Work pending
   collection, and `work-detail` shows remote executor rows at
   terminal state (collected + acknowledged). Acknowledgement tombstones
   authorize the endpoint to reclaim the records.
2. **Stop the endpoint helper**: `systemctl --user stop
   taisan-executor` (or interrupt `serve`). Durable state — receipts,
   stop proofs, unacknowledged records — survives in `state_root`.
3. **Stop the guest**: `limactl stop taisan-exec`. All guest memory is
   released; the disk (and `state_root`) persist.
4. **Delete only when empty**: `limactl delete taisan-exec` removes the
   guest disk entirely — do this only after step 1 confirms nothing
   remains uncollected, or accept the records as abandoned durable
   evidence (they are sealed, so nothing is silently lost, but nothing
   is recoverable by a coordinator that forgot to collect).
   `rm -rf ~/taisan/state` on a native endpoint is the same boundary.
5. Coordinator-side cleanup: the coordinator's own retention sweep
   (`taisan retention report`, then `retention cleanup --execute`)
   reclaims local state; the credential files and ssh key may be
   removed once the endpoint descriptor is gone from the record.

## 11. Non-claims

- One endpoint, one coordinator, one execution slot — no multi-tenancy,
  pooling, provisioning, or discovery. Additional endpoints are separate
  installations, not this contract.
- The vz/Lima recipe is measured on one arm64 Mac only; Intel-Mac and
  Linux-host numbers are unverified absences, not claims.
- The endpoint answers exactly its fixed operations over the pinned
  channel — it is not a remote shell and grants no host-management
  authority (the forced command *is* the boundary).
- Remote verification requires the endpoint `[verification]` section and
  is bounded by `taisan-verifier`; absent config is `capability_missing`,
  never a silent local fallback.
- Remote real-model work is not achievable on this revision — see §8's
  `runtime_auth_mount` limit.
- Platform-level denial of service, a same-UID writer on `state_root`,
  and transport confidentiality below the framed channel are accepted
  risks (AGENTS.md "Out of scope"); the MAC authenticates the session,
  it does not encrypt it.

## Appendix — file map

`docs/examples/v0.4/` — see its `README.md` for the file-to-section
mapping.
