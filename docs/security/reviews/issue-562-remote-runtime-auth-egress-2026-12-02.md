# Per-change security review — issue #562 (remote runtime-auth + worker model-API egress)

- **Reviewed head**: the `issue-562` change (manifest-review round
  findings resolved in-change; this record ships with it).
- **Reviewer**: issue-start review-loop run (agent), 2026-12-02;
  external manifest cross-check by Codex (9 findings, all resolved
  in-change — see `Findings and dispositions`).
- **Scope**: branch `issue-562`. Production surfaces touched:
  `crates/workloop-exec/src/bindings.rs` (`load` — descriptor-validated
  provider bytes), `crates/workloop-exec/src/remote_driver.rs`
  (credential resolve + `credential/1` delivery between prepared and
  start; conditional §7 launch_config members and digest pins),
  `crates/workloop-exec/src/remote_reconcile.rs` +
  `crates/workloop-executor/src/adapter.rs` (`RemoteTransport::
  deliver_credential`), `crates/workloop-executor/src/service.rs`
  (contained-only capabilities, worker-egress prepare gates, staged
  credential release on refused-start paths), `crates/workloop-executor/
  src/runner.rs` (`provider` stage dest, per-request worker
  ConnectProxy, prepared-expiry credential release),
  `crates/workloop-executor/src/config.rs` (`worker_model_api_hosts`
  allowlist, bare-host grammar), `crates/workloop-executor/src/bin/
  taisan-executor.rs` (`__sandbox-relay`),
  `crates/workloop-core/src/executor.rs` (`is_bare_host_name`
  promoted to `pub`), `crates/workloop-config` (delegates to it), and
  normative text in `docs/executor-transport-contract.md` §7,
  `docs/remote-executor-endpoint.md`, `docs/remote-executor-quickstart.md`.
- **Required tier**: `review-policy.md` "Review required" — `service.rs`,
  `runner.rs`, `adapter.rs`, `config.rs`, `bin/`, `executor.rs`,
  `boundary.rs`-adjacent dispatch, and normative contract docs are all
  named surfaces; the change adds a credential delivery frame to the
  worker path and a new egress surface.
- **Verdict**: no unresolved findings. All nine external-review findings
  were resolved in-change; the new credential path reuses the existing
  `credential/1` wire op, mode-0600 staging, and `launch_config_digest`
  binding rather than adding a parallel mechanism.

## Invariants checked at the settling code

- **The worker credential crosses only the authenticated session**:
  `deliver_credential` is a session message, not an operation; it is
  issued after the prepared receipt resolves and before the start op is
  recorded (`remote_driver.rs` dispatch, `recorded_start` gate at
  ~296–359). The secret enters no argv/env/receipts/operations — the
  dispatch test asserts the secret bytes appear only inside the
  serialized `credential/1` frame.
- **Validated provider bytes are what ships** (`bindings.rs:61–89`):
  `load` returns the descriptor-validated bytes; dispatch sends those,
  so a file swapped between validation and read cannot substitute
  content (FIND-001).
- **A recorded start replays without local inputs**: `recorded_start`
  skips credential/provider resolution entirely and re-reads the durable
  binding (`remote_driver.rs:296–359`), so a provider outage or deleted
  boundary files cannot turn a replay into `Unavailable` (FIND-002).
- **The §7 boundary is digest-pinned and conditional**: `model_api_hosts`,
  `credential_ref_digest`, and `provider_config_digest` are emitted only
  when `launch.worker_egress` is `Some` (`remote_driver.rs:160–209`), so
  an unconfigured install reproduces the pre-#562 canonical bytes
  (FIND-003) and a changed `credential_ref` or provider doc is a
  different launch identity — refused, never silently swapped
  (FIND-004).
- **Declared capabilities stay honest** (`service.rs:43–65, 190–200`):
  `runtime_auth_delivery` moved into `CONTAINED_CAPABILITIES` and
  `worker_model_egress` is declared only when the allowlist is non-empty
  AND `self.contained()` — the proxy-socket mount and relay wrap are
  containment mechanisms. Resolves audit v0.3 F9 (FIND-009).
- **Egress is refused at prepare, never silently granted**: a worker
  prepare declaring `runtime_auth_mount` or non-empty `model_api_hosts`
  on an uncontained profile refuses `capability_missing`
  (`service.rs:816, 870`); declared hosts outside
  `worker_model_api_hosts` refuse `capability_missing`; a non-string or
  non-array member refuses `input_invalid`.
- **The staged credential never outlives its request**
  (`service.rs:947–1027, 1063–1079`; `runner.rs:1988–2000, 2259`):
  `release_staged` runs on `request_identity_mismatch`, the stop-intent
  fence, slot contention, enumeration failure, and `known_not_started`;
  the deadline sweep releases it for expired `prepared` records
  whatever incarnation bound them — a restart-orphaned record reaches
  the same removal point, and a new incarnation cannot adopt a bound
  request; re-prepare supersession and stop proof keep the
  pre-existing release points. An `incarnation_mismatch` *refusal*
  deliberately retains it — a live-incarnation record's bound
  incarnation may still legitimately arrive (FIND-005/006/007).
- **Host grammar is one rule on both sides**:
  `is_bare_host_name` is the single implementation
  (`workloop-core/src/executor.rs:1380`), used by installation config,
  profile validation, and the new endpoint
  `worker_model_api_hosts`/`egress_allowlist` loaders
  (`config.rs:175, 204`) — schemes, ports, paths, and wildcards refuse
  at load (FIND-008).

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| FIND-001: provider_config validated then re-read (TOCTOU) | Resolved in-change — ship `bindings::load` descriptor-validated bytes | `bindings.rs:69`; `remote_driver.rs` provider item |
| FIND-002: recorded-start replay resolved local inputs first | Resolved in-change — `recorded_start` skips resolution, re-reads the durable binding | `remote_driver.rs:296–359` |
| FIND-003: unconditional `model_api_hosts:[]` changed the canonical digest for unconfigured installs | Resolved in-change — §7 members emitted only under a *declared* boundary: `worker_egress` is `None` unless the config declares a member (`BoundaryConfig::declares_boundary`), so the unconditionally-installed boundary no longer changes the digest | `remote_driver.rs:160–211`; `supervisor.rs` `worker_egress` producer; `boundary.rs` |
| FIND-004: credential_ref / provider doc not pinned in the binding | Resolved in-change — `credential_ref_digest`, `provider_config_digest` in launch_config | `remote_driver.rs:203–209` |
| FIND-005: proxy/socket-dir failure left `prepared` + staged file | Resolved in-change — `known_not_started` and refused-start paths release the staged credential | `service.rs:947–1027, 1063–1079`; `runner.rs:540` |
| FIND-006: start refusals after staging kept the credential | Resolved in-change — same `release_staged` coverage | `service.rs:947` |
| FIND-007: expired `prepared` records kept the credential | Resolved in-change — deadline sweep releases it on expiry whatever incarnation bound the record (a restart-orphaned `prepared` record reaches the same removal point); re-prepare supersession covered | `runner.rs:1988–2000` |
| FIND-008: endpoint allowlist accepted schemes/ports/paths | Resolved in-change — shared `is_bare_host_name` at both loaders | `executor.rs:1380`; `config.rs:175, 204` |
| FIND-009: `runtime_auth_delivery`/`worker_model_egress` overstated | Resolved in-change — both contained-only | `service.rs:43–65, 193–200` |

## Residual risk

- The in-sandbox relay is exercised at argv/process level in tests, not
  with real sockets — the same coverage level the verify-task relay has
  today.
- A provider-config-only delivery (no credential) gets structure
  validation only at the endpoint; the `contains_credential` check runs
  when a credential is staged — parity with the local boundary.
- An `incarnation_mismatch` *refusal* still retains the staged
  credential eagerly — the refusal is about that command, and a
  live-incarnation record's bound incarnation may still legitimately
  arrive. A `prepared` record bound to a *dead* incarnation keeps the
  same deadline-bounded retention as a live-bound one and is released
  by the sweep at expiry.
