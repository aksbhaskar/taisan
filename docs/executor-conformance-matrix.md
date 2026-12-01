# Executor interchange conformance matrix

The #384 conformance matrix for executor/Worker interchange across
local and remote placement. Every row names the required semantics
from `docs/executor-transport-contract.md` and
`docs/adapter-boundaries.md`, and the scenario that proves it. The
shared suite (`crates/workloop-cli/tests/executor_interchange.rs`)
runs each scenario unchanged against every bound Worker
implementation whose declared capabilities cover the row; a
capability the profile honestly cannot provide records the typed
refusal — identical across implementations — never a skipped row.

## Parameterization

The suite parameterizes over two axes:

- **Worker implementation.** `workloop-fixture-worker` (the public
  reference Worker) and `workloop-contract-worker` (an independent
  deterministic contract implementation — a separate codebase that
  speaks `taisan.worker.artifact/1`, `taisan.remote.handoff/1`, and
  the v2 wire itself). Worker identity enters the suite only inside
  the marked identity boundary as argv configuration;
  `common_suite_source_has_no_adapter_name_branch` statically
  enforces that no scenario line branches on it.
- **Placement.** *Local*: the supervisor's posix process port, the
  same dispatch path `run` uses. *Remote*: a real `ExecutorService`
  booted in-process over a unix socket — the actual transport path
  (`docs/executor-transport-contract.md` §3 handshake, framed
  commands, durable operation ledger, sealed state) with the
  coordinator driving it through `RemoteExecutor` behind a
  fault-injecting `RemoteSessionFactory`. No shared directory
  satisfies artifact transfer: the endpoint runs under its own
  state root on a separate filesystem tree and artifacts move as
  pushed commits over the handoff repository, exactly as in the
  scripted remote drivers — here against a live endpoint instead of
  a scripted one.

Read-only remote rows (`InvariantCheck`, `Review`) declare a
`read_only` workspace grant, which the endpoint enforces only under
a real containment sandbox. The fixture isolation profile
(`fixture-worker-v0.1`, `sandbox_primitive: None`) carries no
sandbox primitive, so the endpoint answers `prepare` with the honest
`capability_missing` refusal — the same durable signature both bound
Workers share. Those cells are recorded with the `live` claim class:
what the row proves is live capability honesty, not a fixture-modeled
run. All other cells are `fixture` class.

## Role table — signature interchange

| Row | Required semantics | Scenario / coverage |
| --- | --- | --- |
| EI-ROLE-01 | All four Invocation roles (Coding, Fix, InvariantCheck, Review) run through the normal driver over the real transport — local cells and remote producing cells launch actual Worker child processes, while remote InvariantCheck/Review cells settle at the honest `capability_missing` `prepare` refusal without spawning a child — and every `(role, placement)` cell binds an identical adapter-neutral signature — executor op sequence, invocation state, report classifications, artifact states, collection verdict, handoff state, exit code, review-fact count, sealed rounds, fence class — across the two bound Worker implementations. | `the_common_role_table_is_identical_across_workers` (4 roles × 2 placements × 2 Workers; one signature assertion per cell). |

## Configuration-only swaps

| Row | Required semantics | Scenario / coverage |
| --- | --- | --- |
| EI-SWAP-01 | The Worker column is a config field, not a branch: one persistent endpoint re-bound to a different `worker_argv` between sequential remote Coding runs leaves the durable signature unchanged. | `a_worker_swap_is_a_config_field_not_a_branch`. |
| EI-SWAP-02 | The executor column is equally a config field: two endpoints under identical configuration alternate as the bound executor and the run shape holds. | `an_executor_swap_is_a_config_field_not_a_branch`. |
| EI-SWAP-03 | The Selector column is likewise configuration: the selector binding's argv/adapter id is swapped through the real intake path and submit semantics are untouched. | `workloop-intake/tests/adapter_interchange.rs` (#217 reference↔fixture selector interchange through `run_intake`); `workloop-cli/tests/intake_cli.rs::swapping_only_the_profile_selector_selects_the_fixture_adapter` (`workloop-fixture-selector`↔`public-issue-selector` config swap). |

## Fault rows

Every fault row runs against the live endpoint over the real
authenticated session for both bound Workers; faults are injected
only at the coordinator-side session boundary — the fault-injecting
session factory, or a raw `RemoteExecutor` session where a row
issues shapes directly — never inside the endpoint.

| Row | Required semantics | Scenario / coverage |
| --- | --- | --- |
| EI-FLT-01 | Lost response: a command lands on the endpoint ledger but its receipt is dropped on the wire; the next pass replays the recorded command byte-for-byte and the endpoint returns the stored receipt — the run converges with exactly one extra `prepare` on the wire and one op row in the coordinator ledger. | `a_lost_response_replays_the_recorded_command`. |
| EI-FLT-02 | Duplicate delivery replays the recorded receipt; a conflicting delivery under the same operation id is refused (`conflicting_replay`), never re-executed. | `a_duplicate_delivery_replays_and_a_conflict_is_refused` (a real `RemoteExecutor` session over the endpoint socket issues both shapes directly). |
| EI-FLT-03 | Partition: a severed session within the retry bound fences nothing and stalls progress honestly; healing the session resumes the reconcile and the run converges to the same signature. | `a_partition_defers_progress_and_heals`. |
| EI-FLT-04 | Coordinator disconnect: sessions are disposable — a fresh session re-binds the same recorded incarnation and the reconcile continues where the ledger left off. | `a_coordinator_disconnect_resumes_on_a_fresh_session`. |
| EI-FLT-05 | Executor restart / reboot identity: an endpoint that reboots under a fresh incarnation fences the bound incarnation (`incarnation_changed`), never silently resuming the old binding. | `an_endpoint_reboot_fences_the_bound_incarnation`. |
| EI-FLT-06 | Stale source/head: a request whose declared head is not the accepted head refuses `request.head_stale` — a named refusal, never a guess. | `a_stale_head_is_a_named_refusal_never_a_guess`. |
| EI-FLT-07 | Capability denial: a declared `read_only` grant the profile cannot enforce refuses `capability_missing` at `prepare` — identical for both bound Workers. | `a_capability_gap_is_a_typed_refusal`. |
| EI-FLT-08 | Stop proof: a stopping execution mints `request_stop` on the wire, and the endpoint's `stopped` receipt carries the bound proof — the collection verdict stays honest (a resident writer produced no artifact). | `a_stop_request_produces_the_bound_proof`. |
| EI-FLT-09 | Partial output/collection: a produced set missing the declared artifact is `invalid` — never `Acknowledged`, never `Present` evidence — the same verdict for every bound Worker. | `a_partial_output_is_never_acknowledged`. |
| EI-FLT-10 | Acknowledgement/retention: after `acknowledged`, the endpoint's request dir keeps durable metadata (binding, ops, ack tombstone) while every WIP body is reclaimed. | `acknowledgement_reclaims_retained_output`. |

## Independent verification

| Row | Required semantics | Scenario / coverage |
| --- | --- | --- |
| EI-VERIFY-01 | Declared verification runs on the bound endpoint, not the coordinator: a remote-pinned `verification_placement` writes bounded `Inconclusive` deferred markers, then the remote verification drive mints the `verify-task/1` run over the same authenticated session and lands the real `Pass` evidence on the exact produced commit — identical across bound Workers. | `declared_verification_runs_on_the_endpoint`. |

## Static boundary

| Row | Required semantics | Scenario / coverage |
| --- | --- | --- |
| EI-STATIC-01 | No adapter-name branch in the common suite: outside the marked identity boundary a Worker-identity token may only be consumed (iterated, passed to an argv builder, copied into a label) — a line that names an implementation and also carries a conditional is an adapter-name branch. Inside the boundary the argv builders are pure data and path joins. | `common_suite_source_has_no_adapter_name_branch`. |

## Records and claim classes

On a clean checkout the role-table test retains one matrix record to
`target/executor-interchange.json`, stamped with the tested and base
revisions — the retained criterion-to-test evidence the issue
requires. A dirty or non-git checkout runs the identical suite and
assertions but retains nothing.

Claim classes per cell:

- `fixture` — a full produce/collect/verify run against the fixture
  isolation profile on fixture Worker implementations; proves the
  contract is implemented and enforced end-to-end.
- `live` — the cell's durable signature is live capability-honesty
  machinery (the `capability_missing` refusal for remote read-only
  roles under a sandbox-less profile), not a fixture-modeled run.

## What this slice does not claim

- Fixture evidence rows prove contract enforcement inside the real
  transport and supervisor paths; they do not claim production
  executor deployment, provider integration, or containment — the
  fixture profile carries no sandbox primitive by design, and no row
  here substitutes for a contained-endpoint run.
- The Selector interchange leg is owned by the intake suites cited
  at EI-SWAP-03; this suite does not re-run it.
- Known remote-verification gaps tracked as follow-ups: #549
  (verify-task argv must not translate into endpoint bind mounts)
  and #550 (verification.json size bound vs coordinator output_cap
  budget) remain open advisories on the EI-VERIFY-01 path — the row
  proves placement honesty and real endpoint execution, not those
  hardening details.
