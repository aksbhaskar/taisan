# Per-change security review — issue #658 / PR #662 (remote-verify over the §6 chunked transfer)

- **Reviewed heads**: `f4a98e71` (implementation head) and the
  review-round fix heads `4aea3d25`, `ec06befa`, `b0b5d18e`, plus the
  collect-tail deadline terminal recorded in the findings table —
  this document rides in the same commit as that fix (branch
  `issue-658-agent`).
- **Reviewer**: conv662 converge pass against PR verdicts
  `2269ebe79be6` (head `f4a98e716ec0`), `c43df25e6e9f` (head
  `4aea3d258a6a`), and `2959697571ea` (head `b0b5d18eea19`),
  2026-12-07.
- **Scope**: coordinator-side
  `crates/workloop-exec/src/remote_verify.rs`
  (`drive_prepare_transfer`, `issue_prepare_leg`, `leg_answer`,
  `prepare_manifest`, `drive_collect_pull`, `issue_collect_leg`,
  `collect_leg_refusal`, `verified_collect_bodies`, the
  `collect_pull`/`prepare_offsets` resume fields in `RunDetail`), the
  shared transfer-identity derivation in
  `crates/workloop-core/src/executor.rs` (`derived_collection_id`,
  `request_collection_id`, `input_transfer_id`,
  `output_transfer_id`), the delegated mint sites in
  `crates/workloop-executor/src/runner.rs` (`collection_id`,
  `tr-out-` names) and the binding check in
  `crates/workloop-executor/src/service.rs`
  (`transfer_binds_request`), the `PREPARE_CHUNK_BYTES` share and
  wrapper delegation in `crates/workloop-exec/src/remote_driver.rs`,
  the `remote-collect-transfer` sweep keep-set in
  `sweep_collect_scratch`, and the contract text in
  `docs/executor-transport-contract.md` §6.
- **Required tier**: `review-policy.md` "Review required" —
  `crates/workloop-core/src/executor.rs`,
  `crates/workloop-executor/src/service.rs` and `runner.rs`, and
  `docs/executor-transport-contract.md` §2–§8 are named surfaces,
  and the diff adds a coordinator file read/write path under
  `remote-collect-transfer`.
- **Verdict**: **approved-with-findings** — every finding below is
  resolved in-change with regression coverage; the residual-risk
  items are the accepted remainders, each named with its bound.

## Invariants checked at the settling code

- **No new protocol.** The verify run's chunked prepare and collect
  pull ride the exact `ExecutorTransferV1` machinery Invocation
  dispatch and collection already use: the same declare → chunk×N →
  finalize legs, the same 384 KiB `PREPARE_CHUNK_BYTES` /
  `COLLECT_CHUNK_BYTES` units, the same journaled `TransferStore`
  semantics, the same bounded-fault and unproven-answer handling.
  Coding/Fix collect paths are byte-identical (the shared
  derivation returns the request id unchanged for every worker
  request id, which the transfer-id grammar already admits).
- **Identity binds before effect on a request id outside the
  grammar.** A `verify/<artifact_id>[/<attempt>]` request id
  carries `/`, outside the transfer-id grammar; the wire binds the
  deterministic `col-<sha256_hex(...request_id)[..16]>` token and
  `tr-in-`/`tr-out-` names both peers derive from the request id
  alone. `transfer_binds_request` refuses a manifest naming any
  other collection as `request_identity_mismatch` — the same
  refusal a foreign request id draws — so a verify transfer can
  never bind, replay, or shadow a worker request's collection, and
  vice versa.
- **Capability honesty is per session.** A `transfer` member is
  minted only to an endpoint that declared the direction's
  capability — `chunked_prepare` gates the chunked prepare at the
  `bound` arm, `chunked_collect` gates the pull at
  `drive_collect_pull` entry, so the persisted `collect_pull`
  resume and the faulted-probe fallback both re-check the live
  session instead of trusting the session that recorded the pull.
  A non-capable session sees no leg at all; the pull stays open,
  bounded by the run's deadline.
- **Bounds hold before allocation.** Every leg is a bounded
  `Collect`/`Prepare` op under `MAX_COMMAND_BYTES`; chunk bodies
  verify against the manifest's declared descriptor before the
  journal accepts them; `verified_collect_bodies` re-derives each
  item's bytes and digest, the receipt's per-item
  `content_digest`, and the whole-set `collection_digest` before
  any body becomes evidence — a forged body is
  `collection_invalid`, never `verification.json`.
- **Stop proof and custody are unchanged.** The pull's legs carry
  the same `stop_proof_receipt` authorization the bare collect
  names, minted as `Collect` ops under the run's ordinal ledger
  with the ordinal persisted before send; collection identity is
  acknowledged and tombstoned exactly as the inline path does.
- **Staged journals live only while their question is open.** The
  verify pull's coordinator-side journal sits under
  `remote-collect-transfer/<sanitize_key(verification_id)>` — the
  container `sweep_collect_scratch` owns; its keep set names every
  non-terminal verification run (`live_verification_runs`, not the
  incomplete-handoff scan — verification only ever runs on
  acknowledged handoffs) alongside live worker requests, so an
  in-flight pull's staged prefix survives a reconcile pass and a
  terminal run's tree is reclaimed on the same lifecycle a
  finished request's gets. The enumeration fails closed: a store
  error leaves the `remote-collect-transfer` container untouched
  that pass rather than reclaiming journals it cannot account
  for.

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| `drive_collect_pull` reachable without the live session's `chunked_collect` check on the persisted-resume path and the faulted-probe fallback — a session that does not declare it would receive `transfer`-bearing collect legs, re-introducing the #650 capability-honesty defect (verdict `2269ebe79be6`, remote_verify.rs:1651) | Resolved in-change — the pull re-gates the live session's declared capabilities at entry, before any leg mint; a non-capable session leaves the pull open (`CollectLeg::Pending`) for a capable session to resume under the run deadline. The `collected` leg answer staying `Pending` is the designed unproven-answer path — the same disposition `collect_transfer_refusal`'s `other` arm gives it worker-side — and post-gate it is reachable only from an endpoint that declares the capability yet violates its vocabulary. Regression `a_resumed_collect_pull_never_mints_on_a_non_capable_session` fails on the ungated code | `crates/workloop-exec/src/remote_verify.rs` `drive_collect_pull` |
| `sweep_collect_scratch` kept only live worker request ids / pending report requests, so every reconcile pass reclaimed an in-flight (or completed) verify pull's `remote-collect-transfer/<verification_id>` journal — defeating the journaled resume and forcing full re-downloads or deadline failure (same verdict, remote_verify.rs:1660) | Resolved in-change — the keep set covers `sanitize_key(verification_id)` for every non-terminal verification run via `live_verification_runs`; terminal runs' trees reclaim on the next pass | `crates/workloop-exec/src/remote_driver.rs` `sweep_collect_scratch`, `crates/workloop-core/src/store.rs` `live_verification_runs`, `crates/workloop-store/src/sqlite.rs` |
| The first keep-set revision derived live runs from `incomplete_handoffs()`, which excludes the `Acknowledged` state verification only ever runs under — in production the verify journal was still never kept (verdict `c43df25e6e9f`, remote_driver.rs:1308) | Resolved in-change — the keep derives from the run set itself (`live_verification_runs`), never the handoff scan; the regression now seeds `HandoffState::Acknowledged`, the state verification actually runs under | `crates/workloop-exec/tests/remote_producing_driver.rs` `a_live_verify_pull_journal_survives_the_collect_sweep` |
| Missing per-change security-review record for a required-tier diff (same verdict, docs tier) | Resolved by this document | `docs/security/reviews/` |
| A `collect_pull` run on a session that never declares `chunked_collect` deferred forever — the collect tail's only deadline terminal lived inside the no-stop-proof arm, so stop proof held + `collect_pull` set meant `CollectLeg::Pending` every pass, the run never terminated, and `sweep_collect_scratch` kept its `remote-collect-transfer` journal indefinitely (verdict `2959697571ea`, remote_verify.rs:1672) | Resolved in-change — a spent run deadline with the collection still outstanding now terminates `refused` from the stop-proof-held arm, covering the bare-probe wait and the pull deferral alike; `VERIFY_RUN_MARGIN_SECONDS` prices collection into that deadline. Regression `a_collect_pull_outstanding_past_the_run_deadline_refuses` fails on the unbounded code | `crates/workloop-exec/src/remote_verify.rs` `drive_run` collect arm, `crates/workloop-exec/tests/remote_verify_driver.rs` |
| The inline-vs-chunked prepare decision materialized the whole inline shape — `inline_items` base64 bodies + a cloned payload + `to_canonical_bytes` — several hundred MB for a `max_input_bytes`-sized closure on every `bound` pass while a chunked prepare was faulted/resumed (verdict `6d50dba41327`, remote_verify.rs:995) | Resolved in-change — the decision is priced from the staged byte counts first: canonical command bytes strictly exceed the raw bodies they encode, so `Σ body.len() > MAX_COMMAND_BYTES` selects the transfer legs without building the inline shape; the exact canonical measurement still decides the sub-bound borderline | `crates/workloop-exec/src/remote_verify.rs` `drive_run` `bound` arm |

## Residual risk

- **A pull open on a permanently non-capable session terminates at
  the run deadline**: the gate mints nothing, so the wait spends no
  wire attempts, and a spent deadline with the collection still
  outstanding refuses terminally — `VERIFY_RUN_MARGIN_SECONDS`
  already prices the collect tail into that bound, the same shape
  #650's note accepts for a permanently unproven endpoint.
- **Journaled pull prefixes are bounded per run, reclaimed on
  terminal**: `remote-collect-transfer/<verification_id>` is
  capped by `TransferBound::output` (`max_output_bytes`,
  `max_item_count`), and the sweep reclaims it once the run goes
  terminal or its handoff closes — the unbounded-over-time growth
  #650's sweep fixed does not return.
- **The `deterministic_refusal` tombstone re-derives, not
  replays**: a persisted refusal is durable only while the
  material still refuses; a staged-input surface that grew a
  chunked path re-derives the attempt's material before standing
  down — behavior identical, at the cost of one material rebuild
  per pass for refused runs.
