# Per-change security review — issue #650 / PR #651 (chunked collect pull for over-bound collections)

- **Reviewed head**: `b25c09c` (branch `issue-650-agent`, plus the
  review-round fixes recorded below; this document rides one commit
  later and reviews the same code).
- **Reviewer**: conv651 converge pass against PR verdicts
  `598dce9516b6` (head `7a635ab7bb25`) and `bd3343a70916` (head
  `8d4b63ece28f`), 2026-12-06.
- **Scope**: the pull direction of the §6 transfer mechanism —
  coordinator-side `crates/workloop-exec/src/remote_driver.rs`
  (`drive_collection`, `drive_collect_transfer`,
  `collect_transfer_refusal`, `collect_leg_phase`,
  `mint_collect_leg`, `fence_conflicting_collect`,
  `seal_collect_limit_exceeded`, `materialize_transfer_items`),
  the journaled `TransferStore` output direction in
  `crates/workloop-exec/src/remote_transfer.rs`, the endpoint-side
  `collect` split in `crates/workloop-executor/src/runner.rs`
  (`ensure_collection`, `attach_bodies`, `collect_declare`,
  `collect_serve_chunk`, `collect_finalize`,
  `checkpoint_flush_gate`, the `COLLECTION_OVER_BOUND` tombstone),
  the `transfer`-member dispatch and `chunked_collect` capability
  in `crates/workloop-executor/src/service.rs`
  (`BASE_CAPABILITIES`), the `invalid{limit_exceeded}` →
  `RepairPause` settle arm in `crates/workloop-core/src/work.rs`
  (`terminal_report_outcome`), the collect scratch reclamation in
  `crates/workloop-exec/src/isolation.rs` (`sweep_children`) plus
  `remote_driver.rs` (`sweep_collect_scratch`), and the contract
  text in `docs/executor-transport-contract.md`.
- **Required tier**: `review-policy.md` "Review required" —
  `crates/workloop-executor/src/service.rs` and `runner.rs` are
  named surfaces (operation dispatch, staging and lifecycle), and
  the diff adds a new collect-direction wire extension plus a new
  read path over the Worker-visible `out/` tree.
- **Verdict**: **approved-with-findings** — every finding below is
  resolved in-change with regression coverage; the residual-risk
  items are the accepted remainders, each named with its bound.

## Invariants checked at the settling code

- **Capability honesty is per session, both directions.** The
  coordinator sends a `transfer` member only to an endpoint that
  declared `chunked_collect` — the `incomplete`/`limit_exceeded`
  fallback gates on it (`remote_driver.rs` `drive_collection`) and
  `drive_collect_transfer` re-checks the live session before any
  drain resend or fresh mint, so a session that drops the
  capability mid-pull counts a bounded fault instead of emitting
  extension traffic the endpoint never licensed. The endpoint only
  serves the phases it advertised (`service.rs`
  `BASE_CAPABILITIES`).
- **Bounds hold before allocation.** `declare` answers at most the
  `COLLECT_CHUNK_BYTES` (384 KiB) chunk unit and a manifest that
  must re-parse under `ExecutorTransferV1`'s closed limits; every
  `chunk` serves a slice the request names, checked against the
  re-derived manifest (`collect_serve_chunk`), and the
  coordinator's `accept_chunk` enforces `TransferBound::output`
  before staging a byte — a served header verifies its own digest
  (`verifies_body`) before the body touches the journal.
- **Identity before effect on every leg.** Each declare/chunk/
  finalize is a recorded `collect` op persisted before send
  (`mint_collect_leg` → `record_and_issue`), bound to this request,
  Invocation, and request digest; the endpoint re-binds every leg
  to its durable collection record — a foreign transfer or
  collection id is `conflicting_replay`, an undeclared item or an
  out-of-range slice is `collection_invalid`, and a finalize
  manifest the record does not re-derive can never seal it.
- **Durable verdicts replay faithfully.** An over-bound gather
  refuses `limit_exceeded` and reclaims `out/` to hold the storage
  bound — the `COLLECTION_OVER_BOUND` tombstone keeps that verdict
  durable, so a replayed collect or a pull `declare` re-derives
  `limit_exceeded` instead of mis-reading the stripped tree as
  `collection_incomplete` and misclassifying a produced-but-
  undeliverable output as absent (and silently losing the
  `RepairPause` settle arm).
- **Resume is journaled, never positional.** A halted pull drains
  the recorded series in position order — receipted legs re-verify
  through `accept_chunk` (the journal adjudicates `Replayed`,
  `OutOfOrder`, `ConflictingReplay`), a recorded `unknown` is
  skipped as unproven, the unreceipted leg resends byte-identical,
  and only the slices the journal still owes mint fresh legs at
  the series end. A bare collect is never minted into a running
  series (`collect_transfer_in_flight`).
- **Refusals fail closed on every arrival path.** A
  `conflicting_replay` verdict — whether it arrives inside the walk
  or on a verbatim resend — fences `ConflictingReplay` through
  `fence_conflicting_collect`; a plain `invalid` seals the terminal
  row; anything else counts the bounded fault budget and fences
  `unanswerable`/`transport_exhausted` on exhaustion.
- **No secret material and no new Worker-visible surface.** Served
  slices are the endpoint's own durable collection bodies; the
  coordinator's `TransferStore` lives under the sweep scratch root,
  never under `out/` or the staged workspace. The finalize seal
  carries descriptors only — bodies travel in `pending` receipts
  under the same 1 MiB command bound every leg obeys.

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| Every-receipted halted pull minted a fresh bare collect whose `incomplete` the walk read as a leg answer, sealing `limit_exceeded` over a deliverable collection (verdict `598dce9516b6`, line 1468) | Resolved in-change — `collect_transfer_in_flight` resumes the recorded pull instead; regression `a_chunked_collect_resume_after_an_unproven_leg` | `crates/workloop-exec/src/remote_driver.rs` `drive_collection` |
| `invalid{conflicting_replay}` from a transfer leg sealed terminal `collection_invalid` — the `invalid` arm discarded the reason (same verdict, line 1829) | Resolved in-change — the verdict fences `ConflictingReplay` on every arrival path (`fence_conflicting_collect`), mint and resend alike; regressions `a_conflicting_collect_leg_fences_instead_of_sealing`, `a_conflicting_replay_on_a_resent_leg_fences` | `crates/workloop-exec/src/remote_driver.rs` `collect_transfer_refusal`, `drive_collection` |
| Positional replay asserted recorded chunk receipts against journaled offsets — any resume past an accepted chunk faulted every pass (same verdict, line 2113; re-found as `bd3343a70916` suppressed finding) | Resolved in-change — the walk drains the recorded series through `accept_chunk` and mints only what the journal still owes; regression `a_chunked_collect_resume_over_journaled_progress` fails on the positional code | `crates/workloop-exec/src/remote_driver.rs` `drive_collect_transfer` |
| Over-bound gather reclaimed `out/` but recorded no verdict — a pull `declare` re-gathered the stripped tree and answered `collection_incomplete`, misclassifying over-bound output as `Absent` and losing the `RepairPause` arm (verdict `bd3343a70916`, line 1541) | Resolved in-change — `COLLECTION_OVER_BOUND` tombstone; regression `an_overbound_reclaim_replays_limit_exceeded` | `crates/workloop-executor/src/runner.rs` `ensure_collection` |
| `pending` collect answer entered the transfer walk without the `chunked_collect` capability check (same verdict, line 1604) | Resolved in-change — `drive_collect_transfer` gates the live session's declared capabilities before any resend or mint; regression `a_pending_collect_on_a_non_capable_endpoint_mints_no_transfer_legs` fails on the ungated code | `crates/workloop-exec/src/remote_driver.rs` `drive_collect_transfer` |
| Missing per-change security-review record for a required-tier diff (same verdict, docs tier) | Resolved by this document | `docs/security/reviews/` |
| `remote-collect`/`remote-collect-transfer` scratch trees had no reclaim path — bounded per request but unbounded over time (verdict `bd3343a70916`, `remote_driver.rs:1965`) | Resolved in-change — the pass-end `sweep_collect_scratch` keeps only requests whose collect question is open (report uncollected or acknowledge owed) and reclaims the rest, fenced cursors included; regression `a_finished_collect_reclaims_its_scratch_trees` fails on the un-swept code | `crates/workloop-exec/src/remote_driver.rs` `sweep_collect_scratch`, `crates/workloop-exec/src/isolation.rs` `sweep_children` |

## Residual risk

- **A permanently unproven endpoint spends one wire attempt per
  leg per pass**: a recorded `unknown` is skipped and its retry
  mints fresh every pass — bounded per pass, unbounded in count,
  so the honest terminal remains deadline-abandon, identical to
  the inline `unknown` arm and to #648's prepare-direction note.
- **Live pulls hold their scratch for the life of the question**:
  a pull that stays open (endpoint silent, verdict never landed)
  keeps its `remote-collect*` trees — bounded per request by
  `max_output_bytes`, reclaimed by the pass-end sweep once the
  request's drive closes or fences; residue now requires an open
  collect question, which is already the bounded retry surface.
- **The tombstone is best-effort**: the marker write is
  `let _ =`-ignored by construction — a lost marker degrades to the
  pre-fix misclassification (`collection_incomplete`) rather than a
  wrong answer; the atomic write makes the loss window a
  local-filesystem fault, not a protocol case.
