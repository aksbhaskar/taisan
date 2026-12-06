# Per-change security review — issue #642 / PR #648 (chunked prepare over the transfer spool)

- **Reviewed head**: `adc9b18` (branch `issue-642-chunked-prepare`,
  including the two review-round fixes recorded below; this document
  rides one commit later and reviews the same code).
- **Reviewer**: operator-driven converge pass against PR verdicts
  `743ade89c81a` (head `3e5b20de`) and the round-2 verdict on
  `4977bb2e`, 2026-12-06.
- **Scope**: the new receiver-side transfer staging read/write path —
  `crates/workloop-executor/src/service.rs`
  (`op_prepare_transfer`: declare/chunk/finalize legs inside
  `OperationKind::Prepare`, `staged_items`, `drop_transfer`,
  `retire_on_refusal`, `transfer_result`), the journaled
  `TransferStore` under `state_root/transfers` it drives
  (`crates/workloop-exec/src/remote_transfer.rs`), the
  coordinator-side chunked mint in
  `crates/workloop-exec/src/remote_driver.rs` /
  `remote_export.rs`, the durable op-ledger ordering in
  `crates/workloop-store/src/sqlite.rs`
  (`executor_operations_for_request`), and the
  `Store` trait contract text in
  `crates/workloop-core/src/store.rs`.
- **Required tier**: `review-policy.md` "Review required" —
  `crates/workloop-executor/src/service.rs` is a named surface (operation dispatch, staging and
  lifecycle), and the diff adds a coordinator-supplied data-plane
  write path under the endpoint state root.

## Invariants checked at the settling code

- **Staged bytes never become Worker-visible on their own.** The
  spool lives under `state_root/transfers/{staging,complete}`
  (`crates/workloop-exec/src/remote_transfer.rs` `staging_dir` /
  `complete_dir`); the transport exposes no path from it to the
  Worker. Only a fully journaled, digest-verified finalize runs
  `staged_items` → `stage_and_commit`
  (`crates/workloop-executor/src/service.rs`), which writes the same
  `prepared/` layout the inline path produces — byte-identical
  surface, one commit point.
- **Every leg is bound to the request before any effect.**
  `transfer_binds_request` refuses a manifest whose `collection_id`
  is not this request (`request_identity_mismatch`), and each chunk
  re-checks the declared manifest; `finalize` binds the payload
  manifest byte-equal to the declared
  `staging/<transfer_id>/manifest.json` — a different item set is
  `conflicting_replay`, never a commit of the payload's own set,
  and no declared manifest is `input_invalid`
  (`crates/workloop-exec/src/remote_transfer.rs` `finalize`); the
  launch-config gate (`checked_launch`) still runs on every leg, so
  a chunked prepare cannot skip the immutable launch validation
  inline performs — all in
  `crates/workloop-executor/src/service.rs` `op_prepare_transfer`.
- **The journal, not the file length, is the durable position.**
  Chunks write at the journaled offset and advance an 8-byte
  per-item journal
  (`crates/workloop-exec/src/remote_transfer.rs` `accept_chunk` /
  `next_offset`); a journal that disagrees with the staged body is
  `Corrupt`, never silently tolerated. `finalize` verifies every
  declared byte and item digest before publishing — a byte short or
  a digest off is `Incomplete`/`DigestMismatch`, never a partial
  stage.
- **Bounds hold before writes.** `accept_chunk` enforces
  `TransferBound::input` (the request's immutable limits) per chunk;
  an over-limit body or a header over the bound refuses before a
  byte is written. The wire envelope's 1 MiB command bound still
  caps each leg's payload, and `data_b64` decode is bounded by the
  same frame bound.
- **Replay is the recovery story, verbatim.** Byte-identical
  redeclare/rechunk resume at the journaled offset (`pending` +
  `next_offset`); a different digest at an occupied offset is
  `conflicting_replay`. Recorded ops replay their durable receipt
  byte-for-byte — except a recorded `unknown` or `pending`, which
  is unproven: the leg re-mints under a fresh op id instead of
  accepting the recorded answer as replay-complete, so a faulted
  leg never wedges the request on a verbatim `unknown`, and a
  recorded mid-stream position never pins a gap — the re-sent
  chunks refill the journal in order. A `prepared` answer on any
  leg ends the prepare phase outright: past the endpoint's commit,
  its bound-request shortcut answers `prepared` for every op bound
  to the identical request content
  (`crates/workloop-executor/src/service.rs` `op_prepare`), so a
  crash between the endpoint's finalize commit and the start mint
  resumes by minting the start, never by re-driving the upload.
- **Reclamation follows the verdict, not the error class.**
  `retire_on_refusal`
  (`crates/workloop-executor/src/service.rs`) removes the staging
  dir only for a terminal `refused` — the recorded refusal ends the
  sender's sequence, so no honest replay can still consume the
  prefix. `pending` (resumable position) and `unknown` (retryable
  store fault or corrupt journal — including `runner.stage`'s
  `unavailable` IO failures, which `stage_and_commit` maps to
  `unknown`, never a tombstoning `refused`) keep the journaled
  bytes. A recorded `unknown`/`pending` receipt is unproven, not
  replay-complete: the coordinator's retry series re-mints the leg
  under a fresh op id (`leg + k·N` ordinals — the same
  mint-per-attempt rule `remote_verify`'s `op_counts` gives the
  single-leg path), and the kept bytes let the re-run commit under
  the same manifest. Only the staging dir is retired — the
  completed set belongs to the manifest that finalized it and may
  still back a kept `unknown` retry.
- **The op ledger replays in issue order.**
  `crates/workloop-store/src/sqlite.rs`
  `executor_operations_for_request` orders by `rowid`: the record
  lands before its send, so insertion order is mint order.
  `operation_id` text order misorders chunked ids (`prepare:9`
  after `prepare:12`), which had made `find_receipt`'s last-row
  pick miss the recorded `prepared` receipt past nine chunk legs.
- **No secret material crosses the path.** Transfer payloads are
  request/workspace bodies and provider config under the same
  staging rules as the inline path; refusals name typed reasons and
  never echo body content beyond its declared descriptor.

## Findings and dispositions

| Finding | Disposition | Settling code |
| --- | --- | --- |
| `unknown`/`pending` finalize comment described a replay-retry that the durable receipt makes unreachable (round 1, FIND-001) | Resolved in-change — comment corrected; wedge pinned by `a_chunked_finalize_pending_re_drives_and_stays_unproven` | `crates/workloop-executor/src/service.rs` Ok arm comment |
| Op ordering by `operation_id` text hid the finalize's `prepared` receipt past nine chunk legs — crash between chunked prepare and start was unrecoverable (verdict `743ade89c81a`, FIND-005) | Resolved in-change — `ORDER BY rowid`; regression `ensure_started_finds_prepared_past_nine_chunked_legs` fails on the old ordering | `crates/workloop-store/src/sqlite.rs` `executor_operations_for_request` |
| Faulted finalize (`Fault`/`Corrupt` → `unknown`) dropped the only staged copy; a re-issued finalize wedged at `Incomplete` (same verdict, FIND-006) | Resolved in-change — `pending`/`unknown` keep the staging; regression `a_chunked_finalize_keeps_staging_through_a_retryable_fault` | `crates/workloop-executor/src/service.rs` finalize Err arm |
| Terminally refused chunks orphaned the staging dir forever (round-2 verdict) | Resolved in-change — `retire_on_refusal` drops the staging dir on `refused` only, shared by the chunk and finalize Err arms | `crates/workloop-executor/src/service.rs` `retire_on_refusal` |
| `Store::executor_operations_for_request` doc still promised `operation_id` ordering | Resolved in-change — trait contract now declares issue order | `crates/workloop-core/src/store.rs:1004` |
| `issue` closure re-read the whole op ledger per chunked leg — O(N^2) ledger fetches on a many-chunked export (round-3 verdict) | Resolved in-change — `executor_operation` single-row lookup per leg | `crates/workloop-exec/src/remote_driver.rs` `issue` |
| `runner.stage` `unavailable` IO faults mapped to terminal `refused`, tombstoning a fully-uploaded request and triggering the transfer drop (round-3 verdict) | Resolved in-change — `unavailable` maps to `unknown`/`unavailable`; genuine refusals keep typed reasons | `crates/workloop-executor/src/service.rs` `stage_and_commit` |
| Retryable-fault test chmodded staging without a root gate (round-3 verdict) | Resolved in-change — `geteuid() == 0` early-return, matching `supervisor_contract.rs` | `crates/workloop-executor/tests/contract.rs` |
| Review record cited bare file names (round-3 verdict) | Resolved in-change — crate-relative paths throughout | this document |
| Recorded `unknown` receipts replayed verbatim — the kept transfer bytes were never committed outside the test, and this record's "a re-issued op retries" claim overstated the mechanism (round-4 verdict) | Resolved in-change — a recorded `unknown` re-mints the leg at the next ordinal of its per-leg retry series (`issue_prepare_leg`), inline and chunked alike | `crates/workloop-exec/src/remote_driver.rs` `issue_prepare_leg` |
| Missing per-change security-review record for a required-tier diff | Resolved by this document | `docs/security/reviews/` |
| Recorded `pending` receipts replayed verbatim — a mid-stream gap or an `Incomplete` finalize could never resume (round-5 verdict `8a32724bce74`) | Resolved in-change — a recorded `pending` joins `unknown` in the unproven class (`issue_prepare_leg` re-mints fresh; re-sent chunks repair the journal in order), and a fresh `pending` must report `next_offset` covering the leg's sent range | `crates/workloop-exec/src/remote_driver.rs` `issue_prepare_leg` / `chunked_prepare` |
| Chunked finalize committed the payload manifest's item set without binding it to the declared manifest (same verdict) | Resolved in-change — `finalize` compares the payload's canonical bytes to `staging/<tid>/manifest.json`: different is `conflicting_replay`, absent is `input_invalid` (`Foreign`); regression `a_chunked_finalize_refuses_a_manifest_unequal_to_the_declared` | `crates/workloop-exec/src/remote_transfer.rs` `finalize` |
| `prepared` accepted only on the finalize leg — a crash between the endpoint's commit and the start mint made every re-driven leg hit the bound-request `prepared` shortcut and fault forever (round-6 verdict `81861e018e7c`, blocker) | Resolved in-change — `prepared` on any leg ends the prepare phase (the shortcut's answer is bound to this request's digest/invocation/launch-config), so the start mints instead of re-driving the upload; regression `a_committed_endpoint_answers_prepared_on_any_leg` fails on the old arm | `crates/workloop-exec/src/remote_driver.rs` `chunked_prepare` |
| Findings table cited a renamed regression `a_chunked_finalize_pending_faults_and_replays_honestly` (same verdict) | Resolved in-change — citation corrected to `a_chunked_finalize_pending_re_drives_and_stays_unproven` | this document |

## Residual risk

- **A permanently unproven endpoint still spends one wire attempt
  per leg per pass**: a recorded `unknown`/`pending` re-mints fresh
  every dispatch pass — bounded, but the retry series is unbounded
  in count, so the honest terminal remains deadline-abandon,
  identical to the inline `unknown` arm. If the endpoint genuinely
  lost journaled bytes, each pass re-drives the legs and faults
  again on the same honest answer.
- **Aborted-transfer residue remains best-effort**: a refused verdict
  now retires its staging, but a sequence abandoned without any
  terminal verdict (coordinator gives up mid-transfer) still leaves a
  spool dir. The staged bytes are journaled and inert — a periodic
  spool sweep is the documented follow-up, not this change.
- **Endpoint-side `operations_for` still sorts by `operation_id`
  text** (`crates/workloop-executor/src/state.rs:495`): it feeds only
  the best-effort recent-receipt-digest window on observe answers
  (`rev().take(8)`); the digest set is advisory, never a replay
  authority. Cosmetic ordering, left unchanged.
