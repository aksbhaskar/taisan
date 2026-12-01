# Per-change security review — PR #543 (bounded periodic coverage reconciler, #322)

- **Scope**: branch `issue-322` — the `review_coverage` tick phase
  (`crates/workloop-core/src/review_arm.rs` scan/classify,
  `crates/workloop-github/src/coverage.rs` pass driver,
  `crates/workloop-github/src/gh_cli.rs` `list_open_pull_requests`
  read path, `crates/workloop-store/src/sqlite.rs` `review_coverage` /
  `review_repository_service` tables and the stamped-version
  completeness gate, `crates/workloop-config` `[reconcile]` bounds,
  `docs/installation-config.md`).
- **Required tier**: `gh_cli.rs` is a trust-boundary surface listed in
  `../review-policy.md` (credential-adjacent transport); the
  completeness gate guards store-file admission; the reconciler is a
  new write path into the Work-wide arm ledger.
- **Verdict**: no unresolved security findings. The new read path is
  enumeration-only; the new write paths charge the same bounded
  ledger every producer shares; the completeness gate was made
  strictly more honest.

## Assessment

- **`list_open_pull_requests` (`gh_cli.rs`)**: a read-only `gh pr list`
  call under the same bounded-exchange discipline as the existing
  reads — fixed argv, no shell, the call's own deadline, bounded
  output. It carries no credential surface beyond the existing
  `ResolvedCredential` env handoff, adds no output/log path, and
  returns typed refusals on the same classification contract.
- **Reconciler write path**: the scan emits through `arm_review` —
  the same entry webhook and lane producers use — so its spend is
  bounded by the single Work-wide `review_arm.max_arms_per_change`
  ledger, not a second configurable bound (this round removed the
  divergent `[reconcile].max_review_arms_per_change` key; a divergent
  bound would have let the periodic producer mint review spend the
  live producers' bound never authorized). The scan's durable writes
  are the per-head `review_coverage` upsert and the per-repository
  service stamp — both bounded cells, not audited history; arm writes
  remain audited Effects inside the same per-repository transaction,
  so a rolled-back scan cannot leave an advanced cursor.
- **Bounded evidence**: a change past the arm bound records
  `dropped{bound}`; this round added per-head dedup so a level-
  triggered re-scan of an unchanged bound-exhausted head cannot mint
  an unbounded `review_arm_events`/`review_arm_bound` Attention
  stream — previously each pass appended both.
- **Completeness gate (`sqlite.rs::init`)**: a file stamped v20 must
  now hold `executor_reconcile` — the v19→v20 migration installed it,
  so its absence marks a truncated/foreign file and open refuses
  `store.unsupported` untouched instead of silently reshaping it
  through the additive batch. Only v18/v19 stamps may legitimately
  lack it.
- **Coverage honesty**: `covered` rows now name a live dispatch only
  for a genuinely `open`/`armed` arm; sealed-round coverage reports
  `sealed_round` with the terminal arm row kept as evidence. An emit
  for a head an armed arm already resolved is a `duplicate` even while
  an open arm names another head — covered head can never be
  re-armed or retargeted onto, so stale enumeration data cannot
  resurrect completed dispatches.
- **Credential path**: untouched. No new provider, no new env name,
  no token material in the enumeration output or in any stored row
  (coverage rows and service stamps carry ids and seqs only).

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | record-keeping rule `docs/security/review-policy.md` |
| bug: two differently-configured bounds gated the same Work-wide D7 arm ledger (`reconcile.max_review_arms_per_change` default 8 vs `review_arm.max_arms_per_change` default 5) | Resolved in-change — the reconciler key removed; `scan_bounds` feeds `ScanBounds.max_arms_per_change` from `config.review_arm.max_arms_per_change` for every producer | `crates/workloop-cli/src/run_loop.rs` `scan_bounds`; `crates/workloop-config/src/lib.rs` `ReconcileConfig`/`ReconcileSettings`; contract `the_scan_shares_the_entry_arm_bound` |
| bug: a bound-exhausted head appended a new `dropped{bound}` event (and a derived `review_arm_bound` Attention) every scan — unbounded event/Attention growth | Resolved in-change — a head whose newest arm event is `dropped{bound}` re-drops without writing; an intervening ledger event for the head re-arms the recording | `crates/workloop-core/src/review_arm.rs` `arm_review_tx` bound branch; contract `a_bound_drop_records_once_per_head_not_once_per_scan` |
| bug: an emit for a head an `armed` arm already resolved retargeted the change's open arm onto covered head (and `classify_coverage` reported `in_flight`), producing a second open arm for a covered head | Resolved in-change — the armed-coverage check precedes the open-arm branch and armed-resolved coverage precedes the `in_flight` return | `crates/workloop-core/src/review_arm.rs` `arm_review_tx`, `classify_coverage`; contract `an_armed_head_stays_covered_while_another_head_holds_the_open_arm` |
| bug: a `covered` coverage row labelled a sealed-round-covered head `armed:<id>` whenever the newest arm row matched `event_head` — including superseded/dropped rows, asserting a dispatch that does not exist | Resolved in-change — `armed:` requires an armed arm whose `resolved_head` covers the head; otherwise `sealed_round` with the terminal row kept as `arm_id` evidence | `crates/workloop-core/src/review_arm.rs` `scan_repository_coverage` `Covered` branch; contract `a_sealed_round_covering_a_terminal_armed_head_reports_sealed_round` |
| bug: `CoverageClass::Incomplete` was unreachable — `seal_round` persists only `complete` reviews, so the round-row inspection could never observe partial/unavailable evidence | Resolved in-change — classification also reads `Review` observations for the Work; a partial/unavailable read for the exact `(change, head)` classifies `incomplete` (bounded re-arm) | `crates/workloop-core/src/review_arm.rs` `classify_coverage`; contract `a_partial_review_observation_classifies_incomplete` |
| bug: the repo-level least-recently-serviced cursor derived a repository's stamp from its newest coverage row, so a repository enumerating zero pulls stayed at `i64::MIN`, sorted first every pass, and starved PR-bearing repositories when `max_repositories_per_tick` bound | Resolved in-change — durable `review_repository_service` stamp written inside each scanned repository's own transaction on every completed scan (enumeration failures hold the position) | `crates/workloop-store/src/schema.sql` `review_repository_service`; `crates/workloop-core/src/review_arm.rs` `order_repositories_by_service`, `scan_repository_coverage`; contract `a_repository_with_no_open_pulls_still_advances_its_service_stamp` |
| bug: the v18–v20 completeness branch let a stamped-20 file missing `executor_reconcile` pass the gate and be silently reshaped | Resolved in-change — the branch split at v20; a stamped-20 file must hold the reconcile cursor, a stamped-19 file may lack it | `crates/workloop-store/src/sqlite.rs` completeness gate; test `a_v20_store_missing_executor_reconcile_is_refused` |
| docs: LP-04 still said "phase 1→8" and review-arming.md §1 still said "eight-phase" after the pass grew to nine phases | Resolved in-change — LP-04 renumbered 1→9, the requirement-mapping citations renumbered to the new phase ids, and §1's pinned baseline now names "pre-#322 eight-phase" | `docs/execution-loop.md` LP-04; `docs/loop-requirements.md`, `docs/closure-requirements.md` phase citations; `docs/review-arming.md` §1 |

## Residual risk

`classify_coverage` now reads `observations_for_work` per scanned pull
for owned changes — the same read-set class `resolve_change_work`
already pays per pull, bounded by `max_pulls_per_repository`. The
bound-drop dedup suppresses repeated drops per head; a drop after an
intervening ledger event for that head still records, which is the
intended semantics (a new episode, not a re-emit). The service stamp
adds a table to the v23 migration this same change introduces, so no
released format gains a table silently.
