# Per-change security review — PR #533 (remote Coding/Fix/InvariantCheck run)

- **Reviewed head**: `47f8ee546afe3c0a75ac82ea9cf049f58d06b989` (plus
  the manifest-supersede fix, the stop-path exit-status persist, and
  the ignored-manifest force-stage; the new code is covered below).
- **Locator basis**: `feebd924d4f4` — every `file:line` below cites
  the code at the merged head, re-verified after the post-merge drift
  the follow-up shadow verdict flagged.
- **Reviewer**: shadow-verdict-fix converge run (agent), 2026-11-30.
- **Scope**: branch `issue-381-agent`. Production surfaces touched:
  `crates/workloop-executor/src/runner.rs` (workspace rebuild from a
  staged `source.bundle`, `TAISAN_REMOTE_INVOCATION` launch marker,
  full-history produced-object bundling),
  `crates/workloop-executor/src/service.rs` (`leader_exit_code` on the
  stopped proof), `crates/workloop-exec/src/supervisor.rs` (export
  seeding for remote-bound Invocations),
  `crates/workloop-exec/src/remote_collect.rs` (replay-repair of
  artifact verdicts), `remote_reconcile.rs` (`Exited` fact carries the
  proven exit code), `remote_prepare.rs` / `remote_driver.rs` /
  `workspace.rs` (visibility exports, artifact-fact emission),
  `crates/taisan-worker-claude/src/main.rs` (produced-commit sweep and
  `out/handoff.json` under the remote marker), and the normative docs
  `executor-transport-contract.md`, `remote-executor-endpoint.md`,
  `worker-protocol.md`.
- **Required tier**: `review-policy.md` "Review required" —
  `runner.rs`, `service.rs`, `supervisor.rs` are named surfaces; the
  diff also adds a new file read/write path over Worker-visible trees
  (the `source.bundle` import/overlay and the `handoff.json` out
  member) and rewrites normative contract text.
- **Verdict**: no unresolved findings against the change itself. The
  new read/write paths reuse the existing hardened gates; the one
  contract-doc inaccuracy found by shadow review is corrected
  in-change. One pre-existing hardening asymmetry is recorded below as
  waived, not introduced.

## Invariants checked at the settling code

- **Worker env stays an allowlist**: the `TAISAN_REMOTE_INVOCATION=1`
  marker is appended to the env `isolation::prepare` built
  (`runner.rs:637-643`), which is applied under `env_clear`
  (`supervisor.rs:639-643`). It is a constant, non-credential value,
  and `ENV_PASSTHROUGH` (`workloop-core/src/worker.rs:79`) does not
  carry the name — a local launch cannot smuggle the marker in, so the
  Worker-side `remote_invocation()` presence check
  (`taisan-worker-claude/src/main.rs:1621-1623`) keys on a signal only
  the endpoint can produce.
- **Staged `source.bundle` is verified, never trusted**: the head pin
  derives from the staged, digest-bound `request.json`, not a staged
  claim (`runner.rs:939-947`); `git bundle verify` plus `list-heads`
  must show `request.base.object` at `refs/taisan/export/base` and,
  when the expected head differs, the role ref
  (`remote_prepare.rs:155-165`; `runner.rs:971-997`). Fetch is
  `--no-tags --no-write-fetch-head` with explicit `+export/…` refspecs
  (`runner.rs:999-1031`); checkout is re-proven by `rev-parse`, clean
  `status`, no object alternates, and no remotes
  (`runner.rs:1033-1046`).
- **Worker-visible trees keep the plain-file gate**: overlay items
  walk staging through the same `path_is_safe` + `symlink_metadata`
  refusal as `copy_tree` (`runner.rs:1049-1076`, `2900-2920`), with
  `source.bundle` itself excluded from workspace content; `walk` does
  not descend into symlinks (`runner.rs:2922-2937`). `handoff.json` is
  read only through `read_bounded_file` — `symlink_metadata` plus
  regular-file check plus byte cap (`runner.rs:2130-2176`,
  `2843-2881`) — then strictly parsed and bound to the recorded
  request/Invocation identity (`runner.rs:2197-2223`).
- **Produced bundle claims are proven before transport**: the managed
  branch tip must equal `manifest.produced_commit` before
  `git bundle create` runs (`runner.rs:2719-2729`); the bundle body is
  read under the remaining output bound (`runner.rs:2744-2754`).
  Executor-side git runs through `bounded::exchange` under
  `git_env()` — `env_clear`, `GIT_TERMINAL_PROMPT=0`,
  `GIT_ALLOW_PROTOCOL=file`, `GIT_CONFIG_NOSYSTEM=1`, bounded I/O and
  wall clock (`runner.rs:2776-2803`; `bounded.rs:92-103`, `:228`).
- **Terminal facts stay fail-closed**: `leader_exit_code` is read from
  the durable process record (`service.rs:1066-1087`), which every proof
  path reaching a `Stopped` leader observation now writes —
  `prove_stopped` inspects the leader before `reap` consumes the wait
  status and persists a proven normal-exit code on request_stop and
  deadline enforcement exactly as the observe arm does; an
  inconclusive re-inspection or a signal death writes nothing
  (`runner.rs:2008-2025`); the coordinator's
  `adopt_terminal` maps an absent or out-of-range member to `None`,
  which can never satisfy a status-zero gate
  (`remote_reconcile.rs:1438-1448`). The replay repair in
  `collect_remote` re-derives artifact verdicts only for an identical
  `collection_id` + `collection_digest`, on item bodies re-verified by
  `verified_item`, and swallows a semantic refusal while propagating a
  fault (`remote_collect.rs:481-527`).
- **Remote export seeding needs recorded evidence**: a remote-bound
  Invocation holds no local `.git`; the supervisor seeds only
  `Acknowledged` handoff rows and skips uncollected artifacts
  (`supervisor.rs:1892-1931`), so minting an export still requires the
  bound terminal receipt collection already proved.
- **The manifest supersede stays inside the remote contract**: under
  `TAISAN_REMOTE_INVOCATION` the shim rewrites a tracked
  `artifact.json` only when its bytes parse as
  `taisan.worker.artifact/1` — the format the produced-commit contract
  itself plants for successors (`main.rs` `tracked_manifest_debris`).
  Any other tracked bytes (non-manifest payload, symlink leaf, body
  beyond the probe bound) keep the repository-content refusal, and a
  local launch keeps the unconditional refusal; collection-side the
  binding rule is unchanged — only a blob Bound to this invocation is
  `Present`, and a produced delta of only the manifest slot (`A` or
  `M` on `artifact.json`) is the remote `nothing_produced` only when
  the produced blob is Bound — a non-Bound slot write is real work the
  verdicts judge `Unfulfillable` (`remote_collect.rs:335-367`,
  `:813-817`, `:860-868`).
- **`.gitignore` never decides evidence**: the produced-commit sweep
  stages the manifest slot by force after the plain `add -A`
  (`main.rs` `finish_remote_produced`) — a managed repository that
  ignores `artifact.json` can no longer produce a commit whose
  declared descriptor resolves `Missing`, and a runtime's ignored
  output is still never swept (the force is scoped to the slot, under
  the same `symlink_metadata` regular-file gate the handoff's
  descriptor declaration applies, so a symlink, directory, or absent
  slot is neither staged nor declared).

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| Endpoint-contract text pinned every role's expected head under `refs/taisan/export/base`; only Coding uses `base` — Fix/InvariantCheck/CodeReview pin `predecessor`/`artifact`/`review-head` with `base` separately required | Resolved in-change — §5 now describes the always-required base pin plus the role-ref head pin exactly as `expected_head_ref` and `build_workspace` verify it | `docs/remote-executor-endpoint.md:158-169`; `remote_prepare.rs:155-165`; `runner.rs:971-997`; `remote_export.rs:278-321` |
| A remote successor producing run could never earn `Present`: the predecessor's produced commit carries the bound manifest as tracked bytes the shim refused to rewrite, leaving a Foreign manifest → `Unfulfillable`; and the masked test seeded a non-manifest predecessor file the real chain never contains | Resolved in-change — remote-custody supersede of manifest-shaped tracked debris, a manifest-only delta (`A`/`M` on `artifact.json` with a Bound produced blob) classified `nothing_produced`, and the predecessor fixture now seeds the real manifest shape | `main.rs` `write_artifact_manifest`/`tracked_manifest_debris`; `remote_collect.rs:335-367`; `remote_producing_driver.rs` `predecessor_produced`, `a_remote_fix_producing_only_the_manifest_supersede_is_nothing_produced`, `a_remote_fix_delta_of_only_a_non_manifest_slot_write_is_unfulfillable`; `wire_contract.rs` supersede/tracked-content/local-refusal tests |
| This record's line locators drifted from the snapshot head (the cited `read_bounded_file` range was the collect item closure; overlay/`copy_tree`/`walk` ranges were off by the same shift), contradicting its "no code changed" claim | Resolved in-change — locators corrected to the recorded head and the reviewed-head note rewritten; re-corrected at `feebd924` after the post-merge `runner.rs` shift the follow-up verdict flagged | `runner.rs:1049-1076`, `2130-2176`, `2843-2881`, `2900-2920`, `2922-2937` |
| A stop-driven terminal proof never persisted the leader's exit status: `stop_escalation`'s `all_stopped` discarded the inspected `Stopped { exit_code }` and `prove_stopped` reaped without recording, so a leader that exited normally before the stop answered `leader_exit_code: null` — the `Exited` fact recorded `None` and a status-zero gate could never count a proven 0 | Resolved in-change — `prove_stopped`, the single funnel for every proof (observe, request_stop, deadline sweep), inspects the leader once before `reap` consumes the wait status and persists the proven code when none was recorded; a signal death or unprovable status still records absent, never a fabricated code | `runner.rs:2008-2025`, `:2026-2061`; `service.rs:1066-1087`; `contract.rs` `a_request_stop_proof_carries_the_exited_leader_code`, `a_signaled_leader_proof_records_no_exit_code`, `a_deadline_enforced_stop_carries_the_exited_leader_code` |
| Required-tier change carried no `docs/security/reviews/` record | Resolved in-change — this record | `docs/security/review-policy.md:104-110` |
| The produced-commit sweep staged with plain `git add -A`, which honors `.gitignore`: a managed repository ignoring `artifact.json` produced a commit without the manifest while `handoff.json` still declared its descriptor — the collection then resolved the slot `Missing` (or `nothing_produced` on a manifest-only run) for a run that succeeded | Resolved in-change — after the plain sweep the shim force-stages the slot (`git add -f -- artifact.json`) under the same regular-file gate the descriptor declaration applies, so commit and descriptor cover the same bytes; a failed force-add does not abort the commit (the missing manifest resolves `Missing`, never a silent no-op) | `main.rs` `finish_remote_produced`; `wire_contract.rs` `a_remote_invocation_commits_an_ignored_manifest`, `a_remote_invocation_never_force_adds_a_symlinked_slot` |
| Executor-side `git_env` lacks the `-c core.hooksPath=/dev/null`, `credential.helper=`, and `GIT_CONFIG_COUNT` clearing that `remote_export`'s git invocations and `isolation::prepare` carry, while `rev-parse`/`status`/`bundle create` run in repos a Worker can influence | Waived — pre-existing, not introduced here (`bundle_objects` ran in the Worker-writable workspace before this PR); none of the invoked commands execute hooks or config-designated external helpers, and the one-start slot keeps worker-modified trees out of the `workspace_is_pinned`/`status` path. Recorded as a hardening note for follow-up | `runner.rs:2776-2782`; `remote_export.rs:333-339`; `isolation.rs:86-104`; `runner.rs:952-959`, `:1086-1098` |
| Worker-side `remote_invocation()` tests marker presence, not the `=1` value the docs name | Waived — the env is an endpoint-built allowlist, so presence is itself the unforgeable signal; value-checking would add nothing | `taisan-worker-claude/src/main.rs:1621-1623`; `runner.rs:637-643` |

## Residual risk

- Two inconclusive shadow-review candidates were withheld by the
  reviewer without inline anchors; nothing actionable was received.
- The `review-quality` CI gate is an external check
  (`coding-worker`); landing this record satisfies the policy it
  enforces, but the check's own logic lives outside this repo.
