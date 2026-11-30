# Per-change security review — PR #533 (remote Coding/Fix/InvariantCheck run)

- **Reviewed head**: `c394570d62d5f4e5f668ed275b657a28bc50d0cc` (plus
  this round's doc fix; no code changed since).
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
  (`runner.rs:597-602`), which is applied under `env_clear`
  (`supervisor.rs:639-643`). It is a constant, non-credential value,
  and `ENV_PASSTHROUGH` (`workloop-core/src/worker.rs:79`) does not
  carry the name — a local launch cannot smuggle the marker in, so the
  Worker-side `remote_invocation()` presence check
  (`taisan-worker-claude/src/main.rs:1621-1623`) keys on a signal only
  the endpoint can produce.
- **Staged `source.bundle` is verified, never trusted**: the head pin
  derives from the staged, digest-bound `request.json`, not a staged
  claim (`runner.rs:902-907`); `git bundle verify` plus `list-heads`
  must show `request.base.object` at `refs/taisan/export/base` and,
  when the expected head differs, the role ref
  (`remote_prepare.rs:150-169`; `runner.rs:942-958`). Fetch is
  `--no-tags --no-write-fetch-head` with explicit `+export/…` refspecs
  (`runner.rs:960-989`); checkout is re-proven by `rev-parse`, clean
  `status`, no object alternates, and no remotes
  (`runner.rs:991-1000`).
- **Worker-visible trees keep the plain-file gate**: overlay items
  walk staging through the same `path_is_safe` + `symlink_metadata`
  refusal as `copy_tree` (`runner.rs:1003-1028`, `1968-1990`), with
  `source.bundle` itself excluded from workspace content; `walk` does
  not descend into symlinks (`runner.rs:1992-2007`). `handoff.json` is
  read only through `read_bounded_file` — `symlink_metadata` plus
  regular-file check plus byte cap (`runner.rs:1534-1580`,
  `1917-1923`) — then strictly parsed and bound to the recorded
  request/Invocation identity (`runner.rs:1611-1627`).
- **Produced bundle claims are proven before transport**: the managed
  branch tip must equal `manifest.produced_commit` before
  `git bundle create` runs (`runner.rs:1787-1799`); the bundle body is
  read under the remaining output bound (`runner.rs:1816-1824`).
  Executor-side git runs through `bounded::exchange` under
  `git_env()` — `env_clear`, `GIT_TERMINAL_PROMPT=0`,
  `GIT_ALLOW_PROTOCOL=file`, `GIT_CONFIG_NOSYSTEM=1`, bounded I/O and
  wall clock (`runner.rs:1844-1871`; `bounded.rs:92-103`, `:228`).
- **Terminal facts stay fail-closed**: `leader_exit_code` is read from
  the durable process record (`service.rs:968-992`); the coordinator's
  `adopt_terminal` maps an absent or out-of-range member to `None`,
  which can never satisfy a status-zero gate
  (`remote_reconcile.rs:1438-1456`). The replay repair in
  `collect_remote` re-derives artifact verdicts only for an identical
  `collection_id` + `collection_digest`, on item bodies re-verified by
  `verified_item`, and swallows a semantic refusal while propagating a
  fault (`remote_collect.rs:438-483`).
- **Remote export seeding needs recorded evidence**: a remote-bound
  Invocation holds no local `.git`; the supervisor seeds only
  `Acknowledged` handoff rows and skips uncollected artifacts
  (`supervisor.rs:1893-1932`), so minting an export still requires the
  bound terminal receipt collection already proved.

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| Endpoint-contract text pinned every role's expected head under `refs/taisan/export/base`; only Coding uses `base` — Fix/InvariantCheck/CodeReview pin `predecessor`/`artifact`/`review-head` with `base` separately required | Resolved in-change — §5 now describes the always-required base pin plus the role-ref head pin exactly as `expected_head_ref` and `build_workspace` verify it | `docs/remote-executor-endpoint.md:150-160`; `remote_prepare.rs:150-169`; `runner.rs:942-958`; `remote_export.rs:278-325` |
| Required-tier change carried no `docs/security/reviews/` record | Resolved in-change — this record | `docs/security/review-policy.md:104-110` |
| Executor-side `git_env` lacks the `-c core.hooksPath=/dev/null`, `credential.helper=`, and `GIT_CONFIG_COUNT` clearing that `remote_export`'s git invocations and `isolation::prepare` carry, while `rev-parse`/`status`/`bundle create` run in repos a Worker can influence | Waived — pre-existing, not introduced here (`bundle_objects` ran in the Worker-writable workspace before this PR); none of the invoked commands execute hooks or config-designated external helpers, and the one-start slot keeps worker-modified trees out of the `workspace_is_pinned`/`status` path. Recorded as a hardening note for follow-up | `runner.rs:1844-1852`; `remote_export.rs:333-339`; `isolation.rs:86-104`; `runner.rs:913-917` |
| Worker-side `remote_invocation()` tests marker presence, not the `=1` value the docs name | Waived — the env is an endpoint-built allowlist, so presence is itself the unforgeable signal; value-checking would add nothing | `taisan-worker-claude/src/main.rs:1621-1623`; `runner.rs:597-602` |

## Residual risk

- Two inconclusive shadow-review candidates were withheld by the
  reviewer without inline anchors; nothing actionable was received.
- The `review-quality` CI gate is an external check
  (`coding-worker`); landing this record satisfies the policy it
  enforces, but the check's own logic lives outside this repo.
