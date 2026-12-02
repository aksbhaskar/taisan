# Per-change security review — issue #570 (republish lease policy)

- **Scope**: branch `issue-570` — `crates/workloop-github/src/gh_cli.rs`
  (removes the local `merge-base --is-ancestor` pre-push check in
  `git_push_ref`; the `--force-with-lease` argv stays the single
  write-boundary guard), `tests/gh_cli_transport.rs` (contract test
  rework), normative doc edits stating the lease policy, and comment
  fixes in `fixture.rs` / `sparse_fixture.rs` / `gitlab_fixture.rs` /
  `gitlab_spike.rs` that mislabeled the position guard
  "fast-forward".
- **Required tier**: `gh_cli.rs` is a trust-boundary surface listed in
  `../review-policy.md:54-55` (credential-adjacent transport;
  `ResolvedCredential` flows through `push_authorization`,
  `gh_cli.rs:745`, env-scoped `extraHeader` at `gh_cli.rs:768`). The
  change *relaxes* a check — the `../review-policy.md:98-100` rule —
  so the justification and the residual it opens are recorded here.
- **Verdict**: no unresolved security findings. The relaxed check is
  the one the issue identifies as the contradiction, and its
  replacement is the stronger of the two guards kept: an atomic
  server-side compare-and-swap, versus a local ancestry verdict that
  could only ever see what the object source happened to hold.

## What the removed check protected

`git_push_ref` ran `git -C <object_source> merge-base --is-ancestor
<expected_prior> <new_head>` before pushing and refused
`non_fast_forward` on a non-descendant head. What it actually prevented:

- **It did not prevent concurrent-writer overwrite** — that was and
  remains the lease's job (`gh_cli.rs:746-759`): `--force-with-lease`
  makes the remote refuse unless the ref still holds `expected_prior`.
- **It did not prevent history overwrite by an unauthorized actor** —
  the intent's `expected_prior` is recorded at intent time; a foreign
  head observed on the branch becomes the next `expected_prior` only
  through the same stale-head → re-issue loop that existed under the
  old guard. What changes is the last step: once Core has observed and
  bound a position, publication may move the ref to any bound head,
  descendant or not.

The check's live behavior was worse than its intent: the ancestry
verdict is only as good as the objects the object source holds, and a
`merge-base` that could not answer (missing object, exit 128) refused
the write outright — "refuses rather than pushing blind" was the stated
posture, but the effect in issue #570 was a deterministic
`non_fast_forward` on a *correct* produced head, wedging the Execution
in `paused/host_write` (live repro e-13: published `f864b02`, produced
`2112cac`, judged-fix rebase).

## Justification for relaxing

- **Policy contradiction, not redundancy**: the push immediately after
  the check was `--force-with-lease` — an instrument whose entire
  purpose is non-fast-forward movement under a precondition. The two
  expressed different policies on the same write. Reference
  implementations already choose the lease: `s1_bridge.rs` pushes with
  `--force-with-lease` and no ancestry check; the fixture adapters
  (`fixture.rs` `PushRef` at `fixture.rs:2944-2999`,
  `sparse_fixture.rs:933-943`, `gitlab_fixture.rs:246-259`) enforce
  the exact-prior position guard only and were merely mislabeled
  "fast-forward" in comments.
- **The relaxed class has no consumer**: `non_fast_forward` was
  produced only by this check and consumed by nothing — no downstream
  matching, no recovery path distinguished it from any other `Refused`.
- **The head being published is not untrusted input**: `new_head` is
  the durable produced artifact bound to the intent — Core validates
  it descends from the *request base* at workspace prepare
  (`workloop-exec/src/workspace.rs` `is_ancestor(gate.base, gate.head)`),
  which is the ancestry that matters for artifact integrity. The
  published-head ancestry the removed check audited is orthogonal to
  the artifact contract.
- **Honest rejection handling is unchanged**: `classify_push`
  (`gh_cli.rs:1029-1064`) still maps a lease rejection to `stale_head`
  and any server refusal reaching the wire (`[rejected]`,
  `non-fast-forward` from a protected-branch policy, auth refusal) to
  `Refused`, with transport-level noise at `Unknown` — the removed
  check reclassified nothing that would have reached the wire anyway,
  it only rejected earlier.

## Residual the change opens

- An observed foreign head on a managed branch becomes the next
  `expected_prior` through the existing stale-head → re-issue loop;
  a subsequent republish may then move the ref *over* it under the
  lease, where the old guard refused outright. The guard was never the
  control that adjudicated that — the binding decision happens in Core
  when it accepts the fresh `BranchState` observation — and the moved
  ref's read-back reports `relation: Diverged` honestly
  (`ref_published.relation`, `module-contracts.md:453`) as drift
  evidence rather than claiming the move clean. Accepted as the issue's
  intended policy; the residual lives in reconciliation, not the write.
- The refs-API fallback (`write_ref` PATCH `force: false`) retains a
  server-side fast-forward requirement the git transport no longer
  shares — a deliberate conservative subset, since the API offers no
  compare-and-swap on the prior value (module header,
  `gh_cli.rs:28-35`). The subset is narrower, never wider: it cannot
  publish what the lease would allow, and never pushes beyond what it
  could before.
- `docs/evidence/u3.3.md:4` and the u3.6e runbook's stale-head scenario
  wording describe the old FF framing; they are historical evidence
  records and stay verbatim — corrections live in the next evidence
  pass, not retro-edits (record-keeping rule
  `../review-policy.md:111-112`).

## Findings and dispositions

| Finding | Disposition | Evidence |
| --- | --- | --- |
| code: local FF guard contradicted the `--force-with-lease` it preceded — a judged fix producing a re-based head was refused `non_fast_forward` and wedged `paused/host_write` | Resolved in-change — the check is removed; the lease is the single write policy | `git_push_ref` `crates/workloop-github/src/gh_cli.rs:723-775`; lease argv `:750-753`; new contract test `git_transport_moves_a_rebased_head_under_the_lease` `crates/workloop-github/tests/gh_cli_transport.rs:1088-1120` |
| code: `GhOutput.code` existed only to feed the merge-base verdict match | Resolved in-change — field removed with its only reader | `crates/workloop-github/src/gh_cli.rs:154-159`; construction `:501-506` |
| docs: normative contract text required a fast-forward descendant for `push_ref` — stale under the chosen policy | Resolved in-change — each site now states the prior-position guard as the whole write policy and the re-based-fix rationale | `docs/repository-host-contract.md:30,76`; `docs/adapter-boundaries.md:165`; `docs/module-contracts.md:457`; `docs/github-adapter-mapping.md:27`; `docs/v0.3.md:1017`; `docs/evidence-requirements.md:623` (R293); `docs/implementation-plan.md:149` |
| docs: fixture/sparse/gitlab push paths commented a "fast-forward guard" that never checked ancestry | Resolved in-change — comments now name the position guard they implement | `crates/workloop-github/src/fixture.rs:2950-2956`; `crates/workloop-github/src/sparse_fixture.rs:939-940`; `crates/workloop-github/src/gitlab_fixture.rs:252-253`; `crates/workloop-github/src/gitlab_spike.rs:742-744` |
| test: `non_fast_forward` refusal coverage and "both git spawns" assertions pinned the removed behavior | Resolved in-change — refusal test rewritten as the lease-movement contract test; undeterminable-ancestry test deleted (no such check remains); ETXTBSY `run_plain` test asserts the single `git push` spawn | `crates/workloop-github/tests/gh_cli_transport.rs:1088-1120`, `:1418-1465`; dead `merge-base` stub arms removed `:1170-1173`, `:1195-1198`, `:1224-1227` |
| docs: trust-boundary change lacked a `docs/security/reviews/` record | Resolved — this record | required-tier listing `../review-policy.md:54-55`; record-keeping rule `../review-policy.md:108-110` |

## Residual risk

Beyond the moved-ref residual above: nothing in the failure
classification changed — a server-side `non-fast-forward` verdict
(protected-branch or `receive.denyNonFastForwards` policy) still
reaches `classify_push` and still refuses as a definite failure
(`gh_cli.rs:1041-1058`), so a host that *does* enforce FF server-side
surfaces the same typed refusal the local check used to produce — from
the authority that actually owns the policy. The local `merge-base`
exit-128 "refuses rather than pushing blind" case is subsumed: without
the pre-check the push itself is the first git spawn, and a lease
expectation the object source cannot name still refuses at the wire —
there is no path on which a write is issued with no position guard.
Credential handling is untouched (`push_authorization` at
`gh_cli.rs:1091`, env-scoped header at `:768`); the removed check ran
under the same scrubbed environment the push keeps
(`scrubbed_git_env`, `gh_cli.rs:665`), so the scrubbing cost stayed.
