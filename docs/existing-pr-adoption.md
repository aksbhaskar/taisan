# Existing-PR admission (`taisan adopt`) — issue #382

This document fixes the admission contract for converging an already-open
change request without rerunning initial Issue implementation. It is the
smallest versioned command extension on the existing entry path: an accepted
`adopt` creates exactly the records an accepted `submit` creates — Work,
Specification, and a queued Execution — plus a durable change binding, and
the Work then rides the unchanged review/fix lifecycle. There is no second
state machine and no adopted-PR-specific verdict.

## Command surface

```text
taisan adopt \
  --intent <goal> \
  --issue <repo:number> --issue-revision <r> --issue-digest <d>   (repeatable triples)
  --constraint <text> --verification <argv>                      (repeatable)
  --change <id> [--change-number <n>] --source-branch <b> --target-branch <b> \
  --head <sha> --base <sha>
```

The spec fields mirror `submit` verbatim, including the paired-issue rule:
each `--issue` is paired by position with the authoritative
`--issue-revision` and `--issue-digest` the resolver observed. The binding
fields name the exact change request and the observed head/base commits.
The CLI never fabricates or resolves any of them — the operator reads the
values off the repository host and passes them verbatim. An arbitrary PR
URL alone cannot authorize anything; there is no URL form of this command.

`--change` is the host's **durable change-request id**, not its display
number — for GitHub that is the pull request's node id (the `id` field of
`gh pr view <n> --json id`, shaped `PR_…`), which is the id every recorded
observation and host action binds. `--change-number` carries the display
number as presentation metadata only. A bare numeric `--change` with no
`--change-number` is refused as a usage error rather than recorded as a
binding that can never match the host's view of the change.

## What an accepted adopt binds

All of the following commits in the single acceptance transaction:

- **Repository ownership.** The change request id, head, and base must all
  resolve to the installation's bound repository. A head that names another
  repository is a fork PR — an unsupported shape refused at admission.
- **Exact target.** Source and target branch names (exact branch names,
  distinct — no `owner:branch` cross-repository form and no `refs/pull/*`
  pseudo-refs) plus the observed head/base `CommitRevision`s — exact
  40-hex commit objects, not symbolic names or short ids — recorded on
  the Work as its change binding. The binding supersedes any receipt scan
  when the target is derived later: the Work never opens a change request,
  so none is required for the target to exist.
- **Immutable spec.** The same Specification record `submit` writes: intent,
  ordered source snapshots, constraints, verification argv — the goal the
  adopted Work reviews and fixes toward.
- **Review policy and capabilities.** The adopted capability set is
  `submit`'s minus change-request create: the Work pushes refs and reads
  the one change request that exists, and an undeclared capability is
  refused at admission, never authorized later.
- **First role.** The seeded Execution's first Invocation is `review` —
  convergence enters at review, not at coding.
- **Source ownership.** One live Work per change request; declared source
  issues obey the same claim exclusion as `submit`.

## Provenance of externally produced commits

The adopted head was produced outside this installation: there is no Worker
handoff, report, or verification behind it. Provenance is recorded
explicitly — when a request first consumes the adopted commit, the
coordinator computes the manifest digest from its own source mirror and
records an `adopted_artifacts` row (`adopted/<work_id>/<produced>`) bound to
work, produced commit, base, and manifest. That row is the predecessor the
Review/Fix dispatch binds; it is never fabricated Worker evidence, and the
adopted head receives fresh verification and assessment like any produced
commit. Objects the source mirror cannot supply leave the request pending
as a typed fault — they never degrade to an unverified dispatch.

## Admission refusals

Every refusal is a typed rejection with evidence, durably recorded under
the command's idempotency key:

| Code | Condition |
| --- | --- |
| `invalid_request` | Empty intent; a non-exact branch name; `source_branch == target_branch`; a non-exact head or base object (not 40-hex); a duplicated source issue |
| `ineligible` | The change, head, or base repository is not the bound repository (the fork-PR shape); a live Work is already bound to this change — the rejection names the owning Work id; a declared source issue is already claimed |
| `stale_head` | A recorded `ChangeHead` observation for this change names a different head than the one being bound |
| `unsupported_capability` | A capability the spec requires is undeclared |
| `capacity_exhausted` | The pending queue is at its configured limit |

Absence of an observation is not disagreement: when no `ChangeHead` fact
exists for the change, the bound head is admitted as recorded and the first
refresh writes the observation. A replay of the same envelope returns the
recorded decision byte-for-byte; the same key with a changed body is a
conflict, not a second admission.

## Convergence behavior after admission

An adopted Work consumes the normal driver unchanged. Refresh records
`ChangeHead` for the bound change and `BranchState` facts for both the
source branch (head tracking) and the target branch (base tracking). The
seeded Review dispatch binds the adopted-artifact predecessor — produced
equal to the bound head — so a stale head is a `head_stale` refusal rather
than a review of a moved target. Judged findings drive bounded Fix through
the same judgment machinery; a Fix publishes through the existing
coordinator outbox to the bound `source_branch` under the exact-head
publication guard and never mints an `open_change_request` intent. The
fix/review/invocation budgets charge at the same admission seam, and the
recorded bound pauses the Execution for an operator decision rather than
dispatching one further repair. Head movement observed at any point
invalidates prior conclusions exactly as it does for managed Work.

## Manual intervention for an unadoptable PR

Admission is deliberately narrow; each refusal names the operator path:

- **Fork head (cross-repository pull request).** The binding cannot be
  admitted because the coordinator can only write the bound repository.
  Bring the change onto a branch inside the bound repository — push the
  fork head into the bound repository under a new branch and retarget or
  re-open the change request against it — then adopt the new exact
  binding. Alternatively keep the PR manual: taisan makes no claim on it.
- **Moved head (`stale_head`).** Re-read the current head and fork-point
  base from the repository host (`gh pr view <n> --json headRefOid`,
  `gh api .../compare` or equivalent) and re-issue `adopt` with the
  observed values. The stale rejection is the guard working: converging a
  bound head the host has already superseded would review a lie.
- **Objects absent from the source mirror.** Adoption binds SHAs the
  coordinator must be able to fetch into its managed source mirror. Run
  the configured refresh; if the mirror still cannot supply the objects
  the first dispatch stays pending — fetch them into the mirror manually
  rather than widening admission to accept unverifiable targets.
- **Already-owned change or claimed issue.** The rejection names the
  owning Work. Inspect it (`work-detail`), or cancel it and let its
  terminal release free the change and the issue claims before adopting
  again.
- **Non-exact ref forms.** `refs/pull/N/head`, `owner:branch`, and
  unqualified SHAs-as-branches are refused at admission. Name the real
  branch in the bound repository.

Nothing in these paths weakens the binding rule: the manual steps change
the repository-side shape so that an exact, bound-repository binding
becomes expressible. `adopt` itself never resolves a symbolic or
cross-repository target into an admissible one.
