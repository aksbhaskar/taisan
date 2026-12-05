# Release notes — taisan 0.4.0

Status: **release materials on the recorded candidate**
(issue #386). The v0.4 candidate is recorded at
`ed994fa575e0c6b5cdb256866bd8de824466fa7c` — `origin/main` head at
record time (retrieved 2026-12-05 UTC; merge of PR #631, the final
acceptance-evidence fold-in). All implementation was verified at
`ee28ce3a09454504b465807e842b00c685fae1cd`; every merge between the
two (#608, #615, #630, and the #583→#631 evidence chain) is
documentation or tests only, so the verified implementation content
is identical. The `0.4.0` version-metadata bump rides in this same
release-prep PR; per the freeze rule the tag lands on this PR's
merge commit, whose tree differs from the recorded candidate only
in release documentation and version metadata.
**No tag exists yet** — the remaining owner acts are: approve the
publication scope and leftover dispositions, merge this PR, close
#386, and tag `v0.4.0` on the merge commit
([release-freeze-v0.4.md](release-freeze-v0.4.md)).
Per `AGENTS.md`, the live-run target is the private isolated
repository `shimpeiws/coding-worker-smoke` — retained verbatim as an
owner-only reference (links and `#N` citations resolve only for the
owner). Issue/PR numbers and revision SHAs cited inline are
owner-verifiable evidence locators.

## What this release is

taisan is an adapter-based work orchestration loop for coordinating
development work on GitHub repositories: a human chooses the work and
supplies intent and constraints; taisan coordinates implementation,
pull requests, review, bounded fixes, and the points where a human
needs to intervene. v0.4 ships the **review-first** workflow with
**pluggable remote execution** — the milestone-9 scope validated
under issue #386 — on top of the single-host, CLI-operated workflow
v0.3 shipped.

## What's new in v0.4

The workflow evidenced on the candidate line — deterministic suites
plus the r1–r9 live acceptance runs recorded in
[evidence/v0.4-acceptance.md](evidence/v0.4-acceptance.md):

1. **Pluggable remote execution** — an Invocation dispatches to a
   configured remote endpoint over the SSH forced-command bridge:
   mutual MAC-authenticated handshake, per-command binding, bounded
   frames, durable receipts, bounded collection. Exercised on a
   co-resident Lima endpoint (Endpoint A) and a second-host VPS Linux
   endpoint (Endpoint B) with no shared filesystem.
2. **Remote producing roles** — remote Coding and bounded remote Fix
   Invocations run real-model Workers (`taisan-worker-claude` +
   `claude`) on the endpoint. Model-API egress and staged runtime
   credentials are containment-only: an endpoint whose profile lacks
   a sandbox primitive refuses a launch declaring either at prepare
   (`capability_missing`) — the #562 wiring.
3. **Remote Review** — Review Invocations on the endpoint seal
   `ReviewRound`s bound to exact heads; findings are judged
   `dismiss`/`fix` at the operator's judgment, and the
   review-first loop gates success on the lane.
4. **Coordinator-owned publication** — the coordinator pushes the
   produced head and opens the change request (H1), then republishes
   after a fix (H2); both are recorded intents with receipts, proven
   by head SHA equality against the live PR.
5. **Automatic review on uncovered heads (review-first)** — review
   arms mint a review for every eligible uncovered head via
   event-driven arming (open/synchronize/reopen/ready) **and** the
   reconciler coverage scan, which recovered every uncovered head in
   the live runs with no webhook ingress at all (the #322 recovery
   shape). Head supersession and the ~300 s debounce suppress
   duplicates; a live bound producer defers and releases the arm;
   a sealed complete round discharges the lane
   (`review_discharged`); foreign PRs stay read-only —
   `binding_unresolvable` deferral, never auto-adopted or auto-fixed.
6. **Converge adoption** — an existing open PR is adopted with
   recorded repository/head/base/spec provenance, reviewed remotely,
   fixed within the round's bounds, and republished under guard.
7. **Restart and attention resilience** — durable identities survive
   coordinator restart: a review lane resumes in both observed shapes
   (request issued-but-unconsumed; invocation in flight) with exactly
   one Review request per head, no duplicate writers, and no
   stale-head success. Transport kills, executor restart-stop
   (incarnation fence), and dropped deliveries mint no duplicate
   writer/PR/effect.

## Tested identities

| Component | Identity | Evidence class |
| --- | --- | --- |
| Coordinator | `taisan` on macOS (host) and on a macOS-virtualized Linux guest (Lima `taisan-exec`) for contained local producing roles | Owner-run live, r1–r9 |
| Endpoint A | Lima guest `taisan-exec` (co-resident — no second-host claim) | Live remote dispatch/collect/review |
| Endpoint B | VPS Linux host over SSH forced-command — generic second-host proof | Live remote coding/fix/review |
| Worker adapter | `taisan-worker-claude` driving the Claude Code CLI headless; roles `coding`, `fix`, `invariant_check`, `review` | Live on endpoints; contract-covered locally |
| Containment profile | `taisan-reference-v0.1` (bubblewrap) on endpoints and on the Lima coordinator's local roles | Live |
| Target repository | `shimpeiws/coding-worker-smoke` (private, owner-only ref) | All live PR/Issue effects |

## Platform and installation requirements

Publication claims are scoped to the **evidenced configuration only**:

- **macOS coordinator** (host, or a Linux coordinator checkout inside
  the Lima guest for contained local roles — a macOS coordinator
  cannot host bubblewrap containment and refuses at the containment
  gate) driving **static remote Linux endpoint(s)** over the SSH
  forced-command bridge, `taisan-reference-v0.1` containment, the
  isolated target repository.
- **Linux coordinator clean-start: UNVERIFIED.** No run ever
  clean-started a coordinator on native Linux; every coordinator ran
  on macOS or in the Lima guest against a pre-staged config. The
  Mac/Linux publication-scope conditions are an explicit **owner
  decision**.
- Webhook-ingress delivery: unexercised live — the reconciler scan
  is the only live-proven arm source (the design never needed
  ingress).
- Rust toolchain (edition 2024) for source builds; `gh` CLI for the
  GitHub host driver; worker runtime + credential references per
  [remote-executor-quickstart.md](remote-executor-quickstart.md).

## Verification record

Recorded candidate
`ed994fa575e0c6b5cdb256866bd8de824466fa7c` (merge of PR #631;
`origin/main` head at 2026-12-05 UTC). Verified-implementation SHA
`ee28ce3a09454504b465807e842b00c685fae1cd` — every merge after it is
docs/test-only, so the live and deterministic evidence below stands
unchanged. The acceptance issue is **#386**; the full seq-level run
record is
[evidence/v0.4-acceptance.md](evidence/v0.4-acceptance.md) (§r1–§r9 +
final pass, landed via evidence PRs #583, #609, #614, #621, #627,
#629, #631).

| Block | Result |
| --- | --- |
| Deterministic gates on the verified SHA | `cargo fmt --check` / `cargo build --workspace` clean; `review_arming` 57/57 on `ee28ce3a` (59/59 after the PR #630 restart tests); `coverage` 5/5; `contract_recovery_intents` 43/43; `stage_evidence` 4/4; `contract_executor_bindings` 14/14; candidate CI 4/4 |
| Live acceptance arcs (r1–r9) | **SH-1** fresh Issue → remote Coding → verification → coordinator H1 publish → remote Review finding → bounded remote Fix → H2 republish → `succeeded` (triple-SHA bound). **CV-1** open-PR adoption with provenance → remote review/fix → guarded republish. **RF-1** Lima-coordinator local roles + remote Review. **AR rows** live `armed`/`deferred producer_live`/`released` decisions, all reconciler-sourced |
| Defect line | r4–r8 ledgers → fixes #563–#628; the last open defect (r8-D1 eval-time coverage re-check, #626) fixed by #628 and re-verified live in r9 — a second arm recorded in a coverage gap closed `skipped{covered}` with zero post-discharge mints |
| Restart case (final pass, PR #630) | Both review-lane shapes pass deterministically: `Waiting` with the request issued-but-unconsumed, and `Running` with the invocation in flight — exactly one Review request per head post-reopen, no stale-head discharge, `review_discharged` on the target-head round |

**Distribution route:** unchanged from v0.3 — cargo-dist → GitHub
Releases + the owner's Homebrew tap + cargo-binstall; crates.io is
not a channel. Artifact checksums are recorded here at release
("TODO at release" slot, per the freeze record).

## Known limitations

Owner-approved leftovers and the recorded boundaries:

- **#617 — manifest-only fix cycles are uncompletable** (open,
  accepted **with the recorded workaround**): a finding whose only
  demand is removing or regenerating the shim-mandatory
  `artifact.json` can never be satisfied by a Fix leg — the worker
  shim always re-commits the manifest, the produced delta classifies
  `nothing_produced`, and the requeue burns the fix budget
  (reproduced in r6b: three Fix invocations, budget exhausted).
  **Workaround: dismiss manifest delete/regenerate-only findings at
  judgment; never route them to `fix`** — demonstrated live in r6b.
  The structural fix follows under #617.
- **#624 — discharged-chain Attention/retry binding** (open): the
  described reproduction never arose in any run; the AC3-shaped
  surface that did appear (r8-D1) is closed by #628 and re-verified
  in r9. Residual disposition is the owner's call.
- **#632 — record-time coverage gap** (open, accepted): an arm
  recorded during a consumed-but-refused coverage gap can still arm
  if the gap outlasts its ~300 s debounce — the eval-time half is
  fixed (#628), this is the accepted residual. Bounded by
  `max_arms_per_change` and refusal-not-payment of the refused
  dispatch.
- **Deferred to v0.5+**: #604 (mechanical proofs bound to invariant
  items), #568 (settle a wedged lane from durable records), #528
  (fail closed on unevaluable exec input), and dependabot bumps
  #611/#612.
- **Carried boundary conditions** — single-operator small-sample
  runs; no model cost or quality superiority claimed anywhere;
  publication ends at a reviewed change request (merge/deploy stay
  human acts); Linux-coordinator clean-start unverified (above).

## Consistency boundary

These notes assert only what the v0.4 docs and the #386 acceptance
record claim together: the evidenced configuration above, the
recorded leftover dispositions, and no live evidence beyond the
cited runs. A claim that drifts from that boundary before the tag
is corrected here, not in each doc separately.
