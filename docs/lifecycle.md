# Work lifecycle and built-in queue

This document fixes the v0.1 lifecycle semantics behind the [module contracts](module-contracts.md). It is a design contract, not an implemented API. The initial installation has one host and one state store. Work, Execution, and Invocation have different lifetimes; the queue and interface views are projections of those records, not extra card states.

The host-neutral target messages and capability requirements are defined in [ADR-002](repository-host-contract.md). GitHub PR examples below describe the v0.1 reference deployment. `CommitRevision` and `HostBinding` refer to the common module-contract types; the current Rust/schema names remain unmodified by this design.

## Caller behavior

```text
submit(intent, issues, key=A)       → Work W1, Execution E1 queued
query(W1)                           → queued; E1 has no Invocation
dispatch(E1)                        → reserve capacity, persist request R1
start(R1)                           → Invocation I1 under E1
observe(I1, recoverable stop)       → E1 paused; capacity released
resume(W1, execution=E1, key=B)     → E1 queued again, budget intact
dispatch(E1), start(R2)             → Invocation I2 under E1
observe(I2, confirmed failure)      → E1 failed; capacity released
retry(W1, expected=E1, key=C)       → Execution E2 queued under W1
```

An accepted `submit`, `retry`, or `resume` records the requested work once. It does not promise immediate worker start. Capacity shortage leaves the Execution queued; the operator does not have to resubmit it. The required CLI and planned CLI-backed skills read the same Work list and use the same Commands. The existing TUI is deferred from v0.1; MCP is optional future work. Interface deferral does not change lifecycle semantics.

## Authoritative records

The notation is illustrative and does not select a programming language or database schema.

```ts
type RequestId = string & { readonly tag: "invocation_request" };
type SpecificationIntent = { goal: string; issues: IssueRef[];
  constraints: string[]; verification_argv: string[][] };
type ExecutionInput = { spec_revision: number; intent_digest: string; selected_base_revision?: CommitRevision };
type ExecutionBudget = { deadline?: string; max_invocations?: number;
  max_review_rounds?: number; runtime_limit_seconds?: number;
  first_admitted_at?: string };
type ProcessIdentity = { host_id: string; pid: number;
  started_at: string; process_group_id: number; invocation_id: InvocationId };
type ContinuationRef = { evidence: EvidenceRef[]; checkpoint?: EvidenceRef };
type ExternalWait = { kind: "checks" | "review" | "github_action" | "artifact_recovery"; ref: string };
type PauseReason = { kind: "human_judgment" | "recoverable_stop" | "repair";
  evidence: EvidenceRef[] };
type VerifiedCompletion = { change: ChangeRequestRef; head: CommitRevision;
  proof: CompletionProofRef; writer_stop: EvidenceRef[] };
type ConfirmedFailure = { code: string; evidence: EvidenceRef[] };

type WriteResource =
  | { kind: "workspace"; workspace_id: string }
  | { kind: "branch"; repository: string; branch: string };
type ResourceReservation = {
  resources: WriteResource[];
  holder: { kind: "execution"; execution_id: ExecutionId }
        | { kind: "external"; actor_id: string };
  expires_at?: string;   // external claims only; an execution row ends with its Execution
};

type Work = {
  id: WorkId;
  version: WorkVersion;
  current_spec: number;
  approved_spec?: number;
  // Immutable snapshots retain SpecificationIntent and prior approval evidence.
  current_execution: ExecutionId;
  host_binding: HostBinding;
};

type Execution = {
  id: ExecutionId;
  work_id: WorkId;
  ordinal: number;
  input: ExecutionInput;
  budget: ExecutionBudget;
  state: ExecutionState;
};

type ExecutionState =
  | { kind: "queued"; enqueued_at: EventSequence }
  | { kind: "ready"; request_id: RequestId }
  | { kind: "running"; invocation_id: InvocationId; stage: "coding" | "invariant_check" | "review" | "fix" }
  | { kind: "waiting"; reason: ExternalWait; head?: CommitRevision }
  | { kind: "paused"; reason: PauseReason; continuation: ContinuationRef }
  | { kind: "uncertain"; request_id: RequestId; reason: string; desired: "continue" | "cancel" | "fail" }
  | { kind: "stopping"; request_id: RequestId; desired: "cancel" | "fail" }
  | { kind: "succeeded"; outcome: VerifiedCompletion }
  | { kind: "failed"; outcome: ConfirmedFailure }
  | { kind: "cancelled"; stop_evidence: EvidenceRef[] };

type Invocation = {
  id: InvocationId;
  request_id: RequestId;
  execution_id: ExecutionId;
  role: "coding" | "fix" | "invariant_check" | "review";
  state: "prepared" | "running" | "unknown" | "exited" | "not_started";
  process_identity?: ProcessIdentity;
  evidence: EvidenceRef[];
};
```

`Work` has no separately updated phase. Its current phase, Outcome, and Attention are derived from its current Execution and saved Observations. E1 is created with W1 in the accepted `submit` transaction, before capacity is reserved. A retry creates E2 in the accepted `retry` transaction. Resume requeues the same Execution; it never creates another Execution or resets that Execution's budget.

`queued` means accepted but without a capacity reservation or approved Invocation request. `ready`, `running`, `waiting`, `uncertain`, and `stopping` hold one Execution capacity slot. `paused` and the three terminal states hold none. v0.1 keeps the slot during automatic CI or review waiting, even if the last process has exited. This avoids a second capacity acquisition path between stages. Human-decision and configuration-repair handoffs instead release the slot after writer safety is established, while reservations remain held; see [recovery policy](recovery-policy.md#human-waiting-and-capacity).

`paused` requires durable continuation input and proof that earlier writers have stopped or cannot write. A pause for `repair` records the failed precondition, the required repair, and evidence that the condition was revalidated before `resume`; repeatedly resuming unchanged configuration is not an eligible transition. `uncertain` is evidence of an unresolved start or process identity, not a synonym for failure. It retains capacity until reconciliation establishes a safe transition. A worker report claiming completion is evidence; only `work` can record `succeeded` or `failed` after checking it.

## Queue admission

The pending queue consists of current Executions in `queued`, ordered by their committed `enqueued_at` sequence and then Execution ID. A duplicate Command replay keeps the original sequence. Dispatch scans in that order for the oldest currently eligible Execution; a blocked or unavailable source does not prevent later independent work from being considered. It records a retryable diagnostic for the blocked item and does not silently change its input or target. v0.1 has no manual ordering, priority lanes, or separate queue table.

Capacity is one flat global slot count, not per-executor pools, and FIFO ordering carries no repository priority. [ADR-003](capacity-model-decision.md) records the retained flat model, the rejection of pool admission as a target, and the cross-repo fairness and per-repo cap needs left unserved until multi-repo operation produces real evidence. That decision is standing, not an interim migration step; this section must not be read as a waypoint toward pools.

Admission requires a usable baseline and every optional capability required by the Work policy. Work retains the accepted host/repository/actor binding and requirements across retry/resume. Unsupported requirements reject admission; temporarily unavailable capability evidence defers dispatch without starting a Worker. Permission/capability drift blocks new dependent effects, but old unknown effects are still reconciled under their original binding and prohibit terminal release. See ADR-002 for the explicit rejection and recovery distinctions.

The internal dispatch loop reads a queued Execution and its observed Work version. Selection grants no permission. `work` rechecks the current state, input revision, human gates, ownership, and capacity. One state-store transaction moves `queued → ready`, reserves one slot, and saves the first `InvocationRequest`. The request ID is derived from the Execution ID and its next durable Invocation sequence; the store enforces uniqueness. If the Work version, capacity, or request ID conflicts, the loop rereads and decides again. `execution` consumes only an approved request and records an Invocation before asking a worker to start.

After coding, `work` may request enabled pre-publication invariant conformance, enabled post-publication code review, or fix within the same Execution, following the [assessment policy](evidence-gates.md). When that Execution already holds a slot, `ready` for the next Invocation saves a new request without reserving a second slot. An Invocation is never started merely because an interface displays `running`.

The input revision and PR head used for an Invocation are checked when its request is saved. A judgment accepted while E waited in the queue is not applied to a newer head. A changed head that needs a new human judgment moves E to `paused` without reserving capacity — that gate binds writer (coding/fix) admissions only; the read-only review and invariant-check roles still admit under a stale-target judgment, because their output is the evidence the fresh judgment binds. An unavailable source leaves E `queued` with a retryable diagnostic; it never silently substitutes a different review target.

Eligibility includes writer-resource exclusion across Work records and external actors. v0.1 declares each Execution's write resources as a workspace record plus a `(repository, branch)` pair. Both keys derive from the Work ID — the workspace under a managed root and the branch fixed as `work/<work_id>` — so `retry` can pre-check them and a retried Execution can resume the same workspace and branch. The same `queued → ready` transaction reserves the capacity slot, writes the resource rows, and saves the first Invocation request. The reservation is held while the Execution is nonterminal — including `paused`, `uncertain`, and `stopping`, so a pause never exposes its WIP — and is released in the terminal commit, after writer-stop evidence and outstanding-effect reconciliation. Releasing the reservation does not delete the workspace; retained files remain evidence.

A Work-level rule prevents two active Executions under one Work, but it is not sufficient to protect shared branches or workspaces. `submit` cannot conflict because its branch derives from a fresh Work ID. `retry` checks the `work/<work_id>` reservation at acceptance and is rejected with `resource_conflict` when another holder owns it. Dispatch performs the same uniqueness check atomically; a conflict appearing between acceptance and admission leaves the Execution `queued` with a retryable diagnostic. Issue overlap is a separate admission guard under #50: unfinished Work claims its scoped source Issues even when branches differ; safe terminal release permits explicit new submission. Shared-branch exclusion remains an independent writer-safety constraint.

Every supported writer entry point for a managed resource uses this ownership path. A manual or unmanaged writer registers an external claim on the same reservation store before writing to a managed branch; the claim carries only `(repository, branch)` because the managed workspace root is reserved for `execution`. An external claim is bounded by a TTL and renewable by the claiming actor. A `queued` Execution holds no reservation, so a claim that arrives before its admission wins; dispatch then defers the Execution until the claim is released or expires. Claim expiry forfeits the exclusion guarantee but is not evidence that the writer stopped: a still-active writer is detected through later Observations such as an unexpected head change and handled by normal reconciliation. A claim conflicting with a held reservation is rejected with the current holder; the claiming actor releases its claim, and an operator may force-release with the override recorded. The v0.1 deployment does not claim protection from arbitrary external processes that bypass this contract.

## Transition rules

| Current state | Trigger and guard | Next state and effect |
| --- | --- | --- |
| No Work | Valid `submit` | Create W and E1 `queued`, with Command result in one commit. |
| No Work | Valid `adopt` | Create W with its recorded change binding and E1 `queued` seeded for review, with Command result in one commit; see [existing-PR admission](existing-pr-adoption.md). |
| `queued` | Capacity and all gates permit internal dispatch | `ready`; reserve one slot, claim the Execution's write resources (a resumed Execution already holds them), and save an Invocation request. |
| `queued` | Capacity unavailable | Stay `queued`; no request, reservation, or retry count. |
| `queued` | Current head invalidates a required human judgment (writer admission only) | `paused`; record the stale head and needed decision, without reserving capacity. |
| `queued` | `cancel` wins before dispatch | `cancelled`; no worker may start. |
| `queued` or `paused` | Absolute Work deadline or Execution budget exhausted; no writer/effect outstanding | `failed`; record the exhausted limit without reserving capacity and release any held write-resource reservation. |
| `paused` | `cancel`; no writer/effect/request can still act | `cancelled` directly, with no slot to release; release the write-resource reservation. |
| `ready` | Correlated worker launch and process evidence | `running` with the same request and Invocation. |
| `ready` | Launch definitely refused before any process exists | `paused` with a repair action, or `failed` if the failure is terminal; release slot; retain the reservation if paused, release it if failed. |
| `ready` or `running` | Launch or liveness cannot be established | `uncertain`; retain slot and prohibit replacement start. |
| `uncertain` | Correlated old process confirmed alive | `running`, or `stopping` if stop was requested; keep the same request and slot. |
| `uncertain` | Old process confirmed stopped and no effect remains unknown | `paused`, `failed`, or `cancelled` according to the saved cause and desired action; release slot, and release the write-resource reservation unless pausing. |
| `uncertain`, `waiting`, or `stopping` | Writer confirmed stopped; only a host effect remains unknown and human action is required | `paused` with the unresolved action and saved desired outcome; release compute slot, retain affected-resource reservations, and block dependent writes and terminal settlement. |
| `running` | Worker exits; external check/action is pending | `waiting`; keep the Execution slot. |
| `running` | Worker exits; required artifact/evidence is missing but a durable source may recover it | `waiting` for `artifact_recovery`; retain ownership until recovery is complete or bounded recovery is exhausted. |
| `waiting` | Fresh evidence permits the next coding/fix/invariant-check/code-review step | `ready` with a new request under the same Execution and reservation. |
| `waiting` (not `artifact_recovery`) | Producing writer done; every durable produce record settled `invalid` on `nothing_produced` — no artifact candidate will ever name a revision | `ready` re-queued to the producing role through the ordinary admission seam; the Invocation and fix budgets bound the re-drive and name the terminal or attention outcome when an account is spent. |
| `waiting` | The bound change request is observed closed without merge — a `change_closed` newer than the last live-head read | Stay `waiting`; the applied `open_change_request` receipt remains durable history but no longer satisfies its stage, so a fresh open intent is minted for the current head and its receipt re-satisfies the stage. |
| `waiting` for `artifact_recovery` | Bounded recovery attempts or deadline exhausted; writers stopped and external effects reconciled | `failed` with an `artifact_recovery_exhausted` code; record the bound, attempts, and preserved evidence; release slot and the write-resource reservation. |
| `waiting` | Producing writer done; the latest artifact fact for a required slot is `Unfulfillable` — the slot can never hold that Invocation's bound evidence; no delivery-bound host effect remains outstanding | `failed` with an `artifact_unfulfillable` code; record the collision reason; the refused slot never consumes the bounded-recovery policy; release slot and the write-resource reservation. |
| `waiting` | Invariant lane enabled; the newest assessment on the current target is `complete` yet carries `inconclusive` items — the check judged the full set and honestly reported the items it cannot prove — and no fresher unjudged conclusive evidence is owed a re-check | `failed` with an `invariant_unproven` code; the outcome names the unproven items verbatim, never a fabricated verdict; release slot and the write-resource reservation. |
| `waiting` | Invariant lane enabled; the newest check's accepted report classifies `unproven` on the pending produced revision — the check judged the revision publication would land and honestly reported it unproven, so the publish it judged can never land and a re-check would re-judge the same bound revision — and no fresher unjudged conclusive evidence is owed | `failed` with an `invariant_unproven` code; the outcome names the pending-revision judgment only — no assessment bound, so no item names are claimed; release slot and the write-resource reservation. |
| `waiting` | The sealed complete round on the current target carries findings with no recorded judgment | `paused`; the findings gate is level-triggered — findings recorded while a writer still ran pause as soon as the Execution settles into `waiting` — and a round already carrying a judgment is dispositioned, never a second pause. On an adopted Work the gate precedes the invariant lane's `waiting → ready` check mint: the recorded judgment decides whether that evidence is owed at all. |
| `running` or `waiting` | Human decision or recoverable interruption; writers safe | `paused`; record continuation, release slot, and retain the write-resource reservation. |
| `paused` | Valid `resume` or `release_judgment` | Same Execution `queued` with a new enqueue sequence and unchanged budget. |
| `waiting` | Valid `release_judgment`; every writer resolved | Same Execution `queued` under the judged role; release the capacity slot, retain the write-resource reservation. |
| `running` or `waiting` | Failure confirmed and writers safe | `failed`; record reason, release slot, and release the write-resource reservation. |
| `ready`, `running`, or `waiting` | Runtime budget or deadline exhausted; writer/request/effect may still act | `stopping` with desired `fail`, or `uncertain` with desired `fail`; retain slot until safe. |
| `failed` | Valid `retry` naming that Execution | Create next Execution `queued` under the same Work; E1 remains historical. |
| `ready`, `running`, or `waiting` | `cancel`; launch/stop or effect still possible | `stopping` with desired `cancel`, or `uncertain` with desired `cancel`; retain slot. |
| `uncertain` with desired `continue` | `cancel` | Stay `uncertain` with desired `cancel`; retain slot and request stop of the correlated Invocation. |
| `stopping` with desired `pause`, `continue`, or none recorded | `cancel` while a repair stop is already in progress | Record desired `cancel` and retire the Work's `pending` host intents in the same commit — unattempted writes tombstone with the decision, never after the terminal record; retain slot and continue stopping to `cancelled`. |
| `uncertain` or `stopping` with desired `fail` or `cancel` | `cancel` while a failure or cancel stop is already in progress | Accept an idempotent no-op; retain the recorded cause and continue stopping. |
| `waiting` | `cancel`; no writer, launch, or external effect can still act | `cancelled` directly; release slot and the write-resource reservation. |
| `stopping` | Liveness becomes unknown | `uncertain` with the same desired action; retain slot. |
| `stopping` or `uncertain` | Old writer stopped or writes prevented; external effects reconciled | `cancelled` if desired `cancel`, or `failed` if desired `fail`; release slot and the write-resource reservation. |
| Active state | Required PR-head evidence verified, no unresolved writer/effect/gate | `succeeded`; record the verified head, release slot, and release the write-resource reservation. |

The table names allowed transitions, not all policy checks. A Command also checks actor, Work version, idempotency key, target Execution, and budget. `retry` requires a confirmed `failed` current Execution — or, when the current Execution is a discharged review-arm vehicle (`terminal_code` `review_discharged`), the producing Execution its arm-ledger bound chain resolves to (the first non-discharged `bound_execution_id` ancestor — a fresh arm may bind a discharged vehicle), whose confirmed failure the discharge carried: the vehicle itself is terminal for the arm's obligation and never retries, while retrying the producer mints a producing successor that earns a fresh head and a fresh arm; `resume` requires `paused`; `release_judgment` requires `paused` or `waiting` with every writer resolved. None is accepted from `uncertain`, `stopping`, `succeeded`, or `cancelled`. Budget exhaustion is an internal timed decision that checks the stored limit against the observed clock in the commit; it is not a reason to reject `cancel`. `cancel` acceptance may mean that stopping is requested; it is not a claim that the process or external action has stopped. A second cancellation with a different key against an already cancelled Work is an accepted no-op with no new version.

Execution budget counts every durably recorded Invocation attempt, including a definite `not_started` result, and review/fix rounds. A launch proven never to have spawned — a pre-spawn launch or dispatch refusal — refunds the role-scoped accounts the refused attempt was charged (the Work-wide fix account, the review-round ledger) and re-arms the recorded role, so a re-issued dispatch is charged exactly once and a `resume` continues under the judged role rather than degrading to coding; the invocation-attempt counter itself still counts the refused request. v0.1 defaults per Execution: `max_invocations` = 10 across coding/fix/invariant-check/code-review Invocations, `max_review_rounds` = 5 where each code-review Invocation consumes one round — including a re-review driven by a head change — and `runtime_limit_seconds` = 6 hours. The first dispatch starts its runtime budget; queue time does not consume that budget. Resume retains the original counters and deadline. The runtime deadline is absolute — `started + runtime_limit_seconds` on the observed clock: wall time spent `paused` is not subtracted, extended, or refunded, and a `paused` Execution past it is settled `failed` with `runtime_budget_exhausted` — by the timed sweep, by a `resume` or scheduled requeue arriving past the deadline, and at admission for one that crossed it while requeued — rather than left parked or redispatched (deferred, like every terminal outcome, while a host effect is outstanding). Retry creates a new Execution under the current approved specification; it cannot edit that revision or reset Work-wide recovery usage. A separately approved specification revision can update intent, constraints, and checks while retaining immutable snapshots, previous approvals as history, and binding. An absolute Work deadline, if configured, is separate and continues while queued. Artifact recovery has its own bounded attempt/deadline policy — 3 attempts within 30 minutes by default — and does not count as a new Invocation. `execution` performs each attempt, collecting from the workspace, recorded checkpoints, and the worker runtime's artifact store (the reference adapter declares none; see [Worker protocol](worker-protocol.md#crash-recovery)), and durably records the attempt count, deadline, and result before reporting an Observation. A pass whose only reportable outcome is a structural refusal reports the refusal first, and the refusal's own outcome decides the accounting: one that takes the Execution off the lane consumes no attempt — whether the settle decides the wait outright or defers behind outstanding host writes, since a deferred settle re-reasons the wait off `artifact_recovery` to `Reconciliation` like every other deferred terminal outcome — while a refusal that leaves the Execution still in bounded recovery — a stale collision recorded under a superseded Invocation, or any settle that could not decide — is charged like any other pass. Recovery runs only after a confirmed worker exit; it does not start while the writer may still be alive. If the bound is exhausted the Execution transitions to `failed` with an `artifact_recovery_exhausted` code: required evidence could not be verified, so success cannot be claimed. Available workspace/WIP evidence is preserved, and the failure is eligible for a recorded repair or retry decision — a retried Execution can claim the same workspace and branch. The bound applies to recoverable absence only: a required slot that can never hold the bound evidence is a structural refusal that skips this policy and settles `failed` with `artifact_unfulfillable` (see the assessment section). Missing artifacts alone do not prove that a writer is still alive or that it stopped.

## Artifact and publication assessment

[ADR-001](adapter-boundaries.md#adr-001-core-authorizes-publication-github-integration-performs-it) fixes the target evidence contract. Core validates schema, digest, Invocation, base/produced revision, reviewed head, and required checks before accepting an artifact. Missing evidence after confirmed exit enters bounded artifact recovery. A required slot that can never hold the producing Invocation's bound evidence is a structural refusal, not missing evidence: under a v2 dispatch, a present, tracked workspace-root `artifact.json` that is not that Invocation's bound manifest is repository content the worker shim never rewrites, so the finish reports it `Unfulfillable` and the Execution settles `failed` with `artifact_unfulfillable` once the writer is proven done — the refused slot never enters bounded recovery and no recovery attempt is charged for it. A collision the recovery pass itself uncovers — a foreign `.checkpoints`/`.artifact-store` copy promoted onto the tracked slot — reports the same refusal and takes the Execution off the lane the same way: the discovering pass charges an attempt only while the Execution remains in bounded recovery, so a refusal that decides the wait consumes none. Absent, empty, or unreadable slot content proves nothing and stays recoverable `missing`; `.checkpoints`/`.artifact-store` may still hold the bound copy. The refusal binds to its producing Invocation like every other artifact fact — a collision recorded under a superseded Invocation is stale evidence that never fails the current writer, and within the producing Invocation a later `Present`/`Missing` fact for the same kind supersedes an earlier refusal — and the settle defers behind outstanding delivery-bound host effects like every other terminal outcome. A corrupt or mismatched artifact is retained as invalid evidence, never published or silently substituted. A stale review remains evidence for its own head and causes reassessment within budget. Confirmed invalid claims drive failure; if a writer, request, or effect may still act, `stopping` or `uncertain` with desired `fail` precedes terminal `failed`.

Publication, each required reply/thread action, and ready transition are separate Core-approved intents. A successful push remains recorded when a later effect fails. Unknown effects are reconciled by stable action identity and external facts without blind resend, including after cancellation. An exhausted artifact-recovery budget cannot bypass unresolved effects. Full converge success requires verified publication and every required side effect; `ConvergeRecord::classify` alone is insufficient. A produced SHA that is an ancestor of the live head proves publication, while declared mechanical checks, configured CI, and enabled invariant/code-review assessments must cover the current applicable artifact/head/base/specification before final success. Disabled lanes are explicitly unperformed; they are not missing required evidence.

The enabled invariant lane binds each check's judgment subject at mint: a pre-publication check judges the pending produced revision (the candidate publication would land); a post-publication check judges the applied head that publish receipts recorded. The subject a check binds is the only revision its report may settle. A produced revision that has already been applied and then superseded by a newer pending produced revision is a superseded head — a check bound to it judged real history, and its accepted report is retained evidence for that revision, but it can never settle or publish the newer pending; the lane owes the new subject its own check. Evidence judged on a superseded head never re-drives a push or a terminal outcome for a revision the check did not bind, and a re-check owed on the fresh subject is driven by the same bounded rule as any unverifiable check — the lane's re-check count is per bound subject, so a new subject starts its own bound while the Execution's Invocation and runtime budgets continue to govern the Work-wide total; an exhausted per-subject bound pauses with the `invariant_check_unsatisfied` hold, never silently resets or spills the spent count onto the next subject.

These are design requirements for follow-up implementation, not claims that the fixture harness already validates every evidence field or external effect.

## Completion, review, and Attention

For v0.1, completion follows the [typed evidence proof](evidence-gates.md#outcome-counters-and-repair): one published change request, declared mechanical verification, optional invariant conformance (default on) and independently optional code review, plus only explicitly configured CI. Required enabled evidence must cover the exact current artifact/head/base/specification; disabled lanes are recorded as not performed. No writer, human gate or host effect may remain unresolved. Native Approve and imported GitHub merge rules are not Work-success requirements, and optional review cannot create a draft/Request-changes merge barrier. Merge is separate. `succeeded` stores the change/head and frozen proof. A later head change does not rewrite the historical Outcome or automatically reopen the Execution; projection marks old evidence historical, enabled review stale, and disabled lanes still unperformed. Follow-up requires a new Work item.

Attention is derived from a human decision that can be made now: a paused judgment, a confirmed failure with an eligible retry or repair decision, or an uncertain condition that has exceeded its investigation threshold — 15 minutes of continuously unresolved uncertainty by default. The Projection exposes the threshold and the next responsible actor/action. Acknowledgement records that the operator saw the current Attention version; it does not release a gate or hide a newly actionable condition, and Attention resurfaces only when its version changes — new evidence, an escalation, or a different required decision. Queue/capacity wait, automatic CI wait, and ordinary reconciliation are not Attention. Findings and checks are always tied to a PR head. A delayed webhook for an older head remains evidence for that head and cannot move the current head backward.

## Crash and concurrency rules

1. Command identity, payload digest, result, Work version, and E creation/requeue are saved together. The same key and payload replay the original decision; a changed payload under that key is rejected.
2. Capacity and write-resource reservations change with the corresponding state transition in the same transaction. A caller cannot supply an arbitrary capacity delta. At most one nonterminal Execution exists per Work, including `queued` and `paused`; at most one Invocation may be an unresolved writer for an Execution. Write-resource exclusion spans Work records, external claims, and all supported entry points; each declared workspace ID and `(repository, branch)` pair has at most one holder. The store enforces the structural part of this rule as constraints inside the same transaction — uniqueness, partial unique indexes, and fixed slot rows — while `work` evaluates transition legality (see [State store model](module-contracts.md#state-store-model)).
3. A crash after `ready` commits leaves an approved request to replay. A crash after Invocation preparation but near process spawn requires `execution` to use its process-control port to inspect the stable Invocation identity. Merely finding no response does not prove that no process started. An uncertain start blocks another writer.
4. A stop/cancel/fail intent is durably recorded before sending a signal. If persisting that intent fails, the supervisor must not signal and then report a durable stopping state. Start and stop are serialized for the request. If a cancelled request could still launch, the Execution remains `stopping` or `uncertain` until its process is ruled out or stopped. The recorded intent includes a snapshot of the writer's known write-capable descendants; once the leader exits, an orphaned child is reparented and can no longer be found through the process tree, so the snapshot cannot be reconstructed after the fact.
5. Heartbeat expiry, a missing PID alone, and a worker's own `done` claim do not release capacity. Stop proof requires inspecting every recorded identity — the process group plus the snapshotted descendants — and reading process state, not mere presence: an unreaped zombie still lists in the process table but cannot write, and a process that escaped the process group survives a group signal. The supervisor signals each recorded identity only after re-verifying its recorded process start time, so a reused PID is never signaled, and reaps the processes it spawned so inspection is not polluted by zombies. Unknown inspection is not proof of stopped. The old process must be confirmed stopped before a replacement Invocation or Execution may write; v0.1 specifies no separate write fence, since a replacement simply does not start while a writer is unproven.
6. An unknown GitHub write remains an outstanding effect. Cancellation does not erase it or undo a published PR. Reconcile the action ID with GitHub before recording a terminal cancellation or completion that depends on it. A `pending` intent — a write the outbox never attempted — is the opposite case: it is owned by the Execution that minted it, and a dead or superseded Execution owns no live write. The drain durably records `unknown{attempt_started}` in a status-guarded transaction immediately before the remote mutation, which is what makes `pending` provably mean *never attempted*: a crash between mark and mutation leaves a reconcilable `unknown`, never a `pending` row carrying a possibly-landed effect. Every commit that ends an Execution (cancel in any form, terminal failure, exhaustion settle) retires the Work's `pending` intents as `retired` in the same transaction, a cancel decision retires them with the `stopping` transition rather than waiting for settle, and a successor Execution's creation retires whatever the dead lineage left behind. A `pending` intent the drain nevertheless finds under a terminal latest Execution is a stranded durable row: the drain tombstones it rather than firing a dead Execution's write under the successor's identity — and the tombstone re-checks the intent's status inside the commit, so a receipt that landed meanwhile is never clobbered. `retired` is a lifecycle tombstone, never an outstanding attempt: stage gates count only `pending`/`unknown` as outstanding, so a retired intent never wedges the lane it died on.
7. Artifact recovery and writer liveness are separate facts. A missing export cannot cause unbounded collection retries, and successful artifact retrieval cannot by itself prove the writer stopped. Recovery attempts and deadlines are durable and bounded.

## Deliberately deferred

Host-level enforcement of workspace and branch claims must still be proven by the vertical slice. Also deferred are multiple hosts, multiple concurrent Executors for one Work, arbitrary Kanban cards, automatic priority changes, history import from external systems, and completion across multiple PRs. None is required to define the v0.1 lifecycle above.

## Approved recovery and configuration policy

Use the owner-approved [recovery and configuration policy](recovery-policy.md) for configurable defaults, Work-wide accounting, policy changes, and safe human-wait capacity release. The [post-v0.1 milestones](post-v0.1-milestones.md) retain the seven approved machinery deferrals without deferring v0.1 safety requirements. Both documents specify target behavior, not implemented runtime support.
