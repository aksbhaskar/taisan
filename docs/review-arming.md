# Review arming: event-primary triggers, the producer-liveness gate, and the coverage reconciler

Status: normative design for #309. Implementation is owned by
#310 (event ingest), #311 (producer-liveness gate), and #322 (coverage
reconciler); this document settles the model those three issues share.
Roadmap: v0.4 (milestone 9). This document authorizes no implementation.
The open forks this design identified were decided by the owner on
2026-11-29; §10 records each resolution.

Date: 2026-11-29

## 1. What the current implementation provides — and what it does not

Everything in this section is verified against the working tree at
`main@origin` (`d9d2ac2`, post-#380 merge).

| Surface | Today | Relevance |
| --- | --- | --- |
| Review *evidence* ingest | `GitHubAdapter::deliver_webhook` records `pull_request` head facts and `pull_request_review` partial facts plus a fresh findings read; the same adapter's `refresh_change`/`ingest_review_state` produces the `github.poll` equivalents | The transport-level webhook entry exists **only as an adapter method** — no production receiver or route feeds it (exercised by tests and the u36e live scripts only) |
| Periodic coverage | Phase 1 `source_refresh` of the pre-#322 eight-phase pass (`crates/workloop-cli/src/run_loop.rs`) re-reads declared issue sources and change heads **for attributed changes only** (`declared_sources`, `recorded_change_pairs`, merge scans) | There is no enumeration of open PRs in managed repositories; unowned heads are invisible by construction |
| PR → Work attribution | `attribute_change` (`crates/workloop-github/src/adapter.rs`) resolves a change to a Work through recorded outbox intents, their receipt effects, or prior `ChangeHead` subjects; an unattributable change is refused | The gate's binding lookup starts here, but attribution today requires lane-produced history — an adopted or external PR resolves `None` |
| Review evidence → round | `handle_observation` → `seal_round`: a complete `ObservationFact::Review` seals an immutable round **only when its source equals the Work's bound review actor** | Arming must produce evidence through this same path — an armed review that reports under the wrong actor seals nothing |
| Review lane (success gate) | `assess_completion` waits for a sealed complete round on the current target when `lanes.code_review`; occurrences pause for human judgment | The lane is evidence-driven; it never asks for a review — it waits for one |
| Review Invocation plumbing | `admit_queued_role(…, Review, …)` mints a CodeReview request and charges `review_rounds_used` (`max_review_rounds`); `request_v2` builds `TaskBody::CodeReview`; dispatch is local (supervisor) or remote (`ProtocolDriver`, #380); `bind_v2_assessments` → `bind_review` emits the gate fact only while the wire target still equals `current_target` and its base is the acknowledged handoff's | All machinery *after* arming exists — the missing piece is exactly the decision to arm |
| Arming authority | **None.** `Execution.next_role` is only ever `Fix` (or re-armed by `refund_refused_attempt`); `waiting` admits only `InvariantCheck`; the `Reviewer::Shadow` matrix axis exists only inside `validate_review_matrix` | #309–#322 build this missing layer |
| Open-PR enumeration | `GitHubApi::list_open_pulls` / `list_open_pulls_on_base` exist (merge-scan use, per-base only) | The merge-scan primitive is per-base; §6 ships its own `list_open_pull_requests` covering all base branches |
| Periodic-invocation pattern | `workloop-intake` + `IntakeDriver`: scheduler tick, durable run + single-flight lease, orphan recovery | The template for how a bounded periodic scan owns a run |

The consequence worth stating plainly: in this codebase today a review
happens only because a review *arrived* (host-side reviewer evidence via
poll or a delivered webhook). Nothing — no event, no settle transition,
no scan — ever decides a review *should* exist. The source workflow's
shadow-review emit lived in automation this repository deliberately did
not import (`docs/source-workflow-audit.md`: webhook routes, debounce
timers, and bot-author filters were classified **omit**), so the
settle-time emit #309 names "auxiliary" has no current public
counterpart; §5 defines it.

## 2. The trigger model

### 2.1 Terms

- **Arm request** — a durable, Core-owned record asserting "the live
  head of this change should be reviewed." It names a
  `(repository, change_request)` pair, the head its producer observed,
  its source, and evidence provenance. It is a *request*, not a fact
  about the world: it can be superseded, deferred, or dropped with a
  recorded reason.
- **Arm** — the transition that turns an arm request into a Review
  Invocation dispatch decision.
- **Producer** — the Execution/Invocation bound to the same change that
  can still move its head: an unresolved producing writer (Coding/Fix
  Invocation in `Prepared`/`Running`/`Unknown`, including a remote-bound
  writer with no terminal collection receipt), or an Execution in
  `queued`/`ready`/`running`/`stopping`/`uncertain`, or a bound
  Execution with an outstanding head-moving intent (`push_ref`,
  `update_change_request` in `pending`/`unknown`). A `waiting` or
  `paused` Execution with all writers resolved and no outstanding
  head-moving intent is **not** a live producer — its landed head is
  stable and reviewable; a later human-released fix produces a *new*
  head, which supersedes by the ordinary rule.
- **Coverage** — per `(change, head)`: a sealed complete round for that
  exact target, or an open arm already addressing that head.

### 2.2 Primary trigger: routed pull_request event

A routed `pull_request` event (`opened`, `synchronize`, `reopened`,
`ready_for_review`) produces an arm request for the PR's **live head
resolved at dispatch time**, not the event-time sha — heads may move
between event and dispatch, and the event's sha is evidence for its own
revision, never the arm's target.

There is **no author-based exclusion anywhere in the pipeline**. The
author/sender is recorded on the arm request as provenance and is never
consulted by any gate. This is strictly stronger than the managed-identity
exemption the architecture requires (`docs/architecture.md` §event
filter; the silent-reviewer incident, #21): the exemption problem
disappears when the filter does.

Events are untrusted input: fields are validated before binding; nothing
in a payload is executed; delivery identity dedupes at-least-once
transport.

### 2.3 The producer-liveness gate

Arming evaluates the gate at dispatch decision time:

- **Live producer** → defer durably (never drop). The deferred arm
  releases when the producer reaches a terminal/settled state, and the
  release re-resolves the **verified live head** (a fresh bounded host
  read), not the deferred sha.
- **No live producer** → arm immediately, regardless of event author. A
  human-authored event, a bot-authored event whose producer is dead, and
  an external push on an unbound PR all resolve identically: the gate
  asks only "is a bound producer live," never "who pushed."
- **Binding unresolvable** → *proof-pending deferral*: the publish →
  bind → event ordering race is inherent (a `pull_request.opened` event
  can arrive seconds before the lane's own `open_change_request`
  receipt commits the binding). A deferral for this reason is
  re-resolved when the binding ledger records the change, or on a
  bounded revisit — whichever is first. It is never a terminal hold,
  never silent. A deferral still unresolved past the revisit bound is
  `dropped{reason}` plus an Attention record (D4).
- The gate fails closed on *uncertain* producer state (an `uncertain`
  Execution retains a possibly-live writer), never on unresolvable
  evidence — and every decision records `decision + reason + source`.

The gate's information requirement is a **durable change → bound
Execution mapping**. Today `attribute_change` reconstructs this from
intents, receipts, and observations — sufficient for the gate itself,
but it can only answer after lane history exists. §4 specifies a durable
`change_binding` record written when `open_change_request` applies (and
by adoption for #382-style foreign PRs), so the gate reads a committed
mapping and the proof-pending deferral has a write to wait on.

Producer crash or abandon without a terminal state cannot hold a
deferral forever: the existing writer-resolution machinery (stop proof,
`uncertain` sweep, abandoned-Invocation marking) is the liveness
evidence, and the arm ledger's bounded revisit re-evaluates the binding
after a configured interval (`review_arm_revisit_seconds`). A producer
proven dead releases the deferral; a producer still live re-defers;
a producer still *unknown* past the revisit bound is dropped and
surfaced as Attention (D4).

### 2.4 Auxiliary trigger: settle-time lane emit

On verified landing — the applied `push_ref` receipt plus an observed
`ChangeHead` agreeing the produced revision is live on the bound change
— Core emits an arm request (`source = lane_emit`) for that head. This
covers heads that landed without a routed event (delivery failure,
filter gaps, deployments with no webhook ingress) and supersedes
nothing else: it is one producer among three into the same ledger,
deduped by the same `(change, head)` rule. Because the emit rides the
same verified-landing evidence the settle already requires, it costs no
additional host reads.

The existing paths this relegates to auxiliary/backstop, as #309 asks
this document to name:

- `github.poll` head and review reads in `source_refresh` /
  `refresh_change` — they remain the passive *evidence* path (they
  still seal rounds when review evidence arrives early); under
  event-primary arming they are no longer the only way a managed head
  becomes visible.
- The coverage reconciler (§6, #322) becomes the *arming* backstop:
  any head every other path missed produces an arm there.

### 2.5 Backstop: bounded periodic coverage reconciler

A bounded periodic scan enumerates open change requests in managed
repositories, compares each live head against recorded coverage, and
emits an arm request for any uncovered head. Read-only: it observes and
emits; it never writes to the PR. §6 specifies bounds, dedup, and
placement. The milestone constraint is normative here: **the public
reference must operate without VPS, tunnel, or public inbound
endpoint** — event ingest is an optional acceleration, never a
prerequisite; polling plus the reconciler is the guaranteed path.

### 2.6 Superseding and dedup — never per-head queueing

- One **open** arm per `(repository, change_request)`.
- A newer head observation for the same change **supersedes** the open
  arm: pending becomes pending-for-the-new-head; deferred keeps its
  hold reason and re-targets the newest head only. A deferred arm
  superseded before release resolves to the newest head only.
- Per-head dedup: an arm for `(change, head)` is a semantic duplicate
  when an open arm already names that head or coverage for that head
  exists. Different producers dedup identically — a `lane_emit` arm for
  a head a `webhook` arm already covers records `duplicate`, not a
  second request.
- Ordering is `recorded_seq` per change: decisions evaluate in commit
  order; a delayed event for an old head is evidence for its own
  revision and cannot resurrect a superseded arm.

### 2.7 Invariants

1. **Never review a head while its bound producer is live.** The gate
   defers by construction; stale-finding prevention is structural, not
   after-the-fact marking.
2. **Review never requires lane ownership.** An unowned PR gets
   reviewed through the adopted review-only Work (D2); only
   *write-capable* follow-up is gated by provenance — adopted Works
   record their provenance and write-stage intents refuse under it
   (§7).
3. **A missed arm is recoverable.** The coverage reconciler is a
   level-triggered backstop: coverage is recomputed from durable
   records each scan, so a lost event, a dropped arm, or a crashed
   producer cannot permanently hide a head.

A fourth, derived invariant: **no arm without bounded cost.** Debounce
bounds event bursts (D6), per-change arm bounds cap total review spend
(D7), and the reconciler's scan is bounded per pass (§6).

## 3. The arm ledger — durable state

One new durable surface, owned by Core. Store shape is implementation
detail; the contract is the record's semantics:

| Field | Rule |
| --- | --- |
| `arm_id` | install-scoped opaque id |
| `(repository, change_request)` | the arm's identity; at most one **open** row per pair |
| `event_head` | the head the producer's observation asserted — recorded as claim-stamped `ChangeHead` evidence (§4); never itself the dispatch target |
| `resolved_head` | the verified live head at arm time (`None` until arming resolves it) |
| `source` | `webhook` \| `lane_emit` \| `reconciler` — the producer identity, never rewritten by later transitions; propagated to the minted request so per-source latency is measurable (event `emitted_at` vs request `created_seq`) |
| `author` | event author/sender — provenance only, never a filter input |
| `delivery` | transport identity (e.g., webhook delivery GUID) for at-least-once dedup; `None` for internal producers |
| `state` | `pending` → `deferred{reason}` → `armed` \| `superseded` \| `dropped{reason}` |
| `hold_reason` | `producer_live` \| `binding_unresolvable` — the proof-pending distinction is in the reason, not a flag |
| `revisit` | revisit counter + next-due, driven by `review_arm_revisit_seconds`; bounds the proof-pending and liveness rechecks |
| `recorded_seq` / `armed_seq` | ordering and latency evidence |

Coverage evidence the reconciler needs beyond this ledger already
exists: sealed rounds per target (`rounds_for_work`), the minted
request's arm provenance, and the `change_binding` mapping (§4).

## 4. Arming authority and composition

**Core owns arming authority** — the arm ledger's transitions are
store effects under Core transactions, the same way command decisions
and stage records are. The three producers never touch the ledger
directly:

```text
pull_request event ──(validated, deduped)──┐
settle verified landing ──(lane_emit)──────┤
coverage scan ──(reconciler)───────────────┤
                                           ▼
                     dedicated Core entry `arm_review()` (D1)
                                           │  one open arm per change
                                           ▼
                          producer-liveness gate (§2.3)
                              arm now │ defer │ drop
                                           ▼
                        ordinary admission seam (admit_queued_role)
                                           ▼
                     Review Invocation — local or remote (#380)
                                           ▼
              bind_review → ObservationFact::Review → seal_round
```

- **Dedup/ordering** live at the entry: delivery identity dedupes
  transport; `(change, head)` dedupes semantics; `recorded_seq` orders.
- **Every accepted emit records the head it claims**: the entry stores
  the producer-asserted head as a `ChangeHead` observation stamped at
  the claim's ingest-clamped emit time, subject-bound to the work
  `attribute_change` resolves — validation refusals and delivery
  replays/conflicts return before the record. The observation ledger —
  not the arm's `event_head` field — is what the dispatch-side target
  derivation reads, so the arm and the minted request resolve the same
  live head; claim-time stamping keeps a delayed delivery from
  outranking fresher evidence. Dedup writes nothing only when a
  same-(head, subject) record at least as fresh as the claim already
  attests it — every fresher claim writes, so the ledger always holds
  the arm's claimed head at the arm's own anchor time and a delayed
  write for an older head cannot slide between the two.
- **The arm becomes a dispatch through the single admission seam** —
  `admit_queued_role(…, Review, …)` — so capacity, placement binding,
  review-round budget, and adapter binding behave identically for
  every arm source. This is what makes a reconciler-armed review
  indistinguishable downstream (#322 AC): the difference is one field
  on the arm record.
- **Gate evaluation is event-driven plus revisited**: producer
  state-changing observations (writer resolved, Execution terminal,
  intent receipts, `change_binding` writes) re-evaluate deferrals in
  the same transaction that records the observation; the bounded
  revisit (per-pass, `review_arm_revisit_seconds`) covers crashes,
  abandoned producers, and the publish→bind race.
- **Arming is conditional on the reviewer axis**: a `devin`-only
  reviewer lane never arms — its round can only seal from the external
  bound actor, so a lane-launched review would spend budget on evidence
  that seals nothing. `shadow`/`both` arm; `devin` records `skipped`
  with reason. This preserves reviewer-axis orthogonality (#21): no
  executor or trigger narrows the configured axis.

### 4.1 The arm → Invocation vehicle, per PR class

- **Lane-owned PR, bound Execution `waiting`** — the Execution's own
  review lane already waits for a sealed round; the arm admits the
  Review Invocation *on that Execution* by extending the `waiting`
  admission rule to Review (today `waiting` admits only
  `InvariantCheck`) — the contract change decided in D3.
- **Lane-owned PR, bound Execution `paused`** — the arm records
  `next_role = Review` on the bound Execution durably, so the next
  accepted `resume` dispatches the review before any other role — with
  one exception: a `fix` disposition recorded on the current round's
  judgment outranks it at requeue. Dispatching the review first would
  seal a round the fix's judgment never bound, staling the recorded
  disposition into an endless review loop (#574). A `paused` Execution
  is the case that matters most: a `review_findings` pause waiting on
  a judgment that itself needs the sealed round the arm produces.
  Setting `next_role` on a paused Execution changes what the *next
  resume* runs — recorded, honest, and exactly the documented meaning
  of the field. (A `queued` bound Execution is a live producer by
  §2.3's definition — it will move the head — so the gate defers
  rather than pre-recording a role.)
- **Lane-owned PR, bound Execution terminal** (post-merge/external push
  on a succeeded or failed Work) — a **successor Execution** carries
  the review (`next_role = Review` at creation, same pattern as the
  conflict-repair successor): it gets its own bounded
  `review_rounds_used` ledger and placement resolution, and needs no
  resurrection of terminal state.
- **Unowned/adopted PR** — no bound Work exists. Per D2, an adopted
  review-only Work keyed by `(repository, change)` carries the arm:
  created once per PR, provenance-marked, re-used by later arms —
  because every downstream mechanism (request, Invocation, remote
  workspace naming `ws-<work_id>`/`work/<work_id>`, round sealing,
  judgment, anomaly reporting) is Work-keyed. The adoption record is
  also the durable `change_binding` write §4's gate needs.

## 5. What each component must do (issue mapping)

**#310 — event ingest.** Route a validated `pull_request` event into an
arm request carrying `(repository, change)`, event head, author,
delivery identity, and `emitted_at`. Delivery failure or unrouted
events degrade to the reconciler — ingest never blocks on route
completeness. Contract tests get a documented local injection path into
the same entry the receiver uses.

**#311 — the gate.** Implement §2.3 over the durable binding (§4's
`change_binding` plus the `attribute_change` fallback), the deferred-arm
ledger, and release-on-settle with verified-live-head recheck. Every
decision records reason + source. The unresolved-binding deferral is
proof-pending by contract, released by bind-write or bounded revisit.

**#322 — the reconciler.** §6's bounded scan; emits the same arm
request record; distinguishes coverage classes; honors the bounded
retry/defer policy.

## 6. The coverage reconciler

- **Scope**: open change requests in the installation's *managed
  repositories* — the named config `reconcile.repositories`, defaulting
  to the profile's managed set (D5). The enumeration primitive is
  `list_open_pull_requests` — one bounded listing of every open pull
  across all base branches (the merge-scan's per-base
  `list_open_pulls` cannot express the scope); each PR's live head
  comes from the listing's own `RemotePull.head_sha`, so the scan
  needs no per-pull `read_pull` call.
- **Placement**: a ninth bounded phase `review_coverage` of `run_pass`,
  after `source_refresh` (D5) — it rides the same pass deadline and
  tick-budget pattern as every other phase.
- **Bounds**: configured repo limit, per-repo PR limit, and a tick
  budget — a deadline cuts the scan mid-list and the unvisited tail
  waits for the next pass (the same pattern every other phase uses).
  A least-recently-serviced cursor (the merge-check service pattern)
  rotates which PRs get read when the budget binds.
- **Coverage classes** per observed `(change, head)`:
  `covered` (sealed complete round or open arm for that head),
  `never_run` (no round, no arm — emits an arm),
  `in_flight` (open arm for a different/older head — supersession
  handles it), `failed` (arm dropped or dispatch failed — bounded
  re-arm), `incomplete` (round exists but partial/unavailable —
  bounded re-arm). The class + decision is recorded as per-head
  coverage evidence each scan.
- **Dedup across scans**: exactly one arm per uncovered `(change,
  head)` — the ledger's per-head rule makes the second scan a no-op.
- **Read-only toward the host**: writes nothing to the PR or the
  host. The emit still records the enumerated head as a `ChangeHead`
  observation through the shared arm entry (§4) — the enumeration is
  the fresh read that verified head evidence comes from — so the
  dispatch-side target derivation sees the same live head the arm
  resolves to.
- **Retry bound**: `failed`/`incomplete` coverage re-arms against the
  Work-wide arm ledger (`review_arm.max_arms_per_change`, D7); a change
  past the bound records `dropped{bound}` + Attention rather than
  retrying forever.

## 7. Scenarios (the required walk-throughs)

**Bot open mid-run.** The lane's own publication applies
`open_change_request`; GitHub delivers `pull_request.opened` authored
by the lane's bot identity. The arm request records (author = lane bot,
never a filter input). The gate resolves the bound Execution — the
producing run is `running`/writer unresolved → `deferred{producer_live}`.
On writer resolution + verified landing, the deferral releases and the
arm resolves the live head. *No event was dropped for being
bot-authored* — this is the incident fix the model exists for.

**Bot sync mid-run.** A `synchronize` event arrives while a Fix
Invocation is live on the same change. Same path: the pending arm is
superseded to the newest observed head; the gate defers on the live
producer; release re-resolves the verified live head — the event-time
sha is already stale and is never the arm's target.

**External push on a dead or unbound producer.** A `synchronize` for a
PR whose bound Execution is terminal (or was never bound — e.g., a
lane-adopted PR whose adoptive run ended): the gate finds no live
producer → arm now, resolve live head, dispatch. For a never-bound PR,
the binding may legitimately be absent forever — the deferred-proof
path resolves it on the `change_binding` write or bounded revisit.

**Human push.** A human-authored `synchronize` on any in-scope PR.
Identical gate logic — the gate has no author input to consult: bound
live producer → defer; otherwise arm. For an unowned PR this is the
ordinary case and resolves through the adopted review-only Work.

**Publish → bind → webhook race (the observed wedge).** A
`pull_request.opened` event arrives seconds before the lane's own
`open_change_request` receipt commits the binding. Gate: binding
unresolvable → `deferred{binding_unresolvable}`, proof-pending. The
receipt's commit re-evaluates and resolves the binding in the same
transaction family; the arm defers on the still-live producer and
releases on settle. Under the source system's filter this event was
parked forever; here every state is revisiting or terminal with a
recorded reason.

## 8. Telemetry

Every arm record carries `source` (the producer, never rewritten); every
gate decision records `decision`, `reason`, `source`, and the seqs
`recorded_seq`/`armed_seq`. A deferred arm keeps its original `source`;
its release appears in the decision log with its own reason (`settled`,
`revisit_expired`, …) so deferral latency is separately measurable.
Latency by source is computable per arm: `emitted_at`/`recorded_seq`
to `armed_seq`, grouped by `source` — which is what lets the owner see
that `webhook` arms land in seconds while `reconciler` arms bound to
scan cadence, and whether deferred release is doing real work.
Coverage scans additionally leave per-head class evidence (§6) so a
`never_run → armed → covered` chain is auditable head by head.

## 9. Security and boundary notes

- Event payloads are wire-class untrusted input: bounded and validated
  before binding; nothing in a payload is executed; delivery identity
  is the dedup key, never authority.
- Arm requests carry no secret material; `credential_ref` grammar is
  untouched; the armed Review Invocation runs under the existing
  read-only workspace grant and env allowlist.
- Adopted (unowned) Works carry provenance distinguishing them from
  lane-produced Works; write-capable stage effects and write-scoped
  capabilities refuse under adopted provenance — review is read-only
  end to end.
- Failure honesty: a failed findings read or unavailable review is
  `unavailable` evidence, never a clean round; a failed arm is
  `dropped{reason}` or `failed` coverage, never silence.

## 10. Decisions (resolved 2026-11-29)

Each fork below was decided by the owner; the rejected options are
recorded with their rejection reason.

**D1 — Arm-request entry surface → dedicated Core entry
`arm_review()`.** A `CommandBody` variant was rejected: Commands here
are Work-scoped (`work_id` + `expect_version`), and unowned-PR arms
precede the Work that adoption creates — the chicken-and-egg problem
makes the command surface unusable exactly where the gate needs it
most. An `ObservationFact` was rejected: the arm is a request, not
evidence. The arm ledger's per-head dedup makes re-submission
naturally idempotent, and the delivery identity column covers
transport replay, so no command-replay machinery is needed; the
ledger plus decision log is the audit trail.

**D2 — Review vehicle for unowned PRs → adopted review-only Work**
keyed by `(repository, change)`, provenance-marked, created once per
PR and re-used by later arms. Reusing #382's general admission was
rejected as disproportionate (it binds spec, branches, and write
authority for a read-only need); a non-Work dispatch was rejected
because request/Invocation/remote-workspace naming
(`ws-<work_id>`/`work/<work_id>`), round sealing, judgment, and
anomaly reporting are all Work-keyed. Required sub-decision recorded:
`current_target`/`applied_opened_change`/`acknowledged_base` assume a
lane-opened change and a producing handoff, so adopted reviews need a
bound-change record to establish `DiffTarget` and a host-read base
(merge-base or base-branch revision) in place of the handoff base.
Where a PR later takes the #382 path, the same binding upgrades
rather than duplicates.

**D3 — Live-Execution review admission → `waiting` extension.**
`waiting` admits Review (today InvariantCheck-only); `paused` gets a
durable `next_role = Review` dispatched by the next accepted `resume`;
a terminal bound Execution gets a successor Execution. Always-successor
was rejected: a waiting Execution already holds its slot across
review, and a successor would double-charge capacity while adding a
parallel-Execution convention the Work doesn't need.

**D4 — Expired deferral disposition → `dropped{reason}` + Attention.**
`binding_unresolvable` past the revisit bound almost always means the
PR is genuinely foreign to this installation's lane (correct to
drop); `producer_live` still unknown past the bound means the
liveness evidence itself is missing — surfacing it as Attention is
the honest outcome. Arm-anyway was rejected (violates invariant 1 on
unknown-but-unproven-dead producers); hold-forever was rejected (the
observed wedge, #311).

**D5 — Reconciler placement and scope → ninth bounded phase
`review_coverage` of `run_pass` (after `source_refresh`), repository
scope = named config `reconcile.repositories` defaulting to the
profile's managed set.** Extending `source_refresh` was rejected —
its contract is declared/attributed surfaces, and open-PR enumeration
is a different scope. An intake-style invocation was rejected as too
heavy for a read-only emit. Scan cadence is the pass cadence;
detection latency = interval + budget deferral, documented per
config.

**D6 — Debounce shape → dispatch-side quiet window.** Every event
writes an arm record (durable evidence); the open arm updates
head + seq per event and becomes dispatchable after
`review_arm_debounce_seconds` without a newer event — supersession
remains the only rewrite rule. Ingest-side collapse was rejected:
it loses event history and adds a buffering state beside the ledger.
The window is a named config, per #310.

**D7 — Per-change arm bound → Work-wide arm ledger
(`review_arm.max_arms_per_change`).** Relying on per-Execution
`review_rounds_used` was rejected: successor Executions each get a
fresh ledger, so change-level spend would be unbounded. The Work-wide
ledger is the same shape as the Work-wide fix account and doubles as
the reconciler's bounded-retry account for `failed`/`incomplete`
coverage — one bound consulted by every producer (webhook, lane,
reconciler scan), not a per-producer knob.

## 11. Out of scope

- Write-capable converge triggering — stays behind the existing
  provenance gate (#309).
- Webhook receiver deployment topology — #310's implementation
  concern; this contract assumes a routed, validated event arrives at
  the entry surface. The reference remains operable with zero inbound
  ingress.
- The `pull_request_review` event path — unchanged: it remains
  *evidence* ingest (`deliver_webhook`/`ingest_review_state`), not
  arming; a foreign review's round still seals only under the bound
  actor rule.
- Post-review write follow-up for adopted PRs beyond what the
  provenance gate already forbids.
