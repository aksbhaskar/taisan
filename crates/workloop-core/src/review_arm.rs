//! The review-arm ledger and its dedicated Core entry `arm_review()`
//! (`docs/review-arming.md`, #310, decision D1), plus the §6 coverage
//! reconciler's classification and bounded scan (#322).
//!
//! A routed `pull_request` event, a settle-time lane emit, or a coverage
//! reconciler scan produces a `ReviewArmRequest`; `arm_review()` is the
//! single entry every producer calls — dedup and ordering live here, and
//! producers never touch the ledger directly. The arm record is a
//! *request*, not a fact: the gate (#311) later transitions it through
//! `pending → deferred → armed | superseded | dropped`, and the
//! reconciler (#322) emits the same record shape.
//!
//! Contract-test injection: the documented local path is this same
//! entry — `arm_review(store, config, &request, now)` — which is exactly
//! what the GitHub receiver (`GitHubAdapter::deliver_pull_request_event`)
//! calls after parsing an untrusted payload. Tests inject
//! [`ReviewArmRequest`]s directly; no transport is required.

use serde::{Deserialize, Serialize};

use crate::domain::{EventSequence, WorkId};
use crate::identity::{
    ChangeRequestRef, CommitRevision, HostActorRef, RepositoryRef, check_opaque,
};
use crate::observation::{DeliveryId, NormalizedEffectFact, ObservationFact};
use crate::store::{Effect, HostAction, HostActionIntent, ReadView, Store, StoreError, TxView};
use crate::work::WorkloopConfig;

/// The producer identity behind an arm (`webhook` | `lane_emit` |
/// `reconciler`). Never rewritten by later transitions, and propagated
/// to the minted request so per-source latency stays measurable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmSource {
    Webhook,
    LaneEmit,
    Reconciler,
}

impl ArmSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::LaneEmit => "lane_emit",
            Self::Reconciler => "reconciler",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "webhook" => Some(Self::Webhook),
            "lane_emit" => Some(Self::LaneEmit),
            "reconciler" => Some(Self::Reconciler),
            _ => None,
        }
    }
}

/// Arm lifecycle (`docs/review-arming.md` §3). `pending` and `deferred`
/// are the *open* states — the store enforces at most one open arm per
/// `(repository, change_request)`. `armed`, `superseded`, and `dropped`
/// are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewArmState {
    Pending,
    Deferred,
    Armed,
    Superseded,
    Dropped,
}

impl ReviewArmState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deferred => "deferred",
            Self::Armed => "armed",
            Self::Superseded => "superseded",
            Self::Dropped => "dropped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "deferred" => Some(Self::Deferred),
            "armed" => Some(Self::Armed),
            "superseded" => Some(Self::Superseded),
            "dropped" => Some(Self::Dropped),
            _ => None,
        }
    }

    /// Whether the arm still occupies the change's single open slot.
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::Deferred)
    }
}

/// Why a deferred arm is held — the proof-pending distinction lives in
/// the reason, not a flag (`docs/review-arming.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmHoldReason {
    ProducerLive,
    BindingUnresolvable,
}

impl ArmHoldReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProducerLive => "producer_live",
            Self::BindingUnresolvable => "binding_unresolvable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "producer_live" => Some(Self::ProducerLive),
            "binding_unresolvable" => Some(Self::BindingUnresolvable),
            _ => None,
        }
    }
}

/// What the entry did with one accepted event. The gate's own decision
/// vocabulary (`deferred`, `released`, `armed`, `dropped`, `skipped`)
/// appends rows to the same event ledger (#311); this set is what
/// `arm_review()` itself can decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmEventDecision {
    /// A new open arm was recorded.
    Recorded,
    /// The event superseded the open arm's head in place — the arm
    /// retargets the newest observed head, keeping its identity,
    /// `source`, and any `hold_reason`.
    Retargeted,
    /// Per-head or per-delivery dedup: the head is already named by the
    /// open arm or already covered by an armed arm's resolved head.
    Duplicate,
    /// The event predates the open arm's newest observed head —
    /// evidence for its own revision, never a retarget.
    Stale,
    /// No new arm was opened: the change's arm ledger is past the
    /// per-change bound (`max_arms_per_change`, D7).
    Dropped,
}

impl ArmEventDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Retargeted => "retargeted",
            Self::Duplicate => "duplicate",
            Self::Stale => "stale",
            Self::Dropped => "dropped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "recorded" => Some(Self::Recorded),
            "retargeted" => Some(Self::Retargeted),
            "duplicate" => Some(Self::Duplicate),
            "stale" => Some(Self::Stale),
            "dropped" => Some(Self::Dropped),
            _ => None,
        }
    }
}

/// The durable arm record (`docs/review-arming.md` §3). At most one
/// *open* row exists per `(repository, change_request)`; later states
/// accumulate as history the gate and reconciler read back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewArm {
    /// Install-scoped opaque id.
    pub arm_id: String,
    /// The arm's identity: `(repository, change_request)`.
    pub change: ChangeRequestRef,
    /// The head the newest accepted event asserted — evidence, never
    /// the dispatch target. The gate resolves the *live* head at arm
    /// time; this value can be stale by construction.
    pub event_head: CommitRevision,
    /// The verified live head resolved at arm time (`None` until the
    /// gate sets it — `arm_review()` never writes this field).
    pub resolved_head: Option<CommitRevision>,
    /// The producer identity; never rewritten by later transitions.
    pub source: ArmSource,
    /// Event author/sender — provenance only, never a filter input.
    pub author: Option<HostActorRef>,
    /// Transport identity (e.g. webhook delivery GUID) of the event
    /// that opened this arm — at-least-once dedup provenance; `None`
    /// for internal producers.
    pub delivery: Option<DeliveryId>,
    pub state: ReviewArmState,
    /// `producer_live` | `binding_unresolvable` while `state` is
    /// `deferred`; the proof-pending distinction is in the reason.
    pub hold_reason: Option<ArmHoldReason>,
    /// Terminal detail for `dropped` (e.g. `bound`, `revisit_expired`).
    pub state_reason: Option<String>,
    /// Bounded-revisit bookkeeping the gate drives
    /// (`review_arm_revisit_seconds`): recheck count and next-due.
    pub revisit_count: u32,
    pub revisit_due_unix_seconds: Option<i64>,
    /// The event time the newest accepted event asserted, clamped to
    /// its ingest time — the freshness ordering basis: a delayed event
    /// for an older head can never move this backward.
    pub emitted_at: i64,
    /// Ingest clock of the newest accepted event — the dispatch-side
    /// quiet window basis (D6): the gate dispatches only after
    /// `review_arm.debounce_seconds` without a newer event.
    pub last_event_unix_seconds: i64,
    /// Sequence of the newest accepted event — per-change ordering and
    /// latency evidence (`emitted_at`/`recorded_seq` → `armed_seq`).
    pub recorded_seq: EventSequence,
    /// Sequence of the arming decision; `None` until the gate arms.
    pub armed_seq: Option<EventSequence>,
}

/// One accepted arm event — the per-event durable evidence D6 requires
/// ("every event writes an arm record") and the delivery-dedup store.
/// Rows are append-only; `decision` is shared vocabulary with the
/// gate's own decision records (#311).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewArmEvent {
    /// Global ordering position (also the row key): decisions evaluate
    /// in commit order (`docs/review-arming.md` §2.6).
    pub recorded_seq: EventSequence,
    /// The arm this event touched; `None` when no arm exists (a
    /// `dropped` decision past the per-change bound).
    pub arm_id: Option<String>,
    pub change: ChangeRequestRef,
    /// The head this event asserted — evidence for its own revision.
    pub event_head: CommitRevision,
    pub source: ArmSource,
    /// The `pull_request` action (`opened`/`synchronize`/…) for webhook
    /// events; `None` for internal producers.
    pub action: Option<String>,
    pub author: Option<HostActorRef>,
    /// Event time as the producer stamped it — unclamped evidence (the
    /// ingest-time clamp lives on the arm's freshness fields). Keeping
    /// the raw stamp here also makes delivery replay dedup exact: a
    /// clamped stamp would compare differently on each arrival.
    pub emitted_at: i64,
    pub decision: ArmEventDecision,
    /// Machine detail for negative decisions (`bound`, `stale`,
    /// conflicting `delivery`, …).
    pub reason: Option<String>,
    /// Transport identity — the dedup key; `None` for internal
    /// producers, which never deduplicate.
    pub delivery: Option<DeliveryId>,
}

/// Named arming configuration (`docs/review-arming.md` D6/D7 and §2.3).
/// Resolved from the installation's `review_arm` section; absent means
/// the defaults below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewArmConfig {
    /// Dispatch-side quiet window (D6): an open arm becomes
    /// dispatchable only once this many seconds have passed without a
    /// newer event. Evaluated by the gate against
    /// `last_event_unix_seconds`.
    #[serde(default = "default_debounce_seconds")]
    pub debounce_seconds: u64,
    /// Bounded recheck cadence for deferred arms (`§2.3`): a
    /// proof-pending deferral is re-evaluated at least this often —
    /// covers producer crashes and the publish→bind race. Consumed by
    /// the gate (#311); declared here so both issues share the knob.
    #[serde(default = "default_revisit_seconds")]
    pub revisit_seconds: u64,
    /// Per-change arm bound (D7): the Work-wide arm ledger caps total
    /// arm instances per `(repository, change_request)`; a change past
    /// the bound records `dropped{bound}` instead of arming again.
    #[serde(default = "default_max_arms_per_change")]
    pub max_arms_per_change: u32,
}

fn default_debounce_seconds() -> u64 {
    30
}
fn default_revisit_seconds() -> u64 {
    300
}
fn default_max_arms_per_change() -> u32 {
    5
}

impl Default for ReviewArmConfig {
    fn default() -> Self {
        Self {
            debounce_seconds: default_debounce_seconds(),
            revisit_seconds: default_revisit_seconds(),
            max_arms_per_change: default_max_arms_per_change(),
        }
    }
}

/// One validated arm request — the `arm_review()` input every producer
/// builds. Fields are already typed: adapters construct the identities
/// through their validating constructors, so unparseable wire data
/// never reaches this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewArmRequest {
    /// `(repository, change_request)` the arm addresses.
    pub change: ChangeRequestRef,
    /// The head the producer's observation asserted — evidence only.
    /// `CommitRevision::new` already bounds it; `arm_review` refuses a
    /// head naming a different repository than `change`.
    pub event_head: CommitRevision,
    pub source: ArmSource,
    /// Event author/sender — recorded as provenance, never consulted.
    pub author: Option<HostActorRef>,
    /// Transport delivery identity for at-least-once dedup; `None` for
    /// internal producers (`lane_emit`, `reconciler`), which never
    /// deduplicate on delivery.
    pub delivery: Option<DeliveryId>,
    /// The `pull_request` action for webhook events (`opened`,
    /// `synchronize`, `reopened`, `ready_for_review`); `None` otherwise.
    pub action: Option<String>,
    /// Event time as the producer reported it — clamped to ingest time
    /// inside the entry, so a future stamp cannot poison ordering.
    pub emitted_at: i64,
}

/// What `arm_review()` decided for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmReceipt {
    /// A new open arm was recorded.
    Recorded { arm_id: String },
    /// The event superseded the open arm's head in place.
    Retargeted { arm_id: String },
    /// Per-head or per-delivery dedup: no new arm.
    Duplicate,
    /// The event predates the open arm's newest observed head.
    Stale { arm_id: String },
    /// The change is past `max_arms_per_change` — the event records a
    /// `dropped{bound}` decision and no arm opens.
    BoundExceeded,
    /// The request failed boundary validation — nothing was written.
    Rejected(String),
}

/// The dedicated Core entry every arming producer calls (D1): dedup
/// and ordering live here — delivery identity dedupes the transport,
/// `(change, head)` dedupes semantics, `recorded_seq` orders. The
/// producer-liveness gate evaluates downstream (#311); this entry only
/// records the request durably. It performs no host reads: ingest
/// never blocks on route completeness, and coverage a missed event
/// would have produced degrades to the reconciler (#322).
pub fn arm_review(
    store: &impl Store,
    config: &WorkloopConfig,
    request: &ReviewArmRequest,
    now_unix_seconds: i64,
) -> Result<ArmReceipt, StoreError> {
    // Boundary validation: the request carries typed identities, but
    // the bare strings it embeds (delivery identity, action) are
    // transport data re-checked here so a trusted-constructor caller
    // cannot slip unvalidated bytes into durable records.
    if let Some(delivery) = &request.delivery
        && let Err(e) = check_opaque("delivery source", &delivery.source)
            .and_then(|()| check_opaque("delivery event_id", &delivery.event_id))
    {
        return Ok(ArmReceipt::Rejected(e));
    }
    if let Some(action) = &request.action
        && let Err(e) = check_opaque("action", action)
    {
        return Ok(ArmReceipt::Rejected(e));
    }
    if request.event_head.repository != request.change.repository {
        return Ok(ArmReceipt::Rejected(
            "event head names a different repository than the change".into(),
        ));
    }
    // Evidence ranks by the time the producer stamped on the event,
    // clamped to the ingest time — a delayed or future-stamped event
    // can neither post-date its own arrival nor poison freshness
    // ordering (the same clamp deliver_webhook applies).
    let emitted_at = request.emitted_at.min(now_unix_seconds);

    store.transact(|tx| {
        arm_review_tx(
            tx,
            config.review_arm.max_arms_per_change,
            request,
            emitted_at,
            now_unix_seconds,
        )
    })
}

/// The transaction half of [`arm_review`]: the coverage reconciler's
/// per-repository scan (#322) calls it inside its own transaction so
/// classification, arming, and the coverage-row write commit together.
/// The caller has already validated the request's boundary strings and
/// clamped `emitted_at` to the ingest clock.
pub(crate) fn arm_review_tx(
    tx: &mut dyn TxView,
    max_arms_per_change: u32,
    request: &ReviewArmRequest,
    emitted_at: i64,
    now_unix_seconds: i64,
) -> Result<ArmReceipt, StoreError> {
    {
        // At-least-once transport dedup: identical content under a
        // recorded delivery is a replay; different content is a
        // producer conflict — refused, never folded in.
        if let Some(delivery) = &request.delivery
            && let Some(existing) = tx.review_arm_event_for_delivery(delivery)?
        {
            return Ok(if same_request_content(&existing, request) {
                ArmReceipt::Duplicate
            } else {
                ArmReceipt::Rejected("delivery identity reused with different content".into())
            });
        }

        let arms = tx.review_arms_for_change(&request.change)?;
        let open = arms.iter().find(|a| a.state.is_open());

        // Per-head coverage dedup: a head an armed arm already resolved
        // is covered and records `duplicate` — never a retarget of an
        // open arm onto covered head, never a fresh row (the
        // reconciler's sealed-round leg of coverage is computed by
        // #322's scan, which sees this same ledger).
        if let Some(covering) = arms.iter().find(|a| {
            a.state == ReviewArmState::Armed
                && a.resolved_head.as_ref() == Some(&request.event_head)
        }) {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewArmEvent {
                event: event_row(
                    seq,
                    Some(&covering.arm_id),
                    request,
                    request.emitted_at,
                    ArmEventDecision::Duplicate,
                    Some("head already covered by an armed arm"),
                ),
            })?;
            return Ok(ArmReceipt::Duplicate);
        }

        if let Some(open) = open {
            if emitted_at < open.emitted_at {
                // A delayed event for an older head: evidence for its
                // own revision; it cannot resurrect a superseded head.
                let seq = tx.alloc_seq()?;
                tx.apply(&Effect::InsertReviewArmEvent {
                    event: event_row(
                        seq,
                        Some(&open.arm_id),
                        request,
                        request.emitted_at,
                        ArmEventDecision::Stale,
                        Some("predates the arm's newest observed head"),
                    ),
                })?;
                return Ok(ArmReceipt::Stale {
                    arm_id: open.arm_id.clone(),
                });
            }
            let seq = tx.alloc_seq()?;
            let mut arm = open.clone();
            arm.recorded_seq = seq;
            arm.emitted_at = emitted_at;
            arm.last_event_unix_seconds = now_unix_seconds;
            let (receipt, decision) = if arm.event_head == request.event_head {
                // Same head, distinct delivery: the quiet window tracks
                // the newest event — the arm refreshes seq/time but
                // keeps its head.
                (ArmReceipt::Duplicate, ArmEventDecision::Duplicate)
            } else {
                // Supersede-not-queue: the open arm retargets the newest
                // observed head in place; a deferred arm keeps its
                // hold_reason automatically.
                arm.event_head = request.event_head.clone();
                (
                    ArmReceipt::Retargeted {
                        arm_id: arm.arm_id.clone(),
                    },
                    ArmEventDecision::Retargeted,
                )
            };
            let expected_seq = open.recorded_seq;
            let arm_id = arm.arm_id.clone();
            tx.apply(&Effect::UpdateReviewArm { arm, expected_seq })?;
            tx.apply(&Effect::InsertReviewArmEvent {
                event: event_row(
                    seq,
                    Some(&arm_id),
                    request,
                    request.emitted_at,
                    decision,
                    None,
                ),
            })?;
            return Ok(receipt);
        }

        // Per-change arm bound (D7): the Work-wide arm ledger caps
        // total arm instances; a change past the bound records a
        // `dropped{bound}` decision rather than arming forever. The
        // gate surfaces the Attention record (#311).
        if arms.len() as u64 >= max_arms_per_change as u64 {
            // A head already recorded `dropped{bound}` — and unchanged
            // since — drops again without a new row: the durable
            // refusal is the dedup, so a level-triggered re-emit can
            // never mint an unbounded event/Attention stream for one
            // unchanged head. Only an intervening event for that head
            // (an arm minted after the operator raised the bound, a
            // retarget onto it) re-arms the recording.
            let latest_for_head = tx
                .review_arm_events_for_change(&request.change)?
                .into_iter()
                .filter(|e| e.event_head == request.event_head)
                .max_by_key(|e| e.recorded_seq);
            if latest_for_head.is_some_and(|e| {
                e.decision == ArmEventDecision::Dropped && e.reason.as_deref() == Some("bound")
            }) {
                return Ok(ArmReceipt::BoundExceeded);
            }
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewArmEvent {
                event: event_row(
                    seq,
                    None,
                    request,
                    request.emitted_at,
                    ArmEventDecision::Dropped,
                    Some("bound"),
                ),
            })?;
            return Ok(ArmReceipt::BoundExceeded);
        }

        let seq = tx.alloc_seq()?;
        let arm_id = tx.alloc_id("arm")?;
        let arm = ReviewArm {
            arm_id: arm_id.clone(),
            change: request.change.clone(),
            event_head: request.event_head.clone(),
            resolved_head: None,
            source: request.source,
            author: request.author.clone(),
            delivery: request.delivery.clone(),
            state: ReviewArmState::Pending,
            hold_reason: None,
            state_reason: None,
            revisit_count: 0,
            revisit_due_unix_seconds: None,
            emitted_at,
            last_event_unix_seconds: now_unix_seconds,
            recorded_seq: seq,
            armed_seq: None,
        };
        tx.apply(&Effect::InsertReviewArm { arm })?;
        tx.apply(&Effect::InsertReviewArmEvent {
            event: event_row(
                seq,
                Some(&arm_id),
                request,
                request.emitted_at,
                ArmEventDecision::Recorded,
                None,
            ),
        })?;
        Ok(ArmReceipt::Recorded { arm_id })
    }
}

/// Whether a delivery replay carries byte-identical arm content — the
/// replay/conflict distinction `handle_observation` applies to
/// observations, over the arm event's recorded fields.
fn same_request_content(existing: &ReviewArmEvent, request: &ReviewArmRequest) -> bool {
    existing.change == request.change
        && existing.event_head == request.event_head
        && existing.source == request.source
        && existing.action == request.action
        && existing.author == request.author
        && existing.emitted_at == request.emitted_at
}

fn event_row(
    seq: EventSequence,
    arm_id: Option<&String>,
    request: &ReviewArmRequest,
    emitted_at: i64,
    decision: ArmEventDecision,
    reason: Option<&str>,
) -> ReviewArmEvent {
    ReviewArmEvent {
        recorded_seq: seq,
        arm_id: arm_id.cloned(),
        change: request.change.clone(),
        event_head: request.event_head.clone(),
        source: request.source,
        action: request.action.clone(),
        author: request.author.clone(),
        emitted_at,
        decision,
        reason: reason.map(str::to_string),
        delivery: request.delivery.clone(),
    }
}

/// The §6 coverage class for one observed `(change, head)` (#322).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageClass {
    /// A sealed complete round covers the head, an open arm names it,
    /// or an `armed` arm owns its in-flight dispatch.
    Covered,
    /// No round and no arm — the scan emits an arm.
    NeverRun,
    /// An open arm names a different (older) head — the emit for the
    /// live head retargets it in place.
    InFlight,
    /// A `dropped` arm covers the head — the arm ran out of its path —
    /// or the host reports live a head whose arm was `superseded`
    /// (the superseding head is gone; the superseded arm never
    /// dispatched, so nothing covers it). The scan re-arms under the
    /// bound.
    Failed,
    /// Review evidence exists for the head but is `partial`/
    /// `unavailable` — bounded re-arm.
    Incomplete,
}

/// Per-head coverage evidence (§6): the scan's classification of one
/// `(change, head)` plus the decision it took, overwritten in place
/// each scan — a position record, not history, in the same shape as
/// `merge_check_services` (a cursor cell, not an audited Effect).
/// The row also serves as the per-change least-recently-serviced
/// cursor: a change's newest row stamps when the scan last serviced
/// it. The repository-level cursor is the `review_repository_service`
/// stamp — a scanned repository producing zero pulls writes no row
/// here but must still advance its service position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewCoverage {
    pub repository: RepositoryRef,
    pub change: ChangeRequestRef,
    /// The exact head the classification bound.
    pub head: CommitRevision,
    pub class: CoverageClass,
    /// The decision taken this scan — a bounded vocabulary:
    /// `open_arm:<id>`, `armed:<id>`, `sealed_round` (a `covered`
    /// head's covering evidence), `arm:<id>` (`never_run` emit),
    /// `rearm:<id>` (`failed`/`incomplete` emit), `retarget:<id>`
    /// (`in_flight` emit — the open arm retargets the live head in
    /// place), `duplicate:<id>` (the ledger's per-head dedup replayed),
    /// `stale:<id>` (the emit predated the open arm's newest observed
    /// head), `dropped_bound` (the D7 bound held — no arm row mints).
    pub decision: String,
    /// The Work the change attributes to, when resolvable — evidence
    /// for the arm's downstream binding, not a gate.
    #[serde(default)]
    pub work_id: Option<WorkId>,
    /// The arm covering the head at scan time (open or the newest
    /// terminal row for the head), when any.
    #[serde(default)]
    pub arm_id: Option<String>,
    /// When the scan observed the head.
    pub observed_unix_seconds: i64,
    /// The scan-position stamp — the least-recently-serviced key.
    pub recorded_seq: EventSequence,
}

/// The Work a change request belongs to in this installation — the
/// §4 `attribute_change` fallback: recorded intents that carry the
/// change or produced it on a receipt first, then an
/// already-attributed `change_head` Observation. `None` = unowned:
/// the PR is foreign to this lane, and coverage classifies off the
/// arm ledger alone (adopted review-only Works are D2/#311).
pub fn resolve_change_work(
    tx: &dyn ReadView,
    change: &ChangeRequestRef,
) -> Result<Option<WorkId>, StoreError> {
    for intent in tx.action_intents()? {
        if intent_changes(&intent).iter().any(|c| c == change) {
            return Ok(Some(intent.work_id.clone()));
        }
    }
    for observation in tx.all_observations()? {
        if let ObservationFact::ChangeHead { change: c, .. } = &observation.fact
            && c == change
            && let Some(work_id) = &observation.subject_work_id
        {
            return Ok(Some(work_id.clone()));
        }
    }
    Ok(None)
}

/// The changes one recorded intent carries — named by its action, or
/// produced on its receipt. [`resolve_change_work`] and the
/// projection's per-Work arm attribution share it so both agree on
/// what "carries" means.
pub(crate) fn intent_changes(intent: &HostActionIntent) -> Vec<ChangeRequestRef> {
    let mut out: Vec<ChangeRequestRef> = Vec::new();
    let mut push = |c: &ChangeRequestRef| {
        if !out.contains(c) {
            out.push(c.clone());
        }
    };
    match &intent.action {
        HostAction::UpdateChangeRequest { change: c, .. }
        | HostAction::PostComment { change: c, .. }
        | HostAction::PublishReviewFeedback { change: c, .. }
        | HostAction::ReplyToThread { change: c, .. }
        | HostAction::ResolveThread { change: c, .. }
        | HostAction::MarkReady { change: c, .. } => push(c),
        HostAction::PushRef { .. } | HostAction::OpenChangeRequest { .. } => {}
    }
    for effect in &intent.effects {
        match effect {
            NormalizedEffectFact::ChangeOpened { change: c, .. }
            | NormalizedEffectFact::MetadataUpdated { change: c, .. }
            | NormalizedEffectFact::CommentPosted { change: c, .. }
            | NormalizedEffectFact::ReviewPublished { change: c, .. }
            | NormalizedEffectFact::ReplyPosted { change: c, .. }
            | NormalizedEffectFact::ThreadResolved { change: c, .. }
            | NormalizedEffectFact::ReadyObserved { change: c, .. } => push(c),
            NormalizedEffectFact::RefPublished { .. } => {}
        }
    }
    out
}

/// The §6 classification of one observed `(change, head)`: sealed
/// rounds bound to the change's attributed Work plus the arm ledger —
/// never host writes, never guesses. `work_id` is `None` for an
/// unowned change, which classifies off the arm ledger alone.
///
/// An `armed` arm naming the head classifies `Covered`: the dispatch
/// pipeline owns the head's review and a silent post-arm failure is
/// the gate's `dropped` record to write, not the scan's to infer.
pub fn classify_coverage(
    tx: &dyn TxView,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    work_id: Option<&WorkId>,
) -> Result<CoverageClass, StoreError> {
    let arms = tx.review_arms_for_change(change)?;
    let open = arms.iter().find(|a| a.state.is_open());
    if open.is_some_and(|arm| &arm.event_head == head) {
        return Ok(CoverageClass::Covered);
    }
    let mut incomplete_round = false;
    if let Some(work_id) = work_id {
        for round in tx.rounds_for_work(work_id)? {
            if round.target.change == *change && &round.target.head == head {
                if round.completeness == "complete" {
                    return Ok(CoverageClass::Covered);
                }
                incomplete_round = true;
            }
        }
        // `seal_round` persists only `complete` reviews, so round rows
        // alone cannot express `incomplete`: the durable signal is the
        // Review observation itself — recorded evidence that never
        // sealed. A partial or unavailable read for this exact target
        // marks the head's coverage incomplete (bounded re-arm).
        for observation in tx.observations_for_work(work_id)? {
            if let ObservationFact::Review {
                target,
                completeness,
                ..
            } = &observation.fact
                && target.change == *change
                && &target.head == head
                && !completeness.is_complete()
            {
                incomplete_round = true;
            }
        }
    }
    // An `armed` arm that resolved this head owns its dispatch —
    // covered regardless of any open arm naming a different head:
    // an open arm elsewhere must not drag the classification to
    // `in_flight` and supersede onto a head already dispatched.
    if arms
        .iter()
        .any(|arm| arm.state == ReviewArmState::Armed && arm.resolved_head.as_ref() == Some(head))
    {
        return Ok(CoverageClass::Covered);
    }
    if open.is_some() {
        return Ok(CoverageClass::InFlight);
    }
    // The newest arm row for this exact head: `dropped` is recorded
    // failure (bounded re-arm); `superseded` re-observed means the
    // host moved back — a dropped-from-open arm, so it re-arms under
    // the same bound.
    let latest = arms
        .iter()
        .filter(|arm| &arm.event_head == head)
        .max_by_key(|arm| arm.recorded_seq);
    if let Some(ReviewArmState::Dropped | ReviewArmState::Superseded) = latest.map(|arm| arm.state)
    {
        return Ok(CoverageClass::Failed);
    }
    if incomplete_round {
        return Ok(CoverageClass::Incomplete);
    }
    Ok(CoverageClass::NeverRun)
}

/// One open pull the host's enumeration returned — the reconciler's
/// read-primitive output for one repository.
#[derive(Debug, Clone)]
pub struct ObservedPull {
    /// The change-request identity — `(repository, change_request)`.
    pub change: ChangeRequestRef,
    /// The live head the enumeration observed.
    pub head: CommitRevision,
}

/// The §6 bounds one scan pass enforces.
#[derive(Debug, Clone)]
pub struct ScanBounds {
    /// Repositories serviced per pass; the caller iterates the
    /// ordered scope and stops past this count.
    pub max_repositories_per_tick: usize,
    /// Pulls serviced per repository per pass.
    pub max_pulls_per_repository: usize,
    /// `review_arm.max_arms_per_change` (D7).
    pub max_arms_per_change: u32,
}

/// What one repository's scan decided — the phase report's evidence.
#[derive(Debug, Clone, Default)]
pub struct CoverageScanReport {
    /// Pulls classified this scan.
    pub scanned: usize,
    /// Pulls whose request minted or retargeted an arm row
    /// (`recorded`/`retargeted` — both leave an open arm for the live
    /// head).
    pub armed: usize,
    /// Pulls whose request recorded `dropped{bound}`.
    pub dropped_bound: usize,
    /// Pulls the bound or deadline left unserviced — stable
    /// `change_request` ids for the phase's deferred list.
    pub deferred: Vec<String>,
}

/// What the whole `review_coverage` phase decided — the union of the
/// per-repository reports plus the repositories the repo bound left
/// unvisited.
#[derive(Debug, Clone, Default)]
pub struct CoverageReport {
    /// Repositories scanned this pass.
    pub repositories_scanned: usize,
    /// Pulls classified across all scanned repositories.
    pub scanned: usize,
    /// Arm rows minted or retargeted across all scanned repositories.
    pub armed: usize,
    /// `dropped{bound}` records across all scanned repositories.
    pub dropped_bound: usize,
    /// Unserviced pulls and unvisited repositories, as stable ids.
    pub deferred: Vec<String>,
    /// Repositories whose enumeration failed — held with the recorded
    /// reason; their service position is untouched so a later pass
    /// retries them.
    pub held: Vec<String>,
}

/// Order the configured repository scope least-recently-serviced
/// first — the repo-level half of the §6 cursor. A repository's
/// service stamp is the durable `review_repository_service` row the
/// scan writes on every completed scan, so a repository that
/// enumerated zero pulls still advances; a repository never serviced
/// sorts before every serviced one. The caller iterates the result
/// and stops at `max_repositories_per_tick` (or the deadline), so a
/// bounded pass rotates through the whole scope instead of always
/// servicing the leading repositories.
pub fn order_repositories_by_service(
    tx: &dyn TxView,
    repositories: &[RepositoryRef],
) -> Result<Vec<RepositoryRef>, StoreError> {
    let mut positioned = Vec::with_capacity(repositories.len());
    for repository in repositories {
        let newest = tx.review_repository_service(repository)?;
        positioned.push((newest.unwrap_or(i64::MIN), repository.clone()));
    }
    positioned.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
    });
    Ok(positioned.into_iter().map(|(_, r)| r).collect())
}

/// The §6 scan of one repository's enumerated open pulls, run inside
/// the caller's transaction. Orders candidates least-recently-serviced
/// first — a change's newest coverage row stamps when the scan last
/// serviced it — classifies each `(change, head)`, emits at most one
/// arm per uncovered head through [`arm_review_tx`], and overwrites the
/// per-head coverage row. The pull bound and the tick deadline leave
/// the tail as `deferred` for a later pass.
///
/// The scan is read-only toward the host: enumeration happened before
/// the call; the only writes are arm-ledger Effects and coverage rows.
pub fn scan_repository_coverage(
    tx: &mut dyn TxView,
    repository: &RepositoryRef,
    pulls: &[ObservedPull],
    bounds: &ScanBounds,
    now: i64,
    deadline: Option<i64>,
    clock: &mut dyn FnMut() -> i64,
) -> Result<CoverageScanReport, StoreError> {
    let mut report = CoverageScanReport::default();
    // The service position of a change is its newest coverage row's
    // recorded_seq — never-serviced changes sort first, then the
    // stalest, so a bounded pass rotates through the list instead of
    // re-reading the same leading set every pass.
    let mut positions: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for row in tx.review_coverage(repository)? {
        let position = positions
            .entry(row.change.change_request.as_str().to_string())
            .or_insert(row.recorded_seq);
        *position = (*position).max(row.recorded_seq);
    }
    let mut candidates: Vec<&ObservedPull> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for pull in pulls {
        if pull.change.repository != *repository || pull.head.repository != pull.change.repository {
            // An enumeration returning a pull outside the scanned
            // repository, or a head naming a different repository than
            // its change, is a host-side defect; silently scoping it
            // would stamp coverage rows under the wrong repository.
            continue;
        }
        if seen.insert(pull.change.change_request.as_str().to_string()) {
            candidates.push(pull);
        }
    }
    candidates.sort_by(|a, b| {
        let pa = positions
            .get(a.change.change_request.as_str())
            .copied()
            .unwrap_or(i64::MIN);
        let pb = positions
            .get(b.change.change_request.as_str())
            .copied()
            .unwrap_or(i64::MIN);
        pa.cmp(&pb).then_with(|| {
            a.change
                .change_request
                .as_str()
                .cmp(b.change.change_request.as_str())
        })
    });
    for pull in candidates {
        let key = pull.change.change_request.as_str().to_string();
        if report.scanned >= bounds.max_pulls_per_repository
            || deadline.is_some_and(|d| clock() >= d)
        {
            report.deferred.push(key);
            continue;
        }
        let work_id = resolve_change_work(tx, &pull.change)?;
        report.scanned += 1;
        let class = classify_coverage(tx, &pull.change, &pull.head, work_id.as_ref())?;
        let (decision, arm_id) = match class {
            CoverageClass::Covered => {
                let arms = tx.review_arms_for_change(&pull.change)?;
                if let Some(arm) = arms
                    .iter()
                    .find(|a| a.state.is_open() && a.event_head == pull.head)
                {
                    (format!("open_arm:{}", arm.arm_id), Some(arm.arm_id.clone()))
                } else if let Some(arm) = arms.iter().find(|a| {
                    a.state == ReviewArmState::Armed && a.resolved_head.as_ref() == Some(&pull.head)
                }) {
                    (format!("armed:{}", arm.arm_id), Some(arm.arm_id.clone()))
                } else {
                    // Coverage came from a sealed round, not the
                    // ledger: the newest terminal row for the head is
                    // evidence only — claiming `armed:` would assert a
                    // dispatch that does not exist.
                    let terminal = arms
                        .iter()
                        .filter(|a| a.event_head == pull.head)
                        .max_by_key(|a| a.recorded_seq)
                        .map(|a| a.arm_id.clone());
                    ("sealed_round".into(), terminal)
                }
            }
            CoverageClass::NeverRun
            | CoverageClass::InFlight
            | CoverageClass::Failed
            | CoverageClass::Incomplete => {
                // The enumeration just observed this head live — the
                // same `arm_review` entry every producer uses, shared
                // inside this transaction so the arm writes and the
                // coverage row commit together.
                let receipt = arm_review_tx(
                    tx,
                    bounds.max_arms_per_change,
                    &ReviewArmRequest {
                        change: pull.change.clone(),
                        event_head: pull.head.clone(),
                        source: ArmSource::Reconciler,
                        author: None,
                        delivery: None,
                        action: None,
                        emitted_at: now,
                    },
                    now,
                    now,
                )?;
                match receipt {
                    ArmReceipt::Recorded { arm_id } => {
                        report.armed += 1;
                        let verb = if class == CoverageClass::NeverRun {
                            "arm"
                        } else {
                            "rearm"
                        };
                        (format!("{verb}:{arm_id}"), Some(arm_id))
                    }
                    ArmReceipt::Retargeted { arm_id } => {
                        report.armed += 1;
                        (format!("retarget:{arm_id}"), Some(arm_id))
                    }
                    ArmReceipt::Duplicate => {
                        let arm_id = tx
                            .review_arms_for_change(&pull.change)?
                            .iter()
                            .filter(|a| a.event_head == pull.head)
                            .max_by_key(|a| a.recorded_seq)
                            .map(|a| a.arm_id.clone());
                        (
                            format!("duplicate:{}", arm_id.clone().unwrap_or_default()),
                            arm_id,
                        )
                    }
                    ArmReceipt::Stale { arm_id } => (format!("stale:{arm_id}"), Some(arm_id)),
                    ArmReceipt::BoundExceeded => {
                        report.dropped_bound += 1;
                        ("dropped_bound".into(), None)
                    }
                    ArmReceipt::Rejected(reason) => {
                        report.deferred.push(format!("{key} rejected:{reason}"));
                        continue;
                    }
                }
            }
        };
        // The coverage row is a position, not history — its stamp must
        // not mint an `event_log` row either, so it draws from the
        // `id_counters` space like the merge-check service pattern
        // (`next_counter`), not `alloc_seq`.
        let recorded_seq = tx.next_counter("review-coverage")?;
        tx.write_review_coverage(&ReviewCoverage {
            repository: repository.clone(),
            change: pull.change.clone(),
            head: pull.head.clone(),
            class,
            decision,
            work_id,
            arm_id,
            observed_unix_seconds: now,
            recorded_seq,
        })?;
    }
    // Every completed scan advances the repository's service stamp —
    // including one that enumerated zero pulls or deferred all of
    // them — so the repository-level least-recently-serviced cursor
    // rotates. Without it a quiet repository pins at `i64::MIN` and
    // permanently wins the bounded service slots ahead of
    // repositories that do hold open PRs. Same position-not-history
    // rule as the coverage rows above: `id_counters`, never
    // `event_log`.
    let stamp = tx.next_counter("review-coverage")?;
    tx.write_review_repository_service(repository, stamp)?;
    Ok(report)
}
