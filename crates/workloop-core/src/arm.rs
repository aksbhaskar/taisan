//! The event-driven review-arming gate (`docs/review-arming.md`, #311).
//!
//! Producers (`#310` event ingest, `#322` coverage reconciliation) call
//! [`arm_review`] per event/reconcile pass. The gate owns the deferred-arm
//! ledger, producer-liveness classification, release-on-settle, the D3
//! dispatch vehicles, D4 expiry, and the D7 per-change arm bound. Every
//! decision lands on the arm's append-only decision row with `decision`,
//! `reason`, `source`, and `recorded_seq`/`armed_seq` (§8).
//!
//! The gate fails *closed* on uncertain producer state — a bound
//! Execution in `queued`/`ready`/`running`/`stopping`/`uncertain`, an
//! unresolved producing writer (`Coding`/`Fix` in
//! `Prepared`/`Running`/`Unknown`), or an outstanding head-moving intent
//! (`push_ref`/`update_change_request` `pending`/`unknown`) all defer the
//! arm. It never gates on unresolvable evidence: `binding_unresolvable`
//! is proof-pending, re-resolved on a `change_binding` write or the
//! bounded revisit, whichever first.

use serde::{Deserialize, Serialize};

use crate::coverage::resolve_change_work;
use crate::domain::*;
use crate::identity::*;
use crate::observation::{
    DeliveryId, HostActionStatus, NormalizedEffectFact, Observation, ObservationFact,
};
use crate::stage::Reviewer;
use crate::store::{Effect, HostAction, ReadView, Store, StoreError, TxView};
use crate::work::{WorkloopConfig, admit_queued_role, new_execution};

/// Which producer requested the arm (§2.3). Recorded on the arm and on
/// every decision row — never a gate input.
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
}

/// Deferred-arm ledger state (§3). `pending`/`deferred` are open; the
/// rest are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmState {
    Pending,
    Deferred,
    Armed,
    Superseded,
    Dropped,
    Skipped,
}

impl ArmState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deferred => "deferred",
            Self::Armed => "armed",
            Self::Superseded => "superseded",
            Self::Dropped => "dropped",
            Self::Skipped => "skipped",
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::Deferred)
    }
}

/// Why an arm holds open (§3 `deferred{reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmHold {
    /// The bound producer is still live.
    ProducerLive,
    /// No durable binding yet — proof-pending on the open receipt or a
    /// bounded revisit.
    BindingUnresolvable,
    /// The vehicle could not admit a request this pass (capacity,
    /// deferral, budget).
    DispatchDeferred,
}

impl ArmHold {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProducerLive => "producer_live",
            Self::BindingUnresolvable => "binding_unresolvable",
            Self::DispatchDeferred => "dispatch_deferred",
        }
    }
}

/// Where the durable `change_binding` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingProvenance {
    /// The lane opened the change — written when the
    /// `open_change_request` receipt applies, or when the gate resolves
    /// the `attribute_change` fallback.
    Lane,
    /// The review-arm gate adopted a foreign change into a review-only
    /// Work (D2).
    Adopted,
}

impl BindingProvenance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lane => "lane",
            Self::Adopted => "adopted",
        }
    }
}

/// The durable change→Work binding (§4 `change_binding`). Written when
/// an `open_change_request` receipt applies, when the gate resolves the
/// `attribute_change` fallback, or when an unowned change is adopted.
/// Where a PR later takes the lane's publish path the same binding
/// upgrades rather than duplicates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeBinding {
    pub repository: RepositoryRef,
    /// The `ChangeRequestId` spelling recorded at bind time.
    pub change_request: String,
    pub work_id: WorkId,
    /// Target (base) branch recorded at bind time.
    pub target_branch: Option<String>,
    /// For adopted bindings: the host-read merge-base or base-branch
    /// revision the review diff computes from, in place of a handoff
    /// base.
    pub base: Option<CommitRevision>,
    /// For adopted bindings: the host-read base-branch revision the
    /// wire `target_revision` binds.
    pub target_revision: Option<CommitRevision>,
    pub provenance: BindingProvenance,
    pub recorded_seq: EventSequence,
}

/// One arm-ledger row. At most one open (`pending`/`deferred`) arm
/// exists per `(repository, change_request)` — a re-emitted event for
/// the same pair supersedes the open arm's recorded head in place.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewArm {
    pub arm_id: String,
    pub change: ChangeRequestRef,
    /// The head the triggering event named.
    pub event_head: CommitRevision,
    /// The verified-live head the arm resolved to — the newest head
    /// evidence: the latest `ChangeHead` observation when its stamp is
    /// at least as fresh as the arm's own head claim
    /// (`last_head_update_unix_seconds`), else the recorded
    /// `event_head`.
    pub resolved_head: Option<CommitRevision>,
    pub source: ArmSource,
    /// Host-reported head author. Recorded for telemetry; never a
    /// filter or gate input.
    pub author: Option<String>,
    /// Delivery identity for idempotent re-emission (semantic dedup).
    #[serde(default)]
    pub delivery: Option<DeliveryId>,
    /// Producer-recorded emit time, for §8
    /// `emitted_at/recorded_seq → armed_seq` latency measurement.
    pub emitted_at_unix_seconds: Option<i64>,
    /// Host-read source (head) branch of the change request — the
    /// evidence that distinguishes a lane-published change (still
    /// awaiting its open receipt) from an adopted one.
    pub source_branch: Option<String>,
    /// Host-read target branch of the change request.
    pub target_branch: Option<String>,
    /// Host-read base revision (merge-base or base-branch revision)
    /// recorded onto an adopted binding.
    pub base: Option<CommitRevision>,
    /// Host-read base-branch revision recorded onto an adopted binding.
    pub target_revision: Option<CommitRevision>,
    pub state: ArmState,
    pub hold_reason: Option<ArmHold>,
    /// The binding the last gate evaluation saw (durable for telemetry
    /// and Attention anchoring).
    pub bound_work_id: Option<WorkId>,
    pub bound_execution_id: Option<ExecutionId>,
    /// When the arm first deferred under its current hold reason — the
    /// D4 expiry bound anchors here and never extends on re-deferral.
    pub deferred_since_unix_seconds: Option<i64>,
    pub revisit_count: u32,
    /// Next scheduled re-evaluation for a `deferred` arm.
    pub next_revisit_unix_seconds: Option<i64>,
    /// When the quiet window anchored — the event's `emitted_at` when
    /// present, else arm time.
    pub last_head_update_unix_seconds: i64,
    pub recorded_seq: EventSequence,
    pub armed_seq: Option<EventSequence>,
    pub armed_execution_id: Option<ExecutionId>,
    pub armed_request_id: Option<String>,
    /// Terminal `dropped{reason}`/`skipped{reason}` detail.
    pub closed_reason: Option<String>,
}

/// One arm-gate decision row (§8). Appended for every recorded
/// decision — emit, supersede, duplicate, defer, release, dispatch,
/// bound-hit, capability-skip, reviewer-axis skip, drop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArmDecision {
    pub arm_id: String,
    pub seq: EventSequence,
    /// `recorded` | `superseded` | `duplicate` | `deferred` |
    /// `released` | `armed` | `dropped` | `skipped`
    pub decision: String,
    pub reason: Option<String>,
    pub source: ArmSource,
}

/// The named entry #310/#322 call per event/reconcile pass.
#[derive(Debug, Clone)]
pub struct ArmRequest {
    pub change: ChangeRequestRef,
    /// The head this event observed — the arm's recorded head.
    pub event_head: CommitRevision,
    pub source: ArmSource,
    /// Host-reported head author — recorded, never a gate input.
    pub author: Option<String>,
    pub delivery: Option<DeliveryId>,
    pub emitted_at_unix_seconds: Option<i64>,
    pub source_branch: Option<String>,
    pub target_branch: Option<String>,
    /// Host-read base revision for an adopted review's comparison
    /// point (merge-base or base-branch revision).
    pub base: Option<CommitRevision>,
    /// Host-read base-branch revision for the adopted wire
    /// `target_revision`.
    pub target_revision: Option<CommitRevision>,
}

/// What `arm_review` did with one request.
#[derive(Debug, Clone)]
pub enum ArmOutcome {
    /// Arm recorded `pending` — the quiet window has not elapsed.
    Recorded { arm_id: String },
    /// A Review request minted (or a `next_role` resume-route recorded).
    Armed {
        arm_id: String,
        request_id: Option<String>,
    },
    /// The arm holds open, gated on producer state or binding proof.
    Deferred { arm_id: String, reason: ArmHold },
    /// Terminal `dropped{reason}` + Attention.
    Dropped { arm_id: String, reason: String },
    /// Terminal `skipped{reason}` — reviewer axis or capability.
    Skipped { arm_id: String, reason: String },
    /// Idempotent no-op — the decision row names the earlier arm.
    Duplicate { arm_id: String },
    /// The event predates the open arm's newest observed head —
    /// recorded as evidence for its own revision, never a retarget.
    Stale { arm_id: String },
    /// The request failed boundary validation — nothing was written.
    Rejected { reason: String },
}

/// One bounded service pass over the open-arm ledger (the arm-side
/// revisit/release sweep).
#[derive(Debug, Clone, Default)]
pub struct ArmServiceReport {
    pub scanned: u32,
    pub armed: u32,
    pub deferred: u32,
    pub dropped: u32,
    pub skipped: u32,
    /// The pass stopped on the deadline with arms unvisited — the next
    /// pass continues where this one stopped.
    pub deferred_scan: bool,
    /// Arms whose evaluation failed this pass (rollback per arm). Each
    /// keeps an `eval_conflict`/`eval_error` decision row and stays open
    /// for the next pass — the ids keep a permanently failing arm
    /// visible in the phase report instead of silent inside `deferred`.
    pub failed_ids: Vec<String>,
}

// --- entry ---------------------------------------------------------------

/// Record and evaluate one arm request. Idempotent on delivery identity
/// and on semantic head coverage; at most one open arm exists per
/// `(repository, change_request)`.
pub fn arm_review(
    store: &impl Store,
    config: &WorkloopConfig,
    req: &ArmRequest,
    now_unix_seconds: i64,
) -> Result<ArmOutcome, StoreError> {
    store.transact(|tx| arm_review_tx(tx, config, req, now_unix_seconds))
}

pub(crate) fn arm_review_tx(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    req: &ArmRequest,
    now_unix_seconds: i64,
) -> Result<ArmOutcome, StoreError> {
    // Boundary validation: the request carries typed identities, but
    // the bare strings it embeds (delivery identity, author, host-read
    // branch evidence) are transport data re-checked here so a
    // trusted-constructor caller cannot slip unvalidated bytes into
    // durable records — the arm row itself, and the change_bindings
    // adopt_change writes from the same fields.
    if let Some(delivery) = &req.delivery
        && let Err(e) = check_opaque("delivery source", &delivery.source)
            .and_then(|()| check_opaque("delivery event_id", &delivery.event_id))
    {
        return Ok(ArmOutcome::Rejected { reason: e });
    }
    for (kind, value) in [
        ("author", &req.author),
        ("source branch", &req.source_branch),
        ("target branch", &req.target_branch),
    ] {
        if let Some(value) = value
            && let Err(e) = check_opaque(kind, value)
        {
            return Ok(ArmOutcome::Rejected { reason: e });
        }
    }
    if req.event_head.repository != req.change.repository {
        return Ok(ArmOutcome::Rejected {
            reason: "event head names a different repository than the change".into(),
        });
    }
    // Delivery-id dedup: identical content under a recorded delivery is
    // a replay and the decision names the arm it already fed; different
    // content under a recorded identity is a producer conflict —
    // refused, never folded in (the same replay/conflict distinction
    // `handle_observation` applies to observations).
    if let Some(delivery) = &req.delivery
        && let Some(existing) = tx.arm_for_delivery(delivery)?
    {
        if !same_event_content(&existing, req, now_unix_seconds) {
            return Ok(ArmOutcome::Rejected {
                reason: "delivery identity reused with different content".into(),
            });
        }
        record_decision(
            tx,
            &existing.arm_id,
            req.source,
            "duplicate",
            Some("delivery"),
        )?;
        return Ok(ArmOutcome::Duplicate {
            arm_id: existing.arm_id,
        });
    }
    // The producer's head claim is host-attested evidence: record it
    // at its claim time so the dispatch side's `current_target` (the
    // newest `ChangeHead` observation) derives the same head this arm
    // resolves to — an unrecorded claim leaves the minted review bound
    // to older evidence while the arm names the claimed one (a dead
    // lane with only a stale observation pays a second review on the
    // covered revision). The record stamps the same ingest-clamped
    // emit time the arm's `last_head_update` anchor uses, so a delayed
    // delivery cannot outrank fresher evidence.
    //
    // Dedup writes nothing only when a same-(head, subject) record at
    // least as fresh as this claim already attests it — a redelivery
    // of a superseded delivery re-asserts nothing. Every fresher
    // claim writes, even when the newest observation already names
    // (head, subject): suppressing a fresh claim would leave the
    // ledger behind the arm's head-claim anchor, and a delayed write
    // for a different head stamped inside that gap would become the
    // newest observation while the arm keeps resolving its own head —
    // the same arm-vs-dispatch divergence this record exists to
    // close. Subject stays part of the key: an unattributed or
    // differently-bound record of the same head is re-recorded so the
    // resolved work's subject-bound read sees it.
    let head_claim_unix_seconds = req
        .emitted_at_unix_seconds
        .map(|t| t.min(now_unix_seconds))
        .unwrap_or(now_unix_seconds);
    let claim_work = resolve_change_work(tx, &req.change)?;
    let claim_seen_at = tx
        .all_observations()?
        .iter()
        .filter(|o| {
            matches!(&o.fact, ObservationFact::ChangeHead { change: c, head }
                if c.change_request == req.change.change_request
                    && c.repository == req.change.repository
                    && *head == req.event_head)
                && o.subject_work_id == claim_work
        })
        .map(|o| o.observed_unix_seconds)
        .max();
    if !claim_seen_at.is_some_and(|t| t >= head_claim_unix_seconds) {
        tx.apply(&Effect::InsertObservation {
            observation: Observation {
                // No delivery linkage: replay dedup already runs at
                // the arm level, and `observations` keys a delivery to
                // at most one row — the arm record carries it instead.
                delivery: None,
                subject_work_id: claim_work,
                subject_execution_id: None,
                fact: ObservationFact::ChangeHead {
                    change: req.change.clone(),
                    head: req.event_head.clone(),
                },
                observed_unix_seconds: head_claim_unix_seconds,
            },
        })?;
    }
    // Open-arm supersession: a re-emit for the same pair never mints a
    // second open arm — the open arm re-targets the newer head and its
    // quiet window re-anchors.
    if let Some(mut open) =
        tx.open_arm(&req.change.repository, req.change.change_request.as_str())?
    {
        // A delayed event for an older head is evidence for its own
        // revision only: it never rewinds the arm's recorded head nor
        // its quiet-window anchor.
        let event_emitted_at = req
            .emitted_at_unix_seconds
            .map(|t| t.min(now_unix_seconds))
            .unwrap_or(now_unix_seconds);
        if event_emitted_at < open.last_head_update_unix_seconds {
            record_decision(
                tx,
                &open.arm_id,
                req.source,
                "stale",
                Some("predates the arm's newest observed head"),
            )?;
            return Ok(ArmOutcome::Stale {
                arm_id: open.arm_id,
            });
        }
        if open.event_head == req.event_head {
            record_decision(tx, &open.arm_id, req.source, "duplicate", Some("same_head"))?;
            return Ok(ArmOutcome::Duplicate {
                arm_id: open.arm_id,
            });
        }
        let expected = open.recorded_seq;
        open.event_head = req.event_head.clone();
        open.resolved_head = None;
        // The recorded content is now the newer event's — every field
        // `same_event_content` dedups on follows it: a replay of the
        // newer delivery dedups, while a replay of the superseded
        // delivery lands on the stale path above instead of a false
        // "identity reused" conflict.
        open.delivery = req.delivery.clone();
        open.source = req.source;
        open.author = req.author.clone();
        open.emitted_at_unix_seconds = Some(event_emitted_at);
        // Same ingest-time clamp the arm record applies: a future
        // producer stamp cannot push the quiet-window anchor forward.
        open.last_head_update_unix_seconds = event_emitted_at;
        upsert_arm(tx, &mut open, Some(expected))?;
        record_decision(tx, &open.arm_id, req.source, "superseded", Some("new_head"))?;
        return Ok(outcome_for(&open));
    }
    // Coverage dedup: a sealed round or an armed arm for this exact head
    // already covers the event — re-emission is a semantic duplicate.
    if head_covered(tx, &req.change, &req.event_head)? {
        let arm_id = tx.alloc_id("arm")?;
        let mut arm = new_arm(req, &arm_id, now_unix_seconds);
        arm.state = ArmState::Skipped;
        arm.closed_reason = Some("covered".into());
        upsert_arm(tx, &mut arm, None)?;
        record_decision(tx, &arm.arm_id, req.source, "skipped", Some("covered"))?;
        return Ok(ArmOutcome::Skipped {
            arm_id,
            reason: "covered".into(),
        });
    }

    let arm_id = tx.alloc_id("arm")?;
    let mut arm = new_arm(req, &arm_id, now_unix_seconds);
    upsert_arm(tx, &mut arm, None)?;
    record_decision(tx, &arm.arm_id, req.source, "recorded", None)?;

    // The reviewer axis never runs Shadow on a devin-only axis — the arm
    // records the axis-skip and never dispatches.
    if config.reviewer == Reviewer::Devin {
        arm.state = ArmState::Skipped;
        arm.closed_reason = Some("reviewer_axis".into());
        let prev_seq = arm.recorded_seq;
        upsert_arm(tx, &mut arm, Some(prev_seq))?;
        record_decision(
            tx,
            &arm.arm_id,
            req.source,
            "skipped",
            Some("reviewer_axis"),
        )?;
        return Ok(ArmOutcome::Skipped {
            arm_id,
            reason: "reviewer_axis".into(),
        });
    }

    // D6 quiet window: a fresh `pending` arm evaluates only when the
    // recorded emit already lies outside the window — the ordinary
    // event waits for the next service pass so a burst of head updates
    // supersedes in place instead of minting a review per event.
    if due_for_eval(&arm, config, now_unix_seconds) {
        evaluate(tx, config, &mut arm, now_unix_seconds)?;
    }
    Ok(outcome_for(&arm))
}

/// Whether a delivery replay carries identical arm content — the
/// replay/conflict distinction `handle_observation` applies to
/// observations, over the arm's recorded fields. The stored emit
/// stamp is the ingest-time-clamped one, so the request's stamp is
/// clamped before comparing.
fn same_event_content(existing: &ReviewArm, req: &ArmRequest, now_unix_seconds: i64) -> bool {
    existing.change == req.change
        && existing.event_head == req.event_head
        && existing.source == req.source
        && existing.author == req.author
        && existing.emitted_at_unix_seconds
            == req.emitted_at_unix_seconds.map(|t| t.min(now_unix_seconds))
}

fn new_arm(req: &ArmRequest, arm_id: &str, now_unix_seconds: i64) -> ReviewArm {
    // The producer-stamped emit time is clamped to ingest time — a
    // future stamp cannot poison freshness ordering or the quiet
    // window's anchor.
    let emitted_at = req.emitted_at_unix_seconds.map(|t| t.min(now_unix_seconds));
    ReviewArm {
        arm_id: arm_id.to_string(),
        change: req.change.clone(),
        event_head: req.event_head.clone(),
        resolved_head: None,
        source: req.source,
        author: req.author.clone(),
        delivery: req.delivery.clone(),
        emitted_at_unix_seconds: emitted_at,
        source_branch: req.source_branch.clone(),
        target_branch: req.target_branch.clone(),
        base: req.base.clone(),
        target_revision: req.target_revision.clone(),
        state: ArmState::Pending,
        hold_reason: None,
        bound_work_id: None,
        bound_execution_id: None,
        deferred_since_unix_seconds: None,
        revisit_count: 0,
        next_revisit_unix_seconds: None,
        last_head_update_unix_seconds: emitted_at.unwrap_or(now_unix_seconds),
        recorded_seq: 0,
        armed_seq: None,
        armed_execution_id: None,
        armed_request_id: None,
        closed_reason: None,
    }
}

fn outcome_for(arm: &ReviewArm) -> ArmOutcome {
    match arm.state {
        ArmState::Armed => ArmOutcome::Armed {
            arm_id: arm.arm_id.clone(),
            request_id: arm.armed_request_id.clone(),
        },
        ArmState::Deferred => ArmOutcome::Deferred {
            arm_id: arm.arm_id.clone(),
            reason: arm.hold_reason.unwrap_or(ArmHold::DispatchDeferred),
        },
        ArmState::Dropped => ArmOutcome::Dropped {
            arm_id: arm.arm_id.clone(),
            reason: arm
                .closed_reason
                .clone()
                .unwrap_or_else(|| "dropped".into()),
        },
        ArmState::Skipped => ArmOutcome::Skipped {
            arm_id: arm.arm_id.clone(),
            reason: arm
                .closed_reason
                .clone()
                .unwrap_or_else(|| "skipped".into()),
        },
        _ => ArmOutcome::Recorded {
            arm_id: arm.arm_id.clone(),
        },
    }
}

/// Write the arm row; `recorded_seq` doubles as the row's optimistic
/// version — every write bumps it and the update commits only against
/// the version the caller read.
fn upsert_arm(
    tx: &mut dyn TxView,
    arm: &mut ReviewArm,
    expected_seq: Option<EventSequence>,
) -> Result<(), StoreError> {
    arm.recorded_seq = tx.alloc_seq()?;
    tx.apply(&Effect::UpsertReviewArm {
        arm: arm.clone(),
        expected_seq: expected_seq.unwrap_or(0),
    })
}

fn record_decision(
    tx: &mut dyn TxView,
    arm_id: &str,
    source: ArmSource,
    decision: &str,
    reason: Option<&str>,
) -> Result<(), StoreError> {
    let seq = tx.alloc_seq()?;
    tx.apply(&Effect::InsertArmDecision {
        decision: ArmDecision {
            arm_id: arm_id.to_string(),
            seq,
            decision: decision.to_string(),
            reason: reason.map(str::to_string),
            source,
        },
    })
}

// --- service pass --------------------------------------------------------

/// One bounded pass over the open-arm ledger: `pending` arms past the
/// quiet window evaluate, `deferred` arms whose revisit elapsed
/// re-evaluate (release, re-defer, or D4 drop). Called from the run
/// loop's timed sweep and from the observation-assessment path
/// (`reevaluate_open_arms`). A scoped pass services only arms already
/// bound to the scoped Work — unbound and foreign arms wait for an
/// unscoped pass.
pub fn service_review_arms(
    store: &impl Store,
    config: &WorkloopConfig,
    now_unix_seconds: i64,
    clock: &mut dyn FnMut() -> i64,
    deadline_unix_seconds: Option<i64>,
    scope: Option<&WorkId>,
) -> Result<ArmServiceReport, StoreError> {
    store.transact(|tx| {
        let mut report = ArmServiceReport::default();
        for arm in tx.open_arms()? {
            if !scope.is_none_or(|w| arm.bound_work_id.as_ref() == Some(w)) {
                continue;
            }
            // The deadline is re-read per item, like every other pass
            // item loop: a pass that started inside budget can still
            // cross it mid-scan, and the unvisited tail waits for the
            // next pass.
            if deadline_unix_seconds.is_some_and(|d| clock() >= d) {
                report.deferred_scan = true;
                break;
            }
            if !due_for_eval(&arm, config, now_unix_seconds) {
                continue;
            }
            report.scanned += 1;
            let mut arm = arm;
            // Each evaluation runs in its own savepoint, like
            // `reevaluate_open_arms`: a failure on one arm rolls back
            // only that item — earlier arms' outcomes still commit and
            // the rest of the sweep runs, so a single corrupt arm
            // cannot disable the timed pass.
            tx.begin_attempt()?;
            match evaluate(tx, config, &mut arm, now_unix_seconds) {
                Ok(()) => {
                    tx.commit_attempt()?;
                    match arm.state {
                        ArmState::Armed => report.armed += 1,
                        ArmState::Deferred => report.deferred += 1,
                        ArmState::Dropped => report.dropped += 1,
                        ArmState::Skipped => report.skipped += 1,
                        _ => {}
                    }
                }
                Err(
                    StoreError::ConstraintConflict { .. }
                    | StoreError::StateConflict { .. }
                    | StoreError::NoFreeSlot,
                ) => {
                    tx.revert_attempt()?;
                    record_decision(
                        tx,
                        &arm.arm_id,
                        arm.source,
                        "deferred",
                        Some("eval_conflict"),
                    )?;
                    report.failed_ids.push(arm.arm_id.clone());
                }
                Err(_) => {
                    // Any other evaluation failure rolls back only this
                    // arm's attempt: the arm stays open for the next
                    // pass and the decision row keeps the failure
                    // visible.
                    tx.revert_attempt()?;
                    record_decision(tx, &arm.arm_id, arm.source, "deferred", Some("eval_error"))?;
                    report.failed_ids.push(arm.arm_id.clone());
                }
            }
        }
        Ok(report)
    })
}

/// Event-driven release path: called inside the assessment transaction
/// so an arm deferring on binding proof re-resolves the moment a
/// `change_binding` write commits, and a producer-live deferral
/// re-evaluates the moment the producer settles.
pub fn reevaluate_open_arms(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    now_unix_seconds: i64,
) -> Result<(), StoreError> {
    for arm in tx.open_arms()? {
        if !due_for_eval(&arm, config, now_unix_seconds) {
            continue;
        }
        let mut arm = arm;
        // Each evaluation runs in its own savepoint, like the dispatch
        // scan: a conflict on one arm rolls back only that item — the
        // recorded observation and the other arms still commit.
        tx.begin_attempt()?;
        match evaluate(tx, config, &mut arm, now_unix_seconds) {
            Ok(()) => tx.commit_attempt()?,
            Err(
                StoreError::ConstraintConflict { .. }
                | StoreError::StateConflict { .. }
                | StoreError::NoFreeSlot,
            ) => {
                tx.revert_attempt()?;
                record_decision(
                    tx,
                    &arm.arm_id,
                    arm.source,
                    "deferred",
                    Some("eval_conflict"),
                )?;
            }
            Err(_) => {
                // Any other evaluation failure rolls back only this
                // arm's attempt: the recorded observation and the
                // remaining arms still commit, and the arm stays open
                // for the next pass — the decision row keeps the
                // failure visible.
                tx.revert_attempt()?;
                record_decision(tx, &arm.arm_id, arm.source, "deferred", Some("eval_error"))?;
            }
        }
    }
    Ok(())
}

/// Whether an open arm evaluates this pass: `pending` waits out the
/// debounce quiet window; `deferred` re-evaluates whenever the event
/// path reaches it (the bounded revisit is the no-event fallback, so
/// an early event-driven pass still checks it) — but the D4 bound only
/// fires at the revisit deadline.
fn due_for_eval(arm: &ReviewArm, config: &WorkloopConfig, now_unix_seconds: i64) -> bool {
    match arm.state {
        ArmState::Pending => {
            arm.last_head_update_unix_seconds + config.review_arm_debounce_seconds as i64
                <= now_unix_seconds
        }
        ArmState::Deferred => true,
        _ => false,
    }
}

// --- the gate ------------------------------------------------------------

enum Eval {
    Armed {
        execution_id: ExecutionId,
        request_id: Option<String>,
    },
    /// `uncertain` marks live-on-unknowable-evidence producer state —
    /// the D4 drop target at the revisit bound.
    Deferred {
        hold: ArmHold,
        uncertain: bool,
    },
    Dropped {
        reason: String,
    },
    Skipped {
        reason: String,
    },
}

/// Run the §2.3 gate over one open arm and apply the outcome: state
/// update, decision row, and — on `dropped` — the Attention record.
fn evaluate(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    arm: &mut ReviewArm,
    now_unix_seconds: i64,
) -> Result<(), StoreError> {
    let was_deferred = arm.state == ArmState::Deferred;
    let revisit_due = was_deferred
        && arm.deferred_since_unix_seconds.is_some_and(|since| {
            since + config.review_arm_revisit_seconds as i64 <= now_unix_seconds
        });
    // Evidence the gate refreshes in place — compared after evaluation
    // so a re-affirmed hold with nothing new writes nothing.
    let before_resolved_head = arm.resolved_head.clone();
    let before_bound_work_id = arm.bound_work_id.clone();
    let before_bound_execution_id = arm.bound_execution_id.clone();
    let outcome = gate(tx, config, arm, now_unix_seconds)?;
    let expected = arm.recorded_seq;
    match outcome {
        Eval::Armed {
            execution_id,
            request_id,
        } => {
            let seq = tx.alloc_seq()?;
            arm.state = ArmState::Armed;
            arm.hold_reason = None;
            arm.deferred_since_unix_seconds = None;
            arm.next_revisit_unix_seconds = None;
            arm.armed_seq = Some(seq);
            arm.armed_execution_id = Some(execution_id);
            arm.armed_request_id = request_id;
            upsert_arm(tx, arm, Some(expected))?;
            if was_deferred {
                record_decision(tx, &arm.arm_id, arm.source, "released", None)?;
            }
            record_decision(tx, &arm.arm_id, arm.source, "armed", None)?;
        }
        Eval::Deferred { hold, uncertain } => {
            // D4: a deferral past its revisit bound drops — binding
            // proof that never landed, or producer liveness still
            // unknowable.
            if revisit_due && (hold == ArmHold::BindingUnresolvable || uncertain) {
                let reason = if hold == ArmHold::BindingUnresolvable {
                    "binding_unresolvable"
                } else {
                    "producer_unknown"
                };
                drop_arm(tx, arm, reason, expected)?;
                return Ok(());
            }
            let hold_changed = arm.hold_reason != Some(hold);
            // A re-affirmed hold with no fresher resolved head or
            // binding evidence is not a new decision: suppressing the
            // rewrite keeps an event-driven pass O(changed arms)
            // instead of O(open arms).
            if was_deferred
                && !revisit_due
                && !hold_changed
                && arm.resolved_head == before_resolved_head
                && arm.bound_work_id == before_bound_work_id
                && arm.bound_execution_id == before_bound_execution_id
            {
                return Ok(());
            }
            if hold_changed {
                arm.deferred_since_unix_seconds = Some(now_unix_seconds);
            }
            arm.state = ArmState::Deferred;
            arm.hold_reason = Some(hold);
            arm.next_revisit_unix_seconds =
                Some(now_unix_seconds + config.review_arm_revisit_seconds as i64);
            if revisit_due || !was_deferred {
                arm.revisit_count += 1;
            }
            upsert_arm(tx, arm, Some(expected))?;
            record_decision(tx, &arm.arm_id, arm.source, "deferred", Some(hold.as_str()))?;
        }
        Eval::Dropped { reason } => {
            drop_arm(tx, arm, &reason, expected)?;
        }
        Eval::Skipped { reason } => {
            arm.state = ArmState::Skipped;
            arm.closed_reason = Some(reason.clone());
            upsert_arm(tx, arm, Some(expected))?;
            record_decision(tx, &arm.arm_id, arm.source, "skipped", Some(&reason))?;
        }
    }
    Ok(())
}

fn drop_arm(
    tx: &mut dyn TxView,
    arm: &mut ReviewArm,
    reason: &str,
    expected: EventSequence,
) -> Result<(), StoreError> {
    arm.state = ArmState::Dropped;
    arm.closed_reason = Some(reason.to_string());
    arm.next_revisit_unix_seconds = None;
    upsert_arm(tx, arm, Some(expected))?;
    record_decision(tx, &arm.arm_id, arm.source, "dropped", Some(reason))?;
    // Attention (D4): a bound drop rides the bound Work's recovery
    // ledger — a bound Work with no resolved Execution still anchors;
    // an unbound drop is a standing arm record the global attention
    // scan surfaces directly.
    if let Some(work_id) = &arm.bound_work_id {
        let usage = tx
            .work_usage(work_id)?
            .unwrap_or_else(|| WorkUsage::new(work_id));
        let seq = tx.alloc_seq()?;
        tx.apply(&Effect::InsertRecoveryDecision {
            decision: RecoveryDecision {
                id: new_id("rd"),
                work_id: work_id.clone(),
                execution_id: arm.bound_execution_id.clone(),
                classification: format!("review_arm_dropped:{reason}"),
                signature: None,
                prerequisites: vec![],
                detail: format!(
                    "review arm {} for {} dropped: {reason}",
                    arm.arm_id, arm.change
                ),
                usage_after: serde_json::to_value(&usage).unwrap_or_default(),
                seq,
            },
        })?;
    }
    Ok(())
}

/// The gate itself: binding resolution, producer liveness, D7 bound,
/// and the D3 vehicle choice.
fn gate(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    arm: &mut ReviewArm,
    now_unix_seconds: i64,
) -> Result<Eval, StoreError> {
    // The verified-live head the arm names: the newest head evidence
    // the system holds. `last_head_update_unix_seconds` is the arm's
    // head-claim time — the same anchor the supersede stale-guard and
    // the quiet window compare against — so a ChangeHead observation
    // wins only when it is at least as fresh as the claim itself; an
    // older observation is evidence for a superseded revision and must
    // not re-anchor the arm: on a dead lane no live Execution polls
    // the moved head into an observation, and a coverage-enumerated
    // head would resolve back onto the stale observation and close
    // `covered` on the wrong revision. This orders *evidence*, not
    // revisions — the head a dispatch actually binds is `current_target`'s
    // independent derivation from the newest observation.
    arm.resolved_head = Some(match latest_observed_head(tx, &arm.change)? {
        Some((observed_at, head, _)) if observed_at >= arm.last_head_update_unix_seconds => head,
        _ => arm.event_head.clone(),
    });

    // Decision-time coverage re-check (#626): the record-time dedup in
    // `arm_review_tx` sees only what existed when the event landed.
    // Coverage that lands while the arm holds open — a sibling
    // review's sealed complete round, or another arm's still-
    // outstanding review — closes the arm covered rather than minting
    // a second review on the same head. The check runs before binding
    // resolution so a covered head never resolves (or adopts) a
    // vehicle it will not use.
    if let Some(head) = &arm.resolved_head
        && head_covered(tx, &arm.change, head)?
    {
        return Ok(Eval::Skipped {
            reason: "covered".into(),
        });
    }

    // Binding resolution (§4): the durable change_binding, the
    // attribute_change fallback over intents/receipts/observations, or —
    // for a positively-unowned change — adoption.
    let binding =
        match tx.change_binding(&arm.change.repository, arm.change.change_request.as_str())? {
            Some(b) => Some(b),
            None => match resolve_bound_work(tx, &arm.change)? {
                Some((work_id, target_branch)) => {
                    let seq = tx.alloc_seq()?;
                    let binding = ChangeBinding {
                        repository: arm.change.repository.clone(),
                        change_request: arm.change.change_request.as_str().to_string(),
                        work_id,
                        target_branch: target_branch.or_else(|| arm.target_branch.clone()),
                        base: None,
                        target_revision: None,
                        provenance: BindingProvenance::Lane,
                        recorded_seq: seq,
                    };
                    tx.apply(&Effect::UpsertChangeBinding {
                        binding: binding.clone(),
                        expected_seq: 0,
                    })?;
                    Some(binding)
                }
                None => None,
            },
        };
    let binding = match binding {
        Some(b) => b,
        None => {
            // No binding. If the change could still be the lane's own —
            // its source branch names a lane convention or an
            // outstanding open intent — the publish→bind race is the
            // likely story: proof-pending deferral. A positively
            // unowned change in a managed repository adopts instead.
            if lane_publish_plausible(tx, arm)? {
                return Ok(Eval::Deferred {
                    hold: ArmHold::BindingUnresolvable,
                    uncertain: false,
                });
            }
            match adopt_change(tx, config, arm, now_unix_seconds)? {
                Some(b) => b,
                None => {
                    return Ok(Eval::Skipped {
                        reason: "capability".into(),
                    });
                }
            }
        }
    };
    arm.bound_work_id = Some(binding.work_id.clone());
    let work = match tx.work(&binding.work_id)? {
        Some(w) => w,
        None => {
            // A binding naming a Work that no longer exists is
            // unresolvable evidence — the gate never proceeds on it.
            return Ok(Eval::Deferred {
                hold: ArmHold::BindingUnresolvable,
                uncertain: false,
            });
        }
    };
    let Some(execution) = current_bound_execution(tx, &work.id)? else {
        return Ok(Eval::Deferred {
            hold: ArmHold::BindingUnresolvable,
            uncertain: false,
        });
    };
    arm.bound_execution_id = Some(execution.id.clone());

    // D7: bounded review spend per change. Armed arms charge the bound;
    // pending/deferred/dropped/skipped arms do not. Checked after the
    // binding resolves so a bound-hit drop anchors the bound Work for
    // Attention.
    let armed_count = tx
        .arms_for_change(&arm.change.repository, arm.change.change_request.as_str())?
        .iter()
        .filter(|a| a.state == ArmState::Armed)
        .count() as u32;
    if armed_count >= config.policy.max_review_arms_per_change {
        return Ok(Eval::Dropped {
            reason: "arm_bound".into(),
        });
    }

    // Producer liveness (§2.3). For adopted bindings the bound Execution
    // is the review vehicle itself — the producing-writer and
    // head-moving-intent clauses cannot apply, and the `queued` vehicle
    // dispatches now rather than deferring on itself.
    let adopted = binding.provenance == BindingProvenance::Adopted;
    if adopted {
        match &execution.state {
            ExecutionState::Queued | ExecutionState::Waiting | ExecutionState::Paused => {}
            s if s.is_terminal() => {}
            // ready/running/stopping/uncertain: a review vehicle already
            // in flight — wait for it to settle before arming the next.
            _ => {
                return Ok(Eval::Deferred {
                    hold: ArmHold::ProducerLive,
                    uncertain: execution.state == ExecutionState::Uncertain,
                });
            }
        }
    } else {
        match producer_liveness(tx, &work.id, &execution)? {
            Liveness::Dead => {}
            Liveness::Live { uncertain } => {
                return Ok(Eval::Deferred {
                    hold: ArmHold::ProducerLive,
                    uncertain,
                });
            }
        }
    }

    // The D3 dispatch vehicle.
    dispatch(tx, config, &work, &execution, arm, now_unix_seconds)
}

enum Liveness {
    Dead,
    Live { uncertain: bool },
}

/// §2.3: a producer is live while the bound Execution holds a
/// non-terminal non-settled state, an unresolved producing writer
/// exists, or a head-moving intent is outstanding. `uncertain` marks
/// the unknowable half of live — the D4 drop target.
fn producer_liveness(
    tx: &mut dyn TxView,
    work_id: &WorkId,
    execution: &Execution,
) -> Result<Liveness, StoreError> {
    let mut uncertain = false;
    match execution.state {
        ExecutionState::Queued
        | ExecutionState::Ready
        | ExecutionState::Running
        | ExecutionState::Stopping => {
            return Ok(Liveness::Live { uncertain: false });
        }
        ExecutionState::Uncertain => {
            uncertain = true;
        }
        _ => {}
    }
    for invocation in tx.invocations_for_execution(&execution.id)? {
        if matches!(
            invocation.role,
            InvocationRole::Coding | InvocationRole::Fix
        ) && invocation.state.is_unresolved_writer()
        {
            if invocation.state == InvocationState::Unknown {
                uncertain = true;
            } else {
                return Ok(Liveness::Live { uncertain: false });
            }
        }
    }
    for intent in tx.action_intents()? {
        if intent.work_id != *work_id {
            continue;
        }
        if matches!(
            intent.action,
            HostAction::PushRef { .. } | HostAction::UpdateChangeRequest { .. }
        ) {
            match &intent.status {
                HostActionStatus::Pending => return Ok(Liveness::Live { uncertain: false }),
                HostActionStatus::Unknown { .. } => uncertain = true,
                _ => {}
            }
        }
    }
    if uncertain {
        Ok(Liveness::Live { uncertain: true })
    } else {
        Ok(Liveness::Dead)
    }
}

/// The D3 vehicle per bound-Execution state.
fn dispatch(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    work: &Work,
    execution: &Execution,
    arm: &ReviewArm,
    now_unix_seconds: i64,
) -> Result<Eval, StoreError> {
    match &execution.state {
        // `waiting` admits Review under the same Execution — the D3
        // extension of the InvariantCheck-only rule.
        ExecutionState::Waiting | ExecutionState::Queued => {
            admit_review(tx, config, execution, now_unix_seconds)
        }
        // `paused` records the durable `next_role = Review`; the next
        // accepted resume dispatches it before any other role.
        ExecutionState::Paused => {
            let mut next = execution.clone();
            next.next_role = Some(InvocationRole::Review);
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: ExecutionState::Paused,
            })?;
            Ok(Eval::Armed {
                execution_id: execution.id.clone(),
                request_id: None,
            })
        }
        // A terminal bound Execution gets a successor Execution whose
        // only role is Review.
        s if s.is_terminal() => {
            let spec = tx
                .spec(&work.id, Some(work.spec))?
                .ok_or_else(|| StoreError::Internal {
                    detail: "review successor Work has no spec".into(),
                })?;
            let seq = tx.alloc_seq()?;
            let mut successor = new_execution(
                tx,
                config,
                work,
                &spec.payload,
                execution.ordinal.saturating_add(1),
                seq,
                InvocationInput {
                    input: serde_json::json!({
                        "kind": "review_arm",
                        "arm_id": arm.arm_id,
                        "source": arm.source.as_str(),
                    }),
                    resume: false,
                    next_execution_input: None,
                    previous_execution_outcome: execution.outcome.clone(),
                },
            )?;
            successor.next_role = Some(InvocationRole::Review);
            tx.apply(&Effect::InsertExecution {
                execution: successor.clone(),
            })?;
            admit_review(tx, config, &successor, now_unix_seconds)
        }
        _ => Ok(Eval::Deferred {
            hold: ArmHold::ProducerLive,
            uncertain: execution.state == ExecutionState::Uncertain,
        }),
    }
}

/// The producing Execution a `kind: review_arm` vehicle ultimately
/// carried the outcome of: resolves the vehicle's `arm_id` through the
/// arm ledger's `bound_execution_id`, following the chain past any
/// discharged vehicles — a fresh arm binds `executions.last()`, which
/// is a discharged vehicle whenever no producing Execution is active
/// (`current_bound_execution`). The first non-`review_discharged`
/// bound ancestor is the retryable producing attempt. `None` when the
/// chain leaves the ledger — an unknown `arm_id`, an unbound arm, a
/// bound row naming no live execution record, or a discharged cycle —
/// a vehicle without a ledger-resolved producer has no retryable
/// producing attempt.
pub(crate) fn bound_producer_id<V: ReadView + ?Sized>(
    tx: &V,
    work_id: &WorkId,
    vehicle: &Execution,
) -> Result<Option<ExecutionId>, StoreError> {
    let mut hop = vehicle.clone();
    let mut seen = std::collections::HashSet::from([hop.id.clone()]);
    loop {
        let Some(arm_id) = hop.input.input.get("arm_id").and_then(|v| v.as_str()) else {
            return Ok(None);
        };
        let Some(bound) = tx
            .arms_for_work(work_id)?
            .into_iter()
            .find(|a| a.arm_id == arm_id)
            .and_then(|a| a.bound_execution_id)
        else {
            return Ok(None);
        };
        let Some(bound_exec) = tx.execution(&bound)? else {
            return Ok(None);
        };
        if bound_exec.terminal_code.as_deref() != Some("review_discharged") {
            return Ok(Some(bound_exec.id));
        }
        if !seen.insert(bound_exec.id.clone()) {
            return Ok(None);
        }
        hop = bound_exec;
    }
}

fn admit_review(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    execution: &Execution,
    now_unix_seconds: i64,
) -> Result<Eval, StoreError> {
    match admit_queued_role(
        tx,
        config,
        &execution.id,
        InvocationRole::Review,
        now_unix_seconds,
    )? {
        Some(next) => Ok(Eval::Armed {
            execution_id: execution.id.clone(),
            request_id: Some(format!(
                "{}:inv:{}",
                execution.id.0,
                next.invocations_used.saturating_sub(1)
            )),
        }),
        None => Ok(Eval::Deferred {
            hold: ArmHold::DispatchDeferred,
            uncertain: false,
        }),
    }
}

// --- binding resolution ---------------------------------------------------

/// The `attribute_change` fallback: does recorded evidence bind this
/// change to a Work? Intents whose applied effects opened the change,
/// intents carrying the change in their payload, then observations
/// subject-bound to a Work naming the change.
fn resolve_bound_work(
    tx: &mut dyn TxView,
    change: &ChangeRequestRef,
) -> Result<Option<(WorkId, Option<String>)>, StoreError> {
    for intent in tx.action_intents()? {
        if intent.status == HostActionStatus::Applied
            && matches!(intent.action, HostAction::OpenChangeRequest { .. })
        {
            for e in &intent.effects {
                if let NormalizedEffectFact::ChangeOpened {
                    change: opened,
                    target_branch,
                    ..
                } = e
                    && opened.change_request == change.change_request
                    && opened.repository == change.repository
                {
                    return Ok(Some((intent.work_id.clone(), Some(target_branch.clone()))));
                }
            }
        }
        let carried = match &intent.action {
            HostAction::UpdateChangeRequest { change: c, .. }
            | HostAction::MarkReady { change: c, .. }
            | HostAction::PostComment { change: c, .. }
            | HostAction::PublishReviewFeedback { change: c, .. }
            | HostAction::ReplyToThread { change: c, .. }
            | HostAction::ResolveThread { change: c, .. } => Some(c),
            _ => None,
        };
        if let Some(c) = carried
            && c.change_request == change.change_request
            && c.repository == change.repository
        {
            return Ok(Some((intent.work_id.clone(), None)));
        }
    }
    for o in tx.all_observations()? {
        if let ObservationFact::ChangeHead { change: c, .. } = &o.fact
            && c.change_request == change.change_request
            && c.repository == change.repository
            && let Some(work_id) = &o.subject_work_id
        {
            return Ok(Some((work_id.clone(), None)));
        }
    }
    Ok(None)
}

/// Whether the change could still be the lane's own, awaiting the open
/// receipt that commits its binding: its source branch names the lane
/// convention, or an `open_change_request` intent for that branch is
/// still outstanding. Anything else in a managed repository is
/// positively unowned — the adopted-Work path.
fn lane_publish_plausible(tx: &mut dyn TxView, arm: &ReviewArm) -> Result<bool, StoreError> {
    let Some(branch) = &arm.source_branch else {
        // No branch evidence: a lane-produced change cannot be ruled
        // out — proof-pending, never a premature adoption.
        return Ok(true);
    };
    if branch.starts_with("work/") {
        return Ok(true);
    }
    for intent in tx.action_intents()? {
        if let HostAction::OpenChangeRequest { source_branch, .. } = &intent.action
            && source_branch == branch
            && matches!(
                intent.status,
                HostActionStatus::Pending | HostActionStatus::Unknown { .. }
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Adopt a positively-unowned change (D2): mint the review-only Work,
/// its queued Execution, and the durable binding in one transaction —
/// the binding write the deferred-arm ledger resolves on.
fn adopt_change(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
    arm: &ReviewArm,
    _now_unix_seconds: i64,
) -> Result<Option<ChangeBinding>, StoreError> {
    // The review needs a comparison point the wire can bind: without a
    // host-read base the adopted review can never prove its diff —
    // recorded as a capability-level skip, not a gate.
    let Some(base) = &arm.base else {
        return Ok(None);
    };
    let required: std::collections::BTreeSet<HostCapability> =
        [HostCapability::ChangeRequestRead].into_iter().collect();
    if !required.is_subset(&config.declared_capabilities) {
        return Ok(None);
    }
    let binding = match HostBinding::new(
        config.host.adapter.clone(),
        arm.change.repository.clone(),
        config.host.contract_version,
        required,
        config.host.actors.clone(),
    ) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let seq = tx.alloc_seq()?;
    let payload = SpecPayload {
        intent: format!("adopted review-only Work for {}", arm.change),
        sources: vec![],
        constraints: vec![],
        verification_argv: vec![],
        required_checks: vec![],
        lanes: LanePolicy {
            invariant_check: false,
            code_review: true,
        },
    };
    let payload_json = serde_json::to_value(&payload).map_err(|e| StoreError::Internal {
        detail: format!("adopted spec payload: {e}"),
    })?;
    let work_id = WorkId(tx.alloc_id("w")?);
    let spec = SpecSnapshot {
        work_id: work_id.clone(),
        revision: 1,
        payload,
        digest: sha256_hex("spec-v1", &canonical_json(&payload_json)),
        approved_by: Actor {
            kind: ActorKind::Automation,
            external_id: "review-arm-gate".into(),
        },
        recorded_seq: seq,
    };
    let work = Work {
        id: work_id.clone(),
        version: 1,
        binding,
        spec: 1,
        approved_spec: 1,
        source_gate: SourceGate::NotApplicable,
        policy: config.policy.clone(),
        provenance: WorkProvenance::Adopted,
        created_seq: seq,
        change_binding: None,
    };
    let mut execution = new_execution(
        tx,
        config,
        &work,
        &spec.payload,
        0,
        seq,
        InvocationInput {
            input: serde_json::json!({
                "kind": "review_arm",
                "arm_id": arm.arm_id,
                "source": arm.source.as_str(),
            }),
            resume: false,
            next_execution_input: None,
            previous_execution_outcome: None,
        },
    )?;
    execution.next_role = Some(InvocationRole::Review);
    tx.apply(&Effect::InsertWork {
        work,
        spec,
        issue_refs: vec![],
        claims: vec![],
        usage: WorkUsage::new(&work_id),
    })?;
    tx.apply(&Effect::InsertExecution { execution })?;
    let binding = ChangeBinding {
        repository: arm.change.repository.clone(),
        change_request: arm.change.change_request.as_str().to_string(),
        work_id,
        target_branch: arm.target_branch.clone(),
        base: Some(base.clone()),
        target_revision: arm.target_revision.clone(),
        provenance: BindingProvenance::Adopted,
        recorded_seq: seq,
    };
    tx.apply(&Effect::UpsertChangeBinding {
        binding: binding.clone(),
        expected_seq: 0,
    })?;
    Ok(Some(binding))
}

fn current_bound_execution(
    tx: &mut dyn TxView,
    work_id: &WorkId,
) -> Result<Option<Execution>, StoreError> {
    if let Some(active) = tx.active_execution(work_id)? {
        return Ok(Some(active));
    }
    Ok(tx.executions_for_work(work_id)?.into_iter().last())
}

/// The newest `ChangeHead` observation for the change, as `(observed
/// stamp, head, subject_work_id)` — insertion order breaks stamp ties
/// the same way `current_target`'s newest-observation read does. The
/// subject rides along so callers recording a head can tell an
/// unattributed observation of the same head from one already bound
/// to the work that needs it.
pub(crate) fn latest_observed_head(
    tx: &dyn ReadView,
    change: &ChangeRequestRef,
) -> Result<Option<(i64, CommitRevision, Option<WorkId>)>, StoreError> {
    Ok(tx
        .all_observations()?
        .iter()
        .enumerate()
        .filter_map(|(index, o)| {
            if let ObservationFact::ChangeHead { change: c, head } = &o.fact
                && c.change_request == change.change_request
                && c.repository == change.repository
            {
                Some((o.observed_unix_seconds, index, head, &o.subject_work_id))
            } else {
                None
            }
        })
        .max_by_key(|(t, i, _, _)| (*t, *i))
        .map(|(t, _, h, s)| (t, h.clone(), s.clone())))
}

/// A sealed complete round or an armed arm whose review is still
/// outstanding already covers this head — semantic dedup at the
/// coverage level (§3). An armed arm whose review resolved without a
/// complete round covers nothing: `failed`/`incomplete` coverage
/// re-arms, bounded by the D7 arm ledger (§6).
fn head_covered(
    tx: &mut dyn TxView,
    change: &ChangeRequestRef,
    head: &CommitRevision,
) -> Result<bool, StoreError> {
    for arm in tx.arms_for_change(&change.repository, change.change_request.as_str())? {
        if arm.state == ArmState::Armed
            && arm.resolved_head.as_ref() == Some(head)
            && armed_review_outstanding(tx, &arm, head)?
        {
            return Ok(true);
        }
    }
    // Sealed coverage: a *complete* round binding this exact head on
    // any Work bound to the change — a partial or unavailable seal
    // covers nothing and the head still owes a review.
    if let Some(binding) = tx.change_binding(&change.repository, change.change_request.as_str())? {
        for round in tx.rounds_for_work(&binding.work_id)? {
            if round.target.head == *head && round.completeness == "complete" {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Whether the review an `armed` arm dispatched is still owed. `armed`
/// is terminal in the ledger — nothing else marks a refused dispatch
/// or an incomplete seal — so coverage derives from the vehicle the
/// arm recorded: a request pending consume, an unresolved Invocation,
/// or a `next_role = Review` still carried by a live Execution with no
/// newer round for this head.
pub(crate) fn armed_review_outstanding(
    tx: &mut dyn TxView,
    arm: &ReviewArm,
    head: &CommitRevision,
) -> Result<bool, StoreError> {
    // The recorded vehicle must still be able to deliver — a terminal
    // or missing Execution orphans whatever it was carrying.
    if let Some(execution_id) = &arm.armed_execution_id {
        match tx.execution(execution_id)? {
            Some(execution) if execution.state.is_terminal() => return Ok(false),
            None => return Ok(false),
            _ => {}
        }
    }
    match &arm.armed_request_id {
        Some(request_id) => {
            if tx
                .pending_requests()?
                .iter()
                .any(|r| r.request_id == *request_id)
            {
                return Ok(true);
            }
            Ok(tx
                .invocation_for_request(request_id)?
                .is_some_and(|i| i.state.is_unresolved_writer()))
        }
        None => {
            // The `paused` vehicle records `next_role = Review` and
            // waits for the next accepted resume; a round for this
            // head sealed after arming already discharged the
            // obligation — coverage then belongs to the round's
            // completeness.
            if arm.armed_execution_id.is_none() {
                return Ok(false);
            }
            if let (Some(work_id), Some(armed_seq)) = (&arm.bound_work_id, arm.armed_seq) {
                for round in tx.rounds_for_work(work_id)? {
                    if round.target.head == *head && round.seq > armed_seq {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        }
    }
}
