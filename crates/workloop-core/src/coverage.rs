//! The §6 coverage reconciler's classification and bounded scan
//! (`docs/review-arming.md` §6, #322), expressed on the
//! producer-liveness gate's arm ledger (`crate::arm`, #311).
//!
//! One bounded pass enumerates the host's open pull requests,
//! classifies each `(change, head)` against sealed rounds and the arm
//! ledger, and emits uncovered heads through the same [`arm_review`]
//! entry every producer calls — dedup, ordering, and the D7 bound all
//! live inside the gate. The per-head `review_coverage` row is a
//! position record (the scan's least-recently-serviced cursor), not
//! history.

use serde::{Deserialize, Serialize};

use crate::arm::{
    ArmOutcome, ArmRequest, ArmSource, ArmState, arm_review_tx, armed_review_outstanding,
};
use crate::domain::{EventSequence, WorkId};
use crate::identity::{ChangeRequestRef, CommitRevision, RepositoryRef};
use crate::observation::{NormalizedEffectFact, ObservationFact};
use crate::store::{HostAction, HostActionIntent, ReadView, StoreError, TxView};
use crate::work::WorkloopConfig;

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
    /// place), `duplicate:<id>` (the gate's per-head dedup replayed),
    /// `stale:<id>` (the emit predated the open arm's newest observed
    /// head), `dropped_bound` (the D7 bound held — the gate recorded
    /// the drop), `skipped:<reason>` / `dropped:<reason>` (the gate
    /// refused the emit outright), `rejected:<reason>` (boundary
    /// validation refused it before any write).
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
/// produced on its receipt. [`resolve_change_work`] shares it so the
/// coverage attribution agrees on what "carries" means.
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
/// An `armed` arm naming the head classifies `Covered` only while its
/// dispatched review is still outstanding — the same
/// [`armed_review_outstanding`] derivation the emit path's
/// `head_covered` check applies, so the scan never certifies coverage
/// the gate itself would re-arm.
pub fn classify_coverage(
    tx: &mut dyn TxView,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    work_id: Option<&WorkId>,
) -> Result<CoverageClass, StoreError> {
    let arms = tx.arms_for_change(&change.repository, change.change_request.as_str())?;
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
    // An `armed` arm that resolved this head owns its dispatch while
    // the review it dispatched is still outstanding — covered
    // regardless of any open arm naming a different head: an open arm
    // elsewhere must not drag the classification to `in_flight` and
    // supersede onto a head already dispatched. A discharged dispatch
    // (terminal vehicle, sealed round, refused request) covers
    // nothing — the emit path's `head_covered` derives the same.
    for arm in &arms {
        if arm.state == ArmState::Armed
            && arm.resolved_head.as_ref() == Some(head)
            && armed_review_outstanding(tx, arm, head)?
        {
            return Ok(CoverageClass::Covered);
        }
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
    if let Some(ArmState::Dropped | ArmState::Superseded) = latest.map(|arm| arm.state) {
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

/// The §6 bounds one scan pass enforces. The per-change arm bound is
/// not a scan bound: `arm_review` charges the gate's own D7
/// `policy.max_review_arms_per_change`, so the scan's re-arms pay
/// exactly what webhook and lane producers are charged.
#[derive(Debug, Clone)]
pub struct ScanBounds {
    /// Repositories serviced per pass; the caller iterates the
    /// ordered scope and stops past this count.
    pub max_repositories_per_tick: usize,
    /// Pulls serviced per repository per pass.
    pub max_pulls_per_repository: usize,
}

/// What one repository's scan decided — the phase report's evidence.
#[derive(Debug, Clone, Default)]
pub struct CoverageScanReport {
    /// Pulls classified this scan.
    pub scanned: usize,
    /// Pulls whose request minted or retargeted an arm row
    /// (`recorded`/`deferred`/`armed` — all leave an open arm for the
    /// live head).
    pub armed: usize,
    /// Pulls whose request recorded `dropped{arm_bound}`.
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
    /// `dropped{arm_bound}` records across all scanned repositories.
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
/// arm per uncovered head through the shared `arm_review` entry, and
/// overwrites the per-head coverage row. The pull bound and the tick
/// deadline leave the tail as `deferred` for a later pass.
///
/// The scan is read-only toward the host: enumeration happened before
/// the call; the only writes are arm-ledger Effects and coverage rows
/// (the arm emit itself records the enumerated head's `ChangeHead`
/// observation — the fresh-read evidence it claims).
#[allow(clippy::too_many_arguments)]
pub fn scan_repository_coverage(
    tx: &mut dyn TxView,
    config: &WorkloopConfig,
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
                let arms = tx.arms_for_change(
                    &pull.change.repository,
                    pull.change.change_request.as_str(),
                )?;
                if let Some(arm) = arms
                    .iter()
                    .find(|a| a.state.is_open() && a.event_head == pull.head)
                {
                    (format!("open_arm:{}", arm.arm_id), Some(arm.arm_id.clone()))
                } else if let Some(arm) = arms.iter().find(|a| {
                    a.state == ArmState::Armed && a.resolved_head.as_ref() == Some(&pull.head)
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
                // The same `arm_review` entry every producer uses,
                // shared inside this transaction so the arm writes
                // and the coverage row commit together.
                let outcome = arm_review_tx(
                    tx,
                    config,
                    &ArmRequest {
                        change: pull.change.clone(),
                        event_head: pull.head.clone(),
                        source: ArmSource::Reconciler,
                        author: None,
                        delivery: None,
                        emitted_at_unix_seconds: Some(now),
                        source_branch: None,
                        target_branch: None,
                        base: None,
                        target_revision: None,
                    },
                    now,
                )?;
                match outcome {
                    ArmOutcome::Recorded { arm_id }
                    | ArmOutcome::Armed { arm_id, .. }
                    | ArmOutcome::Deferred { arm_id, .. } => {
                        report.armed += 1;
                        let verb = match class {
                            CoverageClass::NeverRun => "arm",
                            CoverageClass::InFlight => "retarget",
                            _ => "rearm",
                        };
                        (format!("{verb}:{arm_id}"), Some(arm_id))
                    }
                    ArmOutcome::Duplicate { arm_id } => {
                        (format!("duplicate:{arm_id}"), Some(arm_id))
                    }
                    ArmOutcome::Stale { arm_id } => (format!("stale:{arm_id}"), Some(arm_id)),
                    ArmOutcome::Dropped { arm_id, reason } if reason == "arm_bound" => {
                        report.dropped_bound += 1;
                        ("dropped_bound".into(), Some(arm_id))
                    }
                    ArmOutcome::Dropped { reason, .. } | ArmOutcome::Skipped { reason, .. } => {
                        report.deferred.push(format!("{key} {reason}"));
                        continue;
                    }
                    ArmOutcome::Rejected { reason } => {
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
