//! The §6 coverage scan contract over the review-arm ledger
//! (`docs/review-arming.md` §3, §6, D7, #322), ported onto the
//! producer-liveness gate's arm ledger (#311):
//!
//! - the scan classifies each `(change, head)` into the §6 classes —
//!   the arm ledger for every change, sealed rounds for owned ones —
//!   and emits at most one arm per uncovered head through the same
//!   `arm_review` entry every producer uses;
//! - a re-observed `superseded`/`dropped` head classifies `failed`
//!   and re-arms under the bound; an open arm retargets to the live
//!   head the enumeration asserts;
//! - the scan bounds enumeration by pull limit and deadline, rotates
//!   its least-recently-serviced cursor, and records per-head coverage
//!   evidence;
//! - a `dropped{arm_bound}` arm for an owned change surfaces
//!   Attention against the owning Work through the bound Work's
//!   recovery ledger.
//!
//! The ledger mechanics themselves (the one-open-arm index, the
//! `expected_seq` CAS, delivery dedup, the `arm_review` decision
//! vocabulary, the D4 revisit bound) are #311's surface and covered in
//! `review_arming.rs`; this file pins the scan.
//!
//! Two ordering notes against the old ingest-slice ledger: the emit
//! path checks an open arm *before* head coverage, so a re-emit for a
//! covered head while another head holds the open arm retargets the
//! open arm in place (the gate's own ordering, unchanged by the scan
//! port); and the D7 bound lives inside `evaluate` — a scan emit lands
//! inside the quiet window as `recorded`, and the bound bite arrives
//! at the service pass as a `dropped{arm_bound}` arm row.

use workloop_core::arm::*;
use workloop_core::command::*;
use workloop_core::coverage::*;
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::observation::*;
use workloop_core::store::*;
use workloop_core::work::{HostTemplate, WorkloopConfig, handle_command};
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;
const DEBOUNCE: u64 = 300;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("local-repo"))
}

fn other_repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("other-repo"))
}

fn rev(object: &str) -> CommitRevision {
    CommitRevision::new(repo(), object).unwrap()
}

fn change(id: &str, display: u64) -> ChangeRequestRef {
    ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted(id),
        display_number: Some(display),
    }
}

fn pull(id: &str, display: u64, object: &str) -> ObservedPull {
    ObservedPull {
        change: change(id, display),
        head: rev(object),
    }
}

/// A reconciler emit for the enumerated live head — the request the
/// scan submits (no delivery, no branch evidence, `now` as the stamp).
fn request(change: &ChangeRequestRef, head: &CommitRevision) -> ArmRequest {
    ArmRequest {
        change: change.clone(),
        event_head: head.clone(),
        source: ArmSource::Reconciler,
        author: None,
        delivery: None,
        emitted_at_unix_seconds: Some(NOW),
        source_branch: None,
        target_branch: None,
        base: None,
        target_revision: None,
    }
}

/// An emit already past the quiet window — the gate evaluates it in
/// the same transaction, so the D7 bound bites at emit time.
fn due_request(change: &ChangeRequestRef, head: &CommitRevision) -> ArmRequest {
    let mut req = request(change, head);
    req.emitted_at_unix_seconds = Some(NOW - DEBOUNCE as i64 - 1);
    req
}

fn arm_now(store: &SqliteStore, request: &ArmRequest) -> ArmOutcome {
    arm_review(store, &config(), request, NOW).unwrap()
}

fn arm_now_bounded(store: &SqliteStore, request: &ArmRequest, max_arms: u32) -> ArmOutcome {
    let mut config = config();
    config.policy.max_review_arms_per_change = max_arms;
    arm_review(store, &config, request, NOW).unwrap()
}

fn arms_of(store: &SqliteStore, change: &ChangeRequestRef) -> Vec<ReviewArm> {
    store
        .transact(|tx| {
            tx.arms_for_change(&change.repository, change.change_request.as_str())
        })
        .unwrap()
}

fn open_arm(store: &SqliteStore, change: &ChangeRequestRef) -> Option<ReviewArm> {
    store
        .transact(|tx| tx.open_arm(&change.repository, change.change_request.as_str()))
        .unwrap()
}

fn coverage_of(store: &SqliteStore, repository: &RepositoryRef) -> Vec<ReviewCoverage> {
    store.transact(|tx| tx.review_coverage(repository)).unwrap()
}

fn scan(
    store: &SqliteStore,
    repository: &RepositoryRef,
    pulls: &[ObservedPull],
    max_pulls: usize,
    deadline: Option<i64>,
) -> CoverageScanReport {
    scan_with(store, &config(), repository, pulls, max_pulls, deadline)
}

fn scan_with(
    store: &SqliteStore,
    config: &WorkloopConfig,
    repository: &RepositoryRef,
    pulls: &[ObservedPull],
    max_pulls: usize,
    deadline: Option<i64>,
) -> CoverageScanReport {
    let bounds = ScanBounds {
        max_repositories_per_tick: 4,
        max_pulls_per_repository: max_pulls,
    };
    store
        .transact(|tx| {
            let mut clock = || NOW;
            scan_repository_coverage(tx, config, repository, pulls, &bounds, NOW, deadline, &mut clock)
        })
        .unwrap()
}

/// One service pass over the open-arm ledger — the evaluation point
/// where `pending` arms past the quiet window meet the gate.
fn service(store: &SqliteStore, config: &WorkloopConfig, at: i64) {
    service_review_arms(store, config, at, &mut || at, None, None).unwrap();
}

/// A durable arm row for test setup — the shape the gate's own writes
/// leave (a terminal row for the head's dispatch history).
fn arm_row(arm_id: &str, change: &ChangeRequestRef, head: &CommitRevision, state: ArmState) -> ReviewArm {
    ReviewArm {
        arm_id: arm_id.into(),
        change: change.clone(),
        event_head: head.clone(),
        resolved_head: (state == ArmState::Armed).then(|| head.clone()),
        source: ArmSource::Reconciler,
        author: None,
        delivery: None,
        emitted_at_unix_seconds: Some(NOW),
        source_branch: None,
        target_branch: None,
        base: None,
        target_revision: None,
        state,
        hold_reason: (state == ArmState::Deferred).then_some(ArmHold::ProducerLive),
        bound_work_id: None,
        bound_execution_id: None,
        deferred_since_unix_seconds: (state == ArmState::Deferred).then_some(NOW),
        revisit_count: 0,
        next_revisit_unix_seconds: None,
        last_head_update_unix_seconds: NOW,
        recorded_seq: 0,
        armed_seq: (state == ArmState::Armed).then_some(1),
        armed_execution_id: None,
        armed_request_id: None,
        closed_reason: (state == ArmState::Dropped).then(|| "arm_bound".to_string()),
    }
}

/// An `armed` row whose dispatched review is still outstanding — the
/// vehicle evidence `head_covered` and the scan's armed leg derive
/// coverage from.
fn armed_row(
    arm_id: &str,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    work: &WorkId,
    execution_id: &ExecutionId,
) -> ReviewArm {
    let mut arm = arm_row(arm_id, change, head, ArmState::Armed);
    arm.bound_work_id = Some(work.clone());
    arm.armed_execution_id = Some(execution_id.clone());
    arm
}

fn insert_arm(store: &SqliteStore, arm: ReviewArm) {
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut arm = arm;
            arm.recorded_seq = seq;
            tx.apply(&Effect::UpsertReviewArm {
                arm,
                expected_seq: 0,
            })
        })
        .unwrap();
}

/// Move the change's open arm to `armed` — the same guarded full-row
/// write the gate performs, CAS'd on the seq the caller read. The
/// recorded vehicle is the bound Execution itself, so the arm's
/// outstanding-review derivation reads like a real dispatch.
fn mark_armed(
    store: &SqliteStore,
    change: &ChangeRequestRef,
    work: &WorkId,
    execution_id: &ExecutionId,
) {
    store
        .transact(|tx| {
            let mut arm = tx
                .open_arm(&change.repository, change.change_request.as_str())?
                .unwrap();
            let expected_seq = arm.recorded_seq;
            let seq = tx.alloc_seq()?;
            arm.state = ArmState::Armed;
            arm.resolved_head = Some(arm.event_head.clone());
            arm.armed_seq = Some(seq);
            arm.bound_work_id = Some(work.clone());
            arm.armed_execution_id = Some(execution_id.clone());
            tx.apply(&Effect::UpsertReviewArm {
                arm,
                expected_seq,
            })
        })
        .unwrap();
}

/// Move the change's open arm to a terminal `superseded`/`dropped`
/// row — the durable history a live-head re-observation reads.
fn mark_terminal(store: &SqliteStore, change: &ChangeRequestRef, state: ArmState) {
    store
        .transact(|tx| {
            let mut arm = tx
                .open_arm(&change.repository, change.change_request.as_str())?
                .unwrap();
            let expected_seq = arm.recorded_seq;
            arm.state = state;
            arm.closed_reason = Some("test terminal".into());
            arm.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertReviewArm {
                arm,
                expected_seq,
            })
        })
        .unwrap();
}

fn publisher() -> HostActorRef {
    HostActorRef {
        host: host(),
        actor: HostActorId::trusted("pub-agent"),
    }
}

fn config() -> WorkloopConfig {
    WorkloopConfig {
        placement: Ok(workloop_core::placement::PlacementPolicy::default()),
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: DEBOUNCE,
        host: HostTemplate {
            adapter: AdapterId::trusted("fixture"),
            repository: repo(),
            contract_version: 1,
            actors: vec![RoleBinding {
                role: ActorRole::Publication,
                actor: publisher(),
                credential_ref: CredentialRef::trusted("cred-publication"),
            }],
        },
        declared_capabilities: std::collections::BTreeSet::from([
            HostCapability::RepositoryRead,
            HostCapability::PushRef,
            HostCapability::ChangeRequestCreate,
            HostCapability::ChangeRequestRead,
            HostCapability::ChecksRead,
            HostCapability::ReviewFindingsRead,
        ]),
        lanes: LanePolicy::default(),
        required_checks: vec!["ci".into()],
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: true,
            network: false,
        },
        budget: ExecutionBudget::default(),
        policy: WorkPolicy::default(),
    }
}

/// A submitted Work with its first Execution — the attribution target
/// a bound-change arm drop Attention reports against, and the live
/// vehicle an `armed` row's outstanding review derives from.
fn submit_work(store: &SqliteStore, key: &str) -> (WorkId, ExecutionId) {
    let decision = handle_command(
        store,
        &config(),
        &CommandRequest {
            actor: Actor {
                kind: ActorKind::Human,
                external_id: "operator".into(),
            },
            origin: Origin("cli".into()),
            idempotency_key: key.into(),
            body: CommandBody::Submit {
                intent: "change".into(),
                sources: vec![],
                constraints: vec![],
                verification_argv: vec![],
            },
        },
        NOW,
    )
    .unwrap();
    let CommandDecision::Accepted {
        work_id: Some(work),
        effect: CommandEffect::WorkCreated { execution_id },
        ..
    } = decision
    else {
        panic!("submit must succeed")
    };
    (work, execution_id)
}

/// The durable lane binding a committed `open_change_request` receipt
/// writes: `(repository, change) -> work`.
fn bind_change(store: &SqliteStore, work_id: &WorkId, change: &ChangeRequestRef) {
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertChangeBinding {
                binding: workloop_core::arm::ChangeBinding {
                    repository: change.repository.clone(),
                    change_request: change.change_request.as_str().to_string(),
                    work_id: work_id.clone(),
                    target_branch: Some("main".into()),
                    base: None,
                    target_revision: None,
                    provenance: BindingProvenance::Lane,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();
}

/// Attribute `change` to `work` the way a lane-produced change does:
/// a recorded `change_head` observation naming the Work.
fn attribute_change(
    store: &SqliteStore,
    work: &WorkId,
    change: &ChangeRequestRef,
    head: &CommitRevision,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::ChangeHead {
                        change: change.clone(),
                        head: head.clone(),
                    },
                    observed_unix_seconds: NOW,
                },
            })
        })
        .unwrap();
}

/// A reconciler emit persists the §3 record — producer `source`,
/// asserted head, open state — and reads back through the ledger's
/// own queries.
#[test]
fn a_reconciler_emit_records_the_durable_row() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let outcome = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmOutcome::Recorded { arm_id } = outcome else {
        panic!("a fresh request records: {outcome:?}")
    };
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1);
    let arm = &arms[0];
    assert_eq!(arm.arm_id, arm_id);
    assert_eq!(arm.change, change);
    assert_eq!(arm.event_head, rev("h-1"));
    assert_eq!(arm.state, ArmState::Pending);
    assert_eq!(arm.source, ArmSource::Reconciler);
    assert_eq!(arm.emitted_at_unix_seconds, Some(NOW));
    assert_eq!(arm.hold_reason, None);
    assert_eq!(arm.armed_seq, None);
    let open = open_arm(&store, &change).expect("the recorded arm is the open arm");
    assert_eq!(open.arm_id, arm_id);
}

/// A re-emit for the head the open arm already names dedups; an emit
/// for the live head retargets the open arm in place — the change
/// keeps one open row whose head follows the newest observation.
#[test]
fn an_open_arm_dedups_and_retargets() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);

    let first = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmOutcome::Recorded { arm_id } = first else {
        panic!("fresh emit records: {first:?}")
    };
    let dup = arm_now(&store, &request(&change, &rev("h-1")));
    assert!(
        matches!(dup, ArmOutcome::Duplicate { .. }),
        "a same-head re-emit is a duplicate: {dup:?}"
    );
    assert_eq!(arms_of(&store, &change).len(), 1, "no second row");

    let second = arm_now(&store, &request(&change, &rev("h-2")));
    let ArmOutcome::Recorded {
        arm_id: retargeted,
    } = second
    else {
        panic!("a newer head retargets the open arm in place: {second:?}")
    };
    assert_eq!(retargeted, arm_id, "retarget keeps the arm's identity");
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1, "retarget keeps the arm's identity");
    assert_eq!(arms[0].state, ArmState::Pending);
    assert_eq!(arms[0].event_head, rev("h-2"));
}

/// An `armed` arm owns its head's dispatch while the review it sent
/// is still outstanding — a re-emit for that head is the gate's
/// coverage skip, recorded as its own terminal row. A `superseded`
/// row does not block: it never dispatched, so a head the host
/// reports live again has no coverage and re-arms under the bound.
#[test]
fn an_armed_head_stays_covered_a_reobserved_superseded_head_rearms() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let (work, execution) = submit_work(&store, "k-armed");

    // h-1 armed: a re-emit for h-1 is the coverage skip — the armed
    // row's live vehicle still owes the head's review.
    arm_now(&store, &request(&change, &rev("h-1")));
    mark_armed(&store, &change, &work, &execution);
    let dup = arm_now(&store, &request(&change, &rev("h-1")));
    assert!(
        matches!(dup, ArmOutcome::Skipped { ref reason, .. } if reason == "covered"),
        "the armed head's arm owns its dispatch: {dup:?}"
    );
    assert_eq!(
        arms_of(&store, &change).len(),
        2,
        "the skip records its own terminal row, the armed arm untouched"
    );

    // h-1 superseded: re-observing it live re-arms — the superseded
    // row never dispatched and nothing covers that head now.
    let store = SqliteStore::in_memory(2).unwrap();
    arm_now(&store, &request(&change, &rev("h-1")));
    mark_terminal(&store, &change, ArmState::Superseded);
    let rearm = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmOutcome::Recorded { arm_id } = rearm else {
        panic!("the re-observed head re-arms under the bound: {rearm:?}")
    };
    let open = open_arm(&store, &change).expect("the re-armed head holds the open arm");
    assert_eq!(open.arm_id, arm_id);
    assert_eq!(open.event_head, rev("h-1"));
    assert_eq!(arms_of(&store, &change).len(), 2);
}

/// A delayed transport event for a head the open arm already moved
/// past is evidence for its own revision only — it records `stale`
/// and never rewinds the arm's head.
#[test]
fn a_stale_emit_never_rewinds_the_open_arm() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    arm_now(&store, &request(&change, &rev("h-1")));
    arm_now(&store, &request(&change, &rev("h-2")));

    // A delayed webhook delivery for h-1 predates the arm's newest
    // observed head.
    let mut stale = request(&change, &rev("h-1"));
    stale.source = ArmSource::Webhook;
    stale.delivery = Some(DeliveryId {
        scope: DeliveryScope::Local,
        source: "github".into(),
        event_id: "delivery-1".into(),
    });
    stale.emitted_at_unix_seconds = Some(NOW - 100);
    let outcome = arm_now(&store, &stale);
    assert!(
        matches!(outcome, ArmOutcome::Stale { .. }),
        "a stale emit cannot rewind the arm: {outcome:?}"
    );
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1, "no new row minted");
    assert_eq!(arms[0].event_head, rev("h-2"), "the arm keeps its head");
}

/// A re-observed superseded head classifies `failed` and the emit
/// records a fresh open arm — classification and issuance agree, so
/// the coverage row never records a `failed` the ledger then refuses
/// to act on.
#[test]
fn a_reobserved_superseded_head_rearms_through_the_scan() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-1", 1);
    let (work, execution) = submit_work(&store, "k-rearm");

    arm_now(&store, &request(&cr, &rev("h-1")));
    mark_terminal(&store, &cr, ArmState::Superseded);
    arm_now(&store, &request(&cr, &rev("h-2")));
    mark_armed(&store, &cr, &work, &execution);

    // The host moved back to h-1: the scan classifies `failed`, emits
    // under the bound, and the coverage row records the re-arm.
    let report = scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, None);
    assert_eq!(report.armed, 1);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == cr)
        .expect("the coverage row recorded");
    assert_eq!(row.class, CoverageClass::Failed);
    assert!(
        row.decision.starts_with("rearm:"),
        "the emit re-armed, not duplicated: {row:?}"
    );
    let open = open_arm(&store, &cr).expect("the re-observed head holds the open arm");
    assert_eq!(open.event_head, rev("h-1"));
}

/// A `deferred` open arm retargeted by a newer head keeps its hold and
/// revisit bookkeeping — only the target moves.
#[test]
fn a_deferred_arm_retargets_keeping_its_hold() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    arm_now(&store, &request(&change, &rev("h-1")));
    store
        .transact(|tx| {
            let mut arm = tx
                .open_arm(&change.repository, change.change_request.as_str())?
                .unwrap();
            let expected_seq = arm.recorded_seq;
            arm.state = ArmState::Deferred;
            arm.hold_reason = Some(ArmHold::ProducerLive);
            arm.deferred_since_unix_seconds = Some(NOW - 100);
            arm.revisit_count = 2;
            arm.next_revisit_unix_seconds = Some(NOW + 60);
            arm.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertReviewArm {
                arm,
                expected_seq,
            })
        })
        .unwrap();

    let out = arm_now(&store, &request(&change, &rev("h-2")));
    let ArmOutcome::Deferred { arm_id, reason } = out else {
        panic!("a deferred arm retargets in place: {out:?}")
    };
    assert_eq!(reason, ArmHold::ProducerLive, "the hold reports through");
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1, "retarget keeps the arm's identity");
    let arm = &arms[0];
    assert_eq!(arm.arm_id, arm_id);
    assert_eq!(arm.state, ArmState::Deferred);
    assert_eq!(
        arm.hold_reason,
        Some(ArmHold::ProducerLive),
        "the hold survives the retarget"
    );
    assert_eq!(arm.revisit_count, 2);
    assert_eq!(arm.next_revisit_unix_seconds, Some(NOW + 60));
    assert_eq!(arm.event_head, rev("h-2"));
}

/// INV-006: armed arms charge `max_review_arms_per_change`; with no
/// open arm and the ledger at the bound, an emit past the quiet
/// window evaluates and drops — the refusal is the minted arm's own
/// `dropped{arm_bound}` row, not a rejected request.
#[test]
fn the_per_change_arm_bound_drops_past_the_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let (work, _execution) = submit_work(&store, "k-bound");
    bind_change(&store, &work, &change);
    let max = 2;

    // Two armed arm rows charge the bound; the open slot is free.
    insert_arm(
        &store,
        arm_row("arm-a", &change, &rev("h-1"), ArmState::Armed),
    );
    insert_arm(
        &store,
        arm_row("arm-b", &change, &rev("h-2"), ArmState::Armed),
    );
    assert_eq!(arms_of(&store, &change).len(), 2, "bound reached");

    let drop = arm_now_bounded(&store, &due_request(&change, &rev("h-3")), max);
    let ArmOutcome::Dropped { arm_id, reason } = drop else {
        panic!("past the bound the arm drops: {drop:?}")
    };
    assert_eq!(reason, "arm_bound");
    let arms = arms_of(&store, &change);
    assert_eq!(
        arms.len(),
        3,
        "the refusal is the minted arm's own dropped row"
    );
    let decisions = store.transact(|tx| tx.arm_decisions(&arm_id)).unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.decision == "dropped" && d.reason.as_deref() == Some("arm_bound")),
        "the drop records its decision row: {decisions:?}"
    );

    // A different head drops the same way — every emit records its
    // own arm; head churn cannot mint unbounded spend.
    let next = arm_now_bounded(&store, &due_request(&change, &rev("h-4")), max);
    assert!(
        matches!(next, ArmOutcome::Dropped { ref reason, .. } if reason == "arm_bound"),
        "the next emit drops the same way: {next:?}"
    );
    assert_eq!(arms_of(&store, &change).len(), 4);
}

/// A `dropped` arm covers its head as recorded failure: the next emit
/// for that head re-arms under the bound rather than deduplicating —
/// `dropped` is the `failed` class's bounded re-arm source.
#[test]
fn a_dropped_head_rearms_under_the_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);

    // A `dropped{arm_bound}` row for the head — the ledger's recorded
    // refusal. The emit for the re-observed live head re-arms.
    insert_arm(
        &store,
        arm_row("arm-d", &change, &rev("h-1"), ArmState::Dropped),
    );
    let rearm = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmOutcome::Recorded { arm_id } = rearm else {
        panic!("the dropped head re-arms under the bound: {rearm:?}")
    };
    let open = open_arm(&store, &change).expect("the re-armed head holds the open arm");
    assert_eq!(open.arm_id, arm_id);
    assert_eq!(open.event_head, rev("h-1"));
}

/// INV-005: the classification of one `(change, head)` is exactly the
/// §6 classes — driven by the arm ledger for every change and by
/// sealed rounds for owned ones.
#[test]
fn coverage_classification_follows_the_six_classes() {
    let store = SqliteStore::in_memory(2).unwrap();
    let cr = change("cr-1", 1);
    let (work, execution) = submit_work(&store, "k-armed2");

    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-1"), None))
        .unwrap();
    assert_eq!(class, CoverageClass::NeverRun, "no arm, no round");

    arm_now(&store, &request(&cr, &rev("h-1")));
    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-1"), None))
        .unwrap();
    assert_eq!(class, CoverageClass::Covered, "the open arm names the head");
    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-2"), None))
        .unwrap();
    assert_eq!(
        class,
        CoverageClass::InFlight,
        "the open arm names an older head"
    );

    // h-1's arm superseded, h-2's armed with its review still
    // outstanding: h-1's newest row is `superseded` — recorded failure
    // the scan re-arms under the bound — while the armed h-2 is
    // covered.
    mark_terminal(&store, &cr, ArmState::Superseded);
    arm_now(&store, &request(&cr, &rev("h-2")));
    mark_armed(&store, &cr, &work, &execution);
    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-1"), None))
        .unwrap();
    assert_eq!(class, CoverageClass::Failed, "superseded re-observed");
    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-2"), None))
        .unwrap();
    assert_eq!(class, CoverageClass::Covered, "armed owns the head");

    // A sealed-but-incomplete round on an owned head classifies
    // `incomplete`; a complete round classifies `covered`.
    let (work, _e) = submit_work(&store, "k-class");
    let owned = change("cr-9", 9);
    let object = "h-owned";
    let owned_head = rev(object);
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewRound {
                round: ReviewRound {
                    id: "round-1".into(),
                    work_id: work.clone(),
                    target: DiffTarget {
                        change: owned.clone(),
                        head: owned_head.clone(),
                        base: None,
                        target_revision: None,
                    },
                    source: "reviewer".into(),
                    source_revision: None,
                    completeness: "partial:timeout".into(),
                    set_digest: "digest-1".into(),
                    generation: 1,
                    seq,
                },
                occurrences: vec![],
            })
        })
        .unwrap();
    let class = store
        .transact(|tx| classify_coverage(tx, &owned, &owned_head, Some(&work)))
        .unwrap();
    assert_eq!(class, CoverageClass::Incomplete);
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewRound {
                round: ReviewRound {
                    id: "round-2".into(),
                    work_id: work.clone(),
                    target: DiffTarget {
                        change: owned.clone(),
                        head: owned_head.clone(),
                        base: None,
                        target_revision: None,
                    },
                    source: "reviewer".into(),
                    source_revision: None,
                    completeness: "complete".into(),
                    set_digest: "digest-2".into(),
                    generation: 1,
                    seq,
                },
                occurrences: vec![],
            })
        })
        .unwrap();
    let class = store
        .transact(|tx| classify_coverage(tx, &owned, &owned_head, Some(&work)))
        .unwrap();
    assert_eq!(class, CoverageClass::Covered);
}

/// INV-002: the scan bounds every pass — the pull limit defers the
/// tail as stable change ids, the tick deadline stops mid-scan, and a
/// later pass services the deferred tail through the
/// least-recently-serviced cursor rather than restarting at the head.
#[test]
fn the_scan_bounds_each_pass_and_rotates_the_cursor() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let pulls = vec![
        pull("cr-1", 1, "h-1"),
        pull("cr-2", 2, "h-2"),
        pull("cr-3", 3, "h-3"),
    ];

    // The pull bound defers the tail; every serviced head records its
    // coverage row and mints one arm.
    let report = scan(&store, &repository, &pulls, 2, None);
    assert_eq!(report.scanned, 2);
    assert_eq!(report.armed, 2);
    assert_eq!(report.deferred, vec!["cr-3".to_string()]);
    assert_eq!(coverage_of(&store, &repository).len(), 2);

    // The deferred tail is serviced first next pass: the cursor orders
    // never-serviced changes before every stamped one.
    let report = scan(&store, &repository, &pulls, 2, None);
    assert_eq!(report.scanned, 2);
    assert_eq!(
        coverage_of(&store, &repository).len(),
        3,
        "all three heads now carry coverage rows"
    );
    let arms = arms_of(&store, &change("cr-3", 3));
    assert_eq!(arms.len(), 1, "cr-3 armed on the second pass");

    // The serviced rows' decisions: cr-1 re-classified `covered` on
    // the second pass — the arm minted on pass one now names the
    // head, so the per-head dedup held across scans; cr-2 stayed
    // deferred under the bound and kept its pass-one row.
    let rows = coverage_of(&store, &repository);
    let covered = rows
        .iter()
        .filter(|r| r.decision.starts_with("open_arm:"))
        .count();
    assert_eq!(covered, 1, "the rescanned head dedups as covered");
    assert!(
        rows.iter()
            .any(|r| r.change.change_request.as_str() == "cr-2" && r.decision.starts_with("arm:")),
        "cr-2's untouched row still records its arm: {rows:?}"
    );

    // A deadline already past stops the scan before any candidate.
    let report = scan(&store, &repository, &pulls, 16, Some(NOW - 1));
    assert_eq!(report.scanned, 0);
    assert_eq!(report.deferred.len(), 3, "the whole scan defers");
}

/// INV-006: a `dropped{arm_bound}` arm for an owned change surfaces
/// `review_arm_dropped` Attention against the owning Work — the drop
/// rides the bound Work's recovery ledger, so attribution is the
/// binding the gate resolved, never the coverage row's cache.
#[test]
fn a_dropped_bound_decision_surfaces_attention_on_the_owning_work() {
    let store = SqliteStore::in_memory(2).unwrap();
    let (work, _execution) = submit_work(&store, "k-attn");
    let owned = change("cr-1", 1);
    bind_change(&store, &work, &owned);

    // The bound is already spent: one armed row charges a bound of
    // one, and the due emit evaluates inside its own transaction.
    let max = 1;
    insert_arm(
        &store,
        arm_row("arm-a", &owned, &rev("h-1"), ArmState::Armed),
    );
    let outcome = arm_now_bounded(&store, &due_request(&owned, &rev("h-2")), max);
    assert!(
        matches!(outcome, ArmOutcome::Dropped { ref reason, .. } if reason == "arm_bound"),
        "the due emit drops on the bound: {outcome:?}"
    );

    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&work), NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = attention else {
        panic!("attention resolves")
    };
    let bound = value
        .iter()
        .find(|a| a.reason == "review_arm_dropped")
        .expect("the bound drop surfaces Attention");
    assert_eq!(bound.work_id, Some(work.clone()));

    // An unowned change's drop owns no Work — the attribution is
    // evidence, never a fabrication.
    let (other_work, _e) = submit_work(&store, "k-attn-2");
    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&other_work), NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = attention else {
        panic!("attention resolves")
    };
    assert!(
        value.iter().all(|a| a.reason != "review_arm_dropped"),
        "no foreign attention: {value:?}"
    );
}

/// INV-002: the repository-level cursor services the stalest scope
/// first — a repository with no coverage rows precedes every serviced
/// one, and a bounded pass rotates instead of always leading with the
/// first configured repository.
#[test]
fn repositories_service_least_recently_serviced_first() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let other = other_repo();

    // Service `repository` once so `other` is the never-serviced tail.
    scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, None);
    let ordered = store
        .transact(|tx| order_repositories_by_service(tx, &[repository.clone(), other.clone()]))
        .unwrap();
    assert_eq!(ordered, vec![other.clone(), repository.clone()]);

    // After `other` is serviced too the older stamp still loses.
    let stale_change = ChangeRequestRef {
        repository: other.clone(),
        change_request: ChangeRequestId::trusted("cr-9"),
        display_number: Some(9),
    };
    scan(
        &store,
        &other,
        &[ObservedPull {
            change: stale_change,
            head: CommitRevision::new(other.clone(), "h-9").unwrap(),
        }],
        16,
        None,
    );
    let ordered = store
        .transact(|tx| order_repositories_by_service(tx, &[repository.clone(), other.clone()]))
        .unwrap();
    assert_eq!(ordered, vec![repository.clone(), other.clone()]);
}

/// The scan's emits charge the same Work-wide ledger the entry
/// enforces for every producer — one bound, no reconciler carve-out.
/// The bound lives inside `evaluate`: the scan's emit lands inside
/// the quiet window as `recorded`, and the service pass applies the
/// refusal as a `dropped{arm_bound}` row against the bound Work.
#[test]
fn the_scan_shares_the_entry_arm_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-1", 1);
    let (work, _execution) = submit_work(&store, "k-scanbound");
    bind_change(&store, &work, &cr);
    let mut config = config();
    config.policy.max_review_arms_per_change = 1;

    insert_arm(&store, arm_row("arm-a", &cr, &rev("h-1"), ArmState::Armed));
    let report = scan_with(
        &store,
        &config,
        &repository,
        &[pull("cr-1", 1, "h-2")],
        16,
        None,
    );
    // The emit mints the arm — the bound is the gate's call, made at
    // evaluation, never a scan-side refusal.
    assert_eq!(report.armed, 1);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == cr)
        .expect("the coverage row recorded");
    assert!(
        row.decision.starts_with("arm:"),
        "the scan records the emit it made: {row:?}"
    );

    // The minted arm meets the bound at the service pass and drops —
    // the same refusal any producer's arm would record.
    service(&store, &config, NOW + DEBOUNCE as i64);
    let dropped = arms_of(&store, &cr)
        .into_iter()
        .find(|a| a.state == ArmState::Dropped)
        .expect("the scan's arm drops under the bound");
    assert_eq!(dropped.closed_reason.as_deref(), Some("arm_bound"));
    assert_eq!(
        dropped.bound_work_id.as_ref(),
        Some(&work),
        "the drop anchors the bound Work"
    );
}

/// Every emit past the bound records its own `dropped{arm_bound}`
/// row — the ledger keeps each refusal as the minted arm's terminal
/// record. There is no per-head drop dedup: a head the host keeps
/// reporting live keeps recording refusals (bounded by the emit
/// volume itself, and one open arm per change bounds the churn an
/// inside-window scan can mint).
#[test]
fn each_emit_past_the_bound_records_its_own_dropped_arm() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let (work, _execution) = submit_work(&store, "k-drops");
    bind_change(&store, &work, &change);
    let max = 1;

    insert_arm(
        &store,
        arm_row("arm-a", &change, &rev("h-1"), ArmState::Armed),
    );

    let dropped = |store: &SqliteStore| -> usize {
        arms_of(store, &change)
            .iter()
            .filter(|a| a.state == ArmState::Dropped)
            .count()
    };

    for _ in 0..3 {
        let out = arm_now_bounded(&store, &due_request(&change, &rev("h-2")), max);
        assert!(
            matches!(out, ArmOutcome::Dropped { ref reason, .. } if reason == "arm_bound"),
            "each due emit drops on the bound: {out:?}"
        );
    }
    assert_eq!(
        dropped(&store),
        3,
        "every emit mints its own dropped row — no per-head dedup"
    );

    let out = arm_now_bounded(&store, &due_request(&change, &rev("h-3")), max);
    assert!(matches!(out, ArmOutcome::Dropped { .. }));
    let out = arm_now_bounded(&store, &due_request(&change, &rev("h-3")), max);
    assert!(matches!(out, ArmOutcome::Dropped { .. }));
    assert_eq!(dropped(&store), 5, "each head records its own drops");
}

/// An `armed` arm owns its resolved head while the review it sent is
/// still outstanding: the scan classifies the head `covered` and
/// names the dispatch — never `in_flight` — even while the change's
/// open arm names a different head. (Emit-side ordering note: an
/// *event* for the armed head while another head holds the open arm
/// retargets the open arm — supersession precedes the coverage dedup
/// in `arm_review_tx`, by the gate's own design.)
#[test]
fn an_armed_head_stays_covered_while_another_head_holds_the_open_arm() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-1", 1);
    let (work, execution) = submit_work(&store, "k-armedhold");

    arm_now(&store, &request(&cr, &rev("h-1")));
    mark_armed(&store, &cr, &work, &execution);
    arm_now(&store, &request(&cr, &rev("h-2")));

    // An event for the armed head retargets the open arm — the gate's
    // supersession ordering — and records `superseded`; the scan still
    // classifies the head covered off the armed arm.
    let out = arm_now(&store, &request(&cr, &rev("h-1")));
    assert!(
        matches!(out, ArmOutcome::Recorded { .. }),
        "the armed head's emit retargets the open arm: {out:?}"
    );
    let open = open_arm(&store, &cr).expect("the open arm survives");
    assert_eq!(open.event_head, rev("h-1"));

    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-1"), None))
        .unwrap();
    assert_eq!(
        class,
        CoverageClass::Covered,
        "the armed arm's resolved head is covered, not in_flight"
    );

    let report = scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, None);
    assert_eq!(report.armed, 0);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == cr)
        .expect("the coverage row recorded");
    assert_eq!(row.class, CoverageClass::Covered);
}

/// A head covered by a sealed round reports `sealed_round`, never an
/// `armed:` dispatch claim — the newest terminal arm row for the head
/// stays evidence (`arm_id`), not a phantom dispatch.
#[test]
fn a_sealed_round_covering_a_terminal_armed_head_reports_sealed_round() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let (work, _e) = submit_work(&store, "k-sealed");
    let owned = change("cr-2", 2);
    let head = rev("h-owned");
    attribute_change(&store, &work, &owned, &head);

    insert_arm(
        &store,
        arm_row("arm-d", &owned, &head, ArmState::Dropped),
    );
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewRound {
                round: ReviewRound {
                    id: "round-s".into(),
                    work_id: work.clone(),
                    target: DiffTarget {
                        change: owned.clone(),
                        head: head.clone(),
                        base: None,
                        target_revision: None,
                    },
                    source: "reviewer".into(),
                    source_revision: None,
                    completeness: "complete".into(),
                    set_digest: "digest-s".into(),
                    generation: 1,
                    seq,
                },
                occurrences: vec![],
            })
        })
        .unwrap();

    let report = scan(&store, &repository, &[pull("cr-2", 2, "h-owned")], 16, None);
    assert_eq!(report.armed, 0);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == owned)
        .expect("the coverage row recorded");
    assert_eq!(row.class, CoverageClass::Covered);
    assert_eq!(row.decision, "sealed_round");
    assert_eq!(
        row.arm_id.as_deref(),
        Some("arm-d"),
        "the terminal row is evidence, not a dispatch claim"
    );
}

/// A repository whose enumeration returns no pulls still advances its
/// least-recently-serviced stamp — the cursor is a durable
/// per-repository record, not the newest coverage row, so a quiet
/// repository cannot permanently lead the ordering ahead of
/// repositories holding open PRs.
#[test]
fn a_repository_with_no_open_pulls_still_advances_its_service_stamp() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let other = other_repo();

    let report = scan(&store, &repository, &[], 16, None);
    assert_eq!(report.scanned, 0);
    assert!(coverage_of(&store, &repository).is_empty());

    let ordered = store
        .transact(|tx| order_repositories_by_service(tx, &[repository.clone(), other.clone()]))
        .unwrap();
    assert_eq!(
        ordered,
        vec![other.clone(), repository.clone()],
        "the serviced repository rotates behind the never-serviced one"
    );
}

/// The coverage scan's position writes — the per-head coverage row
/// and the per-repository service stamp — are bounded cells, not
/// audited history: they must never mint an `event_log` row. Their
/// stamps draw from `id_counters` (`next_counter`, the merge-check
/// precedent); only audited arm writes grow the log. A scan over a
/// covered head writes nothing else, so `last_seq` must not move.
#[test]
fn coverage_position_writes_mint_no_event_log_rows() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-4", 4);
    let (work, execution) = submit_work(&store, "k-position");

    // An armed row whose review is still outstanding covers the head
    // — the scan emits nothing for it.
    insert_arm(
        &store,
        armed_row("arm-c", &cr, &rev("h-c"), &work, &execution),
    );
    let before = store.transact(|tx| tx.last_seq()).unwrap();

    let report = scan(&store, &repository, &[pull("cr-4", 4, "h-c")], 16, None);
    assert_eq!(report.armed, 0);
    assert!(
        coverage_of(&store, &repository)
            .iter()
            .any(|r| r.change == cr),
        "the coverage row still records"
    );
    assert_eq!(
        store.transact(|tx| tx.last_seq()).unwrap(),
        before,
        "position stamps come from id_counters, never event_log"
    );

    // The cursor still advances: the serviced repository rotates
    // behind a never-serviced one.
    let ordered = store
        .transact(|tx| order_repositories_by_service(tx, &[repository.clone(), other_repo()]))
        .unwrap();
    assert_eq!(ordered.first(), Some(&other_repo()));
}

/// A `partial` review observation for an owned `(change, head)` —
/// recorded evidence that never sealed — classifies `incomplete` and
/// re-arms under the bound: the class is reachable without a sealed
/// round row.
#[test]
fn a_partial_review_observation_classifies_incomplete() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let (work, _e) = submit_work(&store, "k-partial");
    let owned = change("cr-3", 3);
    let head = rev("h-partial");
    attribute_change(&store, &work, &owned, &head);

    store
        .transact(|tx| {
            tx.apply(&Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::Review {
                        target: DiffTarget {
                            change: owned.clone(),
                            head: head.clone(),
                            base: None,
                            target_revision: None,
                        },
                        source: "reviewer".into(),
                        source_revision: None,
                        completeness: Completeness::Partial {
                            reason: "timeout".into(),
                        },
                        occurrences: vec![],
                    },
                    observed_unix_seconds: NOW,
                },
            })
        })
        .unwrap();

    let class = store
        .transact(|tx| classify_coverage(tx, &owned, &head, Some(&work)))
        .unwrap();
    assert_eq!(class, CoverageClass::Incomplete);

    let report = scan(
        &store,
        &repository,
        &[pull("cr-3", 3, "h-partial")],
        16,
        None,
    );
    assert_eq!(report.armed, 1);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == owned)
        .expect("the coverage row recorded");
    assert_eq!(row.class, CoverageClass::Incomplete);
    assert!(
        row.decision.starts_with("rearm:"),
        "the scan re-arms under the bound: {row:?}"
    );
}
