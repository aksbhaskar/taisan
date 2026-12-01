//! The §6 coverage scan contract over the review-arm ledger
//! (`docs/review-arming.md` §3, §6, D7, #322):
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
//! - a `dropped{bound}` decision for an owned change surfaces
//!   Attention against the owning Work.
//!
//! The ledger mechanics themselves (the one-open-arm index, the
//! `expected_seq` CAS, delivery dedup, the `arm_review` decision
//! vocabulary) are #310's surface and covered in `review_arms.rs` and
//! `workloop-core`'s `review_arm` tests; this file pins the scan.

use workloop_core::command::*;
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::observation::*;
use workloop_core::review_arm::*;
use workloop_core::store::*;
use workloop_core::work::{HostTemplate, WorkloopConfig, handle_command};
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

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
/// scan submits (no delivery, no action, `now` as the stamp).
fn request(change: &ChangeRequestRef, head: &CommitRevision) -> ReviewArmRequest {
    ReviewArmRequest {
        change: change.clone(),
        event_head: head.clone(),
        source: ArmSource::Reconciler,
        author: None,
        delivery: None,
        action: None,
        emitted_at: NOW,
    }
}

fn arm_now(store: &SqliteStore, request: &ReviewArmRequest) -> ArmReceipt {
    arm_review(store, &config(), request, NOW).unwrap()
}

fn arm_now_bounded(
    store: &SqliteStore,
    request: &ReviewArmRequest,
    max_arms_per_change: u32,
) -> ArmReceipt {
    let mut config = config();
    config.review_arm.max_arms_per_change = max_arms_per_change;
    arm_review(store, &config, request, NOW).unwrap()
}

fn arms_of(store: &SqliteStore, change: &ChangeRequestRef) -> Vec<ReviewArm> {
    store
        .transact(|tx| tx.review_arms_for_change(change))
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
    max_arms: u32,
    deadline: Option<i64>,
) -> CoverageScanReport {
    let bounds = ScanBounds {
        max_repositories_per_tick: 4,
        max_pulls_per_repository: max_pulls,
        max_arms_per_change: max_arms,
    };
    store
        .transact(|tx| {
            let mut clock = || NOW;
            scan_repository_coverage(tx, repository, pulls, &bounds, NOW, deadline, &mut clock)
        })
        .unwrap()
}

/// A durable arm row for test setup — the shape the gate's own writes
/// leave (a terminal row for the head's dispatch history).
fn arm_row(
    arm_id: &str,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    state: ReviewArmState,
) -> ReviewArm {
    ReviewArm {
        arm_id: arm_id.into(),
        change: change.clone(),
        event_head: head.clone(),
        resolved_head: (state == ReviewArmState::Armed).then(|| head.clone()),
        source: ArmSource::Reconciler,
        author: None,
        delivery: None,
        state,
        hold_reason: (state == ReviewArmState::Deferred).then_some(ArmHoldReason::ProducerLive),
        state_reason: (state == ReviewArmState::Dropped).then(|| "bound".to_string()),
        revisit_count: 0,
        revisit_due_unix_seconds: None,
        emitted_at: NOW,
        last_event_unix_seconds: NOW,
        recorded_seq: 1,
        armed_seq: (state == ReviewArmState::Armed).then_some(1),
    }
}

fn insert_arm(store: &SqliteStore, arm: ReviewArm) {
    store
        .transact(|tx| tx.apply(&Effect::InsertReviewArm { arm }))
        .unwrap();
}

/// Move the change's open arm to `armed` — the same guarded full-row
/// write the gate performs, CAS'd on the seq the caller read.
fn mark_armed(store: &SqliteStore, change: &ChangeRequestRef) {
    store
        .transact(|tx| {
            let mut arm = tx.open_review_arm(change)?.unwrap();
            let expected_seq = arm.recorded_seq;
            let seq = tx.alloc_seq()?;
            arm.state = ReviewArmState::Armed;
            arm.resolved_head = Some(arm.event_head.clone());
            arm.armed_seq = Some(seq);
            arm.recorded_seq = seq;
            tx.apply(&Effect::UpdateReviewArm { arm, expected_seq })
        })
        .unwrap();
}

/// Move the change's open arm to a terminal `superseded`/`dropped`
/// row — the durable history a live-head re-observation reads.
fn mark_terminal(store: &SqliteStore, change: &ChangeRequestRef, state: ReviewArmState) {
    store
        .transact(|tx| {
            let mut arm = tx.open_review_arm(change)?.unwrap();
            let expected_seq = arm.recorded_seq;
            arm.state = state;
            arm.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpdateReviewArm { arm, expected_seq })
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
        review_arm: Default::default(),
    }
}

/// A submitted Work with its first Execution — the attribution target
/// a bound-change `dropped{bound}` Attention reports against.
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
    let receipt = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmReceipt::Recorded { arm_id } = receipt else {
        panic!("a fresh request records: {receipt:?}")
    };
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1);
    let arm = &arms[0];
    assert_eq!(arm.arm_id, arm_id);
    assert_eq!(arm.change, change);
    assert_eq!(arm.event_head, rev("h-1"));
    assert_eq!(arm.state, ReviewArmState::Pending);
    assert_eq!(arm.source, ArmSource::Reconciler);
    assert_eq!(arm.emitted_at, NOW);
    assert_eq!(arm.hold_reason, None);
    assert_eq!(arm.armed_seq, None);
    let open = store
        .transact(|tx| tx.open_review_arm(&change))
        .unwrap()
        .expect("the recorded arm is the open arm");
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
    let ArmReceipt::Recorded { arm_id } = first else {
        panic!("fresh emit records: {first:?}")
    };
    let dup = arm_now(&store, &request(&change, &rev("h-1")));
    assert!(
        matches!(dup, ArmReceipt::Duplicate),
        "a same-head re-emit is a duplicate: {dup:?}"
    );
    assert_eq!(arms_of(&store, &change).len(), 1, "no second row");

    let second = arm_now(&store, &request(&change, &rev("h-2")));
    assert_eq!(
        second,
        ArmReceipt::Retargeted {
            arm_id: arm_id.clone()
        },
        "a newer head retargets the open arm in place"
    );
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1, "retarget keeps the arm's identity");
    assert_eq!(arms[0].state, ReviewArmState::Pending);
    assert_eq!(arms[0].event_head, rev("h-2"));
}

/// An `armed` arm owns its head's dispatch — a re-emit for that head
/// is a duplicate and the row is never resurrected. A `superseded`
/// row does not block: it never dispatched, so a head the host
/// reports live again has no coverage and re-arms under the bound.
#[test]
fn an_armed_head_stays_covered_a_reobserved_superseded_head_rearms() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);

    // h-1 armed: a re-emit for h-1 is a duplicate — the armed row's
    // resolved head covers it.
    arm_now(&store, &request(&change, &rev("h-1")));
    mark_armed(&store, &change);
    let dup = arm_now(&store, &request(&change, &rev("h-1")));
    assert!(
        matches!(dup, ArmReceipt::Duplicate),
        "the armed head's arm owns its dispatch: {dup:?}"
    );
    assert_eq!(arms_of(&store, &change).len(), 1);

    // h-1 superseded: re-observing it live re-arms — the superseded
    // row never dispatched and nothing covers that head now.
    let store = SqliteStore::in_memory(2).unwrap();
    arm_now(&store, &request(&change, &rev("h-1")));
    mark_terminal(&store, &change, ReviewArmState::Superseded);
    let rearm = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmReceipt::Recorded { arm_id } = rearm else {
        panic!("the re-observed head re-arms under the bound: {rearm:?}")
    };
    let open = store
        .transact(|tx| tx.open_review_arm(&change))
        .unwrap()
        .expect("the re-armed head holds the open arm");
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
    stale.action = Some("synchronize".into());
    stale.emitted_at = NOW - 100;
    let receipt = arm_now(&store, &stale);
    assert!(
        matches!(receipt, ArmReceipt::Stale { .. }),
        "a stale emit cannot rewind the arm: {receipt:?}"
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

    arm_now(&store, &request(&cr, &rev("h-1")));
    mark_terminal(&store, &cr, ReviewArmState::Superseded);
    arm_now(&store, &request(&cr, &rev("h-2")));
    mark_armed(&store, &cr);

    // The host moved back to h-1: the scan classifies `failed`, emits
    // under the bound, and the coverage row records the re-arm.
    let report = scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, 8, None);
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
    let open = store
        .transact(|tx| tx.open_review_arm(&cr))
        .unwrap()
        .expect("the re-observed head holds the open arm");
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
            let mut arm = tx.open_review_arm(&change)?.unwrap();
            let expected_seq = arm.recorded_seq;
            arm.state = ReviewArmState::Deferred;
            arm.hold_reason = Some(ArmHoldReason::ProducerLive);
            arm.revisit_count = 2;
            arm.revisit_due_unix_seconds = Some(NOW + 60);
            arm.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpdateReviewArm { arm, expected_seq })
        })
        .unwrap();

    let out = arm_now(&store, &request(&change, &rev("h-2")));
    let ArmReceipt::Retargeted { arm_id } = out else {
        panic!("a deferred arm retargets in place: {out:?}")
    };
    let arms = arms_of(&store, &change);
    assert_eq!(arms.len(), 1, "retarget keeps the arm's identity");
    let arm = &arms[0];
    assert_eq!(arm.arm_id, arm_id);
    assert_eq!(arm.state, ReviewArmState::Deferred);
    assert_eq!(
        arm.hold_reason,
        Some(ArmHoldReason::ProducerLive),
        "the hold survives the retarget"
    );
    assert_eq!(arm.revisit_count, 2);
    assert_eq!(arm.revisit_due_unix_seconds, Some(NOW + 60));
    assert_eq!(arm.event_head, rev("h-2"));
}

/// INV-006: every arm row charges `max_arms_per_change`; with no open
/// arm and the ledger at the bound, the emit records a `dropped{bound}`
/// decision event and mints no row.
#[test]
fn the_per_change_arm_bound_drops_past_the_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let max = 2;

    // Two terminal arm rows charge the bound; the open slot is free.
    arm_now(&store, &request(&change, &rev("h-1")));
    mark_armed(&store, &change);
    arm_now(&store, &request(&change, &rev("h-2")));
    mark_armed(&store, &change);
    assert_eq!(arms_of(&store, &change).len(), 2, "bound reached");

    let drop = arm_now_bounded(&store, &request(&change, &rev("h-3")), max);
    assert_eq!(
        drop,
        ArmReceipt::BoundExceeded,
        "past the bound the request drops: {drop:?}"
    );
    assert_eq!(arms_of(&store, &change).len(), 2, "no row appended");

    let events = store
        .transact(|tx| tx.review_arm_events_for_change(&change))
        .unwrap();
    let dropped = events
        .iter()
        .filter(|e| e.decision == ArmEventDecision::Dropped && e.reason.as_deref() == Some("bound"))
        .count();
    assert_eq!(dropped, 1, "the drop records one durable decision row");

    // A different head drops the same way — every event records its
    // own decision; head churn cannot mint unbounded spend.
    let next = arm_now_bounded(&store, &request(&change, &rev("h-4")), max);
    assert_eq!(next, ArmReceipt::BoundExceeded);
    assert_eq!(arms_of(&store, &change).len(), 2);
}

/// A `dropped` arm covers its head as recorded failure: the next emit
/// for that head re-arms under the bound rather than deduplicating —
/// `dropped` is the `failed` class's bounded re-arm source.
#[test]
fn a_dropped_head_rearms_under_the_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);

    // A `dropped{bound}` row for the head — the ledger's recorded
    // refusal. The emit for the re-observed live head re-arms.
    insert_arm(
        &store,
        arm_row("arm-d", &change, &rev("h-1"), ReviewArmState::Dropped),
    );
    let rearm = arm_now(&store, &request(&change, &rev("h-1")));
    let ArmReceipt::Recorded { arm_id } = rearm else {
        panic!("the dropped head re-arms under the bound: {rearm:?}")
    };
    let open = store
        .transact(|tx| tx.open_review_arm(&change))
        .unwrap()
        .expect("the re-armed head holds the open arm");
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

    // h-1's arm superseded, h-2's armed: h-1's newest row is
    // `superseded` — recorded failure the scan re-arms under the
    // bound — while the armed h-2 is covered.
    mark_terminal(&store, &cr, ReviewArmState::Superseded);
    arm_now(&store, &request(&cr, &rev("h-2")));
    mark_armed(&store, &cr);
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
    let report = scan(&store, &repository, &pulls, 2, 8, None);
    assert_eq!(report.scanned, 2);
    assert_eq!(report.armed, 2);
    assert_eq!(report.deferred, vec!["cr-3".to_string()]);
    assert_eq!(coverage_of(&store, &repository).len(), 2);

    // The deferred tail is serviced first next pass: the cursor orders
    // never-serviced changes before every stamped one.
    let report = scan(&store, &repository, &pulls, 2, 8, None);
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
    let report = scan(&store, &repository, &pulls, 16, 8, Some(NOW - 1));
    assert_eq!(report.scanned, 0);
    assert_eq!(report.deferred.len(), 3, "the whole scan defers");
}

/// INV-006: a `dropped{bound}` decision for an owned change surfaces
/// `review_arm_bound` Attention against the owning Work — the
/// derivation re-resolves the change→Work attribution from durable
/// records, never the coverage row's cache.
#[test]
fn a_dropped_bound_decision_surfaces_attention_on_the_owning_work() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let (work, _e) = submit_work(&store, "k-attn");
    let owned = change("cr-1", 1);
    attribute_change(&store, &work, &owned, &rev("h-1"));

    // Exhaust the bound so the live head's emit drops: one terminal
    // arm row already charges a bound of one.
    let max = 1;
    arm_now(&store, &request(&owned, &rev("h-1")));
    mark_armed(&store, &owned);
    let report = scan(
        &store,
        &repository,
        &[pull("cr-1", 1, "h-2")],
        16,
        max,
        None,
    );
    assert_eq!(report.dropped_bound, 1);

    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&work), NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = attention else {
        panic!("attention resolves")
    };
    let bound = value
        .iter()
        .find(|a| a.reason == "review_arm_bound")
        .expect("the bound drop surfaces Attention");
    assert_eq!(bound.work_id, work);

    // An unowned change's drop records the event but owns no Work —
    // the attribution is evidence, never a fabrication.
    let (other_work, _e) = submit_work(&store, "k-attn-2");
    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&other_work), NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = attention else {
        panic!("attention resolves")
    };
    assert!(
        value.iter().all(|a| a.reason != "review_arm_bound"),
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
    scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, 8, None);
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
        8,
        None,
    );
    let ordered = store
        .transact(|tx| order_repositories_by_service(tx, &[repository.clone(), other.clone()]))
        .unwrap();
    assert_eq!(ordered, vec![repository.clone(), other.clone()]);
}

/// The scan's emits charge the same Work-wide ledger the entry
/// enforces for every producer — one bound, no reconciler carve-out:
/// arm rows the entry minted exhaust the scan's bound too.
#[test]
fn the_scan_shares_the_entry_arm_bound() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-1", 1);
    let max = 1;

    arm_now(&store, &request(&cr, &rev("h-1")));
    mark_armed(&store, &cr);
    let report = scan(
        &store,
        &repository,
        &[pull("cr-1", 1, "h-2")],
        16,
        max,
        None,
    );
    assert_eq!(report.dropped_bound, 1);
    assert_eq!(report.armed, 0);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == cr)
        .expect("the coverage row recorded");
    assert_eq!(row.decision, "dropped_bound");
}

/// A `dropped{bound}` decision for a head dedups across emits: the
/// level-triggered re-scan observes the same unchanged head every
/// pass and must not mint a fresh event — the durable refusal is the
/// record, so the Attention set stays bounded too. Dedup is per head:
/// a different head records its own refusal.
#[test]
fn a_bound_drop_records_once_per_head_not_once_per_scan() {
    let store = SqliteStore::in_memory(2).unwrap();
    let change = change("cr-1", 1);
    let max = 1;

    arm_now(&store, &request(&change, &rev("h-1")));
    mark_armed(&store, &change);

    let bound_drops = |store: &SqliteStore| -> usize {
        store
            .transact(|tx| tx.review_arm_events_for_change(&change))
            .unwrap()
            .iter()
            .filter(|e| {
                e.decision == ArmEventDecision::Dropped && e.reason.as_deref() == Some("bound")
            })
            .count()
    };

    for _ in 0..3 {
        let out = arm_now_bounded(&store, &request(&change, &rev("h-2")), max);
        assert_eq!(out, ArmReceipt::BoundExceeded);
    }
    assert_eq!(
        bound_drops(&store),
        1,
        "one durable refusal per unchanged head"
    );

    let out = arm_now_bounded(&store, &request(&change, &rev("h-3")), max);
    assert_eq!(out, ArmReceipt::BoundExceeded);
    let out = arm_now_bounded(&store, &request(&change, &rev("h-3")), max);
    assert_eq!(out, ArmReceipt::BoundExceeded);
    assert_eq!(bound_drops(&store), 2, "each head records its own drop");
}

/// An emit for a head an `armed` arm already resolved is a duplicate
/// even while the change's open arm names a different head — the open
/// arm never retargets onto covered head, and the scan classifies the
/// armed head `covered`, not `in_flight`.
#[test]
fn an_armed_head_stays_covered_while_another_head_holds_the_open_arm() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let cr = change("cr-1", 1);

    arm_now(&store, &request(&cr, &rev("h-1")));
    mark_armed(&store, &cr);
    arm_now(&store, &request(&cr, &rev("h-2")));

    let out = arm_now(&store, &request(&cr, &rev("h-1")));
    assert!(
        matches!(out, ArmReceipt::Duplicate),
        "the armed head's emit dedups, never retargets: {out:?}"
    );
    let open = store
        .transact(|tx| tx.open_review_arm(&cr))
        .unwrap()
        .expect("the open arm survives");
    assert_eq!(open.event_head, rev("h-2"), "no retarget onto covered head");

    let class = store
        .transact(|tx| classify_coverage(tx, &cr, &rev("h-1"), None))
        .unwrap();
    assert_eq!(
        class,
        CoverageClass::Covered,
        "the armed arm's resolved head is covered, not in_flight"
    );

    let report = scan(&store, &repository, &[pull("cr-1", 1, "h-1")], 16, 8, None);
    assert_eq!(report.armed, 0);
    let row = coverage_of(&store, &repository)
        .into_iter()
        .find(|r| r.change == cr)
        .expect("the coverage row recorded");
    assert_eq!(row.class, CoverageClass::Covered);
    assert!(
        row.decision.starts_with("armed:"),
        "armed coverage names its dispatch: {row:?}"
    );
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
        arm_row("arm-d", &owned, &head, ReviewArmState::Dropped),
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

    let report = scan(
        &store,
        &repository,
        &[pull("cr-2", 2, "h-owned")],
        16,
        8,
        None,
    );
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

    let report = scan(&store, &repository, &[], 16, 8, None);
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

    insert_arm(
        &store,
        arm_row("arm-c", &cr, &rev("h-c"), ReviewArmState::Armed),
    );
    let before = store.transact(|tx| tx.last_seq()).unwrap();

    let report = scan(&store, &repository, &[pull("cr-4", 4, "h-c")], 16, 8, None);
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
        8,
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
