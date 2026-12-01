//! Store contract for the review-arm ledger (#310,
//! `docs/review-arming.md` §3/§5): the one-open-arm index is
//! structural, not caller discipline (INV-001); every accepted event
//! carries a commit-order `recorded_seq` (INV-010); the lifecycle
//! CHECKs refuse ill-formed rows (INV-014); `UpdateReviewArm` is a
//! full-row CAS on `expected_seq` (INV-015); and a stamped v20 file
//! gains the ledger additively (INV-017).

use std::collections::BTreeSet;
use std::path::PathBuf;

use workloop_core::command::*;
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::observation::{DeliveryId, DeliveryScope};
use workloop_core::review_arm::{
    ArmHoldReason, ArmReceipt, ArmSource, ReviewArm, ReviewArmRequest, ReviewArmState, arm_review,
};
use workloop_core::store::*;
use workloop_core::work::{HostTemplate, WorkloopConfig};
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("owner/repo"))
}

fn rev(object: &str) -> CommitRevision {
    CommitRevision::new(repo(), object).unwrap()
}

fn change() -> ChangeRequestRef {
    ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("PR_node_1"),
        display_number: Some(7),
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
                actor: HostActorRef {
                    host: host(),
                    actor: HostActorId::trusted("pub-agent"),
                },
                credential_ref: CredentialRef::trusted("cred-publication"),
            }],
        },
        declared_capabilities: BTreeSet::from([
            HostCapability::RepositoryRead,
            HostCapability::PushRef,
            HostCapability::ChangeRequestCreate,
            HostCapability::ChangeRequestRead,
            HostCapability::ChecksRead,
            HostCapability::ReviewFindingsRead,
        ]),
        lanes: LanePolicy::default(),
        required_checks: vec![],
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: false,
            network: false,
        },
        budget: ExecutionBudget::default(),
        policy: WorkPolicy::default(),
        review_arm: Default::default(),
    }
}

fn request(head: &str, emitted_at: i64) -> ReviewArmRequest {
    ReviewArmRequest {
        change: change(),
        event_head: rev(head),
        source: ArmSource::Webhook,
        author: None,
        delivery: None,
        action: Some("opened".into()),
        emitted_at,
    }
}

fn arm_row(arm_id: &str, state: ReviewArmState) -> ReviewArm {
    ReviewArm {
        arm_id: arm_id.into(),
        change: change(),
        event_head: rev("sha-a"),
        resolved_head: (state == ReviewArmState::Armed).then(|| rev("sha-a")),
        source: ArmSource::Webhook,
        author: None,
        delivery: None,
        state,
        hold_reason: (state == ReviewArmState::Deferred).then_some(ArmHoldReason::ProducerLive),
        state_reason: None,
        revisit_count: 0,
        revisit_due_unix_seconds: None,
        emitted_at: NOW,
        last_event_unix_seconds: NOW,
        recorded_seq: 0,
        armed_seq: (state == ReviewArmState::Armed).then_some(0),
    }
}

fn read_change(store: &SqliteStore) -> Vec<ReviewArm> {
    store
        .transact(|tx| tx.review_arms_for_change(&change()))
        .unwrap()
}

#[test]
fn one_open_arm_per_change_enforced() {
    let store = SqliteStore::in_memory(1).unwrap();
    let ArmReceipt::Recorded { arm_id } =
        arm_review(&store, &config(), &request("sha-a", NOW), NOW).unwrap()
    else {
        panic!("first event records")
    };
    // A second open row for the same (host, repository, change_request)
    // is refused structurally — not by caller discipline.
    let result = store.transact(|tx| {
        tx.apply(&Effect::InsertReviewArm {
            arm: arm_row("arm-second", ReviewArmState::Pending),
        })
    });
    assert!(
        matches!(result, Err(StoreError::ConstraintConflict { .. })),
        "second open arm must conflict: {result:?}"
    );
    // Terminal rows for the same change do not occupy the open slot.
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertReviewArm {
                arm: arm_row("arm-history", ReviewArmState::Superseded),
            })
        })
        .unwrap();
    // A different change_request under the same repository is a
    // distinct change — the key is typed columns, never a Display
    // string.
    let mut other = arm_row("arm-other", ReviewArmState::Pending);
    other.change.change_request = ChangeRequestId::trusted("PR_node_2");
    store
        .transact(|tx| tx.apply(&Effect::InsertReviewArm { arm: other }))
        .unwrap();
    // A differently-spelled endpoint for the same host canonicalizes to
    // the same change — the arm reads back under the plain spelling.
    let canonical = store
        .transact(|tx| tx.open_review_arm(&change()))
        .unwrap()
        .expect("the open arm reads back");
    assert_eq!(canonical.arm_id, arm_id);
    let mut endpoint_spelled = change();
    endpoint_spelled.repository.host = HostInstanceId::trusted("https://test-host");
    let same = store
        .transact(|tx| tx.open_review_arm(&endpoint_spelled))
        .unwrap()
        .expect("endpoint spellings canonicalize on read");
    assert_eq!(same.arm_id, arm_id);
}

#[test]
fn event_rows_carry_recorded_seq_order() {
    let store = SqliteStore::in_memory(1).unwrap();
    arm_review(&store, &config(), &request("sha-a", NOW), NOW).unwrap();
    arm_review(&store, &config(), &request("sha-b", NOW + 1), NOW + 1).unwrap();
    arm_review(&store, &config(), &request("sha-a", NOW - 5), NOW + 2).unwrap();
    let events = store
        .transact(|tx| tx.review_arm_events_for_change(&change()))
        .unwrap();
    assert_eq!(events.len(), 3);
    let seqs: Vec<i64> = events.iter().map(|e| e.recorded_seq).collect();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "decisions evaluate in commit order: {seqs:?}"
    );
    // recorded/retargeted/stale — the entry's decision vocabulary.
    let decisions: Vec<_> = events.iter().map(|e| e.decision.as_str()).collect();
    assert_eq!(decisions, ["recorded", "retargeted", "stale"]);
}

#[test]
fn delivery_dedup_index_round_trips() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut req = request("sha-a", NOW);
    req.delivery = Some(DeliveryId {
        scope: DeliveryScope::Host { host: host() },
        source: "github.webhook".into(),
        event_id: "guid-1".into(),
    });
    arm_review(&store, &config(), &req, NOW).unwrap();
    let found = store
        .transact(|tx| tx.review_arm_event_for_delivery(req.delivery.as_ref().unwrap()))
        .unwrap()
        .expect("the delivery identity resolves its event");
    assert_eq!(found.decision.as_str(), "recorded");
    // An event carrying no delivery identity dedupes nothing — internal
    // producers (lane_emit, reconciler) never deduplicate.
    let mut internal = request("sha-b", NOW + 1);
    internal.source = ArmSource::LaneEmit;
    internal.delivery = None;
    arm_review(&store, &config(), &internal, NOW + 1).unwrap();
    arm_review(&store, &config(), &internal, NOW + 2).unwrap();
    let events = store
        .transact(|tx| tx.review_arm_events_for_change(&change()))
        .unwrap();
    assert_eq!(events.len(), 3, "None-delivery events never collide");
}

#[test]
fn state_vocabulary_checks_enforced() {
    let store = SqliteStore::in_memory(1).unwrap();
    // deferred without a hold_reason: the proof-pending distinction is
    // in the reason — a deferred row without one is ill-formed.
    let result = store.transact(|tx| {
        let mut arm = arm_row("arm-bad-defer", ReviewArmState::Deferred);
        arm.hold_reason = None;
        tx.apply(&Effect::InsertReviewArm { arm })
    });
    assert!(
        matches!(result, Err(StoreError::ConstraintConflict { .. })),
        "deferred without hold_reason: {result:?}"
    );
    // armed without a resolved head / arming seq is ill-formed.
    let result = store.transact(|tx| {
        let mut arm = arm_row("arm-bad-armed", ReviewArmState::Armed);
        arm.resolved_head = None;
        tx.apply(&Effect::InsertReviewArm { arm })
    });
    assert!(
        matches!(result, Err(StoreError::ConstraintConflict { .. })),
        "armed without resolved_head: {result:?}"
    );
    // A well-formed deferred row and a well-formed armed row both write.
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertReviewArm {
                arm: arm_row("arm-defer", ReviewArmState::Deferred),
            })
        })
        .unwrap();
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertReviewArm {
                arm: arm_row("arm-armed", ReviewArmState::Armed),
            })
        })
        .unwrap();
    let open = store.transact(|tx| tx.open_review_arms()).unwrap();
    assert_eq!(open.len(), 1, "the deferred arm is the only open one");
}

#[test]
fn update_arm_stale_seq_conflicts() {
    let store = SqliteStore::in_memory(1).unwrap();
    arm_review(&store, &config(), &request("sha-a", NOW), NOW).unwrap();
    let read = store
        .transact(|tx| tx.open_review_arm(&change()))
        .unwrap()
        .unwrap();
    // A write against the seq the writer read succeeds…
    let mut next = read.clone();
    next.event_head = rev("sha-b");
    next.recorded_seq += 1;
    next.last_event_unix_seconds = NOW + 1;
    store
        .transact(|tx| {
            tx.apply(&Effect::UpdateReviewArm {
                arm: next,
                expected_seq: read.recorded_seq,
            })
        })
        .unwrap();
    // …and a decision made against the stale view conflicts — never a
    // lost update.
    let mut stale = read.clone();
    stale.event_head = rev("sha-c");
    stale.recorded_seq += 1;
    let result = store.transact(|tx| {
        tx.apply(&Effect::UpdateReviewArm {
            arm: stale,
            expected_seq: read.recorded_seq,
        })
    });
    assert!(
        matches!(result, Err(StoreError::ConstraintConflict { .. })),
        "stale expected_seq must conflict: {result:?}"
    );
    let arms = read_change(&store);
    assert_eq!(arms.len(), 1);
    assert_eq!(arms[0].event_head, rev("sha-b"), "the CAS winner stands");
}

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("taisan-review-arms-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn v20_store_upgrades_to_v21() {
    let root = temp_root("upgrade-v20");
    let db = root.join("store.db");
    {
        let store = SqliteStore::open(&db, 1).unwrap();
        let request = CommandRequest {
            actor: Actor {
                kind: ActorKind::Human,
                external_id: "operator".into(),
            },
            origin: Origin("cli".into()),
            idempotency_key: "k-upgrade-v20".into(),
            body: CommandBody::Submit {
                intent: "change".into(),
                sources: vec![],
                constraints: vec![],
                verification_argv: vec![],
            },
        };
        let decision =
            workloop_core::work::handle_command(&store, &config(), &request, NOW).unwrap();
        let CommandDecision::Accepted {
            work_id: Some(work_id),
            ..
        } = decision
        else {
            panic!("submit must be accepted: {decision:?}")
        };
        // Reshape into a faithful v20 file: the v21 ledger tables (and
        // their indexes) absent, stamp 20.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE review_arm_events; \
             DROP TABLE review_arms; \
             PRAGMA user_version=20;",
        )
        .unwrap();
        drop(conn);
        drop(store);
        let store = SqliteStore::open(&db, 1).expect("a v20 store upgrades in place");
        let work = store
            .transact(|tx| tx.work(&work_id))
            .unwrap()
            .expect("the pre-upgrade Work survives");
        assert_eq!(work.id, work_id);
        // The ledger exists and takes writes on the upgraded file.
        let ArmReceipt::Recorded { .. } = arm_review(
            &store,
            &config(),
            &ReviewArmRequest {
                change: change(),
                event_head: rev("sha-a"),
                source: ArmSource::Webhook,
                author: None,
                delivery: None,
                action: None,
                emitted_at: NOW,
            },
            NOW,
        )
        .unwrap() else {
            panic!("the upgraded ledger accepts arms")
        };
        let conn = rusqlite::Connection::open(&db).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 24, "the upgrade lands on the current format");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A stamped-v20 file must already hold `executor_reconcile` — the
/// v19→v20 migration installed it, so its absence means a truncated
/// or foreign file, and open refuses `store.unsupported` untouched
/// rather than reshaping it through the additive batch. A stamped-v19
/// file legitimately lacks it and upgrades.
#[test]
fn a_v20_store_missing_executor_reconcile_is_refused() {
    let root = temp_root("gate-v20");
    let db = root.join("store.db");
    {
        let store = SqliteStore::open(&db, 1).unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("DROP TABLE executor_reconcile; PRAGMA user_version=20;")
            .unwrap();
        drop(conn);
        match SqliteStore::open(&db, 1) {
            Err(StoreError::UnsupportedFormat { .. }) => {}
            Err(e) => panic!("expected UnsupportedFormat, got {e:?}"),
            Ok(_) => panic!("expected UnsupportedFormat, got an open store"),
        }
    }
    let _ = std::fs::remove_dir_all(&root);

    // The v19 shape legitimately lacks v20's cursor table plus the
    // v21/v22/v23/v24 tables — the additive batch installs them all.
    let root = temp_root("gate-v19");
    let db = root.join("store.db");
    {
        let store = SqliteStore::open(&db, 1).unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE executor_reconcile; \
             DROP TABLE review_repository_service; \
             DROP TABLE review_coverage; \
             DROP TABLE adopted_artifacts; \
             DROP TABLE verification_runs; \
             DROP TABLE review_arm_events; \
             DROP TABLE review_arms; \
             PRAGMA user_version=19;",
        )
        .unwrap();
        drop(conn);
        SqliteStore::open(&db, 1).expect("a v19 store upgrades in place");
        let conn = rusqlite::Connection::open(&db).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 24, "the upgrade lands on the current format");
    }
    let _ = std::fs::remove_dir_all(&root);
}
