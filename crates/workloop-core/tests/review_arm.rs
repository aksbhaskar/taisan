//! `arm_review()` entry contract (#310, `docs/review-arming.md` §5):
//! dedup and ordering live in the entry — supersede-not-queue per
//! change (INV-002), at-least-once delivery dedup (INV-003), stale
//! events never resurrect (INV-005), per-head coverage dedup across
//! all three sources (INV-006), the emit-time clamp (INV-007),
//! event-head-as-evidence (INV-008), author-as-provenance (INV-009),
//! durable evidence per accepted event (INV-011), the per-change arm
//! bound (INV-012), and the quiet-window basis (INV-016).
//!
//! The store behind the entry is a minimal in-memory ledger: arm
//! effects apply against Vecs, the one-open-arm and delivery-dedup
//! uniqueness are enforced the same way the SQLite indexes enforce
//! them, and `UpdateReviewArm` carries the expected-seq CAS. Every
//! unrelated `ReadView`/`TxView` method is `unimplemented!()` — the
//! entry's real reads are only the arm ledger.

use std::cell::RefCell;
use std::collections::BTreeSet;

use workloop_core::command::*;
use workloop_core::domain::*;
use workloop_core::identity::{
    ActorRole, AdapterId, ChangeRequestId, ChangeRequestRef, CommitRevision, CredentialRef,
    HostActorId, HostActorRef, HostCapability, HostInstanceId, IssueRef, RepositoryId,
    RepositoryRef, RoleBinding, StoreId,
};
use workloop_core::observation::{DeliveryId, DeliveryScope, Observation};
use workloop_core::review_arm::{
    ArmReceipt, ArmSource, ReviewArm, ReviewArmEvent, ReviewArmRequest, ReviewArmState, arm_review,
};
use workloop_core::store::{
    CommandRecord, Deferral, Effect, HostActionIntent, IntakeCandidate, IntakeCandidateStatus,
    IntakeRun, IntakeSettingsRecord, IntakeSourceOwner, OutboxHold, ReadView, RecoveryIntent,
    Store, StoreError, TxView,
};
use workloop_core::work::{HostTemplate, WorkloopConfig};

const NOW: i64 = 1_700_000_000;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("host-local")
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

fn actor(name: &str) -> HostActorRef {
    HostActorRef {
        host: host(),
        actor: HostActorId::trusted(name),
    }
}

fn delivery(id: &str) -> DeliveryId {
    DeliveryId {
        scope: DeliveryScope::Host { host: host() },
        source: "github.webhook".into(),
        event_id: id.into(),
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
                actor: actor("pub-agent"),
                credential_ref: CredentialRef::trusted("cred-publication"),
            }],
        },
        declared_capabilities: BTreeSet::from([
            HostCapability::RepositoryRead,
            HostCapability::ChangeRequestRead,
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

fn request(source: ArmSource, head: &str, emitted_at: i64) -> ReviewArmRequest {
    ReviewArmRequest {
        change: change(),
        event_head: rev(head),
        source,
        author: Some(actor("pr-author")),
        delivery: None,
        action: None,
        emitted_at,
    }
}

/// The minimal arm ledger the entry needs: Vecs behind a RefCell, with
/// the one-open-arm and delivery-dedup uniqueness enforced the way the
/// SQLite indexes enforce it, and `UpdateReviewArm` carrying its
/// expected-seq CAS.
#[derive(Default)]
struct MemLedger {
    seq: EventSequence,
    ids: u64,
    arms: Vec<ReviewArm>,
    events: Vec<ReviewArmEvent>,
}

#[derive(Default)]
struct MemStore {
    ledger: RefCell<MemLedger>,
}

struct MemTx<'a> {
    ledger: &'a RefCell<MemLedger>,
}

impl MemStore {
    fn arms(&self) -> Vec<ReviewArm> {
        self.ledger.borrow().arms.clone()
    }
    fn events(&self) -> Vec<ReviewArmEvent> {
        self.ledger.borrow().events.clone()
    }
    /// Seed a terminal arm directly — the gate's own transitions are
    /// #311's, so tests that need an `armed`/`dropped` row write it.
    fn seed_arm(&self, arm: ReviewArm) {
        self.transact(|tx| tx.apply(&Effect::InsertReviewArm { arm: arm.clone() }))
            .unwrap();
    }
}

fn seeded_arm(state: ReviewArmState, resolved_head: Option<CommitRevision>) -> ReviewArm {
    ReviewArm {
        arm_id: "arm-seeded".into(),
        change: change(),
        event_head: rev("head-seeded"),
        resolved_head,
        source: ArmSource::Webhook,
        author: None,
        delivery: None,
        state,
        hold_reason: None,
        state_reason: None,
        revisit_count: 0,
        revisit_due_unix_seconds: None,
        emitted_at: NOW - 100,
        last_event_unix_seconds: NOW - 100,
        recorded_seq: 1,
        armed_seq: (state == ReviewArmState::Armed).then_some(1),
    }
}

impl ReadView for MemTx<'_> {
    fn store_id(&self) -> Result<StoreId, StoreError> {
        Ok(StoreId::trusted("store-test"))
    }
    fn stored_decision(
        &self,
        _origin: &Origin,
        _actor: &Actor,
        _idempotency_key: &str,
    ) -> Result<Option<(String, CommandDecision)>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn command_decision(
        &self,
        _command_id: &CommandId,
    ) -> Result<Option<CommandDecision>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn work(&self, _work_id: &WorkId) -> Result<Option<Work>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn spec(
        &self,
        _work_id: &WorkId,
        _revision: Option<SpecRevision>,
    ) -> Result<Option<SpecSnapshot>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn execution(&self, _execution_id: &ExecutionId) -> Result<Option<Execution>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn active_execution(&self, _work_id: &WorkId) -> Result<Option<Execution>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn executions_for_work(&self, _work_id: &WorkId) -> Result<Vec<Execution>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn queued_executions(&self) -> Result<Vec<Execution>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn issue_refs(&self, _work_id: &WorkId) -> Result<Vec<IssueRef>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn issue_claim(&self, _issue: &IssueRef) -> Result<Option<WorkId>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn work_usage(&self, _work_id: &WorkId) -> Result<Option<WorkUsage>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn reservation(&self, _resource_key: &str) -> Result<Option<ResourceReservation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn reservations(&self) -> Result<Vec<ResourceReservation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn slot_limit(&self) -> Result<u32, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn slot_holders(&self) -> Result<Vec<(ExecutionId, EventSequence)>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn pending_requests(&self) -> Result<Vec<InvocationRequest>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn request(&self, _request_id: &str) -> Result<Option<InvocationRequest>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn invocations_for_execution(
        &self,
        _execution_id: &ExecutionId,
    ) -> Result<Vec<Invocation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn invocation_for_request(&self, _request_id: &str) -> Result<Option<Invocation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn unresolved_invocations(&self) -> Result<Vec<Invocation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn works(&self) -> Result<Vec<Work>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn nonterminal_executions(&self) -> Result<Vec<Execution>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn stop_intent(&self, _invocation_id: &InvocationId) -> Result<Option<StopIntent>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn artifact_handoff(&self, _artifact_id: &str) -> Result<Option<ArtifactHandoff>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn worker_request_export(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::worker::WorkerRequestExport>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn worker_request_body(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::worker_v2::WorkerRequestBody>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn executor_binding(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorBinding>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn executor_operation(
        &self,
        _request_id: &str,
        _operation_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorOperation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn executor_operations_for_request(
        &self,
        _request_id: &str,
    ) -> Result<Vec<workloop_core::executor::ExecutorOperation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn handoff_for_invocation(
        &self,
        _invocation_id: &InvocationId,
    ) -> Result<Option<ArtifactHandoff>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn incomplete_handoffs(&self) -> Result<Vec<ArtifactHandoff>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn verification_results(
        &self,
        _artifact_id: &str,
    ) -> Result<Vec<VerificationResult>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn deferrals(&self) -> Result<Vec<Deferral>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn outbox_holds(&self) -> Result<Vec<OutboxHold>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn attention_acks(&self, _work_id: &WorkId) -> Result<Vec<String>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn observations_for_execution(
        &self,
        _execution_id: &ExecutionId,
    ) -> Result<Vec<Observation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn observations_for_work(&self, _work_id: &WorkId) -> Result<Vec<Observation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn all_observations(&self) -> Result<Vec<Observation>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn action_intents(&self) -> Result<Vec<HostActionIntent>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn latest_round(&self, _work_id: &WorkId) -> Result<Option<ReviewRound>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn rounds_for_work(&self, _work_id: &WorkId) -> Result<Vec<ReviewRound>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn occurrences(&self, _round_id: &str) -> Result<Vec<FindingOccurrence>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn judgment_for_round(&self, _round_id: &str) -> Result<Option<RoundJudgment>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn latest_judgment(&self, _work_id: &WorkId) -> Result<Option<RoundJudgment>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn recovery_decisions(&self, _work_id: &WorkId) -> Result<Vec<RecoveryDecision>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn recovery_intents(&self) -> Result<Vec<RecoveryIntent>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_run(&self, _run_id: &str) -> Result<Option<IntakeRun>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_runs(&self) -> Result<Vec<IntakeRun>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn active_intake_run(&self) -> Result<Option<IntakeRun>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_candidates(&self, _run_id: &str) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_candidates_for_proposal(
        &self,
        _proposal_key: &str,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_candidates_for_command(
        &self,
        _command_id: &CommandId,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_candidates_by_status(
        &self,
        _statuses: &[IntakeCandidateStatus],
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_settings(&self) -> Result<Option<IntakeSettingsRecord>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn pending_queue_count(&self) -> Result<u64, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_source_owners(
        &self,
        _issues: &[IssueRef],
    ) -> Result<Vec<IntakeSourceOwner>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn intake_owned_issues(&self) -> Result<Vec<IssueRef>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn commands(&self) -> Result<Vec<CommandRecord>, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn open_review_arm(&self, change: &ChangeRequestRef) -> Result<Option<ReviewArm>, StoreError> {
        Ok(self
            .ledger
            .borrow()
            .arms
            .iter()
            .find(|a| a.state.is_open() && a.change == *change)
            .cloned())
    }
    fn review_arms_for_change(
        &self,
        change: &ChangeRequestRef,
    ) -> Result<Vec<ReviewArm>, StoreError> {
        let mut v: Vec<_> = self
            .ledger
            .borrow()
            .arms
            .iter()
            .filter(|a| a.change == *change)
            .cloned()
            .collect();
        v.sort_by_key(|a| a.recorded_seq);
        Ok(v)
    }
    fn open_review_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        Ok(self
            .ledger
            .borrow()
            .arms
            .iter()
            .filter(|a| a.state.is_open())
            .cloned()
            .collect())
    }
    fn review_arm_event_for_delivery(
        &self,
        delivery: &DeliveryId,
    ) -> Result<Option<ReviewArmEvent>, StoreError> {
        Ok(self
            .ledger
            .borrow()
            .events
            .iter()
            .find(|e| e.delivery.as_ref() == Some(delivery))
            .cloned())
    }
    fn review_arm_events_for_change(
        &self,
        change: &ChangeRequestRef,
    ) -> Result<Vec<ReviewArmEvent>, StoreError> {
        let mut v: Vec<_> = self
            .ledger
            .borrow()
            .events
            .iter()
            .filter(|e| e.change == *change)
            .cloned()
            .collect();
        v.sort_by_key(|e| e.recorded_seq);
        Ok(v)
    }
    fn last_seq(&self) -> Result<EventSequence, StoreError> {
        Ok(self.ledger.borrow().seq)
    }
}

impl TxView for MemTx<'_> {
    fn alloc_seq(&mut self) -> Result<EventSequence, StoreError> {
        let mut l = self.ledger.borrow_mut();
        l.seq += 1;
        Ok(l.seq)
    }
    fn next_counter(&mut self, __name: &str) -> Result<i64, StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn write_merge_check_services(
        &mut self,
        __work_id: &WorkId,
        __services: &[MergeCheckService],
    ) -> Result<(), StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
    fn alloc_id(&mut self, prefix: &str) -> Result<String, StoreError> {
        let mut l = self.ledger.borrow_mut();
        l.ids += 1;
        Ok(format!("{prefix}-{}", l.ids))
    }
    fn apply(&mut self, effect: &Effect) -> Result<(), StoreError> {
        let mut l = self.ledger.borrow_mut();
        match effect {
            Effect::InsertReviewArm { arm } => {
                // The partial unique index: at most one open arm per
                // (host, repository, change_request).
                if arm.state.is_open()
                    && l.arms
                        .iter()
                        .any(|a| a.state.is_open() && a.change == arm.change)
                {
                    return Err(StoreError::ConstraintConflict {
                        detail: "one open arm per change".into(),
                    });
                }
                l.arms.push(arm.clone());
            }
            Effect::UpdateReviewArm { arm, expected_seq } => {
                let row = l
                    .arms
                    .iter_mut()
                    .find(|a| a.arm_id == arm.arm_id)
                    .ok_or_else(|| StoreError::ConstraintConflict {
                        detail: "review arm missing".into(),
                    })?;
                if row.recorded_seq != *expected_seq {
                    return Err(StoreError::ConstraintConflict {
                        detail: "review arm advanced concurrently".into(),
                    });
                }
                *row = arm.clone();
            }
            Effect::InsertReviewArmEvent { event } => {
                // The delivery dedupe index over non-NULL keys.
                if let Some(d) = &event.delivery
                    && l.events.iter().any(|e| e.delivery.as_ref() == Some(d))
                {
                    return Err(StoreError::ConstraintConflict {
                        detail: "review arm delivery dedup".into(),
                    });
                }
                l.events.push(event.clone());
            }
            _ => unimplemented!("mem store only models the arm ledger"),
        }
        Ok(())
    }
    fn begin_attempt(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    fn revert_attempt(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    fn commit_attempt(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    fn save_decision(
        &mut self,
        __origin: &Origin,
        __actor: &Actor,
        __idempotency_key: &str,
        __payload_digest: &str,
        __canonical_payload: &[u8],
        __decision: &CommandDecision,
    ) -> Result<(), StoreError> {
        unimplemented!("mem store only models the arm ledger")
    }
}

impl Store for MemStore {
    fn transact<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        f(&mut MemTx {
            ledger: &self.ledger,
        })
    }
}

fn arm(store: &impl Store, req: &ReviewArmRequest, now: i64) -> ArmReceipt {
    arm_review(store, &config(), req, now).unwrap()
}

#[test]
fn newer_head_event_retargets_open_arm() {
    let store = MemStore::default();
    let first = arm(
        &store,
        &request(ArmSource::Webhook, "sha-a", NOW - 10),
        NOW - 10,
    );
    let ArmReceipt::Recorded { arm_id } = first else {
        panic!("first event records: {first:?}")
    };
    let second = arm(&store, &request(ArmSource::Webhook, "sha-b", NOW), NOW);
    assert_eq!(
        second,
        ArmReceipt::Retargeted {
            arm_id: arm_id.clone()
        }
    );
    let arms = store.arms();
    assert_eq!(arms.len(), 1, "supersede-not-queue: one arm row per change");
    assert_eq!(arms[0].event_head, rev("sha-b"));
    assert_eq!(arms[0].state, ReviewArmState::Pending);
    assert!(arms[0].recorded_seq > 0);
}

#[test]
fn delivery_replay_duplicate_and_conflict_rejected() {
    let store = MemStore::default();
    let mut req = request(ArmSource::Webhook, "sha-a", NOW);
    req.delivery = Some(delivery("guid-1"));
    req.action = Some("opened".into());
    let first = arm(&store, &req, NOW);
    assert!(matches!(first, ArmReceipt::Recorded { .. }));
    // A replay of the identical payload under the same GUID dedupes.
    let replay = arm(&store, &req, NOW + 5);
    assert_eq!(replay, ArmReceipt::Duplicate);
    assert_eq!(store.arms().len(), 1, "a replay mints no second arm");
    assert_eq!(
        store.events().len(),
        1,
        "a replay writes no second evidence row"
    );
    // The same GUID under different content is a producer conflict —
    // refused, never folded in.
    let mut conflict = request(ArmSource::Webhook, "sha-b", NOW);
    conflict.delivery = Some(delivery("guid-1"));
    conflict.action = Some("synchronize".into());
    let receipt = arm(&store, &conflict, NOW + 6);
    assert!(matches!(receipt, ArmReceipt::Rejected(_)));
    assert_eq!(store.events().len(), 1);
}

#[test]
fn stale_event_never_retargets() {
    let store = MemStore::default();
    arm(&store, &request(ArmSource::Webhook, "sha-new", NOW), NOW);
    // A delayed event for an older head: evidence for its own revision,
    // never a retarget.
    let receipt = arm(
        &store,
        &request(ArmSource::Webhook, "sha-old", NOW - 60),
        NOW + 5,
    );
    assert!(matches!(receipt, ArmReceipt::Stale { .. }));
    let arms = store.arms();
    assert_eq!(arms.len(), 1);
    assert_eq!(
        arms[0].event_head,
        rev("sha-new"),
        "a superseded head cannot resurrect"
    );
    assert!(matches!(
        store.events().last().unwrap().decision,
        workloop_core::review_arm::ArmEventDecision::Stale
    ));
}

#[test]
fn per_head_dedup_across_sources() {
    for source in [
        ArmSource::Webhook,
        ArmSource::LaneEmit,
        ArmSource::Reconciler,
    ] {
        let store = MemStore::default();
        arm(&store, &request(ArmSource::Webhook, "sha-a", NOW), NOW);
        // Same head under a distinct event, from each producer —
        // dedupes against the open arm and never creates a second.
        let receipt = arm(&store, &request(source, "sha-a", NOW + 1), NOW + 1);
        assert_eq!(receipt, ArmReceipt::Duplicate, "source {source:?}");
        assert_eq!(store.arms().len(), 1);
    }
    // A head an armed arm already resolved is covered — the reconciler
    // re-observing it records duplicate, not a new open arm.
    let store = MemStore::default();
    store.seed_arm(seeded_arm(ReviewArmState::Armed, Some(rev("sha-covered"))));
    let receipt = arm(
        &store,
        &request(ArmSource::Reconciler, "sha-covered", NOW),
        NOW,
    );
    assert_eq!(receipt, ArmReceipt::Duplicate);
    assert_eq!(store.arms().len(), 1);
}

#[test]
fn emitted_at_clamped_to_ingest_now() {
    let store = MemStore::default();
    // A future-stamped event cannot claim freshness it does not have.
    arm(
        &store,
        &request(ArmSource::Webhook, "sha-a", NOW + 10_000),
        NOW,
    );
    let arms = store.arms();
    assert_eq!(arms[0].emitted_at, NOW, "clamped to ingest time");
    assert_eq!(arms[0].last_event_unix_seconds, NOW);
    // And the stored event row keeps the raw producer stamp as evidence.
    assert_eq!(store.events()[0].emitted_at, NOW + 10_000);
}

#[test]
fn event_head_is_evidence_only() {
    let store = MemStore::default();
    arm(&store, &request(ArmSource::Webhook, "sha-a", NOW), NOW);
    arm(
        &store,
        &request(ArmSource::Webhook, "sha-b", NOW + 1),
        NOW + 1,
    );
    for arm in store.arms() {
        assert_eq!(arm.resolved_head, None, "the gate owns resolved_head");
        assert_eq!(arm.armed_seq, None, "the gate owns the arming decision");
    }
}

#[test]
fn author_is_provenance_never_a_filter() {
    // Bot-authored, human-authored, and anonymous events of equal
    // content are decided identically — no author-based exclusion
    // anywhere in the ingest path.
    for (case, author) in [
        ("bot", Some(actor("dependabot[bot]"))),
        ("human", Some(actor("alice"))),
        ("anonymous", None),
    ] {
        let store = MemStore::default();
        let mut req = request(ArmSource::Webhook, "sha-a", NOW);
        req.author = author;
        let receipt = arm(&store, &req, NOW);
        assert!(
            matches!(receipt, ArmReceipt::Recorded { .. }),
            "{case}-authored event must record"
        );
        let recorded = store.arms().remove(0);
        assert_eq!(recorded.author, req.author, "{case}: provenance kept");
    }
}

#[test]
fn every_accepted_event_writes_evidence() {
    let store = MemStore::default();
    // recorded
    let mut r1 = request(ArmSource::Webhook, "sha-a", NOW);
    r1.delivery = Some(delivery("guid-a"));
    r1.action = Some("opened".into());
    arm(&store, &r1, NOW);
    // retargeted
    let r2 = request(ArmSource::Webhook, "sha-b", NOW + 1);
    arm(&store, &r2, NOW + 1);
    // stale
    let r3 = request(ArmSource::LaneEmit, "sha-z", NOW - 5);
    arm(&store, &r3, NOW + 2);
    // duplicate (same head as the open arm)
    let r4 = request(ArmSource::Reconciler, "sha-b", NOW + 2);
    arm(&store, &r4, NOW + 3);

    let events = store.events();
    let decisions: Vec<_> = events.iter().map(|e| e.decision.as_str()).collect();
    assert_eq!(decisions, ["recorded", "retargeted", "stale", "duplicate"]);
    // Decision + reason + source on every row (§3/§8 audit trail), and
    // strictly increasing recorded_seq in commit order.
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.recorded_seq, (i + 1) as i64);
        assert_eq!(e.change, change());
    }
    assert_eq!(events[0].source, ArmSource::Webhook);
    assert_eq!(events[0].action.as_deref(), Some("opened"));
    assert_eq!(events[0].delivery, Some(delivery("guid-a")));
    assert_eq!(events[1].source, ArmSource::Webhook);
    assert_eq!(events[2].source, ArmSource::LaneEmit);
    assert_eq!(events[3].source, ArmSource::Reconciler);
}

#[test]
fn per_change_arm_bound_drops_past_max() {
    let max = config().review_arm.max_arms_per_change;
    let store = MemStore::default();
    // Seed a full terminal ledger — the bound counts every arm row,
    // open or closed.
    for i in 0..max {
        let mut arm = seeded_arm(ReviewArmState::Superseded, None);
        arm.arm_id = format!("arm-{i}");
        arm.recorded_seq = (i + 1) as i64;
        store.seed_arm(arm);
    }
    let receipt = arm(&store, &request(ArmSource::Reconciler, "sha-n", NOW), NOW);
    assert_eq!(receipt, ArmReceipt::BoundExceeded);
    assert_eq!(
        store.arms().len() as u32,
        max,
        "no arm opens past the bound"
    );
    let events = store.events();
    let dropped = events.last().unwrap();
    assert_eq!(dropped.decision.as_str(), "dropped");
    assert_eq!(dropped.reason.as_deref(), Some("bound"));
    assert_eq!(dropped.arm_id, None);
}

#[test]
fn quiet_window_tracks_newest_event() {
    let store = MemStore::default();
    arm(&store, &request(ArmSource::Webhook, "sha-a", NOW), NOW);
    // Supersession refreshes the ingest clock the gate's debounce reads.
    arm(
        &store,
        &request(ArmSource::Webhook, "sha-b", NOW + 40),
        NOW + 40,
    );
    assert_eq!(store.arms()[0].last_event_unix_seconds, NOW + 40);
    // A stale event writes evidence but must not move the quiet window.
    arm(&store, &request(ArmSource::Webhook, "sha-z", NOW), NOW + 80);
    assert_eq!(store.arms()[0].last_event_unix_seconds, NOW + 40);
}

#[test]
fn boundary_validation_refuses() {
    let store = MemStore::default();
    // A head naming a different repository than the change is refused.
    let mut bad = request(ArmSource::Webhook, "sha-a", NOW);
    bad.event_head = CommitRevision::new(
        RepositoryRef::new(host(), RepositoryId::trusted("other/repo")),
        "sha-a",
    )
    .unwrap();
    let receipt = arm(&store, &bad, NOW);
    assert!(matches!(receipt, ArmReceipt::Rejected(_)));
    // Oversized/control-char transport strings are refused at the
    // entry boundary even through trusted-constructor inputs.
    let mut bad2 = request(ArmSource::Webhook, "sha-a", NOW);
    bad2.delivery = Some(DeliveryId {
        scope: DeliveryScope::Host { host: host() },
        source: "github.webhook".into(),
        event_id: format!("guid-\n{}", "x".repeat(600)),
    });
    let receipt = arm(&store, &bad2, NOW);
    assert!(matches!(receipt, ArmReceipt::Rejected(_)));
    assert!(store.events().is_empty(), "refusals write nothing");
}
