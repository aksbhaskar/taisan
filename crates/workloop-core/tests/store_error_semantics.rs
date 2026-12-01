//! `handle_command` failure semantics: a genuine internal store fault
//! propagates to the caller instead of hardening into a durable
//! `Ineligible` rejection under the caller's idempotency key, while real
//! constraint conflicts still retry and reject.

use std::cell::Cell;

use workloop_core::arm::{ArmDecision, ChangeBinding, ReviewArm};
use workloop_core::command::*;
use workloop_core::domain::*;
use workloop_core::identity::{
    ActorRole, AdapterId, CredentialRef, HostActorId, HostActorRef, HostCapability, HostInstanceId,
    IssueRef, RepositoryId, RepositoryRef, RoleBinding, StoreId,
};
use workloop_core::observation::{DeliveryId, Observation};
use workloop_core::store::{
    Deferral, Effect, HostActionIntent, IntakeCandidate, IntakeCandidateStatus, IntakeRun,
    OutboxHold, ReadView, RecoveryIntent, Store, StoreError, TxView,
};
use workloop_core::work::{HostTemplate, WorkloopConfig, handle_command};

const NOW: i64 = 1_700_000_000;

fn host_instance() -> HostInstanceId {
    HostInstanceId::trusted("host-local")
}

fn config() -> WorkloopConfig {
    WorkloopConfig {
        placement: Ok(workloop_core::placement::PlacementPolicy::default()),
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: 300,
        host: HostTemplate {
            adapter: AdapterId::trusted("fixture"),
            repository: RepositoryRef::new(host_instance(), RepositoryId::trusted("local-repo")),
            contract_version: 1,
            actors: vec![RoleBinding {
                role: ActorRole::Publication,
                actor: HostActorRef {
                    host: host_instance(),
                    actor: HostActorId::trusted("bot-pub"),
                },
                credential_ref: CredentialRef::trusted("default"),
            }],
        },
        declared_capabilities: [
            HostCapability::RepositoryRead,
            HostCapability::PushRef,
            HostCapability::ChangeRequestCreate,
            HostCapability::ChangeRequestRead,
            HostCapability::ChecksRead,
            HostCapability::ReviewFindingsRead,
        ]
        .into_iter()
        .collect(),
        lanes: Default::default(),
        required_checks: vec![],
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: false,
            network: false,
        },
        budget: ExecutionBudget::default(),
        policy: WorkPolicy::default(),
    }
}

fn submit(key: &str) -> CommandRequest {
    CommandRequest {
        actor: Actor {
            kind: ActorKind::Human,
            external_id: "op".into(),
        },
        origin: Origin("cli".into()),
        idempotency_key: key.into(),
        body: CommandBody::Submit {
            intent: "ship it".into(),
            sources: vec![],
            constraints: vec![],
            verification_argv: vec![],
        },
    }
}

/// A store whose `apply` always fails with `fail`; the few reads a
/// Submit decision performs are answered minimally so the failure lands
/// in the decide+apply attempt loop, exactly where a real store fault
/// would surface.
struct FailingApplyStore {
    fail: StoreError,
    saved: Cell<usize>,
}

struct FailingTx<'a> {
    fail: &'a StoreError,
    saved: &'a Cell<usize>,
}

impl ReadView for FailingTx<'_> {
    fn store_id(&self) -> Result<StoreId, StoreError> {
        Ok(StoreId::trusted("store-test"))
    }
    fn stored_decision(
        &self,
        _origin: &Origin,
        _actor: &Actor,
        _idempotency_key: &str,
    ) -> Result<Option<(String, CommandDecision)>, StoreError> {
        Ok(None)
    }
    fn command_decision(
        &self,
        _command_id: &CommandId,
    ) -> Result<Option<CommandDecision>, StoreError> {
        Ok(None)
    }
    fn work(&self, _work_id: &WorkId) -> Result<Option<Work>, StoreError> {
        Ok(None)
    }
    fn spec(
        &self,
        _work_id: &WorkId,
        _revision: Option<SpecRevision>,
    ) -> Result<Option<SpecSnapshot>, StoreError> {
        unimplemented!()
    }
    fn execution(&self, _execution_id: &ExecutionId) -> Result<Option<Execution>, StoreError> {
        unimplemented!()
    }
    fn active_execution(&self, _work_id: &WorkId) -> Result<Option<Execution>, StoreError> {
        unimplemented!()
    }
    fn executions_for_work(&self, _work_id: &WorkId) -> Result<Vec<Execution>, StoreError> {
        unimplemented!()
    }
    fn queued_executions(&self) -> Result<Vec<Execution>, StoreError> {
        unimplemented!()
    }
    fn issue_refs(&self, _work_id: &WorkId) -> Result<Vec<IssueRef>, StoreError> {
        unimplemented!()
    }
    fn issue_claim(&self, _issue: &IssueRef) -> Result<Option<WorkId>, StoreError> {
        Ok(None)
    }
    fn work_usage(&self, _work_id: &WorkId) -> Result<Option<WorkUsage>, StoreError> {
        unimplemented!()
    }
    fn worker_request_export(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::worker::WorkerRequestExport>, StoreError> {
        Ok(None)
    }
    fn worker_request_body(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::worker_v2::WorkerRequestBody>, StoreError> {
        Ok(None)
    }
    fn executor_binding(
        &self,
        _request_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorBinding>, StoreError> {
        Ok(None)
    }
    fn executor_operation(
        &self,
        _request_id: &str,
        _operation_id: &str,
    ) -> Result<Option<workloop_core::executor::ExecutorOperation>, StoreError> {
        Ok(None)
    }
    fn executor_operations_for_request(
        &self,
        _request_id: &str,
    ) -> Result<Vec<workloop_core::executor::ExecutorOperation>, StoreError> {
        Ok(vec![])
    }
    fn reservation(&self, _resource_key: &str) -> Result<Option<ResourceReservation>, StoreError> {
        unimplemented!()
    }
    fn reservations(&self) -> Result<Vec<ResourceReservation>, StoreError> {
        unimplemented!()
    }
    fn slot_limit(&self) -> Result<u32, StoreError> {
        unimplemented!()
    }
    fn slot_holders(&self) -> Result<Vec<(ExecutionId, EventSequence)>, StoreError> {
        unimplemented!()
    }
    fn pending_requests(&self) -> Result<Vec<InvocationRequest>, StoreError> {
        unimplemented!()
    }
    fn request(&self, _request_id: &str) -> Result<Option<InvocationRequest>, StoreError> {
        unimplemented!()
    }
    fn invocations_for_execution(
        &self,
        _execution_id: &ExecutionId,
    ) -> Result<Vec<Invocation>, StoreError> {
        unimplemented!()
    }
    fn invocation_for_request(&self, _request_id: &str) -> Result<Option<Invocation>, StoreError> {
        unimplemented!()
    }
    fn unresolved_invocations(&self) -> Result<Vec<Invocation>, StoreError> {
        unimplemented!()
    }
    fn works(&self) -> Result<Vec<Work>, StoreError> {
        unimplemented!()
    }
    fn nonterminal_executions(&self) -> Result<Vec<Execution>, StoreError> {
        unimplemented!()
    }
    fn stop_intent(&self, _invocation_id: &InvocationId) -> Result<Option<StopIntent>, StoreError> {
        unimplemented!()
    }
    fn artifact_handoff(&self, _artifact_id: &str) -> Result<Option<ArtifactHandoff>, StoreError> {
        unimplemented!()
    }
    fn handoff_for_invocation(
        &self,
        _invocation_id: &InvocationId,
    ) -> Result<Option<ArtifactHandoff>, StoreError> {
        unimplemented!()
    }
    fn incomplete_handoffs(&self) -> Result<Vec<ArtifactHandoff>, StoreError> {
        unimplemented!()
    }
    fn verification_results(
        &self,
        _artifact_id: &str,
    ) -> Result<Vec<VerificationResult>, StoreError> {
        unimplemented!()
    }
    fn deferrals(&self) -> Result<Vec<Deferral>, StoreError> {
        unimplemented!()
    }
    fn outbox_holds(&self) -> Result<Vec<OutboxHold>, StoreError> {
        unimplemented!()
    }
    fn attention_acks(&self, _work_id: &WorkId) -> Result<Vec<String>, StoreError> {
        unimplemented!()
    }
    fn observations_for_execution(
        &self,
        _execution_id: &ExecutionId,
    ) -> Result<Vec<Observation>, StoreError> {
        unimplemented!()
    }
    fn observations_for_work(&self, _work_id: &WorkId) -> Result<Vec<Observation>, StoreError> {
        unimplemented!()
    }
    fn all_observations(&self) -> Result<Vec<Observation>, StoreError> {
        unimplemented!()
    }
    fn action_intents(&self) -> Result<Vec<HostActionIntent>, StoreError> {
        unimplemented!()
    }
    fn change_binding(
        &self,
        _repository: &RepositoryRef,
        _change_request: &str,
    ) -> Result<Option<ChangeBinding>, StoreError> {
        unimplemented!()
    }
    fn change_binding_for_work(
        &self,
        _work_id: &WorkId,
    ) -> Result<Option<ChangeBinding>, StoreError> {
        unimplemented!()
    }
    fn open_arm(
        &self,
        _repository: &RepositoryRef,
        _change_request: &str,
    ) -> Result<Option<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn arms_for_change(
        &self,
        _repository: &RepositoryRef,
        _change_request: &str,
    ) -> Result<Vec<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn open_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn arms_for_work(&self, _work_id: &WorkId) -> Result<Vec<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn dropped_arms(&self) -> Result<Vec<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn arm_decisions(&self, _arm_id: &str) -> Result<Vec<ArmDecision>, StoreError> {
        unimplemented!()
    }
    fn arm_for_delivery(&self, _delivery: &DeliveryId) -> Result<Option<ReviewArm>, StoreError> {
        unimplemented!()
    }
    fn latest_round(&self, _work_id: &WorkId) -> Result<Option<ReviewRound>, StoreError> {
        unimplemented!()
    }
    fn rounds_for_work(&self, _work_id: &WorkId) -> Result<Vec<ReviewRound>, StoreError> {
        unimplemented!()
    }
    fn occurrences(&self, _round_id: &str) -> Result<Vec<FindingOccurrence>, StoreError> {
        unimplemented!()
    }
    fn judgment_for_round(&self, _round_id: &str) -> Result<Option<RoundJudgment>, StoreError> {
        unimplemented!()
    }
    fn latest_judgment(&self, _work_id: &WorkId) -> Result<Option<RoundJudgment>, StoreError> {
        unimplemented!()
    }
    fn recovery_decisions(&self, _work_id: &WorkId) -> Result<Vec<RecoveryDecision>, StoreError> {
        unimplemented!()
    }
    fn recovery_intents(&self) -> Result<Vec<RecoveryIntent>, StoreError> {
        unimplemented!()
    }
    fn intake_run(&self, _run_id: &str) -> Result<Option<IntakeRun>, StoreError> {
        unimplemented!()
    }
    fn intake_runs(&self) -> Result<Vec<IntakeRun>, StoreError> {
        unimplemented!()
    }
    fn active_intake_run(&self) -> Result<Option<IntakeRun>, StoreError> {
        unimplemented!()
    }
    fn intake_candidates(&self, _run_id: &str) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!()
    }
    fn intake_candidates_for_proposal(
        &self,
        _proposal_key: &str,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!()
    }
    fn intake_candidates_for_command(
        &self,
        _command_id: &CommandId,
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!()
    }
    fn intake_candidates_by_status(
        &self,
        _statuses: &[IntakeCandidateStatus],
    ) -> Result<Vec<IntakeCandidate>, StoreError> {
        unimplemented!()
    }
    fn commands(&self) -> Result<Vec<workloop_core::store::CommandRecord>, StoreError> {
        unimplemented!()
    }
    fn intake_settings(
        &self,
    ) -> Result<Option<workloop_core::store::IntakeSettingsRecord>, StoreError> {
        Ok(None)
    }
    fn pending_queue_count(&self) -> Result<u64, StoreError> {
        Ok(0)
    }
    fn intake_source_owners(
        &self,
        _issues: &[IssueRef],
    ) -> Result<Vec<workloop_core::store::IntakeSourceOwner>, StoreError> {
        unimplemented!()
    }
    fn intake_owned_issues(&self) -> Result<Vec<IssueRef>, StoreError> {
        unimplemented!()
    }
    fn last_seq(&self) -> Result<EventSequence, StoreError> {
        Ok(0)
    }
}

impl TxView for FailingTx<'_> {
    fn alloc_seq(&mut self) -> Result<EventSequence, StoreError> {
        Ok(1)
    }
    fn next_counter(&mut self, _name: &str) -> Result<i64, StoreError> {
        Ok(1)
    }
    fn write_merge_check_services(
        &mut self,
        _work_id: &WorkId,
        _services: &[MergeCheckService],
    ) -> Result<(), StoreError> {
        Err(self.fail.clone())
    }
    fn alloc_id(&mut self, prefix: &str) -> Result<String, StoreError> {
        Ok(format!("{prefix}-1"))
    }
    fn apply(&mut self, _effect: &Effect) -> Result<(), StoreError> {
        Err(self.fail.clone())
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
        _origin: &Origin,
        _actor: &Actor,
        _idempotency_key: &str,
        _payload_digest: &str,
        _canonical_payload: &[u8],
        _decision: &CommandDecision,
    ) -> Result<(), StoreError> {
        self.saved.set(self.saved.get() + 1);
        Ok(())
    }
}

impl Store for FailingApplyStore {
    fn transact<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut tx = FailingTx {
            fail: &self.fail,
            saved: &self.saved,
        };
        f(&mut tx)
    }
}

#[test]
fn internal_apply_failure_reaches_the_caller_unpersisted() {
    let store = FailingApplyStore {
        fail: StoreError::Internal {
            detail: "injected disk fault".into(),
        },
        saved: Cell::new(0),
    };
    let result = handle_command(&store, &config(), &submit("k-internal"), NOW);
    match result {
        Err(StoreError::Internal { detail }) => {
            assert!(detail.contains("injected disk fault"));
        }
        other => panic!("internal fault must propagate, got {other:?}"),
    }
    assert_eq!(
        store.saved.get(),
        0,
        "no decision may be persisted under the caller's idempotency key"
    );
}

#[test]
fn constraint_conflict_still_retries_then_persists_ineligible() {
    let store = FailingApplyStore {
        fail: StoreError::ConstraintConflict {
            detail: "injected uniqueness conflict".into(),
        },
        saved: Cell::new(0),
    };
    let decision = handle_command(&store, &config(), &submit("k-conflict"), NOW).unwrap();
    assert!(
        matches!(
            decision,
            CommandDecision::Rejected {
                reason: RejectionCode::Ineligible,
                ..
            }
        ),
        "a real conflict degrades to a durable rejection: {decision:?}"
    );
    assert_eq!(store.saved.get(), 1, "the rejection is recorded once");
}
