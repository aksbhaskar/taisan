//! Contract tests: Commands, Admission, Reservations from docs/v0.1.md.

use std::collections::BTreeSet;

use workloop_core::command::*;
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::observation::*;
use workloop_core::store::*;
use workloop_core::work::{
    HostTemplate, IngestReceipt, IntentWriteGate, WorkloopConfig, dispatch_once, gate_intent_write,
    handle_command, handle_observation, sweep,
};
use workloop_core::worker_v2::ReportClassification;
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("local-repo"))
}

fn rev(object: &str) -> CommitRevision {
    CommitRevision::new(repo(), object).unwrap()
}

fn change() -> ChangeRequestRef {
    ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    }
}

fn target(head: &str) -> DiffTarget {
    DiffTarget {
        change: change(),
        head: rev(head),
        base: None,
        target_revision: None,
    }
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
        review_arm_debounce_seconds: 300,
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
        declared_capabilities: BTreeSet::from([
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

fn config_with_budget(budget: ExecutionBudget) -> WorkloopConfig {
    WorkloopConfig { budget, ..config() }
}

/// Run one recovery-scheduling pass at `at`: due intents fire, others
/// stay pending.
fn fire_due_recovery(store: &SqliteStore, at: i64) {
    let mut clock = || at;
    workloop_core::work::consume_due_recovery_intents(store, &config(), &mut clock, None, None, 16)
        .unwrap();
}

fn actor() -> Actor {
    Actor {
        kind: ActorKind::Human,
        external_id: "op".into(),
    }
}

fn req(key: &str, body: CommandBody) -> CommandRequest {
    CommandRequest {
        actor: actor(),
        origin: Origin("cli".into()),
        idempotency_key: key.into(),
        body,
    }
}

fn submit(key: &str) -> CommandRequest {
    req(
        key,
        CommandBody::Submit {
            intent: "do the thing".into(),
            sources: vec![],
            constraints: vec![],
            verification_argv: vec![],
        },
    )
}

fn accepted(d: &CommandDecision) {
    match d {
        CommandDecision::Accepted { .. } => {}
        other => panic!("expected accepted, got {other:?}"),
    }
}

fn accepted_with_execution(d: &CommandDecision) -> (WorkId, ExecutionId) {
    match d {
        CommandDecision::Accepted {
            work_id, effect, ..
        } => {
            let eid = match effect {
                CommandEffect::WorkCreated { execution_id }
                | CommandEffect::ExecutionCreated { execution_id } => execution_id.clone(),
                other => panic!("expected an execution effect, got {other:?}"),
            };
            (work_id.clone().expect("work_id"), eid)
        }
        other => panic!("expected accepted, got {other:?}"),
    }
}

fn reject_reason(d: &CommandDecision) -> RejectionCode {
    match d {
        CommandDecision::Rejected { reason, .. } => reason.clone(),
        other => panic!("expected rejected, got {other:?}"),
    }
}

/// Apply raw effects to set up states commands can't reach yet (e.g. a
/// failed Execution) — the fixture equivalent of prior history.
fn apply_effects(store: &SqliteStore, effects: &[Effect]) {
    store
        .transact(|tx| {
            for e in effects {
                tx.apply(e)?;
            }
            Ok(())
        })
        .expect("setup effects apply");
}

fn read_execution(store: &SqliteStore, id: &ExecutionId) -> Execution {
    store
        .transact(|tx| tx.execution(id))
        .expect("read")
        .expect("execution exists")
}

/// The `release_slot` records `event_log` holds for `id`, in commit order
/// — each claiming the execution's held row was freed.
fn release_records(store: &SqliteStore, id: &ExecutionId) -> Vec<Effect> {
    store
        .events("effect")
        .unwrap()
        .iter()
        .map(|p| serde_json::from_str::<Effect>(p).expect("effect record parses"))
        .filter(|e| matches!(e, Effect::ReleaseSlot { execution_id } if execution_id == id))
        .collect()
}

/// Move an Execution to a target state through the store's guarded update.
fn force_state(store: &SqliteStore, id: &ExecutionId, to: ExecutionState) {
    let from = read_execution(store, id).state;
    let mut e = read_execution(store, id);
    e.state = to.clone();
    if to.is_terminal() {
        e.terminal_code = Some("setup".into());
        e.outcome = Some(Outcome {
            state: to.clone(),
            code: Some("setup".into()),
            detail: None,
            evidence_refs: vec![],
            recorded_seq: 0,
        });
    }
    apply_effects(
        store,
        &[Effect::UpdateExecution {
            execution: e,
            expected_state: from,
        }],
    );
}

/// Record the persisted open+head evidence `judge_findings` and
/// `release_judgment` compare against: the applied `open_change_request`
/// intent, its `ChangeOpened` receipt inside a `HostActionResult`, then
/// the head observation.
fn seed_change(store: &SqliteStore, work_id: &WorkId, head: &str, observed_at: i64) {
    // Only an applied intent validates the receipt — tests that record
    // their own `act-open` intent keep their own status.
    let already = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .iter()
                .any(|i| i.action_id == "act-open"))
        })
        .unwrap();
    if !already {
        apply_effects(
            store,
            &[Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-open".into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: format!("work/{}", work_id.0),
                        target_branch: "main".into(),
                        title: "seed".into(),
                        body: String::new(),
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Applied,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            }],
        );
    }
    apply_effects(
        store,
        &[
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work_id.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::HostActionResult {
                        action_id: "act-open".into(),
                        authenticated_actor: Some(publisher()),
                        status: HostActionStatus::Applied,
                        effects: vec![NormalizedEffectFact::ChangeOpened {
                            change: change(),
                            head: rev(head),
                            source_branch: format!("work/{}", work_id.0),
                            target_branch: "main".into(),
                        }],
                    },
                    observed_unix_seconds: observed_at,
                },
            },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work_id.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::ChangeHead {
                        change: change(),
                        head: rev(head),
                    },
                    observed_unix_seconds: observed_at,
                },
            },
        ],
    );
}

/// Record only a fresh head observation for the already-opened change —
/// the adapter's `ChangeHead` for a moved head.
fn seed_head(store: &SqliteStore, work_id: &WorkId, head: &str, observed_at: i64) {
    apply_effects(
        store,
        &[Effect::InsertObservation {
            observation: Observation {
                delivery: None,
                subject_work_id: Some(work_id.clone()),
                subject_execution_id: None,
                fact: ObservationFact::ChangeHead {
                    change: change(),
                    head: rev(head),
                },
                observed_unix_seconds: observed_at,
            },
        }],
    );
}

/// Deliver a complete review collection: seals the immutable round for
/// the given head and bumps the Work version.
fn seal_review(store: &SqliteStore, work_id: &WorkId, head: &str, source_keys: &[&str]) {
    workloop_core::work::handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Review {
                target: target(head),
                source: "reviewer".into(),
                source_revision: None,
                completeness: Completeness::Complete,
                occurrences: source_keys
                    .iter()
                    .map(|key| OccurrenceInput {
                        source_key: key.to_string(),
                        content_digest: None,
                        severity: None,
                        position: None,
                        thread_id: None,
                        summary: None,
                    })
                    .collect(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// The occurrence ids of the Work's latest sealed round — the exact set
/// a `JudgeFindings` decision list must cover.
fn occurrence_ids(store: &SqliteStore, work_id: &WorkId) -> Vec<String> {
    store
        .transact(|tx| {
            let Some(round) = tx.latest_round(work_id)? else {
                return Ok(vec![]);
            };
            Ok(tx
                .occurrences(&round.id)?
                .into_iter()
                .map(|o| o.id)
                .collect::<Vec<_>>())
        })
        .unwrap()
}

/// A `JudgeFindings` request covering every occurrence of the current
/// sealed round with `choice`.
fn judge_request(
    store: &SqliteStore,
    key: &str,
    work_id: &WorkId,
    version: WorkVersion,
    head: &str,
    choice: FindingChoice,
) -> CommandRequest {
    let decisions = occurrence_ids(store, work_id)
        .into_iter()
        .map(|occurrence_id| FindingDecision {
            occurrence_id,
            choice: choice.clone(),
            rationale: match choice {
                FindingChoice::Accept | FindingChoice::Dismiss => Some("accepted".into()),
                _ => None,
            },
        })
        .collect();
    req(
        key,
        CommandBody::JudgeFindings {
            work_id: work_id.clone(),
            expected_work_version: version,
            expected_head: rev(head),
            decisions,
        },
    )
}

fn release_request(
    key: &str,
    work_id: &WorkId,
    version: WorkVersion,
    head: &str,
) -> CommandRequest {
    req(
        key,
        CommandBody::ReleaseJudgment {
            work_id: work_id.clone(),
            expected_work_version: version,
            expected_head: rev(head),
        },
    )
}

/// Drive one Command through `handle_command` twice and prove the second
/// call is served from the stored decision: identical decision JSON, no new
/// event sequence, and the same decision recoverable via `command_result`.
/// `now` is the original attempt's clock; `replay_now` lets a test replay
/// after time has passed (e.g. past a claim's TTL midpoint).
fn assert_replay_locked(
    store: &SqliteStore,
    request: &CommandRequest,
    now: i64,
    replay_now: i64,
) -> CommandDecision {
    let first = handle_command(store, &config(), request, now).expect("first handle_command");
    let first_json = serde_json::to_string(&first).expect("decision serializes");
    let seq_before = store.transact(|tx| tx.last_seq()).expect("read last_seq");
    let second =
        handle_command(store, &config(), request, replay_now).expect("replay handle_command");
    assert_eq!(
        first_json,
        serde_json::to_string(&second).expect("decision serializes"),
        "replay returns the saved decision"
    );
    let seq_after = store.transact(|tx| tx.last_seq()).expect("read last_seq");
    assert_eq!(
        seq_before, seq_after,
        "replay allocates no new sequence and applies no effect"
    );
    let recovered = store
        .transact(|tx| tx.command_decision(first.command_id()))
        .expect("command_result read")
        .expect("command_result recovers the decision");
    assert_eq!(
        first_json,
        serde_json::to_string(&recovered).expect("decision serializes"),
        "command_result returns the same decision"
    );
    first
}

// ---- Commands: idempotency ----

#[test]
fn submit_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let d = assert_replay_locked(&store, &submit("k1"), NOW, NOW);
    accepted(&d);
}

#[test]
fn same_key_different_payload_is_idempotency_conflict() {
    let store = SqliteStore::in_memory(1).unwrap();
    handle_command(&store, &config(), &submit("k2"), NOW).unwrap();
    let mut other = submit("k2");
    if let CommandBody::Submit { intent, .. } = &mut other.body {
        *intent = "different intent".into();
    }
    let d = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::IdempotencyConflict);
}

// ---- Commands: submit/retry/resume/cancel ----

#[test]
fn submit_creates_work_and_queued_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let d = handle_command(&store, &config(), &submit("s1"), NOW).unwrap();
    let (work_id, eid) = accepted_with_execution(&d);
    let e = read_execution(&store, &eid);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(e.work_id, work_id);
    assert_eq!(e.ordinal, 0);
}

#[test]
fn retry_requires_confirmed_failure() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("r1"), NOW).unwrap());
    // E1 is queued, not failed.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "r2",
            CommandBody::Retry {
                work_id: work_id.clone(),
                expected_work_version: 1,
                expected_execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::Ineligible);

    // After a confirmed failure, retry creates the next queued Execution.
    force_state(&store, &e1, ExecutionState::Failed);
    let d = handle_command(
        &store,
        &config(),
        &req(
            "r3",
            CommandBody::Retry {
                work_id: work_id.clone(),
                expected_work_version: 1,
                expected_execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    let (_, e2) = accepted_with_execution(&d);
    let e2 = read_execution(&store, &e2);
    assert_eq!(e2.state, ExecutionState::Queued);
    assert_eq!(e2.ordinal, 1);
}

#[test]
fn stale_work_version_is_rejected() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("v1"), NOW).unwrap());
    let d = handle_command(
        &store,
        &config(),
        &req(
            "v2",
            CommandBody::Resume {
                work_id,
                expected_work_version: 99,
                execution_id: e1,
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::StaleWorkVersion);
}

#[test]
fn resume_requeues_paused_and_rejects_others() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("p1"), NOW).unwrap());
    // queued → ineligible
    let d = handle_command(
        &store,
        &config(),
        &req(
            "p2",
            CommandBody::Resume {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::Ineligible);
    // paused → requeued with a new enqueue sequence, budget preserved
    force_state(&store, &e1, ExecutionState::Paused);
    let before = read_execution(&store, &e1).enqueued_seq;
    let d = handle_command(
        &store,
        &config(),
        &req(
            "p3",
            CommandBody::Resume {
                work_id,
                expected_work_version: 1,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert!(e.enqueued_seq > before);
}

#[test]
fn cancel_queued_is_terminal_and_second_cancel_is_noop() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("c1"), NOW).unwrap());
    let d = handle_command(
        &store,
        &config(),
        &req(
            "c2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    // Second cancel with a different key: accepted no-op.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "c3",
            CommandBody::Cancel {
                work_id,
                expected_work_version: 2,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
}

// ---- Reservations ----

fn branch_res() -> WriteResource {
    WriteResource::Branch {
        repository: repo(),
        branch: "wip/main".into(),
    }
}

#[test]
fn claim_conflict_returns_holder_and_expiry_frees() {
    let store = SqliteStore::in_memory(1).unwrap();
    let claim = CommandBody::ClaimResources {
        resources: vec![branch_res()],
        ttl_seconds: 60,
    };
    accepted(&handle_command(&store, &config(), &req("cl1", claim.clone()), NOW).unwrap());

    // Another actor conflicts and sees the holder.
    let mut other_actor = req("cl2", claim.clone());
    other_actor.actor.external_id = "someone-else".into();
    let d = handle_command(&store, &config(), &other_actor, NOW).unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::ResourceConflict);

    // Same actor renews.
    accepted(&handle_command(&store, &config(), &req("cl3", claim.clone()), NOW + 30).unwrap());

    // After expiry a different actor can claim.
    let mut late = req("cl4", claim);
    late.actor.external_id = "someone-else".into();
    accepted(&handle_command(&store, &config(), &late, NOW + 120).unwrap());
}

#[test]
fn release_only_frees_the_claimers_rows() {
    let store = SqliteStore::in_memory(1).unwrap();
    let claim = CommandBody::ClaimResources {
        resources: vec![branch_res()],
        ttl_seconds: 60,
    };
    accepted(&handle_command(&store, &config(), &req("rc1", claim), NOW).unwrap());

    let release = CommandBody::ReleaseResources {
        resources: vec![branch_res()],
    };
    // Another actor cannot release it.
    let mut other = req("rc2", release.clone());
    other.actor.external_id = "someone-else".into();
    let d = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::Unauthorized);

    // The claimer can.
    accepted(&handle_command(&store, &config(), &req("rc3", release), NOW).unwrap());
}

// ---- Admission ----

#[test]
fn dispatch_admits_oldest_eligible_and_reserves_atomically() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("a1"), NOW).unwrap());

    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?;
            assert!(admitted.is_some());
            Ok(())
        })
        .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Ready);
    // Slot, reservation, and request all exist after the same commit.
    let (slots, reservations, requests) = store
        .transact(|tx| {
            Ok((
                tx.slot_holders()?.len(),
                tx.reservations()?.len(),
                tx.pending_requests()?.len(),
            ))
        })
        .unwrap();
    assert_eq!(slots, 1);
    assert_eq!(reservations, 2, "workspace + branch");
    assert_eq!(requests, 1);
}

#[test]
fn queued_execution_defers_when_capacity_is_full() {
    let store = SqliteStore::in_memory(0).unwrap(); // no slots at all
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("q1"), NOW).unwrap());
    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?;
            assert!(admitted.is_none());
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
    let deferrals = store.transact(|tx| Ok(tx.slot_holders()?.len())).unwrap();
    assert_eq!(deferrals, 0);
}

#[test]
fn earlier_external_claim_defers_queued_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("x1"), NOW).unwrap());
    // An external writer claims the work branch before dispatch.
    let claim = CommandBody::ClaimResources {
        resources: vec![WriteResource::Branch {
            repository: repo(),
            branch: format!("work/{}", work_id.0),
        }],
        ttl_seconds: 300,
    };
    accepted(&handle_command(&store, &config(), &req("x2", claim), NOW).unwrap());

    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?;
            assert!(admitted.is_none(), "external claim wins over queued");
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
}

#[test]
fn dispatch_conflict_defers_that_item_and_later_items_still_admit() {
    let store = SqliteStore::in_memory(2).unwrap();
    let (w1, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("dc1"), NOW).unwrap());
    let (_, e2) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("dc2"), NOW).unwrap());

    // Seed a request row with the exact ID the first admission will
    // mint (`{execution}:inv:{invocations_used}`), so the mid-admission
    // InsertRequest trips the uniqueness constraint — the shape of a
    // lost request-ID race with another process.
    let seeded = InvocationRequest {
        placement: None,
        request_id: format!("{}:inv:0", e1.0),
        work_id: w1,
        execution_id: e1.clone(),
        role: InvocationRole::Coding,
        spec_revision: 1,
        payload: serde_json::json!({}),
        adapter_binding: None,
    };
    apply_effects(&store, &[Effect::InsertRequest { request: seeded }]);

    let admitted = store
        .transact(|tx| dispatch_once(tx, &config(), NOW))
        .expect("a dispatch-time conflict is not a tick error");
    assert!(
        !admitted.contains(&e1),
        "the conflicted item is not admitted: {admitted:?}"
    );
    assert!(
        admitted.contains(&e2),
        "later independent queued items still admit: {admitted:?}"
    );

    // The failed admission left no partial effects: e1 stays queued
    // (its queued→ready update and slot claim rolled back) with a
    // retryable diagnostic; e2 holds the only slot and request.
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
    assert_eq!(read_execution(&store, &e2).state, ExecutionState::Ready);
    let (slots, deferrals) = store
        .transact(|tx| {
            Ok((
                tx.slot_holders()?.len(),
                tx.deferrals()?
                    .into_iter()
                    .find(|d| d.execution_id == e1)
                    .expect("conflicted item is deferred"),
            ))
        })
        .unwrap();
    assert_eq!(slots, 1, "only the later item claims a slot");
    assert_eq!(deferrals.reason, "dispatch_conflict");
}

// ---- Regression: review findings on slice-0 decision core ----

#[test]
fn conflicting_payload_replays_the_conflict_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    handle_command(&store, &config(), &submit("f1"), NOW).unwrap();
    let mut other = submit("f1");
    if let CommandBody::Submit { intent, .. } = &mut other.body {
        *intent = "different intent".into();
    }
    let first = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(reject_reason(&first), RejectionCode::IdempotencyConflict);
    // The same conflicting payload replays the stored conflict decision.
    let second = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(reject_reason(&second), RejectionCode::IdempotencyConflict);
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap(),
        "conflict replay returns the stored decision"
    );
}

#[test]
fn external_claim_names_only_branch_pairs() {
    let store = SqliteStore::in_memory(1).unwrap();
    let ws = WriteResource::Workspace {
        workspace_id: "ws-w-1".into(),
    };
    let d = handle_command(
        &store,
        &config(),
        &req(
            "w1",
            CommandBody::ClaimResources {
                resources: vec![ws.clone()],
                ttl_seconds: 60,
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::InvalidRequest);
    let d = handle_command(
        &store,
        &config(),
        &req(
            "w2",
            CommandBody::ReleaseResources {
                resources: vec![ws],
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::InvalidRequest);
}

#[test]
fn cancel_noop_reports_the_current_version() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("n1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Stopping);
    // A failure stop already in flight retains its recorded cause: the
    // contract's idempotent no-op covers only this and the repeat
    // `desired=cancel` case — a repair-pause desire is overridden
    // instead (see cancel_during_repair_stop_* below).
    let mut stopping = read_execution(&store, &e1);
    stopping.desired_action = Some(DesiredAction::Fail);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: stopping,
            expected_state: ExecutionState::Stopping,
        }],
    );
    let d = handle_command(
        &store,
        &config(),
        &req(
            "n2",
            CommandBody::Cancel {
                work_id,
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    match d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(
                work_version,
                Some(1),
                "an accepted no-op carries no new version"
            );
        }
        other => panic!("expected accepted, got {other:?}"),
    }
}

#[test]
fn release_judgment_requires_a_matching_recorded_judgment() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("j1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Paused);

    // Nothing observed yet: no change request exists, so the release is
    // source-unavailable rather than stale.
    let d = handle_command(
        &store,
        &config(),
        &release_request("j2", &work_id, 1, "h1"),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::SourceUnavailable);

    // The adapter recorded the head; the round must be sealed before a
    // judgment may bind to it.
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "j3", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );

    // A stale head cannot release the recorded judgment.
    let d = handle_command(
        &store,
        &config(),
        &release_request("j4", &work_id, 3, "h2"),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::StaleHead);

    let d = handle_command(
        &store,
        &config(),
        &release_request("j5", &work_id, 3, "h1"),
        NOW,
    )
    .unwrap();
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
}

#[test]
fn resume_readmission_keeps_reservations_sequence_and_budget_anchor() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("m1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let first = read_execution(&store, &e1);

    // Pause per the lifecycle contract: release the slot, keep reservations.
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    let d = handle_command(
        &store,
        &config(),
        &req(
            "m2",
            CommandBody::Resume {
                work_id,
                expected_work_version: 1,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);

    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_some(),
                "own retained reservations must not conflict"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.invocations_used, 2);
    assert_eq!(
        e.started_seq, first.started_seq,
        "the first dispatch anchors the runtime budget"
    );
    assert_eq!(e.started_unix_seconds, first.started_unix_seconds);

    let (reservations, request_ids) = store
        .transact(|tx| {
            Ok((
                tx.reservations()?.len(),
                tx.pending_requests()?
                    .into_iter()
                    .map(|r| r.request_id)
                    .collect::<Vec<_>>(),
            ))
        })
        .unwrap();
    assert_eq!(reservations, 2, "workspace + branch, no duplicates");
    assert_eq!(
        request_ids,
        vec![format!("{}:inv:0", e1.0), format!("{}:inv:1", e1.0),]
    );
}

// ---- Converge round 2: shadow-review regression coverage ----

#[test]
fn workspace_claim_cannot_block_dispatch() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ws1"), NOW).unwrap());
    // An external actor names the Work's own managed workspace key.
    let ws = WriteResource::Workspace {
        workspace_id: format!("ws-{}", work_id.0),
    };
    let d = handle_command(
        &store,
        &config(),
        &req(
            "ws2",
            CommandBody::ClaimResources {
                resources: vec![ws.clone()],
                ttl_seconds: 60,
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::InvalidRequest);
    let d = handle_command(
        &store,
        &config(),
        &req(
            "ws3",
            CommandBody::ReleaseResources {
                resources: vec![ws],
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::InvalidRequest);
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "no external claim may hold a workspace: key"
    );

    // Dispatch is not blocked: the Execution reserves both keys itself.
    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?;
            assert!(admitted.is_some(), "workspace squat cannot defer dispatch");
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Ready);
    let (reservations, requests) = store
        .transact(|tx| Ok((tx.reservations()?.len(), tx.pending_requests()?.len())))
        .unwrap();
    assert_eq!(
        reservations, 2,
        "workspace + branch, both held by the Execution"
    );
    assert_eq!(requests, 1);
}

#[test]
fn resume_replays_and_readmits_once() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rp1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let first_dispatch = read_execution(&store, &e1);
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );

    let resume = req(
        "rp2",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = assert_replay_locked(&store, &resume, NOW, NOW);
    accepted(&d);
    let committed_at = match &d {
        CommandDecision::Accepted { committed_at, .. } => *committed_at,
        other => panic!("expected accepted, got {other:?}"),
    };

    // The replay must not re-decide against the now-stale version 1.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 2, "replay must not bump the version again");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(
        e.enqueued_seq, committed_at,
        "replay must not requeue with a fresh sequence"
    );

    // Re-admission reuses the retained reservations instead of conflicting.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_some(),
                "own retained reservations must not conflict"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.invocations_used, 2);
    assert_eq!(
        e.started_seq, first_dispatch.started_seq,
        "the first dispatch anchors the runtime budget"
    );
    assert_eq!(e.started_unix_seconds, first_dispatch.started_unix_seconds);

    let (reservations, request_ids) = store
        .transact(|tx| {
            Ok((
                tx.reservations()?.len(),
                tx.pending_requests()?
                    .into_iter()
                    .map(|r| r.request_id)
                    .collect::<Vec<_>>(),
            ))
        })
        .unwrap();
    assert_eq!(reservations, 2, "workspace + branch, no duplicates");
    assert_eq!(
        request_ids,
        vec![format!("{}:inv:0", e1.0), format!("{}:inv:1", e1.0)]
    );
}

#[test]
fn retry_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("tr1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Failed);
    let retry = req(
        "tr2",
        CommandBody::Retry {
            work_id: work_id.clone(),
            expected_work_version: 1,
            expected_execution_id: e1.clone(),
        },
    );
    let d = assert_replay_locked(&store, &retry, NOW, NOW);
    accepted(&d);
    // A re-decision would be StaleWorkVersion (the Work is now version 2)
    // or would create a third Execution.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 2, "replay must not bump the version again");
    let ordinals = store
        .transact(|tx| tx.executions_for_work(&work_id))
        .unwrap()
        .into_iter()
        .map(|e| e.ordinal)
        .collect::<Vec<_>>();
    assert_eq!(ordinals, vec![0, 1], "no third Execution on replay");
}

#[test]
fn cancel_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ca1"), NOW).unwrap());
    let cancel = req(
        "ca2",
        CommandBody::Cancel {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: None,
        },
    );
    let d = assert_replay_locked(&store, &cancel, NOW, NOW);
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    // A re-decision would be StaleWorkVersion or a second version bump.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 2, "replay must not bump the version again");
}

#[test]
fn claim_resources_replays_without_renewing() {
    let store = SqliteStore::in_memory(1).unwrap();
    let claim = req(
        "cpr1",
        CommandBody::ClaimResources {
            resources: vec![branch_res()],
            ttl_seconds: 60,
        },
    );
    // Replay after the TTL midpoint: re-deciding would renew to NOW + 90.
    let d = assert_replay_locked(&store, &claim, NOW, NOW + 30);
    accepted(&d);
    let reservations = store.transact(|tx| tx.reservations()).unwrap();
    assert_eq!(reservations.len(), 1, "one reservation row survives replay");
    assert_eq!(
        reservations[0].expires_at_unix_seconds,
        Some(NOW + 60),
        "replay must not renew the TTL"
    );
}

#[test]
fn release_resources_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let claim = CommandBody::ClaimResources {
        resources: vec![branch_res()],
        ttl_seconds: 60,
    };
    accepted(&handle_command(&store, &config(), &req("rrs1", claim), NOW).unwrap());
    let release = req(
        "rrs2",
        CommandBody::ReleaseResources {
            resources: vec![branch_res()],
        },
    );
    let d = assert_replay_locked(&store, &release, NOW, NOW);
    match &d {
        CommandDecision::Accepted {
            effect: CommandEffect::ResourcesReleased,
            ..
        } => {}
        other => panic!("expected ResourcesReleased, got {other:?}"),
    }
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "replay must not resurrect the reservation"
    );
}

#[test]
fn acknowledge_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ak1"), NOW).unwrap());
    // `acknowledge` only accepts an Attention version the saved state
    // currently derives; a paused Execution derives the paused-judgment id.
    force_state(&store, &e1, ExecutionState::Paused);
    let ack = req(
        "ak2",
        CommandBody::Acknowledge {
            work_id: Some(work_id.clone()),
            expected_work_version: Some(1),
            attention_id: store
                .transact(|tx| {
                    let workloop_core::projection::QueryResult::Found { value, .. } =
                        workloop_core::projection::work_detail(tx, &work_id, NOW)?
                    else {
                        panic!("work must exist");
                    };
                    Ok(value.attention[0].attention_id.clone())
                })
                .unwrap(),
        },
    );
    let d = assert_replay_locked(&store, &ack, NOW, NOW);
    accepted(&d);
    // The sequence stability asserted inside the helper proves the ack row
    // was not re-applied; the Work carries no new version either.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 1, "acknowledge never bumps the Work version");
}

#[test]
fn judge_findings_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("jf1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    let judge = judge_request(&store, "jf2", &work_id, 2, "h1", FindingChoice::Fix);
    let decisions = match &judge.body {
        CommandBody::JudgeFindings { decisions, .. } => decisions.clone(),
        other => panic!("expected judge body, got {other:?}"),
    };
    let d = assert_replay_locked(&store, &judge, NOW, NOW);
    accepted(&d);
    // A re-decision would be StaleWorkVersion (now version 3) or collide on
    // the judgment's primary key.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 3, "replay must not bump to version 4");
    let recorded = store
        .transact(|tx| tx.latest_judgment(&work_id))
        .unwrap()
        .expect("judgment recorded");
    let round = store
        .transact(|tx| tx.latest_round(&work_id))
        .unwrap()
        .expect("round recorded");
    assert_eq!(
        recorded.round_id, round.id,
        "one judgment on the sealed round"
    );
    assert_eq!(
        serde_json::to_string(&recorded.decisions).unwrap(),
        serde_json::to_string(&decisions).unwrap(),
        "one judgment with the original decisions"
    );
}

#[test]
fn release_judgment_replays_the_same_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rj1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Paused);
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "rj2", &work_id, 2, "h1", FindingChoice::Accept),
            NOW,
        )
        .unwrap(),
    );
    let release = release_request("rj3", &work_id, 3, "h1");
    let d = assert_replay_locked(&store, &release, NOW, NOW);
    accepted(&d);
    let committed_at = match &d {
        CommandDecision::Accepted { committed_at, .. } => *committed_at,
        other => panic!("expected accepted, got {other:?}"),
    };
    // Re-deciding now would be StaleWorkVersion (the Work is version 4) or
    // Ineligible (the Execution is no longer paused).
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 4, "replay must not bump to version 5");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(
        e.enqueued_seq, committed_at,
        "replay must not requeue with a fresh sequence"
    );
}

// ---- Converge round 3: invocation-budget bounds + head provenance ----

fn budget_config(max_invocations: u32, max_review_rounds: u32) -> WorkloopConfig {
    config_with_budget(ExecutionBudget {
        max_invocations,
        max_review_rounds,
        ..ExecutionBudget::default()
    })
}

fn rejection_evidence(d: &CommandDecision) -> Vec<String> {
    match d {
        CommandDecision::Rejected { evidence, .. } => evidence.clone(),
        other => panic!("expected rejected, got {other:?}"),
    }
}

#[test]
fn admission_never_exceeds_max_invocations() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(1, 5);
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("b1"), NOW).unwrap());

    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW)?.is_some(),
                "first admission is within budget"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).invocations_used, 1);

    // Back to the queue as a resume/retry sweep would leave it; the budget
    // is now spent and the next admission must fail terminally.
    force_state(&store, &e1, ExecutionState::Queued);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_none(),
                "budget-spent admission must not emit a second request"
            );
            Ok(())
        })
        .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invocation_budget_exhausted")
    );
    assert_eq!(e.invocations_used, 1, "no counter increment past the bound");
    let outcome = e.outcome.expect("budget failure records an Outcome");
    assert_eq!(outcome.state, ExecutionState::Failed);
    assert_eq!(outcome.code.as_deref(), Some("invocation_budget_exhausted"));

    let (slots, reservations, requests) = store
        .transact(|tx| {
            Ok((
                tx.slot_holders()?.len(),
                tx.reservations()?.len(),
                tx.pending_requests()?.len(),
            ))
        })
        .unwrap();
    assert_eq!(slots, 0, "the slot is released");
    assert_eq!(reservations, 0, "self-held reservations are released");
    assert_eq!(requests, 1, "exactly one request was ever inserted");
}

#[test]
fn resume_fails_when_invocation_budget_exhausted() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(1, 5);
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rb1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config, &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );

    let resume = req(
        "rb2",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = assert_replay_locked(&store, &resume, NOW, NOW);
    match &d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(*work_version, Some(2), "the Command commits one bump");
        }
        other => panic!("expected accepted, got {other:?}"),
    }

    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Failed,
        "a spent budget must fail, not requeue"
    );
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invocation_budget_exhausted")
    );
    assert!(e.outcome.is_some(), "terminal code plus recorded Outcome");
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 2, "replay must not bump the version again");
    let reservations = store.transact(|tx| tx.reservations()).unwrap();
    assert!(
        reservations.is_empty(),
        "the failed resume releases the Execution's reservations"
    );
}

/// Regression (#139): a manual `resume` of a paused Execution whose
/// coding budget is spent must defer the terminal settlement while a
/// host write is still outstanding — the same rule admission and
/// recovery-intent firing apply. Recording failure first would let the
/// outbox drain apply the pending write under it.
#[test]
fn resume_defers_terminal_settlement_while_a_host_write_is_outstanding() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(1, 5);
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rbo1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config, &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-resume-outstanding".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );

    let resume = req(
        "rbo2",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config, &resume, NOW).unwrap();
    assert!(
        matches!(
            d,
            CommandDecision::Rejected {
                reason: RejectionCode::Ineligible,
                ..
            }
        ),
        "the terminal settlement is deferred, not applied: {d:?}"
    );
    assert!(
        rejection_evidence(&d)
            .iter()
            .any(|e| e.contains("outstanding host writes")),
        "the refusal names the reconciliation wait: {d:?}"
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "a paused Execution is not terminally settled under an outstanding host write"
    );
    assert!(e.terminal_code.is_none());
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e1 && d.reason == "outbox_reconciliation")
    );
    assert_eq!(
        store
            .transact(|tx| tx.work(&work_id))
            .unwrap()
            .unwrap()
            .version,
        1,
        "a deferred resume does not bump the Work version"
    );

    // Once the host write reconciles, a fresh resume records the spent
    // budget terminally.
    apply_effects(
        &store,
        &[Effect::UpdateHostActionIntent {
            action_id: "act-resume-outstanding".into(),
            status: HostActionStatus::Applied,
            authenticated_actor: Some(publisher()),
            effects: vec![],
        }],
    );
    let resume_after = req(
        "rbo3",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config, &resume_after, NOW).unwrap();
    assert!(
        matches!(d, CommandDecision::Accepted { .. }),
        "reconciled effect lets the terminal settlement land: {d:?}"
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invocation_budget_exhausted")
    );
}

/// Regression: a `pending` intent under a denied `host_write` grant
/// can never be attempted — deferring the terminal settlement on it
/// would stall the outcome forever with no in-flight effect to wait
/// for. The intent record itself stays `pending` (a denied permission
/// is a deferral, not a capability verdict); it just does not block
/// the settle.
#[test]
fn resume_settles_terminally_when_the_only_outstanding_write_can_never_apply() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(1, 5);
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rbd"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config, &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    // Deny the Execution's write grant: the drain's `host_write` gate
    // keys the latest Execution, so the pending intent below can never
    // be attempted — no effect exists to settle behind.
    store
        .transact(|tx| {
            let mut e = tx.execution(&e1)?.unwrap();
            let expected_state = e.state.clone();
            e.allowed_effects.host_write = false;
            tx.apply(&Effect::UpdateExecution {
                execution: e,
                expected_state,
            })
        })
        .unwrap();
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-never-attemptable".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );

    let resume = req(
        "rbd2",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config, &resume, NOW).unwrap();
    assert!(
        matches!(d, CommandDecision::Accepted { .. }),
        "an unattemptable write must not defer terminal settlement: {d:?}"
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invocation_budget_exhausted")
    );
    assert!(
        !store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e1 && d.reason == "outbox_reconciliation"),
        "no outbox-reconciliation deferral for an unattemptable intent"
    );
    // The intent record itself is untouched by a verdict — but the
    // terminal commit retires it: a dead Execution owns no live write,
    // and a `pending` row left behind would fire under whatever
    // Execution identity a later drain finds (#576).
    let status = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .find(|i| i.action_id == "act-never-attemptable")
                .map(|i| i.status))
        })
        .unwrap();
    assert_eq!(
        status,
        Some(HostActionStatus::Retired {
            reason: "execution_terminal".into()
        })
    );
}

/// Regression (#576): a cancel commits the Execution's terminal record
/// *and* retires the Work's `pending` host intents in the same commit.
/// An unattempted write survives nothing once its owning Execution is
/// dead — a `pending` row left behind fires under whatever Execution
/// identity the next drain finds. An `unknown` intent is never
/// retired: an effect that may have landed stays reconcilable
/// (lifecycle.md rule 6).
#[test]
fn cancel_retires_pending_host_intents() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cx1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    for (action_id, status) in [
        ("act-pending-owner", HostActionStatus::Pending),
        (
            "act-unknown-owner",
            HostActionStatus::Unknown {
                reason: "transport lost".into(),
            },
        ),
    ] {
        apply_effects(
            &store,
            &[Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: action_id.into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", work_id.0),
                        produced: rev("artifact-digest"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            }],
        );
    }

    let cancel = req(
        "cx2",
        CommandBody::Cancel {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: Some(e1.clone()),
        },
    );
    let d = handle_command(&store, &config(), &cancel, NOW).unwrap();
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    let statuses = store.transact(|tx| tx.action_intents()).unwrap();
    let pending = statuses
        .iter()
        .find(|i| i.action_id == "act-pending-owner")
        .expect("the pending intent still exists");
    assert_eq!(
        pending.status,
        HostActionStatus::Retired {
            reason: "execution_terminal".into()
        },
        "the cancel's commit tombstones the unattempted write"
    );
    let unknown = statuses
        .iter()
        .find(|i| i.action_id == "act-unknown-owner")
        .expect("the unknown intent still exists");
    assert!(
        matches!(unknown.status, HostActionStatus::Unknown { .. }),
        "an in-flight effect stays reconcilable past the cancel"
    );
}

/// Regression (#576): the direct terminal commit is not the only dead
/// line — a cancel of a live Execution retires the unattempted write
/// at the *decision*, so the drain can never fire it during the
/// stopping window either.
#[test]
fn cancel_from_waiting_retires_pending_intents_at_the_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cw1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Waiting);
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-waiting-owner".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );

    let cancel = req(
        "cw2",
        CommandBody::Cancel {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: Some(e1.clone()),
        },
    );
    let d = handle_command(&store, &config(), &cancel, NOW).unwrap();
    accepted(&d);
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Stopping,
        "a live Execution still settles through stopping"
    );
    let intent = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| i.action_id == "act-waiting-owner")
        .expect("the intent still exists");
    assert_eq!(
        intent.status,
        HostActionStatus::Retired {
            reason: "execution_terminal".into()
        },
        "the cancel decision tombstones the write before the stop settles"
    );
}

/// Regression (#576): a successor Execution inherits nothing from a
/// dead lineage. A `pending` intent that outlived its owning Execution
/// — the durable state a pre-fix cancel left behind — retires at the
/// retry's commit, never fires under the new Execution's identity.
#[test]
fn a_successor_execution_inherits_no_dead_intents() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sx1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Failed);
    // A stranded durable row: minted under e1, still `pending` after
    // e1's terminal record committed.
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-stranded".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );

    let retry = req(
        "sx2",
        CommandBody::Retry {
            work_id: work_id.clone(),
            expected_work_version: 1,
            expected_execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config(), &retry, NOW).unwrap();
    accepted(&d);
    let intent = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| i.action_id == "act-stranded")
        .expect("the stranded intent still exists");
    assert_eq!(
        intent.status,
        HostActionStatus::Retired {
            reason: "execution_terminal".into()
        },
        "the successor's commit retires the dead lineage's write"
    );
}

#[test]
fn review_admission_never_exceeds_max_review_rounds() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(3, 1);
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rv1"), NOW).unwrap());

    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued_role(
                tx,
                &config,
                &e1,
                InvocationRole::Review,
                NOW,
            )?;
            assert!(admitted.is_some(), "first review round is within budget");
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Ready);
    assert_eq!(
        e.invocations_used, 1,
        "a review admission consumes an invocation"
    );
    assert_eq!(e.review_rounds_used, 1, "and one review round");
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Review);
    assert_eq!(requests[0].request_id, format!("{}:inv:0", e1.0));
    assert_eq!(
        requests[0].payload["required_artifacts"],
        serde_json::json!([]),
        "the read-only review records an explicitly empty required set, \
         never the writer default that would seed an artifact handoff"
    );

    force_state(&store, &e1, ExecutionState::Queued);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued_role(
                    tx,
                    &config,
                    &e1,
                    InvocationRole::Review,
                    NOW + 10,
                )?
                .is_none(),
                "the spent review bound must fail admission"
            );
            Ok(())
        })
        .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("review_budget_exhausted"));
    assert_eq!(e.invocations_used, 1, "invocation budget still has room");
    assert_eq!(e.review_rounds_used, 1, "no round counted past the bound");
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1, "no second review request");
}

/// A Review admission is read-only like the invariant check: its
/// request payload carries an explicitly empty required-artifact set
/// so the recorded Invocation never waits on a workspace artifact the
/// role does not produce.
#[test]
fn review_admission_records_an_empty_required_artifact_set() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(3, 1);
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rart"), NOW).unwrap());

    store
        .transact(|tx| {
            let admitted = workloop_core::work::admit_queued_role(
                tx,
                &config,
                &e1,
                InvocationRole::Review,
                NOW,
            )?;
            assert!(admitted.is_some(), "first review round is within budget");
            Ok(())
        })
        .unwrap();

    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Review);
    assert_eq!(
        requests[0].payload.get("required_artifacts"),
        Some(&serde_json::json!([])),
        "the review request declares no required artifacts: {:?}",
        requests[0].payload
    );
}

/// The installation binds a dedicated reviewer App identity for the
/// review role.
fn config_with_reviewer() -> WorkloopConfig {
    let mut cfg = config();
    cfg.host.actors.push(RoleBinding {
        role: ActorRole::Review,
        actor: HostActorRef {
            host: host(),
            actor: HostActorId::trusted("s1-reviewer[bot]"),
        },
        credential_ref: CredentialRef::trusted("cred-review"),
    });
    cfg
}

/// S-5 (#149): the review lane binds the configured reviewer App
/// identity. Under a binding that names a review actor, only a review
/// reported under that actor seals a round — the generic automation
/// identity's review stays recorded as an observation but never becomes
/// authoritative review evidence, and the sealed round carries the App
/// slug, never `github-actions[bot]`.
#[test]
fn review_rounds_seal_only_for_the_bound_reviewer_actor() {
    let store = SqliteStore::in_memory(1).unwrap();
    let cfg = config_with_reviewer();
    let (w, _e) =
        accepted_with_execution(&handle_command(&store, &cfg, &submit("revbind"), NOW).unwrap());
    let emit_review = |source: &str| {
        workloop_core::work::handle_observation(
            &store,
            &cfg,
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: None,
                fact: ObservationFact::Review {
                    target: target("head-1"),
                    source: source.into(),
                    source_revision: None,
                    completeness: Completeness::Complete,
                    occurrences: vec![],
                },
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    // The generic automation identity is not the configured reviewer:
    // its complete review is ingested but seals no round.
    emit_review("github-actions[bot]");
    assert!(
        store
            .transact(|tx| tx.rounds_for_work(&w))
            .unwrap()
            .is_empty(),
        "a foreign-source review never seals a round"
    );
    // The configured reviewer App's review seals, and the durable
    // round records that App slug as its source.
    emit_review("s1-reviewer[bot]");
    let rounds = store.transact(|tx| tx.rounds_for_work(&w)).unwrap();
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].source, "s1-reviewer[bot]");
}

#[test]
fn judge_rejects_head_with_no_observation() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("jn1"), NOW).unwrap());

    let d = handle_command(
        &store,
        &config(),
        &req(
            "jn2",
            CommandBody::JudgeFindings {
                work_id: work_id.clone(),
                expected_work_version: 1,
                expected_head: rev("h1"),
                decisions: vec![],
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::SourceUnavailable);
    assert!(
        rejection_evidence(&d)
            .iter()
            .any(|e| e.contains(&work_id.0)),
        "evidence names the Work with no observed change"
    );
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 1, "an unverifiable head bumps nothing");
    assert!(
        store
            .transact(|tx| tx.latest_judgment(&work_id))
            .unwrap()
            .is_none(),
        "no judgment row is written"
    );
}

#[test]
fn judge_rejects_arbitrary_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ja1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);

    let d = handle_command(
        &store,
        &config(),
        &req(
            "ja2",
            CommandBody::JudgeFindings {
                work_id: work_id.clone(),
                expected_work_version: 1,
                expected_head: rev("h2"),
                decisions: vec![],
            },
        ),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::StaleHead);
    assert!(
        rejection_evidence(&d).iter().any(|e| e.contains("h1")),
        "evidence names the observed head"
    );
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 1, "a stale-head judgment bumps nothing");
    assert!(
        store
            .transact(|tx| tx.latest_judgment(&work_id))
            .unwrap()
            .is_none(),
        "no judgment row is written"
    );
}

#[test]
fn judge_accepts_the_observed_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("jc1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);

    let d = handle_command(
        &store,
        &config(),
        &judge_request(&store, "jc2", &work_id, 2, "h1", FindingChoice::Fix),
        NOW,
    )
    .unwrap();
    accepted(&d);
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 3);
    let judgment = store
        .transact(|tx| tx.latest_judgment(&work_id))
        .unwrap()
        .expect("judgment recorded");
    let round = store
        .transact(|tx| tx.latest_round(&work_id))
        .unwrap()
        .expect("round recorded");
    assert_eq!(
        judgment.round_id, round.id,
        "the judgment binds the sealed round"
    );
    assert_eq!(
        round.target.head,
        rev("h1"),
        "the judgment's round carries the observed head"
    );
}

#[test]
fn release_rejects_head_changed_after_judgment() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("hc1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "hc2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    // The change head moves after the judgment was accepted.
    seed_head(&store, &work_id, "h2", NOW + 10);
    force_state(&store, &e1, ExecutionState::Paused);

    let d = handle_command(
        &store,
        &config(),
        &release_request("hc3", &work_id, 3, "h1"),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::StaleHead);
    assert!(
        rejection_evidence(&d).iter().any(|e| e.contains("h2")),
        "evidence names the head that moved"
    );
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Paused,
        "a stale-head release never requeues"
    );
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("work exists");
    assert_eq!(work.version, 3, "no version bump for the rejection");
}

#[test]
fn stale_head_observation_cannot_move_head_backward() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sb1"), NOW).unwrap());
    // A delayed delivery for the older head arrives after the newer one.
    seed_change(&store, &work_id, "h2", NOW + 10);
    seed_head(&store, &work_id, "h1", NOW + 5);
    seal_review(&store, &work_id, "h2", &["f1"]);

    let d = handle_command(
        &store,
        &config(),
        &judge_request(&store, "sb2", &work_id, 2, "h2", FindingChoice::Fix),
        NOW + 10,
    )
    .unwrap();
    accepted(&d); // the newest observed head judges fine

    let d = handle_command(
        &store,
        &config(),
        &req(
            "sb3",
            CommandBody::JudgeFindings {
                work_id: work_id.clone(),
                expected_work_version: 3,
                expected_head: rev("h1"),
                decisions: vec![],
            },
        ),
        NOW + 15,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::StaleHead);
    assert!(
        rejection_evidence(&d).iter().any(|e| e.contains("h2")),
        "the delayed h1 observation never becomes the current head"
    );
}

#[test]
fn admission_rolls_back_on_request_persistence_failure() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pf1"), NOW).unwrap());
    // Occupy the request ID admission will derive from invocations_used = 0.
    apply_effects(
        &store,
        &[Effect::InsertRequest {
            request: InvocationRequest {
                placement: None,
                request_id: format!("{}:inv:0", e1.0),
                work_id: work_id.clone(),
                execution_id: e1.clone(),
                role: InvocationRole::Coding,
                spec_revision: 1,
                payload: serde_json::json!({}),
                adapter_binding: None,
            },
        }],
    );

    let result = store.transact(|tx| {
        workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?;
        Ok(())
    });
    assert!(
        result.is_err(),
        "a conflicting request ID aborts the admission transaction"
    );

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued, "nothing committed");
    assert_eq!(
        e.invocations_used, 0,
        "no counter committed without the request"
    );
    let (slots, reservations, requests) = store
        .transact(|tx| {
            Ok((
                tx.slot_holders()?.len(),
                tx.reservations()?.len(),
                tx.pending_requests()?,
            ))
        })
        .unwrap();
    assert_eq!(slots, 0, "no slot claim committed");
    assert_eq!(reservations, 0, "no reservation committed");
    assert_eq!(requests.len(), 1, "only the pre-inserted row remains");
    assert_eq!(requests[0].request_id, format!("{}:inv:0", e1.0));
}

// ---- Converge round 1: terminal cancel releases retained reservations ----

/// A resumed Execution re-enters `queued` still holding its workspace and
/// branch rows (lifecycle: reservations are held while nonterminal and
/// released in the terminal commit). Cancelling it from `queued` must
/// release them in the same commit, or the keys strand under a cancelled
/// owner for the lifetime of the store.
#[test]
fn cancel_resumed_queued_execution_releases_retained_reservations() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cr1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some(),
                "admission reserves workspace + branch"
            );
            Ok(())
        })
        .unwrap();
    // Pause per the lifecycle contract: release the slot, keep reservations.
    force_state(&store, &e1, ExecutionState::Paused);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "cr2",
                CommandBody::Resume {
                    work_id: work_id.clone(),
                    expected_work_version: 1,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
    assert_eq!(
        store.transact(|tx| tx.reservations()).unwrap().len(),
        2,
        "the resumed Execution still holds workspace + branch"
    );

    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "cr3",
                CommandBody::Cancel {
                    work_id,
                    expected_work_version: 2,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "the terminal cancel releases the retained write-resource reservations"
    );
}

/// Cancelling a never-admitted `queued` Execution emits a holder-scoped
/// release for reservations it does not hold; an external claim on the same
/// branch key must survive untouched.
#[test]
fn cancel_from_queued_leaves_foreign_claims_alone() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cr4"), NOW).unwrap());
    let work_branch = WriteResource::Branch {
        repository: repo(),
        branch: format!("work/{}", work_id.0),
    };
    let mut claim = req(
        "cr5",
        CommandBody::ClaimResources {
            resources: vec![work_branch],
            ttl_seconds: 600,
        },
    );
    claim.actor.external_id = "outsider".into();
    accepted(&handle_command(&store, &config(), &claim, NOW).unwrap());
    assert_eq!(
        store.transact(|tx| tx.reservations()).unwrap().len(),
        1,
        "the external claim holds the work branch while the Execution is queued"
    );

    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "cr6",
                CommandBody::Cancel {
                    work_id,
                    expected_work_version: 1,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    let reservations = store.transact(|tx| tx.reservations()).unwrap();
    assert_eq!(reservations.len(), 1, "the foreign claim is not deleted");
    assert!(
        reservations[0].holder.eq(&ReservationHolder::External {
            actor_id: "outsider".into()
        }),
        "the surviving row is still the external claim"
    );
}

// ---- Converge round 1: admission rechecks the judgment's head ----

/// `release_judgment` requeues E1 under the target it verified, but the
/// target can move while E1 waits in the queue. Dispatch admission must
/// recheck the recorded judgment against the currently derived target
/// before saving the Invocation request: a judgment on the old round
/// cannot authorize a worker on the new target, and the moved-target
/// state pauses for a fresh judgment without reserving capacity or
/// emitting a request.
#[test]
fn admission_refuses_to_honor_a_judgment_for_a_moved_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ah1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);

    // Human-gate cycle: pause, judge on h1, release — E1 requeues under the
    // judgment bound to the h1 round.
    force_state(&store, &e1, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "ah2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("ah3", &work_id, 3, "h1"),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    // The change head moves while E1 waits in the queue.
    seed_head(&store, &work_id, "h2", NOW + 10);

    // Dispatch must not authorize a worker on the stale h1 judgment.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 20)?.is_none(),
                "a judgment for the old target cannot authorize admission"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "a moved target re-pauses for a fresh judgment"
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision],
        "the pause is a human-decision repair, not an automatic retry"
    );
    let (slots, requests) = store
        .transact(|tx| Ok((tx.slot_holders()?.len(), tx.pending_requests()?.len())))
        .unwrap();
    assert_eq!(slots, 0, "the stale-target pause reserves no capacity");
    assert_eq!(requests, 0, "no Invocation request is saved");

    // A fresh sealed round and judgment on h2 releases the gate; admission
    // then proceeds.
    seal_review(&store, &work_id, "h2", &["f2"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "ah4", &work_id, 5, "h2", FindingChoice::Fix),
            NOW + 30,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("ah5", &work_id, 6, "h2"),
            NOW + 30,
        )
        .unwrap(),
    );
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 40)?.is_some(),
                "the current-target judgment admits"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Ready);
    assert_eq!(
        store.transact(|tx| tx.pending_requests()).unwrap().len(),
        1,
        "exactly one request is saved after the fresh judgment"
    );
}

// ---- Judgment-gate reachability (issues #573, #574) ----

/// A 40-hex commit object spelling — the adopt binding pins exact
/// objects, so bound heads/bases are hex-shaped. `tag` is a hex digit;
/// distinct tags give distinct objects.
fn hex40(tag: char) -> String {
    tag.to_string().repeat(40)
}

/// An `adopt` command over `change_id`: the binding carries the
/// durable change id and exact 40-hex head/base, like the CLI mints
/// after its boundary resolution. The adopted Work owes no open
/// receipt — its recorded binding is the diff-target authority
/// (review-arming.md §4.1, D2). One live adoption per change: tests
/// adopting twice must name distinct change ids.
fn adopt(key: &str, head: char, change_id: &str) -> CommandRequest {
    req(
        key,
        CommandBody::Adopt {
            intent: "converge the existing change".into(),
            sources: vec![],
            constraints: vec![],
            verification_argv: vec![],
            binding: Box::new(AdoptBinding {
                change: ChangeRequestRef {
                    repository: repo(),
                    change_request: ChangeRequestId::trusted(change_id),
                    display_number: None,
                },
                source_branch: "feat-adopted".into(),
                target_branch: "main".into(),
                head: rev(&hex40(head)),
                base: rev(&hex40('b')),
            }),
        },
    )
}

/// #573/G19: the judgment gate binds writers only. A judgment recorded
/// for a superseded target keeps refusing writer admissions — but the
/// armed Review is read-only evidence collection: it must still admit,
/// because the round it produces is the only evidence a fresh judgment
/// can bind. Gating it deadlocked the lane on the stale judgment with
/// no in-band escape.
#[test]
fn an_armed_review_admission_survives_a_judgment_for_a_moved_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rg1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    force_state(&store, &e1, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "rg2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("rg3", &work_id, 3, "h1"),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    // The judged fix republished: the head moved while E1 queued.
    seed_head(&store, &work_id, "h2", NOW + 10);

    // A writer is still refused — the stale judgment authorizes nothing.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 20)?.is_none(),
                "a judgment for the old target cannot authorize a writer"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Paused);

    // The review arm's paused-vehicle path records the read-only role
    // durably; the requeued Execution must admit it under the stale
    // judgment — gating it starves the only escape route.
    let mut seeded = read_execution(&store, &e1);
    seeded.state = ExecutionState::Queued;
    seeded.next_role = Some(InvocationRole::Review);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: seeded,
            expected_state: ExecutionState::Paused,
        }],
    );
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 30)?.is_some(),
                "the read-only Review admits under a stale-target judgment"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Ready);
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.role == InvocationRole::Review),
        "the review request is minted"
    );

    // The admitted review produces the round for the moved head; with
    // no judgment recorded on it, the lane pauses for disposition and
    // the ordinary judge → release cycle frees it under the fix role.
    force_state(&store, &e1, ExecutionState::Waiting);
    seal_review(&store, &work_id, "h2", &["f2"]);
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Paused,
        "the fresh undecided round pauses for judgment"
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "rg4", &work_id, 5, "h2", FindingChoice::Fix),
            NOW + 40,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("rg5", &work_id, 6, "h2"),
            NOW + 40,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.next_role, Some(InvocationRole::Fix));
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 50)?.is_some(),
                "the current-target judgment admits the fix"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.last().unwrap().role, InvocationRole::Fix);
}

/// The current sealed round's latest judgment, used to set the
/// `expected_work_version` of the command that follows it without
/// hardcoding the version counter.
fn work_version(store: &SqliteStore, work_id: &WorkId) -> WorkVersion {
    store
        .transact(|tx| Ok(tx.work(work_id)?.expect("work exists").version))
        .unwrap()
}

/// r5-D1: an all-dismiss judgment must NOT relaunch a writer. Releasing
/// the human gate requeues the Execution, but admission routes it to the
/// settle lane — `waiting`, no request minted — and the sweep confirms
/// `succeeded` on the same reviewed head the publish receipt recorded.
#[test]
fn all_dismiss_judgment_release_settles_on_the_reviewed_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ad1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    // The producing writer that delivered h1 with its declared artifact
    // proven, plus the invariant lane's own completed check Invocation.
    let mut writer = recorded_invocation(&e1, "ad1-coding");
    writer.state = InvocationState::Done;
    writer.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let mut check = recorded_invocation(&e1, "ad1-check");
    check.role = InvocationRole::InvariantCheck;
    check.state = InvocationState::Done;
    check.request_id = format!("{}:inv:1", e1.0);
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: writer },
            Effect::InsertInvocation { invocation: check },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "ad1-check"),
            },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(e1.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId("ad1-coding".into()),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Present {
                            digest: "artifact-digest".into(),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            },
            // The applied push whose receipt recorded h1 as the
            // published head — the durable record `succeeded` binds.
            Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-ad1-push".into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", work_id.0),
                        produced: rev("h1"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Applied,
                    authenticated_actor: Some(publisher()),
                    effects: vec![NormalizedEffectFact::RefPublished {
                        repository: repo(),
                        branch: format!("work/{}", work_id.0),
                        produced: rev("h1"),
                        observed: rev("h1"),
                        relation: RefRelation::Equal,
                    }],
                    created_seq: 0,
                },
            },
        ],
    );
    emit_work_fact(
        &store,
        &work_id,
        ObservationFact::Check {
            change: change(),
            head: rev("h1"),
            check_id: "ci".into(),
            producer: publisher(),
            conclusion: CheckConclusion::Success,
        },
    );
    emit_work_fact(&store, &work_id, positive_assessment("h1"));

    // The findings round seals over h1 and pauses for human disposition.
    force_state(&store, &e1, ExecutionState::Waiting);
    seal_review(&store, &work_id, "h1", &["f1"]);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Paused);

    // All-dismiss judgment, then release — E1 requeues under it.
    let v = work_version(&store, &work_id);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "ad2", &work_id, v, "h1", FindingChoice::Dismiss),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("ad3", &work_id, v + 1, "h1"),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    // Admission mints NO writer: the terminal judgment routes the
    // Execution to the settle lane.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_none(),
                "an all-dismiss judgment authorizes no writer"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Waiting);
    assert_eq!(e.next_role, None);
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .is_empty(),
        "no Coding/Fix request is minted"
    );

    // The settle lane confirms the reviewed head — the same head the
    // publish receipt delivered — and records `succeeded`.
    let report = sweep(&store, &config(), NOW + 20).unwrap();
    assert_eq!(report.completed, 1, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Succeeded);
    let outcome = e.outcome.expect("completion records an outcome");
    assert!(
        outcome.detail.as_deref().is_some_and(|d| d.contains("h1")),
        "the verified head is the reviewed, published head: {:?}",
        outcome.detail
    );
    assert!(
        store
            .transact(|tx| tx.invocations_for_execution(&e1))
            .unwrap()
            .iter()
            .all(|i| !i.state.is_unresolved_writer()),
        "no writer was launched past the judgment"
    );
}

/// The inverse half of the same gate (#577): the terminal judgment
/// suppresses a re-cover, but it never forgives an owed produce — a
/// writer whose durable produce record settled `invalid:nothing_produced`
/// delivered no revision at all, so admission still mints the
/// producing role.
#[test]
fn all_dismiss_judgment_release_still_admits_an_owed_empty_produce() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("oe1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    let mut writer = recorded_invocation(&e1, "oe1-coding");
    writer.state = InvocationState::Done;
    writer.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let mut check = recorded_invocation(&e1, "oe1-check");
    check.role = InvocationRole::InvariantCheck;
    check.state = InvocationState::Done;
    check.request_id = format!("{}:inv:1", e1.0);
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: writer },
            Effect::InsertInvocation { invocation: check },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "oe1-check"),
            },
            // The terminal produce verdict: the writer exited cleanly
            // having produced no revision (#577).
            Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: "oe1-coding/artifact.json".into(),
                    invocation_id: InvocationId("oe1-coding".into()),
                    request_id: format!("{}:inv:0", e1.0),
                    work_id: work_id.clone(),
                    execution_id: e1.clone(),
                    base: "base-sha".into(),
                    produced: None,
                    manifest_digest: None,
                    state: HandoffState::Invalid,
                    invalid_reason: Some("nothing_produced".into()),
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: 0,
                },
                expected_seq: 0,
            },
        ],
    );

    force_state(&store, &e1, ExecutionState::Waiting);
    seal_review(&store, &work_id, "h1", &["f1"]);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Paused);

    let v = work_version(&store, &work_id);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "oe2", &work_id, v, "h1", FindingChoice::Dismiss),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("oe3", &work_id, v + 1, "h1"),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    // The owed produce is not suppressed: admission mints the writer.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_some(),
                "a terminally empty produce is still owed past the judgment"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Coding);
}

/// The suppression gate requires a `complete` judged round: a partial
/// round still owes a covering pass, so an all-dismiss judgment over it
/// authorizes the re-cover — admission must mint, never park the
/// Execution in the settle lane waiting for a discharge that cannot
/// arrive.
#[test]
fn all_dismiss_judgment_still_mints_when_the_judged_round_is_incomplete() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pi1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    let mut writer = recorded_invocation(&e1, "pi1-coding");
    writer.state = InvocationState::Done;
    apply_effects(&store, &[Effect::InsertInvocation { invocation: writer }]);

    // A `partial:` round over the current target — the read never
    // covered the whole source — judged all-dismiss. Sealed directly:
    // the `Review` observation path only seals `complete` rounds.
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewRound {
                round: ReviewRound {
                    id: "round-pi1".into(),
                    work_id: work_id.clone(),
                    target: target("h1"),
                    source: "reviewer".into(),
                    source_revision: None,
                    completeness: "partial:bounded".into(),
                    set_digest: "digest-pi1".into(),
                    generation: 1,
                    seq,
                },
                occurrences: vec![FindingOccurrence {
                    id: "round-pi1-occ-0".into(),
                    round_id: "round-pi1".into(),
                    source_key: "f1".into(),
                    content_digest: None,
                    severity: None,
                    position: None,
                    thread_id: None,
                    summary: None,
                }],
            })?;
            tx.apply(&Effect::InsertRoundJudgment {
                judgment: RoundJudgment {
                    id: "judgment-pi1".into(),
                    work_id: work_id.clone(),
                    round_id: "round-pi1".into(),
                    set_digest: "digest-pi1".into(),
                    decisions: vec![FindingDecision {
                        occurrence_id: "round-pi1-occ-0".into(),
                        choice: FindingChoice::Dismiss,
                        rationale: Some("accepted".into()),
                    }],
                    actor_id: "operator".into(),
                    seq,
                },
            })
        })
        .unwrap();

    // Queued under the terminal judgment — but the judged round is
    // partial, so suppression does not fire and the writer mints.
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_some(),
                "a partial judged round still owes a covering pass"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Coding);
}

/// A retry/recovery successor is not the judgment's requeue: it is a
/// fresh Execution whose produce scan is empty because its writer has
/// not run yet. Under a complete all-dismiss judgment on the Work,
/// suppressing its mint would park the successor in `waiting` — the
/// settle lane requires a Done writer on the SAME Execution
/// (`assess_completion`), which can never arrive — so admission must
/// mint the producing role.
#[test]
fn all_dismiss_judgment_still_admits_a_retry_successors_owed_produce() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rt1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    // E1 produced h1, was reviewed, and was judged all-dismiss; it then
    // failed past the judgment (e.g. the settle lane's evidence never
    // arrived inside the runtime bound).
    let mut writer = recorded_invocation(&e1, "rt1-coding");
    writer.state = InvocationState::Done;
    apply_effects(&store, &[Effect::InsertInvocation { invocation: writer }]);
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertReviewRound {
                round: ReviewRound {
                    id: "round-rt1".into(),
                    work_id: work_id.clone(),
                    target: target("h1"),
                    source: "reviewer".into(),
                    source_revision: None,
                    completeness: "complete".into(),
                    set_digest: "digest-rt1".into(),
                    generation: 1,
                    seq,
                },
                occurrences: vec![FindingOccurrence {
                    id: "round-rt1-occ-0".into(),
                    round_id: "round-rt1".into(),
                    source_key: "f1".into(),
                    content_digest: None,
                    severity: None,
                    position: None,
                    thread_id: None,
                    summary: None,
                }],
            })?;
            tx.apply(&Effect::InsertRoundJudgment {
                judgment: RoundJudgment {
                    id: "judgment-rt1".into(),
                    work_id: work_id.clone(),
                    round_id: "round-rt1".into(),
                    set_digest: "digest-rt1".into(),
                    decisions: vec![FindingDecision {
                        occurrence_id: "round-rt1-occ-0".into(),
                        choice: FindingChoice::Dismiss,
                        rationale: Some("accepted".into()),
                    }],
                    actor_id: "operator".into(),
                    seq,
                },
            })
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Failed);

    // The operator retries: E2 is a fresh Queued Execution owning no
    // invocations at all.
    let v = work_version(&store, &work_id);
    let d = handle_command(
        &store,
        &config(),
        &req(
            "rt2",
            CommandBody::Retry {
                work_id: work_id.clone(),
                expected_work_version: v,
                expected_execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    let (_, e2) = accepted_with_execution(&d);
    assert_eq!(read_execution(&store, &e2).state, ExecutionState::Queued);

    // Admission mints the writer — the successor's empty scan is an
    // owed produce, not a discharged one.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e2, NOW + 10)?.is_some(),
                "a successor owes its own produce — the judgment discharged E1's, not E2's"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Coding);
}

/// r5-D1/r5-D3: an applied `push_ref` whose receipt delivered a head
/// past the verified target holds `succeeded` — the Execution waits for
/// the moved head's own verify+review evidence; it can never settle on
/// the stale reviewed target. Once the moved head's evidence lands,
/// completion confirms THAT head.
#[test]
fn settle_holds_when_the_published_head_moved_past_the_verified_target() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("mv1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "mv1");
    // A re-run pushed h2: the receipt is applied and recorded BEFORE the
    // settle pass while the `ChangeHead` observation still lags —
    // `current_target` is still sha-1. The r5 window.
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-mv1-push-h2".into(),
                work_id: w.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", w.0),
                    produced: rev("h2"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Applied,
                authenticated_actor: Some(publisher()),
                effects: vec![NormalizedEffectFact::RefPublished {
                    repository: repo(),
                    branch: format!("work/{}", w.0),
                    produced: rev("h2"),
                    observed: rev("h2"),
                    relation: RefRelation::Equal,
                }],
                created_seq: 1,
            },
        }],
    );
    // The last lane fact for the OLD target lands off-path — everything
    // sha-1 needs is now present, but the published head already moved.
    record_unassessed_observation(&store, &w, positive_assessment("sha-1"));

    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        report.completed, 0,
        "no settle while the published head is past the verified target: {report:?}"
    );
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "the run waits for the moved head's own evidence"
    );

    // The head observation lands and re-binds the target; h2 still owes
    // its own check + review + assessment, so the run keeps waiting —
    // it cannot borrow h1's evidence.
    seed_head(&store, &w, "h2", NOW + 10);
    let report = sweep(&store, &config(), NOW + 20).unwrap();
    assert_eq!(report.completed, 0, "{report:?}");
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Waiting);

    // Once h2's own evidence lands, completion confirms THAT head —
    // published == verified == reviewed.
    emit_work_fact(
        &store,
        &w,
        ObservationFact::Check {
            change: change(),
            head: rev("h2"),
            check_id: "ci".into(),
            producer: publisher(),
            conclusion: CheckConclusion::Success,
        },
    );
    seal_review(&store, &w, "h2", &[]);
    emit_work_fact(&store, &w, positive_assessment("h2"));
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Succeeded);
    let outcome = e.outcome.expect("completion records an outcome");
    assert!(
        outcome.detail.as_deref().is_some_and(|d| d.contains("h2")),
        "the confirmed head is the published one: {:?}",
        outcome.detail
    );
}

/// `seal_review` over an explicit diff target — adopted bindings carry
/// a `ChangeRequestRef` rendered differently than `target()`'s fixture
/// default (`display_number: None`), and the judgment gate compares
/// targets exactly.
fn seal_review_for_target(
    store: &SqliteStore,
    config: &WorkloopConfig,
    work_id: &WorkId,
    target: &DiffTarget,
    source_keys: &[&str],
) {
    workloop_core::work::handle_observation(
        store,
        config,
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Review {
                target: target.clone(),
                source: "reviewer".into(),
                source_revision: None,
                completeness: Completeness::Complete,
                occurrences: source_keys
                    .iter()
                    .map(|key| OccurrenceInput {
                        source_key: key.to_string(),
                        content_digest: None,
                        severity: None,
                        position: None,
                        thread_id: None,
                        summary: None,
                    })
                    .collect(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// The adopted (review-only) flavor of the same judgment: the release's
/// unarmed default is `Review` (`change_binding`), but the complete
/// judged round already discharges the review lane — re-covering the
/// same head seals a fresh round, re-pauses on a recurring finding set,
/// and burns `review_rounds_used` until the bound fails. The terminal
/// judgment routes the Execution to the settle lane instead.
#[test]
fn all_dismiss_judgment_release_settles_an_adopted_review_work() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = WorkloopConfig {
        lanes: LanePolicy {
            invariant_check: false,
            code_review: true,
        },
        ..config()
    };
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &config, &adopt("adp1", 'c', "cr-1"), NOW).unwrap(),
    );
    // The binding-derived diff target: the adopted change's recorded
    // head; no target-revision observation exists.
    let adopted_target = DiffTarget {
        change: ChangeRequestRef {
            repository: repo(),
            change_request: ChangeRequestId::trusted("cr-1"),
            display_number: None,
        },
        head: rev(&hex40('c')),
        base: None,
        target_revision: None,
    };
    // The converge lane's first pass mints and discharges its review.
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config, &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let review_request = store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .next()
        .expect("the adopted Work's recorded Review role mints a request");
    assert_eq!(review_request.role, InvocationRole::Review);
    let mut review = recorded_invocation(&e1, "adp1-review");
    review.role = InvocationRole::Review;
    review.request_id = review_request.request_id.clone();
    review.state = InvocationState::Done;
    apply_effects(
        &store,
        &[
            Effect::MarkRequestConsumed {
                request_id: review_request.request_id,
            },
            Effect::InsertInvocation { invocation: review },
        ],
    );
    force_state(&store, &e1, ExecutionState::Waiting);

    // The review delivers a complete round over the bound head carrying
    // one finding → the #574 pause for human disposition.
    seal_review_for_target(&store, &config, &work_id, &adopted_target, &["f1"]);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Paused);

    // The settle lane's remaining evidence: the required check on the
    // bound head.
    emit_work_fact(
        &store,
        &work_id,
        ObservationFact::Check {
            change: adopted_target.change.clone(),
            head: adopted_target.head.clone(),
            check_id: "ci".into(),
            producer: publisher(),
            conclusion: CheckConclusion::Success,
        },
    );

    // All-dismiss judgment, then release — E1 requeues under it.
    let v = work_version(&store, &work_id);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(
                &store,
                "adp2",
                &work_id,
                v,
                &hex40('c'),
                FindingChoice::Dismiss,
            ),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config,
            &release_request("adp3", &work_id, v + 1, &hex40('c')),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    // The requeued default is the adopted Work's Review — and the
    // terminal judgment suppresses it: no new round, no burned round
    // account, the Execution waits on the settle lane.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_none(),
                "an all-dismiss judgment authorizes no re-review"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Waiting);
    assert_eq!(e.next_role, None);
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .is_empty(),
        "no Review request is minted"
    );
    assert_eq!(
        e.review_rounds_used, 1,
        "the discharged round is not re-covered"
    );

    // The settle lane confirms the reviewed head — the adopted Work
    // completes on the review lane's discharge alone.
    let report = sweep(&store, &config, NOW + 20).unwrap();
    assert_eq!(report.completed, 1, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Succeeded);
    let outcome = e.outcome.expect("completion records an outcome");
    assert!(
        outcome
            .detail
            .as_deref()
            .is_some_and(|d| d.contains(&hex40('c'))),
        "the verified head is the reviewed one: {:?}",
        outcome.detail
    );
}

/// #574/G25: findings that land while a writer still runs reach the
/// human-decision gate when the Execution settles into `waiting` — the
/// gate is level-triggered on the sealed record, not edge-triggered on
/// the review observation. Findings never pause a live writer.
#[test]
fn findings_recorded_while_running_pause_on_settle_into_waiting() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("mw1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: recorded_invocation(&e1, "inv-mw1"),
        }],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: None,
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::ProcessState {
        invocation_id: InvocationId("inv-mw1".into()),
        process_identity: "1@1".into(),
        state: ProcessStateFact::Running,
        exit_code: None,
    });
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Running);

    // Findings land mid-run: the round seals but the live writer's own
    // settle owns the state transition — never a mid-write pause.
    seal_review(&store, &work_id, "h1", &["f1"]);
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Running,
        "findings recorded under a live writer do not pause it"
    );

    // The writer exits; settling into `waiting` reaches the gate —
    // writers are resolved, so the recorded pause settles to `paused`
    // in the same pass.
    emit(ObservationFact::ProcessState {
        invocation_id: InvocationId("inv-mw1".into()),
        process_identity: "1@1".into(),
        state: ProcessStateFact::Exited,
        exit_code: Some(0),
    });
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.pause_reason.as_deref(),
        Some("review findings require human disposition")
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );

    // The ordinary judgment cycle releases it under the judged role.
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "mw2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("mw3", &work_id, 3, "h1"),
            NOW,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(e.next_role, Some(InvocationRole::Fix));
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.last().unwrap().role, InvocationRole::Fix);
}

/// A `waiting` Execution whose current round already carries a recorded
/// judgment releases straight back to `queued` under the judged role —
/// writers are resolved by construction, so no `paused` detour is
/// required — but a still-unresolved writer keeps the release ineligible.
#[test]
fn release_judgment_requeues_a_waiting_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rw1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "rw2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );

    // The wait-shape wedge: the Execution sits `waiting` holding its
    // capacity slot, its producing writer already resolved.
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);
    let mut resolved = recorded_invocation(&e1, "inv-rw1");
    resolved.state = InvocationState::Done;
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: resolved,
        }],
    );
    force_state(&store, &e1, ExecutionState::Waiting);

    // A still-live writer may act — the release defers until it settles.
    let mut live = recorded_invocation(&e1, "inv-rw2");
    live.request_id = format!("{}:inv:1", e1.0);
    apply_effects(&store, &[Effect::InsertInvocation { invocation: live }]);
    let d = handle_command(
        &store,
        &config(),
        &release_request("rw3", &work_id, 3, "h1"),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::Ineligible);
    let mut settled = recorded_invocation(&e1, "inv-rw2");
    settled.request_id = format!("{}:inv:1", e1.0);
    settled.state = InvocationState::Done;
    apply_effects(
        &store,
        &[Effect::UpdateInvocation {
            invocation: settled,
            expected_state: InvocationState::Prepared,
        }],
    );

    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("rw4", &work_id, 3, "h1"),
            NOW,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(e.next_role, Some(InvocationRole::Fix));
    assert_eq!(e.waiting_reason, None);
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "the requeue hands the wait-held slot back for re-admission"
    );
}

/// #593: a `waiting` Execution requeued by conflict repair must release the
/// capacity slot it held — a `queued` Execution holds no reservation, and a
/// `paused` one holds none either. Before the fix the retained row travelled
/// `waiting → queued → paused` untouched, and `paused → cancelled` — which
/// assumes there is nothing to release — left a terminal Execution holding
/// the slot forever.
#[test]
fn a_conflict_repair_requeue_releases_the_waiting_slot() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cr1"), NOW).unwrap());
    // Admit so the Execution holds the only capacity slot, then settle into
    // the wait shape the reported wedge carried: `waiting` on mergeability.
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);
    force_state(&store, &e1, ExecutionState::Waiting);
    // An unavailable source gates the repair's re-admission into the pause
    // path — the exact `queued → paused` leg the leaked row travelled.
    store
        .transact(|tx| {
            let mut work = tx.work(&work_id)?.expect("work");
            let expected = work.version;
            work.source_gate = SourceGate::Unavailable;
            tx.apply(&Effect::UpdateWork { work, expected })
        })
        .unwrap();

    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Mergeability {
                target: DiffTarget {
                    change: change(),
                    head: rev("h1"),
                    base: Some(rev("b1")),
                    target_revision: Some(rev("b1")),
                },
                state: workloop_core::mergeability::MergeabilityState::Conflicting,
                conflicting_paths: vec!["src/a.rs".into()],
                reason: None,
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the requeued repair holds for the unavailable source: {e:?}"
    );
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "a paused Execution holds no capacity slot"
    );

    // The reported wedge: cancelling the paused Execution must free the
    // slot — the terminal transition owns the release, not the settle lane.
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "cr2",
                CommandBody::Cancel {
                    work_id,
                    expected_work_version: 1,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "a terminal Execution holds no capacity_slots row"
    );
}

/// #593 belt: however a `paused` Execution came to hold a slot row, its
/// terminal transition frees it — the release is bound to the durable
/// state write, not to the deciding path remembering an effect. A stale
/// deferral is cleared by the same rule every other terminal path applies.
#[test]
fn a_cancelled_paused_execution_releases_its_capacity_slot() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cp1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);
    apply_effects(
        &store,
        &[Effect::RecordDeferral {
            execution_id: e1.clone(),
            reason: "capacity_exhausted".into(),
            diagnostic: "stale".into(),
        }],
    );
    force_state(&store, &e1, ExecutionState::Paused);

    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "cp2",
                CommandBody::Cancel {
                    work_id,
                    expected_work_version: 1,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "the slot row is freed at the terminal transition"
    );
    assert!(
        store.transact(|tx| tx.deferrals()).unwrap().is_empty(),
        "a terminal Execution is never a deferred one"
    );
}

/// #593: the release is bound to the durable terminal transition itself —
/// a settle path that writes `failed`/`cancelled`/`succeeded` without ever
/// pushing `Effect::ReleaseSlot` still frees the row in the same commit,
/// while a live Execution's row is unaffected.
#[test]
fn a_terminal_update_releases_the_slot_without_a_release_effect() {
    let store = SqliteStore::in_memory(4).unwrap();
    let mut ids = Vec::new();
    for key in ["tu1", "tu2", "tu3", "tu4"] {
        let (_, eid) =
            accepted_with_execution(&handle_command(&store, &config(), &submit(key), NOW).unwrap());
        store
            .transact(|tx| {
                assert!(workloop_core::work::admit_queued(tx, &config(), &eid, NOW)?.is_some());
                Ok(())
            })
            .unwrap();
        ids.push(eid);
    }
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 4);

    // `force_state` applies only `Effect::UpdateExecution` — no ReleaseSlot
    // — so the row can only be freed by the terminal transition itself.
    force_state(&store, &ids[0], ExecutionState::Failed);
    force_state(&store, &ids[1], ExecutionState::Cancelled);
    force_state(&store, &ids[2], ExecutionState::Succeeded);

    let holders = store.transact(|tx| tx.slot_holders()).unwrap();
    assert_eq!(
        holders.len(),
        1,
        "every terminal transition freed its row: {holders:?}"
    );
    assert_eq!(holders[0].0, ids[3], "the live Execution keeps its slot");
}

/// #593: the terminal release is a *logged* release — a bare terminal
/// `UpdateExecution` frees the held row and leaves a `release_slot`
/// record on `event_log` that replays as `Effect::ReleaseSlot`, so the
/// audit log cannot diverge from the live table.
#[test]
fn a_terminal_update_records_the_release_it_performs() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("tl1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);
    assert!(release_records(&store, &e1).is_empty());

    force_state(&store, &e1, ExecutionState::Failed);

    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "the row is freed by the terminal transition"
    );
    let releases = release_records(&store, &e1);
    assert_eq!(
        releases.len(),
        1,
        "the bound release leaves exactly one release_slot record: {releases:?}"
    );
}

/// #593: a decide path that also pushes `Effect::ReleaseSlot` records the
/// release exactly once — the release bound to the terminal
/// `UpdateExecution` and the pushed effect must never mint two records
/// for the one release the commit performed.
#[test]
fn a_decide_emitted_release_is_not_double_recorded() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("dr1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    // Carry the held row into `paused` — the #593 shape — so the cancel
    // has a real release to perform alongside its pushed ReleaseSlot.
    force_state(&store, &e1, ExecutionState::Paused);
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);

    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "dr2",
                CommandBody::Cancel {
                    work_id,
                    expected_work_version: 1,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );

    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    assert!(store.transact(|tx| tx.slot_holders()).unwrap().is_empty());
    let releases = release_records(&store, &e1);
    assert_eq!(
        releases.len(),
        1,
        "the transition emitted UpdateExecution + ReleaseSlot but the one release it performed is recorded once: {releases:?}"
    );
}

/// #593: the single-record rule is order-independent — applied
/// `[ReleaseSlot, terminal UpdateExecution]` records the release once,
/// just as the decide-order `[UpdateExecution, ReleaseSlot]` does.
#[test]
fn a_release_before_a_terminal_update_is_recorded_once() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ro1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);

    let mut e = read_execution(&store, &e1);
    let from = e.state.clone();
    e.state = ExecutionState::Failed;
    e.terminal_code = Some("setup".into());
    e.outcome = Some(Outcome {
        state: ExecutionState::Failed,
        code: Some("setup".into()),
        detail: None,
        evidence_refs: vec![],
        recorded_seq: 0,
    });
    apply_effects(
        &store,
        &[
            Effect::ReleaseSlot {
                execution_id: e1.clone(),
            },
            Effect::UpdateExecution {
                execution: e,
                expected_state: from,
            },
        ],
    );

    assert!(store.transact(|tx| tx.slot_holders()).unwrap().is_empty());
    let releases = release_records(&store, &e1);
    assert_eq!(
        releases.len(),
        1,
        "the pushed release freed the row and the bound release found none — still one record: {releases:?}"
    );
}

/// #593: no phantom records — a non-terminal update, and a release that
/// finds no held row, mint no `release_slot` record; the log records the
/// mutation, not the attempt.
#[test]
fn a_release_that_frees_nothing_mints_no_record() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("np1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();

    // A non-terminal update writes no synthetic release record, even
    // while a row is held.
    force_state(&store, &e1, ExecutionState::Running);
    assert!(release_records(&store, &e1).is_empty());

    // A release against an execution that holds no row frees nothing and
    // records nothing.
    let phantom = ExecutionId("e-never-held".into());
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: phantom.clone(),
        }],
    );
    assert!(release_records(&store, &phantom).is_empty());
}

/// #593: when the conflict-repair requeue admits cleanly, the released
/// `waiting` slot is re-claimed in the same transaction — exactly one
/// holder, still this Execution, so capacity does not drift.
#[test]
fn a_successful_conflict_repair_requeue_keeps_exactly_one_slot_holder() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ck1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(store.transact(|tx| tx.slot_holders()).unwrap().len(), 1);
    force_state(&store, &e1, ExecutionState::Waiting);

    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Mergeability {
                target: DiffTarget {
                    change: change(),
                    head: rev("h1"),
                    base: Some(rev("b1")),
                    target_revision: Some(rev("b1")),
                },
                state: workloop_core::mergeability::MergeabilityState::Conflicting,
                conflicting_paths: vec!["src/a.rs".into()],
                reason: None,
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Ready);
    let holders = store.transact(|tx| tx.slot_holders()).unwrap();
    assert_eq!(
        holders.len(),
        1,
        "release + re-claim keeps exactly one holder: {holders:?}"
    );
    assert_eq!(holders[0].0, e1);
}

/// A bare `resume` after a `fix` judgment requeues the judged role: the
/// recorded disposition outranks even an arm-recorded `Review`, because
/// dispatching the review first would seal a round the fix's judgment
/// never bound — the review loop that starved adopted Works (#574).
#[test]
fn resume_requeues_the_judged_fix_role() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rs1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(&store, "rs2", &work_id, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    let mut seeded = read_execution(&store, &e1);
    seeded.state = ExecutionState::Paused;
    seeded.next_role = Some(InvocationRole::Review);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: seeded,
            expected_state: ExecutionState::Queued,
        }],
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "rs3",
                CommandBody::Resume {
                    work_id: work_id.clone(),
                    expected_work_version: 3,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(
        e.next_role,
        Some(InvocationRole::Fix),
        "the recorded fix disposition routes the requeue"
    );

    // With no judgment on the current round, a recorded role survives:
    // the wiring is a disposition lookup, never an overwrite.
    let (work_id2, e2) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rs4"), NOW).unwrap());
    let mut seeded = read_execution(&store, &e2);
    seeded.state = ExecutionState::Paused;
    seeded.next_role = Some(InvocationRole::Review);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: seeded,
            expected_state: ExecutionState::Queued,
        }],
    );
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "rs5",
                CommandBody::Resume {
                    work_id: work_id2,
                    expected_work_version: 1,
                    execution_id: e2.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(
        read_execution(&store, &e2).next_role,
        Some(InvocationRole::Review)
    );
}

/// The sweep's level-triggered re-assessment reaches the findings gate
/// for an Execution already parked `waiting` when the findings were
/// recorded — the acceptance-DB wedge's self-heal path (#574).
#[test]
fn sweep_pauses_a_waiting_execution_with_undispositioned_findings() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sw1"), NOW).unwrap());
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["f1"]);
    force_state(&store, &e1, ExecutionState::Waiting);

    sweep(&store, &config(), NOW).unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.pause_reason.as_deref(),
        Some("review findings require human disposition")
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );
}

/// #574/G25 on the shape CV-1 hit it: the adopted Work's diff target
/// resolves through its recorded binding — `applied_opened_change`
/// returns the binding pair without an open receipt, and the head
/// falls back to the admission anchor — so the level-triggered
/// findings gate must reach it through that fallback, not the lane's
/// observation chain.
#[test]
fn sweep_pauses_a_waiting_adopted_execution_with_undispositioned_findings() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-sweep", 'a', "cr-1"), NOW).unwrap(),
    );
    seal_review(&store, &work_id, &hex40('a'), &["f1"]);
    force_state(&store, &e1, ExecutionState::Waiting);

    sweep(&store, &config(), NOW).unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.pause_reason.as_deref(),
        Some("review findings require human disposition")
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );
}

/// The findings gate is lane-independent: an adopted Work whose frozen
/// spec disabled `invariant_check` owes no check mint at all, yet
/// undispositioned findings still pause it — the gate runs ahead of
/// the lane flag, not inside it (#574, manifest-matching FIND-001).
#[test]
fn sweep_pauses_a_waiting_adopted_execution_without_invariant_lane() {
    let lane_off = WorkloopConfig {
        lanes: LanePolicy {
            invariant_check: false,
            ..LanePolicy::default()
        },
        ..config()
    };
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &lane_off, &adopt("ad-sweep-off", 'e', "cr-1"), NOW).unwrap(),
    );
    seal_review(&store, &work_id, &hex40('e'), &["f1"]);
    force_state(&store, &e1, ExecutionState::Waiting);

    sweep(&store, &lane_off, NOW).unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );
}

/// The unresolved-writer hold applies before the adopted branch's
/// gate: a live writer keeps both the findings pause and
/// `release_judgment` ineligible on the adopted shape (#574,
/// manifest-matching FIND-002).
#[test]
fn an_unresolved_writer_holds_the_adopted_findings_gate_and_release() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-hold", 'f', "cr-1"), NOW).unwrap(),
    );
    seal_review(&store, &work_id, &hex40('f'), &["f1"]);
    let mut live = recorded_invocation(&e1, "inv-ad-hold1");
    live.role = InvocationRole::Fix;
    apply_effects(&store, &[Effect::InsertInvocation { invocation: live }]);
    force_state(&store, &e1, ExecutionState::Waiting);

    // Undispositioned findings plus a live writer: the gate must hold
    // — pausing mid-write would strand the writer's own evidence.
    sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "a live writer holds the findings gate open"
    );

    // The judgment records fine over a live writer (`decide_judge`
    // gates on the round, not on writers), but the release it arms
    // stays ineligible until the writer resolves.
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(
                &store,
                "ad-hold2",
                &work_id,
                2,
                &hex40('f'),
                FindingChoice::Fix,
            ),
            NOW,
        )
        .unwrap(),
    );
    let d = handle_command(
        &store,
        &config(),
        &release_request("ad-hold3", &work_id, 3, &hex40('f')),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::Ineligible);
}

/// The `waiting` release reaches the adopted Work the same way: a
/// round sealed on the binding-derived target carries the judgment
/// `release_judgment` binds, and the judged `fix` outranks the
/// adopted Execution's arm-recorded `Review` (#574).
#[test]
fn release_judgment_requeues_a_waiting_adopted_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-rel", 'c', "cr-1"), NOW).unwrap(),
    );
    seal_review(&store, &work_id, &hex40('c'), &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(
                &store,
                "ad-rel2",
                &work_id,
                2,
                &hex40('c'),
                FindingChoice::Fix,
            ),
            NOW,
        )
        .unwrap(),
    );
    force_state(&store, &e1, ExecutionState::Waiting);

    accepted(
        &handle_command(
            &store,
            &config(),
            &release_request("ad-rel3", &work_id, 3, &hex40('c')),
            NOW,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(e.next_role, Some(InvocationRole::Fix));
    assert_eq!(e.waiting_reason, None);
}

/// CV-1's starvation shape exactly: the adopted Execution's recorded
/// role is `Review` — admitting a review first would seal a round the
/// `fix` judgment never bound — so a bare `resume` must requeue the
/// judged `fix`, and only while that judgment binds the current
/// target (#574).
#[test]
fn resume_on_an_adopted_work_requeues_the_judged_fix_role() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-resume", 'd', "cr-1"), NOW).unwrap(),
    );
    assert_eq!(
        read_execution(&store, &e1).next_role,
        Some(InvocationRole::Review),
        "the adopted Work's recorded role is the review arm's"
    );
    seal_review(&store, &work_id, &hex40('d'), &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config(),
            &judge_request(
                &store,
                "ad-resume2",
                &work_id,
                2,
                &hex40('d'),
                FindingChoice::Fix,
            ),
            NOW,
        )
        .unwrap(),
    );
    force_state(&store, &e1, ExecutionState::Paused);

    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "ad-resume3",
                CommandBody::Resume {
                    work_id: work_id.clone(),
                    expected_work_version: 3,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(
        e.next_role,
        Some(InvocationRole::Fix),
        "the judged fix outranks the adopted Work's recorded Review"
    );

    // With no judgment on the current round the recorded role
    // survives: the wiring is a disposition lookup, never an
    // overwrite.
    let (work_id2, e2) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-resume4", 'e', "cr-2"), NOW).unwrap(),
    );
    force_state(&store, &e2, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "ad-resume5",
                CommandBody::Resume {
                    work_id: work_id2,
                    expected_work_version: 1,
                    execution_id: e2.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(
        read_execution(&store, &e2).next_role,
        Some(InvocationRole::Review)
    );
}

// ---- Converge round 2: recording the Invocation consumes its request ----

fn pending_request_ids(store: &SqliteStore) -> Vec<String> {
    store
        .transact(|tx| {
            Ok(tx
                .pending_requests()?
                .into_iter()
                .map(|r| r.request_id)
                .collect::<Vec<_>>())
        })
        .unwrap()
}

/// `pending_requests` is the durable handoff `execution` scans on wake and
/// after restart. Recording the Invocation for a request is its consumption,
/// so that request must leave the pending list — and only it — keeping a
/// fresh request distinguishable from one already started.
#[test]
fn recording_an_invocation_consumes_only_its_request() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pc1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let consumed_id = format!("{}:inv:0", e1.0);
    assert_eq!(pending_request_ids(&store), vec![consumed_id.clone()]);

    // `execution` records the Invocation before launch — the consumption.
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-1".into()),
                    request_id: consumed_id.clone(),
                    execution_id: e1.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Prepared,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            },
            Effect::MarkRequestConsumed {
                request_id: consumed_id.clone(),
            },
        ],
    );
    assert!(
        pending_request_ids(&store).is_empty(),
        "a request whose Invocation was recorded must not stay pending"
    );
    assert_eq!(
        store
            .transact(|tx| tx.invocations_for_execution(&e1))
            .unwrap()
            .len(),
        1,
        "the recorded Invocation survives for reconciliation by request ID"
    );

    // The next admission saves a fresh request; the handoff must offer it
    // while still withholding the consumed one.
    force_state(&store, &e1, ExecutionState::Queued);
    apply_effects(
        &store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW + 10)?.is_some());
            Ok(())
        })
        .unwrap();
    assert_eq!(
        pending_request_ids(&store),
        vec![format!("{}:inv:1", e1.0)],
        "only the fresh request is pending; the consumed one stays consumed"
    );
}

/// The consumption mark matches by request ID; an Invocation whose request
/// row is absent must still record (no aborted write) and must not disturb
/// the request that is genuinely pending.
#[test]
fn recording_an_invocation_without_a_request_row_leaves_pending_alone() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pc2"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-orphan".into()),
                    request_id: format!("{}:inv:ghost", e1.0),
                    execution_id: e1.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            },
            Effect::MarkRequestConsumed {
                request_id: format!("{}:inv:ghost", e1.0),
            },
        ],
    );
    assert_eq!(
        pending_request_ids(&store),
        vec![format!("{}:inv:0", e1.0)],
        "the unmatched Invocation leaves the real request pending"
    );
}

// ---- docs/v0.1.md Commands row: payload-change conflict for every kind ----

/// The Commands matrix says "Idempotent replay of every accepted Command; a
/// payload change under the same key yields `idempotency_conflict`". Replay
/// of the accepted decision is covered per kind above; this proves the
/// payload-change half for every `CommandBody` kind — the digest is compared
/// before any Command-specific validation, so a mutated body under a stored
/// key must reject as `idempotency_conflict` without reaching `decide`, and
/// the conflicting payload itself replays its stored conflict decision.
#[test]
fn every_command_kind_conflicts_on_a_payload_change_under_the_same_key() {
    /// A distinguishing payload edit per Command kind.
    fn mutate(body: &mut CommandBody) {
        match body {
            CommandBody::Submit { intent, .. } | CommandBody::Adopt { intent, .. } => {
                *intent = "different intent".into()
            }
            CommandBody::ClaimResources { ttl_seconds, .. } => *ttl_seconds += 1,
            CommandBody::ReleaseResources { resources } => {
                resources.push(WriteResource::Branch {
                    repository: repo(),
                    branch: "wip/other".into(),
                });
            }
            CommandBody::Retry {
                expected_work_version,
                ..
            }
            | CommandBody::Resume {
                expected_work_version,
                ..
            }
            | CommandBody::Cancel {
                expected_work_version,
                ..
            } => *expected_work_version = 99,
            CommandBody::Acknowledge { attention_id, .. } => *attention_id = "att-other".into(),
            CommandBody::JudgeFindings { decisions, .. } => decisions.push(FindingDecision {
                occurrence_id: "occ-other".into(),
                choice: FindingChoice::Wait,
                rationale: None,
            }),
            CommandBody::ReleaseJudgment { expected_head, .. } => *expected_head = rev("h2"),
        }
    }

    let pair = |original: CommandRequest| {
        let mut mutant = original.clone();
        mutate(&mut mutant.body);
        (original, mutant)
    };

    // One case per CommandBody kind: a store where the original is Accepted.
    let mut cases: Vec<(&str, SqliteStore, CommandRequest, CommandRequest)> = Vec::new();
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (original, mutant) = pair(submit("mx-submit"));
        cases.push(("submit", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (original, mutant) = pair(req(
            "mx-claim",
            CommandBody::ClaimResources {
                resources: vec![branch_res()],
                ttl_seconds: 60,
            },
        ));
        cases.push(("claim_resources", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        accepted(
            &handle_command(
                &store,
                &config(),
                &req(
                    "mx-release-seed",
                    CommandBody::ClaimResources {
                        resources: vec![branch_res()],
                        ttl_seconds: 60,
                    },
                ),
                NOW,
            )
            .unwrap(),
        );
        let (original, mutant) = pair(req(
            "mx-release",
            CommandBody::ReleaseResources {
                resources: vec![branch_res()],
            },
        ));
        cases.push(("release_resources", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, e1) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-retry-seed"), NOW).unwrap(),
        );
        force_state(&store, &e1, ExecutionState::Failed);
        let (original, mutant) = pair(req(
            "mx-retry",
            CommandBody::Retry {
                work_id,
                expected_work_version: 1,
                expected_execution_id: e1,
            },
        ));
        cases.push(("retry", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, e1) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-resume-seed"), NOW).unwrap(),
        );
        force_state(&store, &e1, ExecutionState::Paused);
        let (original, mutant) = pair(req(
            "mx-resume",
            CommandBody::Resume {
                work_id,
                expected_work_version: 1,
                execution_id: e1,
            },
        ));
        cases.push(("resume", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, _) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-cancel-seed"), NOW).unwrap(),
        );
        let (original, mutant) = pair(req(
            "mx-cancel",
            CommandBody::Cancel {
                work_id,
                expected_work_version: 1,
                execution_id: None,
            },
        ));
        cases.push(("cancel", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, e1) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-ack-seed"), NOW).unwrap(),
        );
        // A paused Execution derives an Attention id the original may name.
        force_state(&store, &e1, ExecutionState::Paused);
        let (original, mutant) = pair(req(
            "mx-ack",
            CommandBody::Acknowledge {
                work_id: Some(work_id.clone()),
                expected_work_version: Some(1),
                attention_id: store
                    .transact(|tx| {
                        let workloop_core::projection::QueryResult::Found { value, .. } =
                            workloop_core::projection::work_detail(tx, &work_id, NOW)?
                        else {
                            panic!("work must exist");
                        };
                        Ok(value.attention[0].attention_id.clone())
                    })
                    .unwrap(),
            },
        ));
        cases.push(("acknowledge", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, _) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-judge-seed"), NOW).unwrap(),
        );
        seed_change(&store, &work_id, "h1", NOW);
        seal_review(&store, &work_id, "h1", &["f1"]);
        let (original, mutant) = pair(judge_request(
            &store,
            "mx-judge",
            &work_id,
            2,
            "h1",
            FindingChoice::Fix,
        ));
        cases.push(("judge_findings", store, original, mutant));
    }
    {
        let store = SqliteStore::in_memory(1).unwrap();
        let (work_id, e1) = accepted_with_execution(
            &handle_command(&store, &config(), &submit("mx-rj-seed"), NOW).unwrap(),
        );
        force_state(&store, &e1, ExecutionState::Paused);
        seed_change(&store, &work_id, "h1", NOW);
        seal_review(&store, &work_id, "h1", &["f1"]);
        accepted(
            &handle_command(
                &store,
                &config(),
                &judge_request(
                    &store,
                    "mx-rj-judge",
                    &work_id,
                    2,
                    "h1",
                    FindingChoice::Accept,
                ),
                NOW,
            )
            .unwrap(),
        );
        let (original, mutant) = pair(release_request("mx-release-judgment", &work_id, 3, "h1"));
        cases.push(("release_judgment", store, original, mutant));
    }
    assert_eq!(cases.len(), 9, "one case per CommandBody kind");

    for (label, store, original, mutant) in cases {
        let first = handle_command(&store, &config(), &original, NOW).unwrap();
        assert!(
            matches!(first, CommandDecision::Accepted { .. }),
            "{label}: the original must be accepted, got {first:?}"
        );
        let seq_before = store.transact(|tx| tx.last_seq()).expect("read last_seq");
        let conflict = handle_command(&store, &config(), &mutant, NOW).unwrap();
        assert_eq!(
            reject_reason(&conflict),
            RejectionCode::IdempotencyConflict,
            "{label}"
        );
        let seq_after = store.transact(|tx| tx.last_seq()).expect("read last_seq");
        assert_eq!(
            seq_before, seq_after,
            "{label}: a conflict rejection allocates no new sequence"
        );
        let replay = handle_command(&store, &config(), &mutant, NOW).unwrap();
        assert_eq!(
            serde_json::to_string(&conflict).unwrap(),
            serde_json::to_string(&replay).unwrap(),
            "{label}: the conflicting payload replays its stored conflict decision"
        );
    }
}

// ---- Head coverage: cancel versions, judgment replay surface,
// launch refusal, and work-scoped completion evidence ----

#[test]
fn cancel_noop_reports_the_stored_version() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("n1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    // ready → stopping bumps the version once.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "n2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Stopping);
    // A repeated cancel while already stopping is an accepted no-op: it
    // reports the stored version, never one the commit did not produce.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "n3",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 2,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    match &d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(*work_version, Some(2));
        }
        other => panic!("expected accepted no-op, got {other:?}"),
    }
    let stored = store.transact(|tx| tx.work(&work_id)).unwrap().unwrap();
    assert_eq!(stored.version, 2, "a no-op produced no version bump");
}
/// Regression (#576, v0.4 acceptance r4): a cancel accepted while the
/// Execution is `stopping` under a recorded repair-pause desire is not
/// a no-op — the contract's idempotent no-op covers only the
/// desired=cancel/fail stops already in flight. The operator's kill
/// overrides the in-flight stop: the decision records `desired=cancel`
/// and retires the Work's `pending` host intents in the same
/// transaction, so the writer-gone settle lands `cancelled` — never
/// `paused` with live writes a later drain (post-restart included)
/// fires under the Execution's identity.
#[test]
fn cancel_during_repair_stop_records_cancel_and_retires_pending_intents() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rs1"), NOW).unwrap());
    // Admission reserves workspace + branch and takes the slot — the
    // holdings the cancelled settle must release.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some(),
                "admission reserves workspace + branch"
            );
            Ok(())
        })
        .unwrap();
    // Park the Execution mid-stop on a repair desire — what
    // `pause_for_repair` records while writer-stop proof is pending.
    let mut parked = read_execution(&store, &e1);
    let from = parked.state.clone();
    parked.state = ExecutionState::Stopping;
    parked.desired_action = Some(DesiredAction::Pause);
    parked.pause_reason = Some("fix_budget_exhausted".into());
    parked.repair_prerequisites = vec![RepairPrerequisite::OperatorDecision];
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: parked,
            expected_state: from,
        }],
    );
    // A `pending` write minted before the stop — the republish push a
    // repair hold parks on — plus the pause's own requeue schedule.
    apply_effects(
        &store,
        &[
            Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-rs-pending".into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", work_id.0),
                        produced: rev("produced-d04"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Pending,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            },
            Effect::InsertRecoveryIntent {
                intent: RecoveryIntent {
                    intent_id: "ri-rs".into(),
                    work_id: work_id.clone(),
                    execution_id: Some(e1.clone()),
                    kind: "requeue".into(),
                    due_at_unix_seconds: 0,
                    generation: 0,
                    evidence_basis: "fix_budget_exhausted".into(),
                    state: RecoveryIntentState::Pending,
                    retirement_reason: None,
                    retirement_generation: None,
                    scheduled_seq: 0,
                },
            },
        ],
    );
    // The operator cancels while the stop is still in flight — a real
    // transition, not a swallowed no-op: `desired=cancel` records with
    // a version bump and the unattempted write tombstones with the
    // decision, never waiting for the terminal record.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "rs2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    match &d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(*work_version, Some(2), "the override commits a new version");
        }
        other => panic!("expected accepted, got {other:?}"),
    }
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Stopping);
    assert_eq!(
        e.desired_action,
        Some(DesiredAction::Cancel),
        "the operator's kill overrides the in-flight repair stop"
    );
    let status_of = |action_id: &str| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .find(|i| i.action_id == action_id)
                    .map(|i| i.status))
            })
            .unwrap()
            .expect("intent exists")
    };
    assert_eq!(
        status_of("act-rs-pending"),
        HostActionStatus::Retired {
            reason: "execution_terminal".into()
        },
        "the unattempted write is tombstoned with the cancel decision"
    );
    // The window the override creates: between the recorded cancel and
    // writer-stop proof the Execution is still `stopping`. A due
    // recovery pass must hold the pause's requeue schedule — firing it
    // mid-stop would be the same leak class this fix closes.
    fire_due_recovery(&store, NOW);
    let held = store
        .transact(|tx| {
            Ok(tx
                .recovery_intents()?
                .into_iter()
                .find(|i| i.intent_id == "ri-rs")
                .map(|i| i.state))
        })
        .unwrap()
        .expect("recovery intent exists");
    assert_eq!(
        held,
        RecoveryIntentState::Pending,
        "the stopping window holds the requeue intent"
    );
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Stopping,
        "a held recovery pass does not disturb the in-flight stop"
    );
    // Writer-stop proof lands the recorded desire — `cancelled`, never
    // `paused` holding live writes.
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::ProcessState {
                invocation_id: InvocationId("inv-rs".into()),
                process_identity: "1@1".into(),
                state: ProcessStateFact::Exited,
                exit_code: Some(0),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Cancelled);
    assert_eq!(e.terminal_code.as_deref(), Some("cancelled"));
    // The cancelled settle releases what admission reserved and held.
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "the cancelled settle releases the retained reservations"
    );
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "the cancelled settle frees the held slot"
    );
    // Post-restart drain safety: the retired write resolves at the
    // gate — it can never fire under the dead Execution's identity.
    assert_eq!(
        gate_intent_write(&store, &work_id, "act-rs-pending", true).unwrap(),
        IntentWriteGate::Resolve
    );
    // The pause's own requeue schedule is tombstoned terminal — it can
    // never requeue the cancelled Execution.
    fire_due_recovery(&store, NOW);
    let intent = store
        .transact(|tx| {
            Ok(tx
                .recovery_intents()?
                .into_iter()
                .find(|i| i.intent_id == "ri-rs"))
        })
        .unwrap()
        .expect("recovery intent exists");
    assert_eq!(intent.state, RecoveryIntentState::Retired);
}
/// Contract: a cancel accepted while the Execution is `stopping` under
/// a recorded `fail` desire is an idempotent no-op — the failure cause
/// is retained and the stop continues (lifecycle.md). `pending` writes
/// stay live until the terminal record: the drain's gate refuses them
/// under the non-live parent, so the writer-gone settle retires them
/// in the same commit rather than draining them (#453).
#[test]
fn cancel_during_fail_stop_is_idempotent_noop() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("fs1"), NOW).unwrap());
    let mut parked = read_execution(&store, &e1);
    parked.state = ExecutionState::Stopping;
    parked.desired_action = Some(DesiredAction::Fail);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: parked,
            expected_state: ExecutionState::Queued,
        }],
    );
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-fs-pending".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("produced-f00"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );
    let d = handle_command(
        &store,
        &config(),
        &req(
            "fs2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    match &d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(
                *work_version,
                Some(1),
                "an idempotent no-op reports the stored version"
            );
        }
        other => panic!("expected accepted no-op, got {other:?}"),
    }
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.desired_action,
        Some(DesiredAction::Fail),
        "the recorded failure cause is retained"
    );
    assert_eq!(
        store
            .transact(|tx| tx.work(&work_id))
            .unwrap()
            .unwrap()
            .version,
        1,
        "a no-op produced no version bump"
    );
    let status = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .find(|i| i.action_id == "act-fs-pending")
                .map(|i| i.status))
        })
        .unwrap()
        .expect("intent exists");
    assert_eq!(
        status,
        HostActionStatus::Pending,
        "outstanding effects drain before the terminal record under desired=fail"
    );
}
/// Regression (#453 verdict): a `pending` intent under a `stopping`
/// Execution with a recorded `fail` desire can never be attempted —
/// the drain's admission gate refuses it under the non-live parent —
/// so it must not defer the writer-gone settle. The terminal commit
/// lands `failed`, retires the unattempted intent in the same
/// transaction, and releases the slot/reservations/claims
/// (lifecycle.md rule 6); deferring on it would wedge the Execution
/// in `stopping` forever.
#[test]
fn fail_stop_settles_and_retires_an_unattemptable_pending_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("fw1"), NOW).unwrap());
    // Admission reserves workspace + branch and takes the slot — the
    // holdings the failed settle must release.
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some(),
                "admission reserves workspace + branch"
            );
            Ok(())
        })
        .unwrap();
    // The exhaustion-stop shape: `stopping` + `desired=fail` as the
    // runtime-limit/automatic-time sweep records it — unlike a cancel
    // decision, that transition does not retire `pending` intents.
    let mut parked = read_execution(&store, &e1);
    let from = parked.state.clone();
    parked.state = ExecutionState::Stopping;
    parked.desired_action = Some(DesiredAction::Fail);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: parked,
            expected_state: from,
        }],
    );
    apply_effects(
        &store,
        &[
            Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-fw-pending".into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", work_id.0),
                        produced: rev("produced-f0w"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Pending,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            },
            // An active issue claim the failed settle must release.
            Effect::InsertIssueClaims {
                work_id: work_id.clone(),
                issues: vec![issue(453)],
            },
        ],
    );
    // Writer-stop proof: the only outstanding intent is a `pending`
    // write the drain can never attempt under the non-live parent —
    // nothing defers the recorded failure.
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::ProcessState {
                invocation_id: InvocationId("inv-fw".into()),
                process_identity: "1@1".into(),
                state: ProcessStateFact::Exited,
                exit_code: Some(0),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Failed,
        "an unattemptable pending intent never wedges the settle"
    );
    assert_eq!(e.terminal_code.as_deref(), Some("stopped"));
    let status = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .find(|i| i.action_id == "act-fw-pending")
                .map(|i| i.status))
        })
        .unwrap();
    assert_eq!(
        status,
        Some(HostActionStatus::Retired {
            reason: "execution_terminal".into()
        }),
        "the terminal commit retires the unattempted write (rule 6)"
    );
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "the failed settle releases the retained reservations"
    );
    assert!(
        store.transact(|tx| tx.slot_holders()).unwrap().is_empty(),
        "the failed settle frees the held slot"
    );
    assert_eq!(
        store.transact(|tx| tx.issue_claim(&issue(453))).unwrap(),
        None,
        "the failed settle releases the Work's issue claims"
    );
}
/// A repeat cancel while the first cancel's stop is still resolving is
/// the same contractual idempotent no-op as `desired=fail`: no version
/// bump, and the recorded `cancel` desire is retained (lifecycle.md).
#[test]
fn cancel_during_cancel_stop_is_idempotent_noop() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cs1"), NOW).unwrap());
    let mut parked = read_execution(&store, &e1);
    parked.state = ExecutionState::Stopping;
    parked.desired_action = Some(DesiredAction::Cancel);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: parked,
            expected_state: ExecutionState::Queued,
        }],
    );
    let d = handle_command(
        &store,
        &config(),
        &req(
            "cs2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    match &d {
        CommandDecision::Accepted { work_version, .. } => {
            assert_eq!(
                *work_version,
                Some(1),
                "a repeat cancel is an idempotent no-op"
            );
        }
        other => panic!("expected accepted no-op, got {other:?}"),
    }
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.desired_action,
        Some(DesiredAction::Cancel),
        "the in-flight cancel's desire is retained"
    );
}
/// An `unknown{attempt_started}` intent — an effect that may already
/// have landed — is never tombstoned by the cancel: it stays
/// reconcilable and keeps the terminal settle deferred until its
/// receipt lands (lifecycle.md rule 6).
#[test]
fn cancel_during_repair_stop_keeps_unknown_reconcilable() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uk1"), NOW).unwrap());
    let mut parked = read_execution(&store, &e1);
    parked.state = ExecutionState::Stopping;
    parked.desired_action = Some(DesiredAction::Pause);
    parked.pause_reason = Some("fix_budget_exhausted".into());
    parked.repair_prerequisites = vec![RepairPrerequisite::OperatorDecision];
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: parked,
            expected_state: ExecutionState::Queued,
        }],
    );
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-uk-inflight".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("produced-a1"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Unknown {
                    reason: "attempt_started".into(),
                },
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );
    let d = handle_command(
        &store,
        &config(),
        &req(
            "uk2",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 1,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    let e = read_execution(&store, &e1);
    assert_eq!(e.desired_action, Some(DesiredAction::Cancel));
    let status_of = |action_id: &str| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .find(|i| i.action_id == action_id)
                    .map(|i| i.status))
            })
            .unwrap()
            .expect("intent exists")
    };
    assert_eq!(
        status_of("act-uk-inflight"),
        HostActionStatus::Unknown {
            reason: "attempt_started".into()
        },
        "a possibly-landed effect stays reconcilable — never retired"
    );
    let exit = || Observation {
        delivery: None,
        subject_work_id: None,
        subject_execution_id: Some(e1.clone()),
        fact: ObservationFact::ProcessState {
            invocation_id: InvocationId("inv-uk".into()),
            process_identity: "1@1".into(),
            state: ProcessStateFact::Exited,
            exit_code: Some(0),
        },
        observed_unix_seconds: NOW,
    };
    // Writer-stop proof arrives, but the outstanding effect defers the
    // terminal settle — a cancellation is not recorded while a write
    // may still be reconciled.
    workloop_core::work::handle_observation(&store, &config(), &exit(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Stopping,
        "the terminal record waits on the outstanding effect"
    );
    apply_effects(
        &store,
        &[Effect::UpdateHostActionIntent {
            action_id: "act-uk-inflight".into(),
            status: HostActionStatus::Applied,
            authenticated_actor: Some(publisher()),
            effects: vec![],
        }],
    );
    workloop_core::work::handle_observation(&store, &config(), &exit(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Cancelled,
        "the reconciled effect lets the recorded cancel settle"
    );
}
#[test]
fn cancel_queued_releases_the_resumed_executions_reservations() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("n4"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    // Pause retains the workspace/branch claims; resume requeues the
    // Execution still holding them.
    force_state(&store, &e1, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "n5",
                CommandBody::Resume {
                    work_id: work_id.clone(),
                    expected_work_version: 1,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
    // Cancelling the requeued Execution must release its retained claims —
    // execution-held reservations have no TTL.
    let d = handle_command(
        &store,
        &config(),
        &req(
            "n6",
            CommandBody::Cancel {
                work_id: work_id.clone(),
                expected_work_version: 2,
                execution_id: None,
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Cancelled);
    let reservations = store.transact(|tx| tx.reservations()).unwrap();
    assert!(
        reservations.is_empty(),
        "cancelled execution released its reservations"
    );
    let slots = store.transact(|tx| tx.slot_holders()).unwrap();
    assert!(
        slots.is_empty(),
        "cancelled execution released its capacity slot"
    );
}
#[test]
fn judgments_bind_to_the_recorded_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("j1"), NOW).unwrap());
    let judge = |key: &str, head: &str, version: u64| {
        handle_command(
            &store,
            &config(),
            &req(
                key,
                CommandBody::JudgeFindings {
                    work_id: work_id.clone(),
                    expected_work_version: version,
                    expected_head: rev(head),
                    decisions: occurrence_ids(&store, &work_id)
                        .into_iter()
                        .map(|occurrence_id| FindingDecision {
                            occurrence_id,
                            choice: FindingChoice::Accept,
                            rationale: Some("accepted".into()),
                        })
                        .collect(),
                },
            ),
            NOW,
        )
        .unwrap()
    };
    let release = |key: &str, head: &str, version: u64| {
        handle_command(
            &store,
            &config(),
            &release_request(key, &work_id, version, head),
            NOW,
        )
        .unwrap()
    };
    // Nothing observed to judge against: an unverifiable head is a
    // source-unavailable rejection, not a stale one.
    assert_eq!(
        reject_reason(&judge("j2", "sha-x", 1)),
        RejectionCode::SourceUnavailable
    );
    seed_change(&store, &work_id, "sha-x", NOW);
    // A judgment for a different head than the recorded one is stale.
    assert_eq!(
        reject_reason(&judge("j3", "sha-old", 1)),
        RejectionCode::StaleHead
    );
    // The current-head judgment is recorded against the sealed round.
    seal_review(&store, &work_id, "sha-x", &["f1"]);
    accepted(&judge("j4", "sha-x", 2));
    force_state(&store, &e1, ExecutionState::Paused);
    // The head moved under the recorded judgment: releasing it is stale.
    seed_head(&store, &work_id, "sha-y", NOW + 10);
    assert_eq!(
        reject_reason(&release("j5", "sha-x", 3)),
        RejectionCode::StaleHead
    );
    // The new head has no sealed round yet — the recorded round is for the
    // old target, so the gate stays shut as stale.
    assert_eq!(
        reject_reason(&release("j6", "sha-y", 3)),
        RejectionCode::StaleHead
    );
    // A sealed round and judgment on the current head lets release
    // requeue the Execution.
    seal_review(&store, &work_id, "sha-y", &["f2"]);
    accepted(&judge("j7", "sha-y", 4));
    accepted(&release("j8", "sha-y", 5));
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);
}
#[test]
fn repeated_idempotency_conflict_replays_the_saved_decision() {
    let store = SqliteStore::in_memory(1).unwrap();
    handle_command(&store, &config(), &submit("k9"), NOW).unwrap();
    let mut other = submit("k9");
    if let CommandBody::Submit { intent, .. } = &mut other.body {
        *intent = "different intent".into();
    }
    let first = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(reject_reason(&first), RejectionCode::IdempotencyConflict);
    // The identical conflict delivered again must replay the durable
    // conflict decision, not hit the decision-table uniqueness index.
    let second = handle_command(&store, &config(), &other, NOW).unwrap();
    assert_eq!(
        serde_json::to_string(&first).unwrap(),
        serde_json::to_string(&second).unwrap()
    );
}
#[test]
fn resumed_execution_reuses_its_own_reservations() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rr1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    // A paused Execution retains its workspace/branch claims and its
    // invocation counter; resume requeues the same Execution.
    force_state(&store, &e1, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "rr2",
                CommandBody::Resume {
                    work_id,
                    expected_work_version: 1,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some(),
                "self-held reservations must not defer re-admission"
            );
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Ready);
    assert_eq!(e.invocations_used, 2);
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 2, "one durable request per attempt");
    assert_ne!(requests[0].request_id, requests[1].request_id);
}
#[test]
fn invocation_budget_exhaustion_is_a_committed_failure() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.budget.max_invocations = 1;
    let (work_id, e1) =
        accepted_with_execution(&handle_command(&store, &cfg, &submit("b1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &cfg, &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Paused);
    accepted(
        &handle_command(
            &store,
            &cfg,
            &req(
                "b2",
                CommandBody::Resume {
                    work_id,
                    expected_work_version: 1,
                    execution_id: e1.clone(),
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &cfg, &e1, NOW)?.is_none());
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invocation_budget_exhausted")
    );
}
// ---- Observations: launch refusal (docs/lifecycle.md: `ready` → paused) ----

fn recorded_invocation(eid: &ExecutionId, id: &str) -> Invocation {
    Invocation {
        id: InvocationId(id.into()),
        request_id: format!("{}:inv:0", eid.0),
        execution_id: eid.clone(),
        role: InvocationRole::Coding,
        state: InvocationState::Prepared,
        process_identity: None,
        required_artifacts: vec![],
        evidence_refs: vec![],
        descendants: vec![],
    }
}

/// The invariant lane's own durable record: a completed read-only
/// check Invocation after the producing one — the publish gate and
/// completion both require it.
fn recorded_check_invocation(eid: &ExecutionId, id: &str) -> Invocation {
    Invocation {
        id: InvocationId(id.into()),
        request_id: format!("{}:inv:check", eid.0),
        execution_id: eid.clone(),
        role: InvocationRole::InvariantCheck,
        state: InvocationState::Done,
        process_identity: None,
        required_artifacts: vec![],
        evidence_refs: vec![],
        descendants: vec![],
    }
}

/// The check Invocation's own process evidence: the publish and
/// completion gates count only a proven `Exited{0}` — a `Done` record
/// alone is resolved-but-unproven.
fn check_exit_observation(eid: &ExecutionId, check_id: &str) -> Observation {
    Observation {
        delivery: None,
        subject_work_id: None,
        subject_execution_id: Some(eid.clone()),
        fact: ObservationFact::ProcessState {
            invocation_id: InvocationId(check_id.into()),
            process_identity: String::new(),
            state: ProcessStateFact::Exited,
            exit_code: Some(0),
        },
        observed_unix_seconds: NOW,
    }
}

fn launch_refused(store: &SqliteStore, eid: &ExecutionId, invocation_id: &InvocationId) {
    workloop_core::work::handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::LaunchRefused {
                invocation_id: invocation_id.clone(),
                reason: "spawn refused before any process existed".into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}
#[test]
fn launch_refused_parks_a_ready_execution_and_resolves_the_invocation() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("lr1"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let inv = recorded_invocation(&e1, "inv-lr1");
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    launch_refused(&store, &e1, &inv.id);

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.pause_reason.as_deref(),
        Some("repair: launch refused before spawn")
    );
    let (holders, reservations, invs) = store
        .transact(|tx| {
            Ok((
                tx.slot_holders()?.len(),
                tx.reservations()?.len(),
                tx.invocations_for_execution(&e1)?,
            ))
        })
        .unwrap();
    assert_eq!(holders, 0, "the slot is released for repair");
    assert_eq!(
        reservations, 2,
        "writer reservations stay held while paused"
    );
    assert_eq!(invs[0].state, InvocationState::Abandoned, "no process ran");
}

#[test]
fn late_launch_refusal_never_overwrites_a_stopping_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("lr2"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    let inv = recorded_invocation(&e1, "inv-lr2");
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    // Cancel wins the race with the spawn attempt.
    accepted(
        &handle_command(
            &store,
            &config(),
            &req(
                "lr2-cancel",
                CommandBody::Cancel {
                    work_id: w.clone(),
                    expected_work_version: 1,
                    execution_id: None,
                },
            ),
            NOW,
        )
        .unwrap(),
    );
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Stopping);

    launch_refused(&store, &e1, &inv.id);

    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Stopping,
        "a late refusal must not park a stopping Execution in paused"
    );
    assert_eq!(e.desired_action, Some(DesiredAction::Cancel));
    let (holders, invs) = store
        .transact(|tx| Ok((tx.slot_holders()?.len(), tx.invocations_for_execution(&e1)?)))
        .unwrap();
    assert_eq!(holders, 1, "the slot stays held until the stop settles");
    assert_eq!(
        invs[0].state,
        InvocationState::Abandoned,
        "the refusal still resolves the never-started writer"
    );
}

#[test]
fn late_launch_refusal_never_resurrects_a_terminal_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("lr3"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Cancelled);

    launch_refused(&store, &e1, &InvocationId("inv-lr3".into()));

    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Cancelled,
        "a terminal Execution is not resurrected to paused"
    );
    assert_eq!(e.terminal_code.as_deref(), Some("setup"));
    assert!(e.outcome.is_some(), "the recorded outcome survives");
}

/// Seed `next_role` the way a `fix` disposition's release judgment
/// leaves it, then run the ordinary admission seam.
fn admit_judged_role(
    store: &SqliteStore,
    config: &WorkloopConfig,
    eid: &ExecutionId,
    role: InvocationRole,
) {
    let mut seeded = read_execution(store, eid);
    seeded.next_role = Some(role);
    apply_effects(
        store,
        &[Effect::UpdateExecution {
            execution: seeded.clone(),
            expected_state: seeded.state.clone(),
        }],
    );
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, config, eid, NOW)?.is_some(),
                "the judged role admits"
            );
            Ok(())
        })
        .unwrap();
}

/// The supervisor abandons a refused Invocation in its own transaction
/// before reporting `LaunchRefused` — the refusal observation always
/// lands on an already-resolved writer.
fn abandon_invocation(store: &SqliteStore, invocation: &Invocation) {
    let mut next = invocation.clone();
    next.state = InvocationState::Abandoned;
    apply_effects(
        store,
        &[Effect::UpdateInvocation {
            invocation: next,
            expected_state: invocation.state.clone(),
        }],
    );
}

/// A launch proven never to have spawned hands back the role-scoped
/// account the attempt's admission charged: the Work-wide fix account
/// refunds so a re-issued dispatch is charged exactly once, while the
/// minted request still counts against the invocation-attempt bound.
/// Issue #447.
#[test]
fn launch_refused_refunds_the_fix_account() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("lr-fix"), NOW).unwrap());
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Ready);
    assert_eq!(e.invocations_used, 1);
    assert_eq!(e.next_role, None, "admission consumed the judged role");
    let refused_rid = format!("{}:inv:0", e1.0);
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests[0].role, InvocationRole::Fix);
    assert_eq!(requests[0].request_id, refused_rid);
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "admission charged the fix account"
    );

    let mut inv = recorded_invocation(&e1, "inv-lr-fix");
    inv.role = InvocationRole::Fix;
    inv.request_id = refused_rid.clone();
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    // The supervisor abandons the refused Invocation in its own
    // transaction before the refusal observation lands.
    abandon_invocation(&store, &inv);
    launch_refused(&store, &e1, &inv.id);

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.invocations_used, 1,
        "the minted request still counts against the attempt bound"
    );
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 0,
        "a launch that never spawned refunds the fix account"
    );

    // A second, distinct refusal delivery on the paused Execution is a
    // no-op — the refund cannot decrement twice.
    let mut dup = recorded_invocation(&e1, "inv-lr-fix-dup");
    dup.role = InvocationRole::Fix;
    dup.request_id = format!("{}:inv:dup", e1.0);
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: dup.clone(),
        }],
    );
    launch_refused(&store, &e1, &dup.id);
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 0,
        "a refusal landing on a paused Execution refunds nothing more"
    );
}

/// The refused attempt's recorded role re-arms as `next_role`, so a
/// `resume` re-issues the judged role — a Fix pinned to the produced
/// head — instead of degrading to a Coding request pinned to base.
/// Issue #448.
#[test]
fn launch_refused_rearms_the_judged_role_for_resume() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("lr-role"), NOW).unwrap());
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    let refused_rid = format!("{}:inv:0", e1.0);

    let mut inv = recorded_invocation(&e1, "inv-lr-role");
    inv.role = InvocationRole::Fix;
    inv.request_id = refused_rid.clone();
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    abandon_invocation(&store, &inv);
    launch_refused(&store, &e1, &inv.id);

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.next_role,
        Some(InvocationRole::Fix),
        "the refused attempt's role re-arms for resume"
    );

    // Resume re-issues the judged role: the fresh request is a Fix and
    // the account is charged exactly once for it — the cascading
    // Coding request pinned to base never happens.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "lr-role-resume",
            CommandBody::Resume {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the resumed Execution readmits"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    let reissued = requests
        .iter()
        .find(|r| r.request_id != refused_rid)
        .expect("a fresh request was minted");
    assert_eq!(
        reissued.role,
        InvocationRole::Fix,
        "resume re-issues the judged role, not Coding"
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.invocations_used, 2,
        "the re-issue counts as a new attempt"
    );
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "the re-issued dispatch charges the refunded account once"
    );
}

/// The same refund for a refused dispatch: the request was minted but
/// never materialized a body, so its role's charge comes back.
#[test]
fn dispatch_refused_refunds_the_judged_role() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("dr-fix"), NOW).unwrap());
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    let refused_rid = format!("{}:inv:0", e1.0);
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(usage.fix_invocations_used, 1);

    workloop_core::work::handle_observation(
        &store,
        &config,
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::DispatchRefused {
                request_id: refused_rid.clone(),
                code: "request.body_missing".into(),
                detail: "no durable v2 request body".into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.next_role,
        Some(InvocationRole::Fix),
        "the refused request's role re-arms for resume"
    );
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 0,
        "a refused materialization refunds the request's charge"
    );

    // Resume re-issues the judged role here too — a dispatch refusal
    // is the same refused attempt, so the fresh request is a Fix.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "dr-fix-resume",
            CommandBody::Resume {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the resumed Execution readmits"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    let reissued = requests
        .iter()
        .find(|r| r.request_id != refused_rid)
        .expect("a fresh request was minted");
    assert_eq!(
        reissued.role,
        InvocationRole::Fix,
        "resume re-issues the judged role, not Coding"
    );
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "the re-issued dispatch charges the refunded account once"
    );
}

/// The review-round ledger refunds on a refused dispatch the same way:
/// the refused review request burns no round and its role re-arms.
#[test]
fn dispatch_refused_refunds_the_review_round_ledger() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(3, 1);
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("dr-rv"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued_role(
                    tx,
                    &config,
                    &e1,
                    InvocationRole::Review,
                    NOW
                )?
                .is_some()
            );
            Ok(())
        })
        .unwrap();
    let refused_rid = format!("{}:inv:0", e1.0);
    assert_eq!(read_execution(&store, &e1).review_rounds_used, 1);

    workloop_core::work::handle_observation(
        &store,
        &config,
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::DispatchRefused {
                request_id: refused_rid,
                code: "request.body_missing".into(),
                detail: "no durable v2 request body".into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.review_rounds_used, 0,
        "a refused dispatch refunds the review round"
    );
    assert_eq!(e.next_role, Some(InvocationRole::Review));

    // The refunded bound admits again — without the refund a
    // max_review_rounds=1 Execution would fail terminally here.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "dr-rv-resume",
            CommandBody::Resume {
                work_id: w,
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the refunded review round admits again"
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(read_execution(&store, &e1).review_rounds_used, 1);
}

/// A refusal delivered for a non-Ready Execution refunds nothing and
/// restores no role — terminal state is never resurrected and the
/// accounts never double-refund.
#[test]
fn late_launch_refusal_refunds_nothing_on_a_terminal_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("lr-term"), NOW).unwrap());
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    let mut inv = recorded_invocation(&e1, "inv-lr-term");
    inv.role = InvocationRole::Fix;
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    force_state(&store, &e1, ExecutionState::Cancelled);
    abandon_invocation(&store, &inv);

    launch_refused(&store, &e1, &inv.id);

    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "a terminal Execution keeps the charge standing"
    );
}

/// The review-round ledger refunds the same way a refused review
/// launch burns no round, and the re-armed role lets the refunded
/// bound admit again.
#[test]
fn launch_refused_refunds_the_review_round_ledger() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = budget_config(3, 1);
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("lr-rv"), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued_role(
                    tx,
                    &config,
                    &e1,
                    InvocationRole::Review,
                    NOW
                )?
                .is_some()
            );
            Ok(())
        })
        .unwrap();
    let mut inv = recorded_invocation(&e1, "inv-lr-rv");
    inv.role = InvocationRole::Review;
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    abandon_invocation(&store, &inv);
    launch_refused(&store, &e1, &inv.id);

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(e.review_rounds_used, 0, "the refused round refunds");
    assert_eq!(e.next_role, Some(InvocationRole::Review));

    // The refunded bound admits again — without the refund a
    // max_review_rounds=1 Execution would fail terminally here.
    let version = store
        .transact(|tx| tx.work(&e.work_id))
        .unwrap()
        .unwrap()
        .version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "lr-rv-resume",
            CommandBody::Resume {
                work_id: e.work_id.clone(),
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the refunded review round admits again"
            );
            Ok(())
        })
        .unwrap();
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.role == InvocationRole::Review)
            .count(),
        2,
        "both review requests are recorded, the re-issued one charged"
    );
    assert_eq!(read_execution(&store, &e1).review_rounds_used, 1);
}

/// A refusal re-delivered under a fresh delivery id — the delivery
/// dedupe is per delivery, not per attempt — for an Invocation that
/// already resolved refunds nothing during a later `ready` window: the
/// charge belongs to the live attempt now, not the resolved one.
#[test]
fn a_stale_launch_refusal_during_a_new_ready_window_never_refunds_twice() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) = accepted_with_execution(
        &handle_command(&store, &config, &submit("lr-stale"), NOW).unwrap(),
    );
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);

    let mut inv = recorded_invocation(&e1, "inv-lr-stale");
    inv.role = InvocationRole::Fix;
    inv.request_id = format!("{}:inv:0", e1.0);
    apply_effects(
        &store,
        &[Effect::InsertInvocation {
            invocation: inv.clone(),
        }],
    );
    abandon_invocation(&store, &inv);
    launch_refused(&store, &e1, &inv.id);
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(usage.fix_invocations_used, 0, "the first refusal refunds");

    // Resume mints and charges a fresh attempt — the Execution is
    // `ready` again with a live request.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "lr-stale-resume",
            CommandBody::Resume {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the resumed Execution readmits"
            );
            Ok(())
        })
        .unwrap();
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "the live attempt carries the charge"
    );

    // The stale re-delivery still resolves nothing new: the Invocation
    // is already abandoned, so the live attempt's charge stands.
    launch_refused(&store, &e1, &inv.id);
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "a stale refusal never refunds the live attempt's charge"
    );
}

/// The dispatch-refusal twin: the durable request row outlives its
/// attempt, so a stale re-delivery naming the old request id must not
/// refund the live attempt's charge.
#[test]
fn a_stale_dispatch_refusal_during_a_new_ready_window_never_refunds_twice() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) = accepted_with_execution(
        &handle_command(&store, &config, &submit("dr-stale"), NOW).unwrap(),
    );
    admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    let stale_rid = format!("{}:inv:0", e1.0);

    workloop_core::work::handle_observation(
        &store,
        &config,
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::DispatchRefused {
                request_id: stale_rid.clone(),
                code: "request.body_missing".into(),
                detail: "no durable v2 request body".into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(usage.fix_invocations_used, 0, "the first refusal refunds");

    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config,
        &req(
            "dr-stale-resume",
            CommandBody::Resume {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: e1.clone(),
            },
        ),
        NOW,
    )
    .unwrap();
    accepted(&d);
    store
        .transact(|tx| {
            assert!(
                workloop_core::work::admit_queued(tx, &config, &e1, NOW + 10)?.is_some(),
                "the resumed Execution readmits"
            );
            Ok(())
        })
        .unwrap();
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(usage.fix_invocations_used, 1);

    workloop_core::work::handle_observation(
        &store,
        &config,
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::DispatchRefused {
                request_id: stale_rid,
                code: "request.body_missing".into(),
                detail: "no durable v2 request body".into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(
        usage.fix_invocations_used, 1,
        "a refusal naming an earlier request never refunds the live attempt"
    );
}

/// Work-scoped observation delivery: the fact types that name only the
/// Work still resolve the current Execution for assessment.
fn emit_work_fact(store: &SqliteStore, w: &WorkId, fact: ObservationFact) {
    workloop_core::work::handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: None,
            fact,
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// Record an observation as a durable fact WITHOUT running ingest
/// assessment — the fixture equivalent of evidence that completed
/// through a path that never triggered `assess` (a deduplicated or
/// lost delivery, a command-side decision, a producer gap).
fn record_unassessed_observation(store: &SqliteStore, w: &WorkId, fact: ObservationFact) {
    apply_effects(
        store,
        &[Effect::InsertObservation {
            observation: Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: None,
                fact,
                observed_unix_seconds: NOW,
            },
        }],
    );
}

fn positive_assessment(head: &str) -> ObservationFact {
    ObservationFact::Assessment {
        invocation_id: None,
        target: target(head),
        set_digest: "invariants".into(),
        complete: true,
        items: vec![AssessmentItem {
            id: "inv-1".into(),
            verdict: AssessmentVerdict::Positive,
            refs: vec![],
        }],
    }
}

/// Durable state one positive `Assessment` short of completion: the
/// applied publish intents, the Done coding Invocation with its
/// artifact evidence, the invariant-check Invocation with proven
/// `Exited{0}`, and the ingested head/check/review facts sealing the
/// current-target round. `key` keeps Invocation and action ids unique
/// per Work. The Execution is left `waiting` — the wedge state the
/// sweep re-assessment tests build on.
fn seed_completion_evidence_minus_assessment(
    store: &SqliteStore,
    w: &WorkId,
    eid: &ExecutionId,
    key: &str,
) {
    force_state(store, eid, ExecutionState::Waiting);
    let coding_id = format!("{key}-coding");
    let check_id = format!("{key}-check");
    let mut invocation = recorded_invocation(eid, &coding_id);
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let mut check = recorded_invocation(eid, &check_id);
    check.role = InvocationRole::InvariantCheck;
    check.state = InvocationState::Done;
    check.request_id = format!("{}:inv:1", eid.0);
    apply_effects(
        store,
        &[
            Effect::InsertInvocation { invocation },
            // The invariant lane also requires the check's own durable
            // Invocation: a completed `invariant_check` recorded after
            // the producing Invocation, declaring no workspace
            // artifacts — plus its proven `Exited{0}` process evidence.
            Effect::InsertInvocation { invocation: check },
            Effect::InsertObservation {
                observation: check_exit_observation(eid, &check_id),
            },
            // The artifact evidence for the required artifact.
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(eid.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId(coding_id),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Present {
                            digest: "artifact-digest".into(),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            },
        ],
    );
    seed_publish_and_lane_evidence(store, w, eid, key);
}

/// The publish receipts and lane-evidence half of
/// `seed_completion_evidence_minus_assessment`, for fixtures that
/// place their own writer set: the applied intents, the opened-change
/// receipt, and the head's check/review facts — everything completion
/// requires except the producing writer's artifact and the final
/// assessment.
fn seed_publish_and_lane_evidence(store: &SqliteStore, w: &WorkId, eid: &ExecutionId, key: &str) {
    // Completion requires the applied publish intents for the Work.
    for (action_id, action) in [
        (
            format!("act-{key}-push"),
            HostAction::PushRef {
                branch: format!("work/{}", w.0),
                produced: rev("artifact-digest"),
                expected_prior: None,
            },
        ),
        (
            format!("act-{key}-open"),
            HostAction::OpenChangeRequest {
                source_branch: format!("work/{}", w.0),
                target_branch: "main".into(),
                title: key.into(),
                body: String::new(),
            },
        ),
    ] {
        apply_effects(
            store,
            &[Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id,
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action,
                    payload_digest: "test".into(),
                    status: HostActionStatus::Applied,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            }],
        );
    }
    // The opened-change receipt `current_target` derives from.
    emit_work_fact(
        store,
        w,
        ObservationFact::HostActionResult {
            action_id: format!("act-{key}-open"),
            authenticated_actor: Some(publisher()),
            status: HostActionStatus::Applied,
            effects: vec![NormalizedEffectFact::ChangeOpened {
                change: change(),
                head: rev("sha-1"),
                source_branch: format!("work/{}", w.0),
                target_branch: "main".into(),
            }],
        },
    );
    emit_work_fact(
        store,
        w,
        ObservationFact::ChangeHead {
            change: change(),
            head: rev("sha-1"),
        },
    );
    emit_work_fact(
        store,
        w,
        ObservationFact::Check {
            change: change(),
            head: rev("sha-1"),
            check_id: "ci".into(),
            producer: publisher(),
            conclusion: CheckConclusion::Success,
        },
    );
    assert_eq!(
        read_execution(store, eid).state,
        ExecutionState::Waiting,
        "checks alone are not completion evidence"
    );
    emit_work_fact(
        store,
        w,
        ObservationFact::Review {
            target: target("sha-1"),
            source: "rev".into(),
            source_revision: None,
            completeness: Completeness::Complete,
            occurrences: vec![],
        },
    );
    assert_eq!(
        read_execution(store, eid).state,
        ExecutionState::Waiting,
        "the invariant lane still needs a positive assessment"
    );
}

#[test]
fn work_scoped_check_and_review_evidence_completes_the_work() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sc1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "sc1");
    // A delivery that names only the Work: the fact type makes the
    // execution subject optional, and it must still be assessed.
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Succeeded,
        "work-scoped check + review + assessment evidence completes the Work"
    );
    let outcome = e.outcome.expect("completion records an outcome");
    assert_eq!(outcome.code.as_deref(), Some("succeeded"));
    assert!(
        outcome
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("sha-1")),
        "the verified head is preserved: {:?}",
        outcome.detail
    );
    // Further work-scoped deliveries against the terminal Work are inert.
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Succeeded);
}

/// #187: completion is no longer edge-triggered on observation ingest.
/// A Waiting Execution whose recorded evidence already satisfies every
/// gate settles `succeeded` on the timed sweep — the level-triggered
/// fallback for evidence that completed without a new observation (a
/// deduplicated or lost delivery, a command-side decision, a producer
/// gap).
#[test]
fn sweep_reassessment_settles_a_waiting_execution_whose_evidence_completed_off_path() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ra1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "ra1");
    // The final gate fact lands as a durable record with no ingest
    // assessment — the wedge state the issue describes.
    record_unassessed_observation(&store, &w, positive_assessment("sha-1"));
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "no observation means no ingest assessment — the wedge"
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.completed, 1, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Succeeded);
    assert_eq!(
        e.outcome.as_ref().and_then(|o| o.code.as_deref()),
        Some("succeeded")
    );
}

/// Insert a superseded writer — resolved `Done` after its replacement
/// was admitted — carrying one stale artifact `fact` bound to its own
/// Invocation identity, evidence no later observation can supersede
/// under that identity.
fn superseded_done_writer(store: &SqliteStore, eid: &ExecutionId, key: &str, fact: ArtifactFact) {
    let mut stale = recorded_invocation(eid, &format!("{key}-stale"));
    stale.state = InvocationState::Done;
    stale.request_id = format!("{}:inv:stale", eid.0);
    stale.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: None,
    }];
    apply_effects(
        store,
        &[
            Effect::InsertInvocation { invocation: stale },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(eid.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId(format!("{key}-stale")),
                        required_artifact: "artifact.json".into(),
                        state: fact,
                    },
                    observed_unix_seconds: NOW,
                },
            },
        ],
    );
}

/// A superseded writer's declared artifact set is stale exactly like
/// its evidence (WC-REV-01): the collision it recorded can never be
/// re-reported under its own identity, so holding the completion gate
/// on its required set would park the Execution in `waiting` until the
/// runtime bound — never succeeding on the current writer's complete
/// evidence, never failing with `artifact_unfulfillable`.
#[test]
fn a_superseded_writers_unsatisfied_required_set_never_blocks_completion() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup1"), NOW).unwrap());
    superseded_done_writer(
        &store,
        &e1,
        "sup1",
        ArtifactFact::Unfulfillable {
            reason: "workspace-root artifact.json is tracked repository content".into(),
        },
    );
    // The current writer's complete evidence set: its own `Present`
    // artifact, the publish receipts, and the lane evidence.
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "sup1");
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Succeeded,
        "the superseded writer's unsatisfiable declared set is stale evidence, not a live obligation: {e:?}"
    );
}

/// The same waiver covers every stale terminal fact class: a
/// superseded writer whose latest fact is `Missing` is just as
/// unrefreshable under its own identity — recovery reports under the
/// CURRENT writer — so its declared set cannot gate either.
#[test]
fn a_superseded_writers_missing_fact_never_blocks_completion() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup2"), NOW).unwrap());
    superseded_done_writer(&store, &e1, "sup2", ArtifactFact::Missing);
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "sup2");
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Succeeded,
        "a superseded writer's `Missing` is stale evidence, not a live obligation: {e:?}"
    );
}

/// Supersession waives only the stale writer's obligation, never the
/// current one's: a later `Missing` reported under the CURRENT
/// writer's own identity re-opens the declared-set gate and the
/// Execution drops back to bounded recovery instead of completing.
#[test]
fn the_current_writers_own_missing_fact_still_gates_completion() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup3"), NOW).unwrap());
    superseded_done_writer(
        &store,
        &e1,
        "sup3",
        ArtifactFact::Unfulfillable {
            reason: "workspace-root artifact.json is tracked repository content".into(),
        },
    );
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "sup3");
    // The current writer's newest evidence reports the artifact gone:
    // the latest-fact-per-kind selection every artifact gate shares.
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::Artifact {
                invocation_id: InvocationId("sup3-coding".into()),
                required_artifact: "artifact.json".into(),
                state: ArtifactFact::Missing,
            },
            observed_unix_seconds: NOW + 1,
        },
        NOW + 1,
    )
    .unwrap();
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Waiting,
        "the current writer's own unsatisfied set still gates: {e:?}"
    );
    assert_eq!(
        e.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the hold is bounded artifact recovery, not a stall: {e:?}"
    );
}

/// Supersession requires a *resolved* successor: a later writer that
/// never reached `Done` took over nothing, and the last Done writer's
/// declared set still gates — an `Abandoned` tail writer cannot waive
/// it and let the Execution drift to `succeeded` on receipts alone.
#[test]
fn a_non_done_successor_does_not_waive_the_previous_writers_declared_set() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup4"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    // The producing writer resolved `Done` without ever reporting its
    // declared artifact; the successor dispatched after it was
    // abandoned before it could produce anything.
    let mut writer = recorded_invocation(&e1, "sup4-coding");
    writer.state = InvocationState::Done;
    writer.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: None,
    }];
    let mut successor = recorded_invocation(&e1, "sup4-fix");
    successor.role = InvocationRole::Fix;
    successor.state = InvocationState::Abandoned;
    successor.request_id = format!("{}:inv:fix", e1.0);
    successor.required_artifacts = writer.required_artifacts.clone();
    let mut check = recorded_invocation(&e1, "sup4-check");
    check.role = InvocationRole::InvariantCheck;
    check.state = InvocationState::Done;
    check.request_id = format!("{}:inv:check", e1.0);
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: writer },
            Effect::InsertInvocation {
                invocation: successor,
            },
            Effect::InsertInvocation { invocation: check },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "sup4-check"),
            },
        ],
    );
    // Receipts and lane evidence all satisfied: the declared-set gate
    // is the only thing that can hold this Execution.
    seed_publish_and_lane_evidence(&store, &w, &e1, "sup4");
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Waiting,
        "an abandoned successor transferred no obligation: {e:?}"
    );
}

/// The refusal and the declared-set gate share the same producer
/// binding (latest writer resolved `Done`): with only an abandoned
/// tail after it, the producing writer's own collision is still the
/// current evidence and fails fast `artifact_unfulfillable` instead of
/// parking until the runtime bound.
#[test]
fn an_abandoned_tail_does_not_stale_the_producing_writers_collision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup5"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut writer = recorded_invocation(&e1, "sup5-coding");
    writer.state = InvocationState::Done;
    writer.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: None,
    }];
    let mut tail = recorded_invocation(&e1, "sup5-fix");
    tail.role = InvocationRole::Fix;
    tail.state = InvocationState::Abandoned;
    tail.request_id = format!("{}:inv:fix", e1.0);
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: writer },
            Effect::InsertInvocation { invocation: tail },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(e1.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId("sup5-coding".into()),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Unfulfillable {
                            reason: "workspace-root artifact.json is tracked repository content"
                                .into(),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            },
        ],
    );
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.terminal_failures, 1, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Failed,
        "the producing writer's collision stays current evidence: {e:?}"
    );
    assert_eq!(e.terminal_code.as_deref(), Some("artifact_unfulfillable"));
}

/// The same binding never reads the abandoned tail's own stale facts:
/// a `Done` writer's complete evidence settles `succeeded` even when a
/// later `Abandoned` record carries an `Unfulfillable` it could never
/// have produced — that record is not the producing Invocation.
#[test]
fn an_abandoned_tails_stale_collision_never_fails_the_execution() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sup6"), NOW).unwrap());
    // Complete evidence under the producing writer first.
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "sup6");
    // Then a successor is dispatched, abandoned, and its durable
    // record somehow carries a collision — stale by construction.
    let mut tail = recorded_invocation(&e1, "sup6-fix");
    tail.role = InvocationRole::Fix;
    tail.state = InvocationState::Abandoned;
    tail.request_id = format!("{}:inv:fix", e1.0);
    tail.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: None,
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: tail },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(e1.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId("sup6-fix".into()),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Unfulfillable {
                            reason: "workspace-root artifact.json is tracked repository content"
                                .into(),
                        },
                    },
                    observed_unix_seconds: NOW + 1,
                },
            },
        ],
    );
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Succeeded,
        "an abandoned record is never the producing Invocation: {e:?}"
    );
}

/// Re-assessment settles in both directions: a Waiting Execution
/// whose recorded evidence proves a terminal refusal — the producing
/// writer's `Unfulfillable` artifact collision — fails on the sweep
/// pass, and the report counts that failure in `terminal_failures`
/// like any bound exhaustion instead of reporting an unchanged pass.
#[test]
fn sweep_reassessment_failure_counts_as_a_terminal_failure() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("rf1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "rf1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: None,
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation },
            // The collision fact lands as a durable record with no
            // ingest assessment — the same off-path shape the
            // completion re-assessment exists for.
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(e1.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId("rf1-coding".into()),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Unfulfillable {
                            reason: "workspace-root artifact.json is tracked repository content"
                                .into(),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            },
        ],
    );
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "no ingest assessment ran — the sweep owns the settle"
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.terminal_failures, 1, "{report:?}");
    assert_eq!(report.completed, 0, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("artifact_unfulfillable"));
}

/// Re-assessment re-applies the same gates: a superseded-target
/// Assessment and a missing Assessment never succeed, no matter how
/// often the sweep runs — and the same Execution completes on a later
/// pass once its real evidence lands.
#[test]
fn sweep_reassessment_never_succeeds_on_stale_partial_or_superseded_evidence() {
    let store = SqliteStore::in_memory(1).unwrap();
    // Superseded target: the Assessment binds an old head.
    let (w1, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ra2"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w1, &e1, "ra2");
    record_unassessed_observation(&store, &w1, positive_assessment("sha-0"));
    // Partial: the Assessment never landed at all.
    let (w2, e2) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ra3"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w2, &e2, "ra3");

    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.completed, 0, "{report:?}");
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Waiting);
    assert_eq!(read_execution(&store, &e2).state, ExecutionState::Waiting);

    // The real evidence lands off-path again; the next sweep — not a
    // new observation — settles it. Level-triggered and repeatable.
    record_unassessed_observation(&store, &w1, positive_assessment("sha-1"));
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.completed, 1, "{report:?}");
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Succeeded);
    assert_eq!(
        read_execution(&store, &e2).state,
        ExecutionState::Waiting,
        "the partial Execution still lacks its Assessment"
    );
}

/// Protective bounds keep precedence over re-assessment: a Waiting
/// Execution past its runtime bound is stopped even when its recorded
/// evidence already satisfies every completion gate.
#[test]
fn sweep_bounds_precede_completion_reassessment() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ra4"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "ra4");
    record_unassessed_observation(&store, &w, positive_assessment("sha-1"));
    let mut e = read_execution(&store, &e1);
    e.started_unix_seconds = Some(NOW);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: e,
            expected_state: ExecutionState::Waiting,
        }],
    );

    let over = NOW + (6 * 3600) + 1;
    let report = sweep(&store, &config(), over).unwrap();
    assert_eq!(report.stops_recorded, 1, "{report:?}");
    assert_eq!(report.completed, 0, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Stopping);
    assert_eq!(e.desired_action, Some(DesiredAction::Fail));
}

/// Admit a submitted Execution at `NOW` (anchoring its runtime budget)
/// and park it `paused` with its slot released and reservations held.
fn admit_then_pause(store: &SqliteStore, key: &str) -> (WorkId, ExecutionId) {
    let (work_id, e1) =
        accepted_with_execution(&handle_command(store, &config(), &submit(key), NOW).unwrap());
    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, NOW)?.is_some());
            Ok(())
        })
        .unwrap();
    force_state(store, &e1, ExecutionState::Paused);
    apply_effects(
        store,
        &[Effect::ReleaseSlot {
            execution_id: e1.clone(),
        }],
    );
    (work_id, e1)
}

/// #581: the runtime deadline is absolute, so a `paused` Execution
/// past `started + runtime_limit_seconds` settles `failed` with the
/// runtime-budget code instead of parking; up to the deadline the
/// sweep leaves it alone.
#[test]
fn sweep_fails_a_paused_execution_past_its_runtime_deadline() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr1");
    assert_eq!(read_execution(&store, &e1).started_unix_seconds, Some(NOW));
    let held = store.transact(|tx| tx.reservations()).unwrap().len();
    assert!(held > 0, "the pause retains the reservation");

    let at_deadline = NOW + 6 * 3600;
    let report = sweep(&store, &config(), at_deadline).unwrap();
    assert_eq!(report.terminal_failures, 0, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused, "within budget: untouched");
    assert!(e.terminal_code.is_none() && e.outcome.is_none());
    assert_eq!(store.transact(|tx| tx.reservations()).unwrap().len(), held);

    let report = sweep(&store, &config(), at_deadline + 1).unwrap();
    assert_eq!(report.terminal_failures, 1, "{report:?}");
    assert_eq!(report.stops_recorded, 0, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("runtime_budget_exhausted"));
    let outcome = e.outcome.expect("terminal code plus recorded Outcome");
    assert_eq!(outcome.code.as_deref(), Some("runtime_budget_exhausted"));
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "the terminal commit releases the write-resource reservation"
    );
    assert!(
        store
            .transact(|tx| tx.nonterminal_executions())
            .unwrap()
            .iter()
            .all(|e| e.work_id != work_id),
        "nothing is left parked"
    );
}

/// #581: a within-budget `paused` Execution survives the sweep and
/// `resume` requeues it exactly as before.
#[test]
fn sweep_leaves_a_within_budget_paused_execution_resumable() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr2");
    let before = serde_json::to_value(read_execution(&store, &e1)).unwrap();

    let report = sweep(&store, &config(), NOW + 3600).unwrap();
    assert_eq!(report.terminal_failures, 0, "{report:?}");
    assert_eq!(
        serde_json::to_value(read_execution(&store, &e1)).unwrap(),
        before
    );

    let resume = req(
        "pr2-resume",
        CommandBody::Resume {
            work_id,
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config(), &resume, NOW + 3600).unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Queued);
    assert_eq!(e.started_unix_seconds, Some(NOW), "the anchor is kept");
}

/// The deadline binds every way out of `paused`, not only the sweep: a
/// `resume` arriving past it settles `failed` instead of requeueing.
#[test]
fn resume_fails_a_paused_execution_past_its_runtime_deadline() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr4");
    let past = NOW + config().budget.runtime_limit_seconds as i64 + 1;

    let resume = req(
        "pr4-resume",
        CommandBody::Resume {
            work_id: work_id.clone(),
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    let d = handle_command(&store, &config(), &resume, past).unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("runtime_budget_exhausted"));
    assert!(
        store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "the terminal settlement releases the reservation"
    );
}

/// A scheduled requeue firing past the deadline settles the same way.
#[test]
fn recovery_requeue_fails_a_paused_execution_past_its_runtime_deadline() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr5");
    // Record the pause instant so the wait is charged as human-decision
    // time and the Work-wide time ceiling stays out of the way.
    let mut paused = read_execution(&store, &e1);
    paused.paused_since_unix_seconds = Some(NOW);
    apply_effects(
        &store,
        &[Effect::UpdateExecution {
            execution: paused,
            expected_state: ExecutionState::Paused,
        }],
    );
    apply_effects(
        &store,
        &[Effect::InsertRecoveryIntent {
            intent: RecoveryIntent {
                intent_id: "ri-pr5".into(),
                work_id: work_id.clone(),
                execution_id: Some(e1.clone()),
                kind: "requeue".into(),
                due_at_unix_seconds: 0,
                generation: 0,
                evidence_basis: "test".into(),
                state: RecoveryIntentState::Pending,
                retirement_reason: None,
                retirement_generation: None,
                scheduled_seq: 0,
            },
        }],
    );

    fire_due_recovery(
        &store,
        NOW + config().budget.runtime_limit_seconds as i64 + 1,
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("runtime_budget_exhausted"));
    assert!(store.transact(|tx| tx.reservations()).unwrap().is_empty());
}

/// An Execution resumed inside its budget can cross the deadline while
/// `queued`; admission then refuses the dispatch and records the failure
/// rather than launching a writer the sweep would have to stop.
#[test]
fn admission_fails_a_resumed_execution_past_its_runtime_deadline() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr6");
    let deadline = NOW + config().budget.runtime_limit_seconds as i64;
    let resume = req(
        "pr6-resume",
        CommandBody::Resume {
            work_id,
            expected_work_version: 1,
            execution_id: e1.clone(),
        },
    );
    accepted(&handle_command(&store, &config(), &resume, deadline).unwrap());
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Queued);

    store
        .transact(|tx| {
            assert!(workloop_core::work::admit_queued(tx, &config(), &e1, deadline + 1)?.is_none());
            Ok(())
        })
        .unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("runtime_budget_exhausted"));
}

/// #581: an outstanding host write defers the paused runtime settle
/// the same way it defers every other terminal outcome, and the next
/// sweep after reconciliation records the failure.
#[test]
fn sweep_defers_the_paused_runtime_failure_while_a_host_write_is_outstanding() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, e1) = admit_then_pause(&store, "pr3");
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-paused-runtime".into(),
                work_id: work_id.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", work_id.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );

    let over = NOW + 6 * 3600 + 1;
    let report = sweep(&store, &config(), over).unwrap();
    assert_eq!(report.terminal_failures, 0, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert!(e.terminal_code.is_none());
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e1
                && d.reason == "outbox_reconciliation"
                && d.diagnostic.contains("runtime_budget_exhausted")),
        "the stall names the deferred terminal code"
    );
    assert!(
        !store.transact(|tx| tx.reservations()).unwrap().is_empty(),
        "a deferred settle releases nothing"
    );

    apply_effects(
        &store,
        &[Effect::UpdateHostActionIntent {
            action_id: "act-paused-runtime".into(),
            status: HostActionStatus::Applied,
            authenticated_actor: Some(publisher()),
            effects: vec![],
        }],
    );
    let report = sweep(&store, &config(), over).unwrap();
    assert_eq!(report.terminal_failures, 1, "{report:?}");
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Failed);
    assert_eq!(e.terminal_code.as_deref(), Some("runtime_budget_exhausted"));
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .all(|d| d.execution_id != e1),
        "the settled Execution carries no stall explanation"
    );
    assert!(store.transact(|tx| tx.reservations()).unwrap().is_empty());
}

/// A store wrapper that fails exactly ONE `transact` call — the Nth —
/// so a test can inject a per-item store conflict at a precise sweep
/// boundary (the same harness shape contract_queries.rs uses).
struct FailNthTransact<'a> {
    inner: &'a SqliteStore,
    calls: std::cell::Cell<u32>,
    fail_at: u32,
}

impl Store for FailNthTransact<'_> {
    fn transact<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let n = self.calls.get() + 1;
        self.calls.set(n);
        if n == self.fail_at {
            return Err(StoreError::ConstraintConflict {
                detail: "injected per-item conflict".into(),
            });
        }
        self.inner.transact(f)
    }
}

/// A store conflict inside the re-assessment transaction takes the
/// same `sweep_conflict` deferral path as any other sweep decision:
/// recorded against the Execution, the phase continues, and the next
/// pass re-runs the re-assessment and settles.
#[test]
fn sweep_conflict_during_reassessment_is_deferred_not_fatal() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ra5"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "ra5");
    record_unassessed_observation(&store, &w, positive_assessment("sha-1"));

    // transact call 1 lists the nonterminal Executions; call 2 is the
    // Execution's own sweep transaction — the one carrying the
    // re-assessment.
    let injected = FailNthTransact {
        inner: &store,
        calls: std::cell::Cell::new(0),
        fail_at: 2,
    };
    let report = sweep(&injected, &config(), NOW).expect("a per-item conflict is not a tick error");
    assert_eq!(report.completed, 0, "{report:?}");
    assert_eq!(report.conflicts, vec![e1.clone()]);
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Waiting);
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e1 && d.reason == "sweep_conflict"),
        "the conflict is recorded against the Execution"
    );

    // The next clean pass re-runs the same re-assessment; settlement
    // clears the recorded conflict.
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(report.completed, 1, "{report:?}");
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Succeeded);
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .all(|d| d.execution_id != e1),
        "settlement resolves the recorded conflict"
    );
}

/// An assessment the check declared incomplete — `complete:false`
/// with no judged items — the honest "could not evaluate" that parked
/// the lane forever before the #515 re-drive.
fn incomplete_assessment(head: &str) -> ObservationFact {
    ObservationFact::Assessment {
        invocation_id: None,
        target: target(head),
        set_digest: "invariants".into(),
        complete: false,
        items: vec![],
    }
}

/// An inconclusive lane assessment fact on the current target — the
/// verdict that parked the lane forever before the #469 re-drive and
/// the #575 `invariant_unproven` settle.
fn inconclusive_assessment(head: &str) -> ObservationFact {
    ObservationFact::Assessment {
        invocation_id: None,
        target: target(head),
        set_digest: "invariants".into(),
        complete: true,
        items: vec![AssessmentItem {
            id: "inv-1".into(),
            verdict: AssessmentVerdict::Inconclusive,
            refs: vec![],
        }],
    }
}

/// A conclusive lane violation fact on the current target — the shape
/// `bind_invariant_check` records for a `Negative` report
/// (`complete:false` with the violating member's `Negative` verdict),
/// conclusive evidence, never "could not evaluate".
fn violation_assessment(head: &str) -> ObservationFact {
    ObservationFact::Assessment {
        invocation_id: None,
        target: target(head),
        set_digest: "invariants".into(),
        complete: false,
        items: vec![AssessmentItem {
            id: "inv-1".into(),
            verdict: AssessmentVerdict::Negative,
            refs: vec![],
        }],
    }
}

/// The same lane-assessment fact bound to the check Invocation that
/// produced it — the shape `bind_invariant_check` records under a v2
/// dispatch (#653).
fn bound_to_check(fact: ObservationFact, check_id: &str) -> ObservationFact {
    match fact {
        ObservationFact::Assessment {
            target,
            set_digest,
            complete,
            items,
            ..
        } => ObservationFact::Assessment {
            invocation_id: Some(InvocationId(check_id.into())),
            target,
            set_digest,
            complete,
            items,
        },
        other => other,
    }
}

/// Record one verification result row exactly as `handoff::verify`
/// writes them — on an acknowledged artifact handoff, lazily seeded
/// the first time a result lands for `artifact_id` (the results table
/// foreign-keys to `artifact_handoffs`). Returns the durable evidence
/// id the run was given.
fn record_verification_result(
    store: &SqliteStore,
    eid: &ExecutionId,
    artifact_id: &str,
    requirement: &str,
    outcome: VerificationOutcome,
) -> String {
    store
        .transact(|tx| {
            if tx.artifact_handoff(artifact_id)?.is_none() {
                let invocations = tx.invocations_for_execution(eid)?;
                let producing = invocations
                    .iter()
                    .find(|i| {
                        i.required_artifacts
                            .iter()
                            .any(|a| format!("{}/{}", i.id.0, a.kind) == artifact_id)
                    })
                    .expect("a producing invocation declares the artifact");
                let work_id = tx.execution(eid)?.expect("the execution exists").work_id;
                let handoff_seq = tx.alloc_seq()?;
                tx.apply(&Effect::UpsertHandoff {
                    handoff: ArtifactHandoff {
                        artifact_id: artifact_id.into(),
                        invocation_id: producing.id.clone(),
                        request_id: producing.request_id.clone(),
                        work_id,
                        execution_id: eid.clone(),
                        base: "base-sha".into(),
                        produced: Some("produced-commit".into()),
                        manifest_digest: Some("manifest-digest".into()),
                        state: HandoffState::Acknowledged,
                        invalid_reason: None,
                        attempt: 1,
                        verification_placement: None,
                        recorded_seq: handoff_seq,
                    },
                    expected_seq: 0,
                })?;
            }
            let id = tx.alloc_id("verify")?;
            let recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertVerificationResult {
                result: VerificationResult {
                    id: id.clone(),
                    artifact_id: artifact_id.into(),
                    requirement: requirement.into(),
                    argv: vec!["verify".into()],
                    produced: "produced-commit".into(),
                    environment_digest: "0".repeat(64),
                    result: outcome,
                    output: String::new(),
                    recorded_seq,
                },
            })?;
            Ok(id)
        })
        .expect("verification result records")
}

/// The durable v2 request body for the seeded check Invocation's
/// request, binding `evidence` as the verification results that check
/// judged — the fixture equivalent of the bound request a real v2
/// dispatch wrote before launch. The request id and the check's
/// subject commit are spelled out so the settlement tests can place
/// the same bound-request record under different check dispatches and
/// diff targets (#653).
fn check_request_v2(
    w: &WorkId,
    eid: &ExecutionId,
    request_id: &str,
    check_invocation_id: &str,
    artifact_id: &str,
    produced: &str,
    evidence: &[String],
) -> workloop_core::worker_v2::WorkerRequestV2 {
    use workloop_core::worker_v2::*;
    let repository = WireRepository {
        host: "test-host".into(),
        repository: "local-repo".into(),
    };
    let mut request = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: request_id.into(),
        invocation_id: check_invocation_id.into(),
        request_digest: String::new(),
        store_id: "store".into(),
        work_id: w.0.clone(),
        execution_id: eid.0.clone(),
        role: InvocationRole::InvariantCheck,
        repository: repository.clone(),
        base: RequestBase {
            repository,
            object: "0".repeat(40),
        },
        spec: SpecRef {
            revision: 1,
            digest: "0".repeat(64),
        },
        workspace: WorkspaceGrant {
            workspace_id: format!("ws-{}", w.0),
            mount: "/workspace".into(),
            read_only: true,
        },
        budget: RequestBudget {
            deadline_unix_seconds: NOW + 3600,
            max_runtime_seconds: 1800,
            max_turns: 200,
            max_report_bytes: 1_048_576,
            max_log_bytes: 33_554_432,
            max_verification_commands: 8,
            max_continuation_refs: 4,
        },
        required_capabilities: RequiredCapabilities {
            role: InvocationRole::InvariantCheck,
            protocol_versions: vec![
                "taisan.worker.request/2".into(),
                "taisan.worker.report/2".into(),
            ],
            capabilities: vec![],
            resume: "unsupported".into(),
            verification_egress_hosts: vec![],
        },
        continuation: vec![],
        task: TaskBody::InvariantCheck {
            artifact: ArtifactRef {
                artifact_id: artifact_id.into(),
                manifest_digest: "1".repeat(64),
                produced: produced.into(),
            },
            invariant_set: InvariantSetRef {
                id: "invariants".into(),
                revision: 1,
                digest: "3".repeat(64),
            },
            verification_evidence: evidence
                .iter()
                .map(|id| VerificationEvidence {
                    evidence_id: id.clone(),
                    kind: "verification".into(),
                    digest: "4".repeat(64),
                })
                .collect(),
        },
    };
    request.request_digest = request.digest();
    request
}

/// The durable body row alone — for a request the lane's own mint
/// already recorded (a recheck the `waiting → ready` admission
/// produced), where re-inserting the request row would conflict.
#[allow(clippy::too_many_arguments)]
fn bind_check_body_on(
    store: &SqliteStore,
    w: &WorkId,
    eid: &ExecutionId,
    request_id: &str,
    check_invocation_id: &str,
    artifact_id: &str,
    produced: &str,
    evidence: &[String],
) {
    let request = check_request_v2(
        w,
        eid,
        request_id,
        check_invocation_id,
        artifact_id,
        produced,
        evidence,
    );
    apply_effects(
        store,
        &[Effect::InsertWorkerRequestBody {
            body: workloop_core::worker_v2::WorkerRequestBody {
                request_id: request.request_id.clone(),
                format_version: workloop_core::worker_v2::WORKER_REQUEST_V2_FORMAT.into(),
                canonical_body: request.to_canonical_bytes(),
                body_digest: request.digest(),
            },
        }],
    );
}

/// The full bound-request record: the consumed request row a real
/// dispatch wrote at mint, plus its exported body.
#[allow(clippy::too_many_arguments)]
fn bind_check_request_body_on(
    store: &SqliteStore,
    w: &WorkId,
    eid: &ExecutionId,
    request_id: &str,
    check_invocation_id: &str,
    artifact_id: &str,
    produced: &str,
    evidence: &[String],
) {
    let request = check_request_v2(
        w,
        eid,
        request_id,
        check_invocation_id,
        artifact_id,
        produced,
        evidence,
    );
    apply_effects(
        store,
        &[
            // The request row the body exports for — a real dispatch
            // wrote it at mint and consumed it at spawn.
            Effect::InsertRequest {
                request: InvocationRequest {
                    placement: None,
                    request_id: request.request_id.clone(),
                    work_id: w.clone(),
                    execution_id: eid.clone(),
                    role: InvocationRole::InvariantCheck,
                    spec_revision: 1,
                    payload: serde_json::json!({}),
                    adapter_binding: None,
                },
            },
            Effect::MarkRequestConsumed {
                request_id: request.request_id.clone(),
            },
            Effect::InsertWorkerRequestBody {
                body: workloop_core::worker_v2::WorkerRequestBody {
                    request_id: request.request_id.clone(),
                    format_version: workloop_core::worker_v2::WORKER_REQUEST_V2_FORMAT.into(),
                    canonical_body: request.to_canonical_bytes(),
                    body_digest: request.digest(),
                },
            },
        ],
    );
}

/// #469: an inconclusive lane assessment is not terminal evidence —
/// when a conclusive `VerificationResult` exists that the satisfied
/// check's bound request never carried, the timed sweep re-mints the
/// invariant check so the unjudged evidence gets a re-judged
/// assessment instead of parking the lane on the stale verdict.
#[test]
fn sweep_remints_the_invariant_check_on_unjudged_conclusive_evidence() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uc1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "uc1");
    let artifact = "uc1-coding/artifact.json";
    // The satisfied check's bound request judged the inconclusive run.
    let judged = record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[0]",
        VerificationOutcome::Inconclusive,
    );
    // The check binds the pending produced revision — the acknowledged
    // handoff's `produced`, the subject the lane is settling (#660) —
    // so the remint proves the unjudged conclusive evidence, not a
    // superseded subject.
    bind_check_request_body_on(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc1-check",
        artifact,
        "produced-commit",
        &[judged],
    );
    // The check's accepted `success` report and its bound incomplete
    // verdict — the v2 lane's deciding evidence (#653).
    record_check_report(
        &store,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc1-check",
        ReportClassification::Success,
    );
    record_unassessed_observation(
        &store,
        &w,
        bound_to_check(inconclusive_assessment("produced-commit"), "uc1-check"),
    );
    // A later verification run converged on a different requirement —
    // conclusive evidence the bound request never carried.
    record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[1]",
        VerificationOutcome::Pass,
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the lane re-minted its check for the unjudged evidence: {report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .any(|r| r.execution_id == e1 && r.role == InvocationRole::InvariantCheck),
        "a new InvariantCheck request is durable: {pending:?}"
    );
}

/// The re-drive needs *newer* conclusive evidence: an inconclusive
/// lane with only its judged results settles `invariant_unproven`
/// (#575) rather than minting a recheck — no churn — and a rerun
/// that is itself still inconclusive never mints either.
#[test]
fn the_invariant_lane_does_not_remint_without_newer_conclusive_evidence() {
    let store = SqliteStore::in_memory(2).unwrap();
    let (w1, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uc2"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w1, &e1, "uc2");
    let artifact1 = "uc2-coding/artifact.json";
    let judged = record_verification_result(
        &store,
        &e1,
        artifact1,
        "verification_argv[0]",
        VerificationOutcome::Inconclusive,
    );
    bind_check_request_body_on(
        &store,
        &w1,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc2-check",
        artifact1,
        "produced-commit",
        &[judged],
    );
    record_check_report(
        &store,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc2-check",
        ReportClassification::Unproven,
    );
    record_unassessed_observation(
        &store,
        &w1,
        bound_to_check(inconclusive_assessment("produced-commit"), "uc2-check"),
    );

    // A newer run that is itself still inconclusive is not conclusive
    // evidence either.
    let (w2, e2) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uc3"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w2, &e2, "uc3");
    let artifact2 = "uc3-coding/artifact.json";
    let judged = record_verification_result(
        &store,
        &e2,
        artifact2,
        "verification_argv[0]",
        VerificationOutcome::Inconclusive,
    );
    bind_check_request_body_on(
        &store,
        &w2,
        &e2,
        &format!("{}:inv:1", e2.0),
        "uc3-check",
        artifact2,
        "produced-commit",
        &[judged],
    );
    record_check_report(
        &store,
        &e2,
        &format!("{}:inv:1", e2.0),
        "uc3-check",
        ReportClassification::Unproven,
    );
    record_unassessed_observation(
        &store,
        &w2,
        bound_to_check(inconclusive_assessment("produced-commit"), "uc3-check"),
    );
    record_verification_result(
        &store,
        &e2,
        artifact2,
        "verification_argv[1]",
        VerificationOutcome::Inconclusive,
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    for eid in [&e1, &e2] {
        let e = read_execution(&store, eid);
        assert_eq!(
            e.state,
            ExecutionState::Failed,
            "the inconclusive lane settles a named terminal: {report:?}"
        );
        assert_eq!(
            e.terminal_code.as_deref(),
            Some("invariant_unproven"),
            "{report:?}"
        );
    }
    assert_eq!(report.terminal_failures, 2, "{report:?}");
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "no check re-minted: {pending:?}"
    );
}

/// "Newer" is ordered against the bound set, not just against
/// membership: an unbound conclusive result recorded BEFORE the newest
/// bound result is older evidence the request's evidence window
/// skipped — it does not save the lane from the `invariant_unproven`
/// settle (#575), and it must not mint a recheck either.
#[test]
fn an_older_unbound_conclusive_result_does_not_remint() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uc4"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "uc4");
    let artifact = "uc4-coding/artifact.json";
    // Recorded first but never bound — an older run the request's
    // evidence window skipped.
    record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[0]",
        VerificationOutcome::Pass,
    );
    let judged = record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[1]",
        VerificationOutcome::Inconclusive,
    );
    bind_check_request_body_on(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc4-check",
        artifact,
        "produced-commit",
        &[judged],
    );
    record_check_report(
        &store,
        &e1,
        &format!("{}:inv:1", e1.0),
        "uc4-check",
        ReportClassification::Unproven,
    );
    record_unassessed_observation(
        &store,
        &w,
        bound_to_check(inconclusive_assessment("produced-commit"), "uc4-check"),
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Failed,
        "an older unbound result is not newer evidence — the lane settles: {report:?}"
    );
    assert_eq!(
        e.terminal_code.as_deref(),
        Some("invariant_unproven"),
        "{report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "no check re-minted: {pending:?}"
    );
}

/// #575: a complete assessment that still carries `inconclusive`
/// items is settled evidence — the check judged every required
/// invariant and honestly reported the ones it cannot prove, a
/// verdict no recheck on the same produced revision can overturn.
/// The lane settles `failed` with the `invariant_unproven` terminal
/// code naming the unproven items, instead of publishing and then
/// parking at `waiting` forever.
#[test]
fn an_inconclusive_assessment_settles_to_invariant_unproven() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("up1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "up1");
    // A finished pass with mixed verdicts: one item proven, two the
    // check honestly could not prove.
    record_unassessed_observation(
        &store,
        &w,
        ObservationFact::Assessment {
            invocation_id: None,
            target: target("sha-1"),
            set_digest: "invariants".into(),
            complete: true,
            items: vec![
                AssessmentItem {
                    id: "tests-pass".into(),
                    verdict: AssessmentVerdict::Positive,
                    refs: vec![],
                },
                AssessmentItem {
                    id: "no-todo".into(),
                    verdict: AssessmentVerdict::Inconclusive,
                    refs: vec![],
                },
                AssessmentItem {
                    id: "fmt-clean".into(),
                    verdict: AssessmentVerdict::Inconclusive,
                    refs: vec![],
                },
            ],
        },
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Failed,
        "the unproven lane settles a named terminal instead of parking: {report:?}"
    );
    assert_eq!(e.terminal_code.as_deref(), Some("invariant_unproven"));
    assert_eq!(report.terminal_failures, 1, "{report:?}");
    let detail = e
        .outcome
        .as_ref()
        .and_then(|o| o.detail.as_deref())
        .unwrap_or("");
    assert!(
        detail.contains("no-todo") && detail.contains("fmt-clean"),
        "the terminal record names every unproven item: {detail:?}"
    );
    assert!(
        !detail.contains("tests-pass"),
        "proven items are not named as unproven: {detail:?}"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "a settled verdict mints no recheck"
    );

    // The settle is durable: a further sweep never re-arms it.
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Failed,
        "{report:?}"
    );
}

/// #515: a `complete:false` assessment is not lane-terminal — the
/// timed sweep re-mints the invariant check through the same
/// `waiting → ready` path the missing-check trigger uses, bounded to
/// two rechecks per produced revision, then pauses for an operator
/// decision instead of minting checks forever.
#[test]
fn an_incomplete_assessment_rechecks_then_pauses_for_the_operator() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ic1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "ic1");
    // The wedge shape: the newest assessment declares itself
    // incomplete — honest evidence the completion gate can never
    // accept, re-collected only if a fresh check judges it.
    record_unassessed_observation(&store, &w, incomplete_assessment("sha-1"));

    // One recheck's resolution: the re-minted check resolved `Done` on
    // a proven exit 0 and judged the evidence incomplete again.
    let recheck = |check_id: &str| {
        force_state(&store, &e1, ExecutionState::Waiting);
        let mut invocation = recorded_check_invocation(&e1, check_id);
        invocation.request_id = format!("{}:inv:{}", e1.0, check_id);
        apply_effects(
            &store,
            &[
                Effect::InsertInvocation { invocation },
                Effect::InsertObservation {
                    observation: check_exit_observation(&e1, check_id),
                },
            ],
        );
        record_unassessed_observation(&store, &w, incomplete_assessment("sha-1"));
    };
    let pending_checks = |store: &SqliteStore| {
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .filter(|r| r.role == InvocationRole::InvariantCheck)
            .count()
    };

    // Recheck 1: the lane re-arms through the same mint the
    // missing-check and unjudged-evidence triggers use.
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Ready,
        "the incomplete assessment re-minted the check: {report:?}"
    );
    assert_eq!(pending_checks(&store), 1);

    // Recheck 2 judges incomplete again — one mint remains.
    recheck("ic1-check-2");
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Ready,
        "{report:?}"
    );
    assert_eq!(pending_checks(&store), 2);

    // The bound is spent: the lane pauses with an operator-decision
    // prerequisite — the same hold an unsupported intent takes —
    // instead of minting a third recheck.
    recheck("ic1-check-3");
    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the spent bound hands the wedge to an operator: {report:?}"
    );
    assert!(
        e.repair_prerequisites
            .iter()
            .any(|p| matches!(p, RepairPrerequisite::OperatorDecision)),
        "the hold requires an operator decision: {:?}",
        e.repair_prerequisites
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("invariant assessment still incomplete")),
        "the pause names its cause: {:?}",
        e.pause_reason
    );
    assert_eq!(pending_checks(&store), 2, "no third check was minted");

    // The lane holds: a further sweep never re-arms it.
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Paused,
        "{report:?}"
    );
    assert_eq!(pending_checks(&store), 2);
}

/// A `Negative` item is a conclusive violation, never the #515
/// "could not evaluate" shape — `bind_invariant_check` seals a
/// `Negative` report as `complete:false` too (`complete = covered &&
/// !Negative`), so the verdict item, not the flag, separates them.
/// The lane pauses for an operator decision on the spot with the
/// violation named, rather than spending the recheck bound re-judging
/// a verdict no recheck on the same revision can overturn.
#[test]
fn a_recorded_violation_pauses_the_lane_without_rechecks() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("iv1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "iv1");
    // The settled violation: the newest assessment on the current
    // target carries a `Negative` verdict — the check affirmatively
    // judged an invariant violated.
    record_unassessed_observation(&store, &w, violation_assessment("sha-1"));

    let pending_checks = |store: &SqliteStore| {
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .filter(|r| r.role == InvocationRole::InvariantCheck)
            .count()
    };

    // One pass settles the lane to the operator hold — conclusive
    // evidence never mints a recheck.
    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the recorded violation hands the lane to an operator: {report:?}"
    );
    assert!(
        e.repair_prerequisites
            .iter()
            .any(|p| matches!(p, RepairPrerequisite::OperatorDecision)),
        "the hold requires an operator decision: {:?}",
        e.repair_prerequisites
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("violation")),
        "the pause names the violation, not 'still incomplete': {:?}",
        e.pause_reason
    );
    assert_eq!(pending_checks(&store), 0, "no recheck was minted");

    // The lane holds: a further sweep never re-arms it.
    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Paused,
        "{report:?}"
    );
    assert_eq!(pending_checks(&store), 0);
}

/// The one thing that outranks a recorded violation: *unjudged*
/// conclusive evidence. A newer `Pass` the satisfied check's bound
/// request never carried makes the recorded verdict stale — the lane
/// re-mints its check for a fresh judgment instead of pausing on the
/// old one.
#[test]
fn a_violation_with_unjudged_evidence_rejudges_instead_of_pausing() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("iv2"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "iv2");
    let artifact = "iv2-coding/artifact.json";
    // The check judged an inconclusive run…
    let judged = record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[0]",
        VerificationOutcome::Inconclusive,
    );
    bind_check_request_body_on(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "iv2-check",
        artifact,
        "sha-1",
        &[judged],
    );
    // …and reported `negative` — the bound violation verdict — but a
    // newer conclusive result the bound request never carried means
    // the violation is not the freshest judgment.
    record_check_report(
        &store,
        &e1,
        &format!("{}:inv:1", e1.0),
        "iv2-check",
        ReportClassification::Negative,
    );
    record_unassessed_observation(
        &store,
        &w,
        bound_to_check(violation_assessment("sha-1"), "iv2-check"),
    );
    record_verification_result(
        &store,
        &e1,
        artifact,
        "verification_argv[1]",
        VerificationOutcome::Pass,
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "unjudged conclusive evidence takes precedence over the recorded violation: {report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .any(|r| r.execution_id == e1 && r.role == InvocationRole::InvariantCheck),
        "a new InvariantCheck re-judges the fresher evidence: {pending:?}"
    );
}

// ---- Invariant-lane settlement without the missing-assessment wedge (#653) ----

/// The accepted `WorkerReport` fact the check's collection pass
/// records — execution-scoped, first-write-wins, minus the CAS bodies
/// no lane decision reads.
fn record_check_report(
    store: &SqliteStore,
    eid: &ExecutionId,
    request_id: &str,
    check_invocation_id: &str,
    classification: ReportClassification,
) {
    apply_effects(
        store,
        &[Effect::InsertObservation {
            observation: Observation {
                delivery: None,
                subject_work_id: None,
                subject_execution_id: Some(eid.clone()),
                fact: ObservationFact::WorkerReport {
                    invocation_id: InvocationId(check_invocation_id.into()),
                    request_id: request_id.into(),
                    classification,
                    report: None,
                    log: None,
                },
                observed_unix_seconds: NOW,
            },
        }],
    );
}

/// The same report delivered through the observation ingest — the
/// event-driven entry the supervisor's `report()` writes.
fn emit_check_report(
    store: &SqliteStore,
    w: &WorkId,
    eid: &ExecutionId,
    request_id: &str,
    check_invocation_id: &str,
    classification: ReportClassification,
) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::WorkerReport {
                invocation_id: InvocationId(check_invocation_id.into()),
                request_id: request_id.into(),
                classification,
                report: None,
                log: None,
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// One seeded settled-check wedge: Done writer, Done+exit0
/// invariant-check Invocation with a durable v2 request body, the
/// applied publish intents and the sealed review facts — everything
/// minus the check's report and its Assessment. `produced` is the
/// subject commit the check's bound request judged.
fn check_wedge_on(store: &SqliteStore, tag: &str, produced: &str) -> (WorkId, ExecutionId) {
    let (w, e1) =
        accepted_with_execution(&handle_command(store, &config(), &submit(tag), NOW).unwrap());
    seed_completion_evidence_minus_assessment(store, &w, &e1, tag);
    bind_check_request_body_on(
        store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        &format!("{tag}-check"),
        &format!("{tag}-coding/artifact.json"),
        produced,
        &[],
    );
    // The seeded writer + check stand in for the dispatches `:inv:0`
    // and `:inv:1` produced: a recheck mints under the next counter.
    let mut e = read_execution(store, &e1);
    let from = e.state.clone();
    e.invocations_used = 2;
    apply_effects(
        store,
        &[Effect::UpdateExecution {
            execution: e,
            expected_state: from,
        }],
    );
    (w, e1)
}

/// `check_wedge_on` with the seeded writer's produced commit — neither
/// the landed head nor a stale revision — as the check's subject.
fn check_wedge(store: &SqliteStore, tag: &str) -> (WorkId, ExecutionId) {
    check_wedge_on(store, tag, "artifact-digest")
}

/// The lane's assessment facts on a Work — `(complete, items)` — for
/// "never mint Assessment evidence" assertions.
fn lane_assessments(store: &SqliteStore, w: &WorkId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_work(w))
        .unwrap()
        .into_iter()
        .filter(|o| matches!(o.fact, ObservationFact::Assessment { .. }))
        .map(|o| o.fact)
        .collect()
}

/// #653 — the observed producing-path wedge: the check resolved
/// `Done` on a proven `Exited{0}` but its accepted report classified
/// `failure` — `invalid_request` the way the T-1a schema mismatch
/// emitted it, `internal_error` the way the adopted-path run did —
/// the report contract's no-automatic-retry class (v0.3 §6.1).
/// `Done`+exit0 alone was never usable evidence: the lane settles to
/// a named repair pause instead of parking `waiting|reconciliation`
/// until the runtime bound, and the disposition is identical whether
/// the report lands through observation ingest or a sweep pass sees
/// it already durable.
#[test]
fn a_failed_check_report_pauses_the_lane() {
    for (entry, code) in [("ingest", "invalid_request"), ("sweep", "internal_error")] {
        let tag = format!("fr-{entry}");
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, e1) = check_wedge(&store, &tag);
        let check_id = format!("{tag}-check");
        let classification = ReportClassification::Failure { code: code.into() };
        if entry == "ingest" {
            emit_check_report(
                &store,
                &w,
                &e1,
                &format!("{}:inv:1", e1.0),
                &check_id,
                classification,
            );
        } else {
            record_check_report(
                &store,
                &e1,
                &format!("{}:inv:1", e1.0),
                &check_id,
                classification,
            );
            sweep(&store, &config(), NOW).unwrap();
        }
        let e = read_execution(&store, &e1);
        assert_eq!(
            e.state,
            ExecutionState::Paused,
            "{entry}: the failed check settles to a named operator hold"
        );
        assert_eq!(
            e.repair_prerequisites,
            vec![RepairPrerequisite::OperatorDecision],
            "{entry}: the hold requires an operator decision"
        );
        let reason = e.pause_reason.as_deref().unwrap_or("");
        assert!(
            reason.contains(code),
            "{entry}: the pause names the closed reason code: {reason:?}"
        );
        let decisions = store.transact(|tx| tx.recovery_decisions(&w)).unwrap();
        assert!(
            decisions
                .iter()
                .any(|d| d.classification == "invariant_check_failed"),
            "{entry}: the decision ledger names the classification: {decisions:?}"
        );
        assert!(
            store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .all(|r| r.role != InvocationRole::InvariantCheck),
            "{entry}: §6.1 authorizes no automatic retry mint"
        );
        assert!(
            lane_assessments(&store, &w).is_empty(),
            "{entry}: no Assessment evidence is manufactured"
        );
    }
}

/// #653 — the adopted-path wedge: an `adopt`-bound Work's check ran
/// against the adopted head and reported `failed/internal_error`.
/// The adopted scope reads every recorded check the same way — the
/// same named pause, through the same decision row.
#[test]
fn a_failed_check_report_pauses_the_adopted_lane() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &adopt("ad-fr", 'a', "cr-8"), NOW).unwrap(),
    );
    let check_id = "ad-fr-check".to_string();
    let request_id = format!("{}:inv:check", e1.0);
    let mut check = recorded_check_invocation(&e1, &check_id);
    check.request_id = request_id.clone();
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: check },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, &check_id),
            },
        ],
    );
    bind_check_request_body_on(
        &store,
        &w,
        &e1,
        &request_id,
        &check_id,
        "adopted/artifact.json",
        &hex40('a'),
        &[],
    );
    force_state(&store, &e1, ExecutionState::Waiting);
    emit_check_report(
        &store,
        &w,
        &e1,
        &request_id,
        &check_id,
        ReportClassification::Failure {
            code: "internal_error".into(),
        },
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the adopted lane settles the same way"
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("internal_error")),
        "{:?}",
        e.pause_reason
    );
    assert!(lane_assessments(&store, &w).is_empty());
}

/// #653 D6/D5 — `unavailable`, `absent`, and `invalid` check reports
/// are settled non-positive evidence the lane answers with the same
/// bounded recheck a missing check gets: `waiting → ready` under the
/// per-produced-revision bound — never a park, never `checked`.
#[test]
fn nonpositive_check_reports_recheck_the_lane() {
    for (tag, classification) in [
        ("rc-unavail", ReportClassification::Unavailable),
        (
            "rc-invalid",
            ReportClassification::Invalid {
                reasons: vec!["report.malformed".into()],
            },
        ),
        ("rc-absent", ReportClassification::Absent),
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, e1) = check_wedge(&store, tag);
        emit_check_report(
            &store,
            &w,
            &e1,
            &format!("{}:inv:1", e1.0),
            &format!("{tag}-check"),
            classification,
        );
        let e = read_execution(&store, &e1);
        assert_eq!(
            e.state,
            ExecutionState::Ready,
            "{tag}: the non-positive report re-drives the lane"
        );
        assert!(
            store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .any(|r| r.execution_id == e1 && r.role == InvocationRole::InvariantCheck),
            "{tag}: a fresh check is minted under the lane bound"
        );
        assert!(
            lane_assessments(&store, &w).is_empty(),
            "{tag}: no Assessment evidence is manufactured"
        );
    }
}

/// #653 — `invalid` sealed solely for `limit_exceeded` is #650's
/// undeliverable-collection wedge on the check's own report: the
/// report exists but could not be delivered under the bound, so a
/// recheck only re-runs the same pass to re-seal the same refusal.
/// The lane takes the producing writer's disposition instead — an
/// operator repair pause, never a doomed recheck mint.
#[test]
fn an_over_bound_check_report_pauses_for_repair() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) = check_wedge(&store, "rc-limit");
    emit_check_report(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "rc-limit-check",
        ReportClassification::Invalid {
            reasons: vec!["limit_exceeded".into()],
        },
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the undeliverable check report settles to a named operator hold"
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision],
        "the hold requires an operator decision"
    );
    let decisions = store.transact(|tx| tx.recovery_decisions(&w)).unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "collection_limit_exceeded"),
        "the decision ledger names the classification: {decisions:?}"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "no recheck re-runs a pass that can only re-seal the refusal"
    );
    assert!(
        lane_assessments(&store, &w).is_empty(),
        "no Assessment evidence is manufactured"
    );
}

/// #653 D5/D6 exhaustion — the recheck bound is per produced
/// revision: non-positive reports that keep resolving burn the lane
/// bound and then pause with the classification naming the cause,
/// never minting checks forever.
#[test]
fn nonpositive_check_reports_exhaust_the_lane_bound() {
    for (tag, classification, classification_name) in [
        (
            "rx-absent",
            ReportClassification::Absent,
            "invariant_check_unsatisfied",
        ),
        (
            "rx-unavail",
            ReportClassification::Unavailable,
            "invariant_check_unavailable",
        ),
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, e1) = check_wedge(&store, tag);
        record_check_report(
            &store,
            &e1,
            &format!("{}:inv:1", e1.0),
            &format!("{tag}-check"),
            classification.clone(),
        );
        // Each re-minted check resolves `Done` on a proven exit 0 and
        // reports the same non-positive class under its own request.
        for seq in 1..=2 {
            sweep(&store, &config(), NOW).unwrap();
            assert_eq!(
                read_execution(&store, &e1).state,
                ExecutionState::Ready,
                "{tag}: recheck {seq} minted"
            );
            let bound_request_ids: std::collections::BTreeSet<String> = store
                .transact(|tx| {
                    Ok(tx
                        .invocations_for_execution(&e1)?
                        .iter()
                        .map(|i| i.request_id.clone())
                        .collect())
                })
                .unwrap();
            let pending = store.transact(|tx| tx.pending_requests()).unwrap();
            let request_id = pending
                .iter()
                .find(|r| {
                    r.execution_id == e1
                        && r.role == InvocationRole::InvariantCheck
                        && !bound_request_ids.contains(&r.request_id)
                })
                .map(|r| r.request_id.clone())
                .unwrap_or_else(|| panic!("{tag}: a check request is durable"));
            let check_id = format!("{tag}-check-{seq}");
            force_state(&store, &e1, ExecutionState::Waiting);
            let mut check = recorded_check_invocation(&e1, &check_id);
            check.request_id = request_id.clone();
            apply_effects(
                &store,
                &[
                    Effect::InsertInvocation { invocation: check },
                    // The dispatch consumed the minted request at spawn.
                    Effect::MarkRequestConsumed {
                        request_id: request_id.clone(),
                    },
                    Effect::InsertObservation {
                        observation: check_exit_observation(&e1, &check_id),
                    },
                ],
            );
            // The lane's mint already recorded the request row; the
            // dispatch's exported body is what binds the subject — the
            // pending produced revision the lane is settling (#660:
            // the bound is per judged subject).
            bind_check_body_on(
                &store,
                &w,
                &e1,
                &request_id,
                &check_id,
                &format!("{tag}-coding/artifact.json"),
                "artifact-digest",
                &[],
            );
            record_check_report(&store, &e1, &request_id, &check_id, classification.clone());
        }
        // The bound is spent: two rechecks on one produced revision —
        // the lane pauses instead of minting a third.
        let report = sweep(&store, &config(), NOW).unwrap();
        let e = read_execution(&store, &e1);
        assert_eq!(
            e.state,
            ExecutionState::Paused,
            "{tag}: the spent bound hands the lane to an operator: {report:?}"
        );
        let decisions = store.transact(|tx| tx.recovery_decisions(&w)).unwrap();
        assert!(
            decisions
                .iter()
                .any(|d| d.classification == classification_name),
            "{tag}: exhaustion is named and observable: {decisions:?}"
        );
        assert!(
            store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .all(|r| r.role != InvocationRole::InvariantCheck),
            "{tag}: no check past the bound"
        );
    }
}

/// #653 D3 — a `Done`+exit0 check whose report collection has not
/// recorded a verdict yet is evidence in flight, never `checked`: the
/// lane waits — the deferred-report sweep bounds the collection —
/// and mints no replacement and no publish.
#[test]
fn a_check_awaiting_its_report_waits() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) = check_wedge(&store, "pend");
    sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Waiting,
        "collection in flight is a wait, never a settle"
    );
    assert_eq!(
        e.waiting_reason,
        Some(WaitingReason::Ci),
        "the wait the world entered is the one it keeps: {:?}",
        e.waiting_reason
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "no duplicate check is minted over in-flight collection"
    );
    assert!(lane_assessments(&store, &w).is_empty());
}

/// #653 D9/D12 — a `success` report whose bound subject is neither
/// the current target head nor the pending produced revision judges a
/// stale artifact: evidence for a revision the lane no longer
/// publishes, so it earns a bounded recheck — not the stale verdict.
/// A subject matching the accepted head while a newer produced
/// revision is still pending is the same superseded shape (#660).
#[test]
fn a_check_report_for_a_stale_subject_rechecks() {
    let store = SqliteStore::in_memory(1).unwrap();
    // The check's bound subject is a commit that is neither the
    // accepted head (`sha-1`) nor the produced token.
    let (w, e1) = check_wedge_on(&store, "stale", &hex40('9'));
    emit_check_report(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "stale-check",
        ReportClassification::Success,
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "a stale-subject check earns a bounded recheck"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.execution_id == e1 && r.role == InvocationRole::InvariantCheck),
        "a fresh check is minted for the live subject"
    );
}

/// #653 D10 — a `success` report whose bound subject IS the current
/// target head — the produced revision whose publish already landed,
/// nothing newer pending — waits for the deferred bind: the binder
/// owes the member verdicts and the lane parks on the report's
/// pending assessment, never `checked` and never re-minted.
#[test]
fn a_success_report_awaiting_its_assessment_waits() {
    let store = SqliteStore::in_memory(1).unwrap();
    // The produced revision landed: the accepted head reads it, so a
    // check bound to it judges the current head itself — the only
    // `CurrentHead` shape under the pending-aware subject rule (#660).
    let (w, e1) = check_wedge_on(&store, "wait-bind", "artifact-digest");
    emit_work_fact(
        &store,
        &w,
        ObservationFact::ChangeHead {
            change: change(),
            head: rev("artifact-digest"),
        },
    );
    emit_check_report(
        &store,
        &w,
        &e1,
        &format!("{}:inv:1", e1.0),
        "wait-bind-check",
        ReportClassification::Success,
    );
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Waiting,
        "the bind is in flight — neither settle nor recheck"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "no recheck while the deferred bind owns the verdict"
    );
}

/// #653 — the parameterized gate row: an earlier positive
/// `Assessment` the current check never earned — stale, superseded,
/// or unbound under a v2 lane — must NOT satisfy the gate when the
/// check's own newer report is `failed`, `absent`, or `invalid`.
/// Pre-fix the bare `Done`+exit0 record plus any positive fact
/// completed the lane regardless of the report; post-fix the
/// report's class drives the named disposition and the unearned
/// positive never counts.
#[test]
fn a_stale_positive_assessment_never_satisfies_the_gate() {
    for (tag, classification, settled) in [
        (
            "sp-failed",
            ReportClassification::Failure {
                code: "internal_error".into(),
            },
            ExecutionState::Paused,
        ),
        (
            "sp-absent",
            ReportClassification::Absent,
            ExecutionState::Ready,
        ),
        (
            "sp-invalid",
            ReportClassification::Invalid {
                reasons: vec!["report.malformed".into()],
            },
            ExecutionState::Ready,
        ),
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, e1) = check_wedge(&store, tag);
        // The earlier positive the current check did not earn —
        // recorded against the same target, bound to nothing the
        // lane's latest check produced.
        emit_work_fact(&store, &w, positive_assessment("sha-1"));
        emit_check_report(
            &store,
            &w,
            &e1,
            &format!("{}:inv:1", e1.0),
            &format!("{tag}-check"),
            classification,
        );
        let e = read_execution(&store, &e1);
        assert_eq!(
            e.state, settled,
            "{tag}: the newer non-positive report — not the stale positive — settles the lane: {e:?}"
        );
        assert_ne!(
            e.state,
            ExecutionState::Succeeded,
            "{tag}: a stale positive never opens the publish gate"
        );
    }
}

/// #653 — late and duplicate report evidence re-derives the same
/// disposition: the first accepted report stands, a replayed
/// identical fact mints nothing twice, and a `WorkerReportConflict`
/// changes no settled verdict.
#[test]
fn a_duplicate_or_conflicting_check_report_never_double_settles() {
    for (tag, classification, settled) in [
        (
            "dup-failed",
            ReportClassification::Failure {
                code: "internal_error".into(),
            },
            ExecutionState::Paused,
        ),
        (
            "dup-absent",
            ReportClassification::Absent,
            ExecutionState::Ready,
        ),
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, e1) = check_wedge(&store, tag);
        let check_id = format!("{tag}-check");
        let request_id = format!("{}:inv:1", e1.0);
        emit_check_report(
            &store,
            &w,
            &e1,
            &request_id,
            &check_id,
            classification.clone(),
        );
        assert_eq!(
            read_execution(&store, &e1).state,
            settled,
            "{tag}: the first accepted report drives the named disposition"
        );
        // Re-deliver the identical fact — an at-least-once replay —
        // then the conflicting-bytes marker the collector records when
        // a second read disagrees.
        emit_check_report(&store, &w, &e1, &request_id, &check_id, classification);
        emit_work_fact(
            &store,
            &w,
            ObservationFact::WorkerReportConflict {
                invocation_id: InvocationId(check_id.clone()),
                request_id: request_id.clone(),
                accepted_report: None,
                observed_report: None,
            },
        );
        sweep(&store, &config(), NOW).unwrap();
        let e = read_execution(&store, &e1);
        assert_eq!(
            e.state, settled,
            "{tag}: replayed and conflicting evidence re-derives the same state"
        );
        let checks: Vec<_> = store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .into_iter()
            .filter(|r| r.execution_id == e1 && r.role == InvocationRole::InvariantCheck)
            .collect();
        assert!(
            checks.len() <= 1,
            "{tag}: no duplicate mint over replayed evidence: {checks:?}"
        );
        let decisions = store.transact(|tx| tx.recovery_decisions(&w)).unwrap();
        let named = decisions
            .iter()
            .filter(|d| d.classification.starts_with("invariant_check_"))
            .count();
        assert!(
            named <= 1,
            "{tag}: the disposition is recorded once: {decisions:?}"
        );
    }
}

/// Settlement clears recorded deferrals on EVERY completion path: a
/// `sweep_conflict` left against a `waiting` Execution must not
/// survive when ingest assessment settles it. Terminal Executions are
/// never revisited by the sweep listing, and the `capacity` Query
/// surfaces every deferral row — a stale explanation would persist
/// forever.
#[test]
fn ingest_completion_clears_a_recorded_deferral() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("df1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "df1");
    // A prior sweep conflict left its explanation behind.
    apply_effects(
        &store,
        &[Effect::RecordDeferral {
            execution_id: e1.clone(),
            reason: "sweep_conflict".into(),
            diagnostic: "injected per-item conflict".into(),
        }],
    );
    // Ingest assessment — not the sweep — settles the Execution.
    emit_work_fact(&store, &w, positive_assessment("sha-1"));
    assert_eq!(read_execution(&store, &e1).state, ExecutionState::Succeeded);
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .all(|d| d.execution_id != e1),
        "a terminal Execution is never a deferred one"
    );
}

/// #516: an outbox hold row is one record per `action_id` —
/// re-recording preserves `since_seq` and advances `last_seen_seq`,
/// `ClearOutboxHold` deletes it, and a settle receipt
/// (`UpdateHostActionIntent`) supersedes it on every path.
#[test]
fn an_outbox_hold_is_upserted_cleared_and_superseded_on_settle() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, _e) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("oh1"), NOW).unwrap());
    let record = |kind: OutboxHoldKind, reason: &str| Effect::RecordOutboxHold {
        action_id: "act-hold".into(),
        work_id: w.clone(),
        hold_kind: kind,
        reason: reason.into(),
    };
    let holds = |store: &SqliteStore| store.transact(|tx| tx.outbox_holds()).unwrap();

    apply_effects(
        &store,
        &[record(OutboxHoldKind::Skipped, "missing_execution")],
    );
    let first = holds(&store);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].kind, OutboxHoldKind::Skipped);
    assert_eq!(first[0].reason, "missing_execution");
    assert_eq!(first[0].since_seq, first[0].last_seen_seq);

    apply_effects(&store, &[record(OutboxHoldKind::Deferred, "max_items")]);
    let again = holds(&store);
    assert_eq!(again.len(), 1, "one row per intent, not a log per pass");
    assert_eq!(again[0].since_seq, first[0].since_seq);
    assert!(again[0].last_seen_seq > first[0].last_seen_seq);
    assert_eq!(again[0].kind, OutboxHoldKind::Deferred);

    // A receipt is the intent's newest outcome: the hold is
    // superseded even when the update names no live intent row.
    apply_effects(
        &store,
        &[Effect::UpdateHostActionIntent {
            action_id: "act-hold".into(),
            status: HostActionStatus::Applied,
            authenticated_actor: None,
            effects: vec![],
        }],
    );
    assert!(holds(&store).is_empty(), "a settle supersedes the hold");

    apply_effects(&store, &[record(OutboxHoldKind::Skipped, "host_mismatch")]);
    apply_effects(
        &store,
        &[Effect::ClearOutboxHold {
            action_id: "act-hold".into(),
        }],
    );
    assert!(holds(&store).is_empty(), "an explicit clear deletes too");
}

/// S-3a (#149) review fix: `Done` records only that the check process
/// resolved — the publish gate counts it solely on its own proven
/// `Exited{0}` evidence. A failed, signaled, or status-unproven check
/// exit is resolved-but-not-conforming: no publish intent is recorded
/// and the lane re-requests the check under the same reservation.
#[test]
fn a_failed_or_unproven_check_exit_never_opens_the_publish_gate() {
    // `emit_exit` = whether the check's own `Exited` observation is
    // delivered; `exit_code` is the status the port proved — `None`
    // models a reparented, signaled, or otherwise unproven exit.
    for (label, emit_exit, exit_code) in [
        ("check-nonzero", true, Some(1)),
        ("check-unproven", true, None),
        ("check-missing", false, None),
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (_w, eid) = accepted_with_execution(
            &handle_command(&store, &config(), &submit(label), NOW).unwrap(),
        );
        force_state(&store, &eid, ExecutionState::Waiting);
        let mut coding = recorded_invocation(&eid, "coding");
        coding.state = InvocationState::Done;
        coding.required_artifacts = vec![RequiredArtifact {
            kind: "artifact.json".into(),
            path: "artifact.json".into(),
            expected_digest: None,
        }];
        let artifact = || Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::Artifact {
                invocation_id: InvocationId("coding".into()),
                required_artifact: "artifact.json".into(),
                state: ArtifactFact::Present {
                    digest: "artifact-digest".into(),
                },
            },
            observed_unix_seconds: NOW,
        };
        apply_effects(
            &store,
            &[
                Effect::InsertInvocation { invocation: coding },
                Effect::InsertObservation {
                    observation: artifact(),
                },
                Effect::InsertInvocation {
                    invocation: recorded_check_invocation(&eid, "check"),
                },
            ],
        );
        // Drive `maybe_publish`: the check's own exit fact, or — when
        // no exit evidence exists at all — a repeated artifact report.
        let trigger = if emit_exit {
            Observation {
                delivery: None,
                subject_work_id: None,
                subject_execution_id: Some(eid.clone()),
                fact: ObservationFact::ProcessState {
                    invocation_id: InvocationId("check".into()),
                    process_identity: String::new(),
                    state: ProcessStateFact::Exited,
                    exit_code,
                },
                observed_unix_seconds: NOW,
            }
        } else {
            artifact()
        };
        workloop_core::work::handle_observation(&store, &config(), &trigger, NOW).unwrap();
        let intents = store.transact(|tx| tx.action_intents()).unwrap();
        assert!(
            intents
                .iter()
                .all(|i| !matches!(i.action, HostAction::PushRef { .. })),
            "{label}: a non-conforming check exit must never publish: {intents:?}"
        );
        let pending = store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .into_iter()
            .filter(|r| r.execution_id == eid)
            .collect::<Vec<_>>();
        assert!(
            pending
                .iter()
                .any(|r| r.role == InvocationRole::InvariantCheck),
            "{label}: the unsatisfied lane re-requests the check"
        );
    }
}

#[test]
fn completion_requires_artifacts_publication_and_resolved_writers() {
    for scenario in [
        "no_coding",
        "missing",
        "corrupt",
        "writer",
        "unpublished",
        "complete",
    ] {
        let store = SqliteStore::in_memory(1).unwrap();
        let (w, eid) = accepted_with_execution(
            &handle_command(&store, &config(), &submit(scenario), NOW).unwrap(),
        );
        force_state(&store, &eid, ExecutionState::Waiting);
        store
            .transact(|tx| {
                if scenario != "no_coding" {
                    let mut invocation = recorded_invocation(&eid, "coding");
                    invocation.state = if scenario == "writer" {
                        InvocationState::Running
                    } else {
                        InvocationState::Done
                    };
                    invocation.required_artifacts = vec![RequiredArtifact {
                        kind: "artifact.json".into(),
                        path: "artifact.json".into(),
                        expected_digest: None,
                    }];
                    tx.apply(&Effect::InsertInvocation { invocation })?;
                    if scenario == "complete" {
                        // Completion additionally requires the
                        // invariant-check Invocation's own durable
                        // record after the producing Invocation, plus
                        // its proven `Exited{0}` process evidence.
                        let mut check = recorded_invocation(&eid, "check");
                        check.role = InvocationRole::InvariantCheck;
                        check.state = InvocationState::Done;
                        check.request_id = format!("{}:inv:1", eid.0);
                        tx.apply(&Effect::InsertInvocation { invocation: check })?;
                        tx.apply(&Effect::InsertObservation {
                            observation: check_exit_observation(&eid, "check"),
                        })?;
                    }
                    if scenario != "missing" {
                        tx.apply(&Effect::InsertObservation {
                            observation: Observation {
                                delivery: None,
                                subject_work_id: Some(w.clone()),
                                subject_execution_id: Some(eid.clone()),
                                fact: ObservationFact::Artifact {
                                    invocation_id: InvocationId("coding".into()),
                                    required_artifact: "artifact.json".into(),
                                    state: if scenario == "corrupt" {
                                        ArtifactFact::Corrupt { reason: None }
                                    } else {
                                        ArtifactFact::Present {
                                            digest: "artifact-digest".into(),
                                        }
                                    },
                                },
                                observed_unix_seconds: NOW,
                            },
                        })?;
                    }
                }
                for (action_id, action, status) in [
                    (
                        "act-push",
                        HostAction::PushRef {
                            branch: format!("work/{}", w.0),
                            produced: rev("artifact-digest"),
                            expected_prior: None,
                        },
                        HostActionStatus::Applied,
                    ),
                    (
                        "act-open",
                        HostAction::OpenChangeRequest {
                            source_branch: format!("work/{}", w.0),
                            target_branch: "main".into(),
                            title: "change".into(),
                            body: String::new(),
                        },
                        if scenario == "unpublished" {
                            HostActionStatus::Failed {
                                reason: "declined".into(),
                            }
                        } else {
                            HostActionStatus::Applied
                        },
                    ),
                ] {
                    tx.apply(&Effect::InsertHostActionIntent {
                        intent: HostActionIntent {
                            action_id: action_id.into(),
                            work_id: w.clone(),
                            host: host(),
                            repository: repo(),
                            role: ActorRole::Publication,
                            actor: publisher(),
                            action,
                            payload_digest: "test".into(),
                            status,
                            authenticated_actor: None,
                            effects: vec![],
                            created_seq: 0,
                        },
                    })?;
                }
                Ok(())
            })
            .unwrap();
        seed_change(&store, &w, "head", NOW);
        for fact in [
            ObservationFact::Check {
                change: change(),
                head: rev("head"),
                check_id: "ci".into(),
                producer: publisher(),
                conclusion: CheckConclusion::Success,
            },
            ObservationFact::Review {
                target: target("head"),
                source: "reviewer".into(),
                source_revision: None,
                completeness: Completeness::Complete,
                occurrences: vec![],
            },
            ObservationFact::Assessment {
                invocation_id: None,
                target: target("head"),
                set_digest: "invariants".into(),
                complete: true,
                items: vec![AssessmentItem {
                    id: "inv-1".into(),
                    verdict: AssessmentVerdict::Positive,
                    refs: vec![],
                }],
            },
        ] {
            workloop_core::work::handle_observation(
                &store,
                &config(),
                &Observation {
                    delivery: None,
                    subject_work_id: Some(w.clone()),
                    subject_execution_id: None,
                    fact,
                    observed_unix_seconds: NOW,
                },
                NOW,
            )
            .unwrap();
        }
        assert_eq!(
            read_execution(&store, &eid).state,
            if scenario == "complete" {
                ExecutionState::Succeeded
            } else if scenario == "unpublished" {
                // The lane's gate evidence landing re-drives
                // `maybe_publish`: no satisfied check exists, so the
                // bounded re-mint runs — the same disposition a sweep
                // pass reaches (#653).
                ExecutionState::Ready
            } else {
                ExecutionState::Waiting
            },
            "{scenario}"
        );
    }
}

#[test]
fn dispatch_state_conflict_defers_only_the_conflicted_execution() {
    let root = std::env::temp_dir().join(format!(
        "workloop-dispatch-state-conflict-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("store.db");
    let store = SqliteStore::open(&db, 2).unwrap();
    let (_, first) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("state-conflict-first"), NOW).unwrap(),
    );
    let (_, second) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("state-conflict-second"), NOW).unwrap(),
    );
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER refuse_first_admission BEFORE UPDATE OF state ON executions
         WHEN OLD.enqueued_seq = (SELECT MIN(enqueued_seq) FROM executions)
          AND NEW.state = 'ready'
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    let admitted = store
        .transact(|tx| dispatch_once(tx, &config(), NOW))
        .expect("a guarded state conflict must not abort the dispatch scan");
    assert_eq!(admitted, vec![second.clone()]);
    assert_eq!(read_execution(&store, &first).state, ExecutionState::Queued);
    assert_eq!(read_execution(&store, &second).state, ExecutionState::Ready);
    store
        .transact(|tx| {
            assert_eq!(tx.slot_holders()?.len(), 1);
            assert_eq!(tx.reservations()?.len(), 2);
            assert_eq!(tx.pending_requests()?.len(), 1);
            let deferrals = tx.deferrals()?;
            assert_eq!(deferrals.len(), 1);
            assert_eq!(deferrals[0].execution_id, first);
            assert_eq!(deferrals[0].reason, "dispatch_conflict");
            Ok(())
        })
        .unwrap();
    connection
        .execute_batch("DROP TRIGGER refuse_first_admission;")
        .unwrap();
}

fn temp_root(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "workloop-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// Regression (acceptance): a target-branch-only move makes the sealed
/// round's recorded target stale — the head did not move, the diff
/// target did, and a judgment against the old set is refused.
#[test]
fn target_branch_move_stales_the_sealed_round() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("k-target-move"), NOW).unwrap(),
    );
    seed_change(&store, &work_id, "h1", NOW);
    seal_review(&store, &work_id, "h1", &["a"]);
    // The target branch advances under an unchanged head.
    apply_effects(
        &store,
        &[Effect::InsertObservation {
            observation: Observation {
                delivery: None,
                subject_work_id: Some(work_id.clone()),
                subject_execution_id: None,
                fact: ObservationFact::BranchState {
                    repository: repo(),
                    branch: "main".into(),
                    state: BranchState::At {
                        revision: rev("main-2"),
                    },
                },
                observed_unix_seconds: NOW + 1,
            },
        }],
    );
    let decision = handle_command(
        &store,
        &config(),
        &judge_request(&store, "j-tm", &work_id, 2, "h1", FindingChoice::Fix),
        NOW + 2,
    )
    .unwrap();
    assert_eq!(
        reject_reason(&decision),
        RejectionCode::StaleHead,
        "a target-branch move stales the round's recorded target"
    );
}

/// Regression (acceptance): a `ChangeOpened` receipt for a different
/// repository is never adopted as the Work's change — repository
/// identity, not receipt shape, binds a change to the Work.
#[test]
fn foreign_repository_receipt_is_not_the_works_target() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, _) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("k-foreign"), NOW).unwrap(),
    );
    let foreign_repo = RepositoryRef::new(host(), RepositoryId::trusted("other-repo"));
    let foreign_change = ChangeRequestRef {
        repository: foreign_repo.clone(),
        change_request: ChangeRequestId::trusted("cr-9"),
        display_number: Some(9),
    };
    let foreign_head = CommitRevision::new(foreign_repo, "f-head").expect("valid revision");
    apply_effects(
        &store,
        &[
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work_id.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::HostActionResult {
                        action_id: "act-foreign".into(),
                        authenticated_actor: Some(publisher()),
                        status: HostActionStatus::Applied,
                        effects: vec![NormalizedEffectFact::ChangeOpened {
                            change: foreign_change.clone(),
                            head: foreign_head.clone(),
                            source_branch: "work/other".into(),
                            target_branch: "main".into(),
                        }],
                    },
                    observed_unix_seconds: NOW,
                },
            },
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: Some(work_id.clone()),
                    subject_execution_id: None,
                    fact: ObservationFact::ChangeHead {
                        change: foreign_change,
                        head: foreign_head,
                    },
                    observed_unix_seconds: NOW,
                },
            },
        ],
    );
    let decision = handle_command(
        &store,
        &config(),
        &judge_request(&store, "j-f", &work_id, 1, "f-head", FindingChoice::Fix),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(
        reject_reason(&decision),
        RejectionCode::SourceUnavailable,
        "a foreign-repository change is never the Work's target"
    );
}

/// Regression (acceptance): archive/new-store cutover — a pre-v1 file
/// that already carries user tables is refused, never upgraded in
/// place; the operator archives it and starts a new store.
#[test]
fn unversioned_store_file_is_archive_only() {
    let root = temp_root("cutover-legacy");
    let db = root.join("store.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE legacy_rows (id TEXT);")
            .unwrap();
    }
    match SqliteStore::open(&db, 1) {
        Err(StoreError::UnsupportedFormat { detail }) => {
            assert!(detail.contains("archive"), "detail: {detail}");
        }
        Err(e) => panic!("expected UnsupportedFormat, got {e:?}"),
        Ok(_) => panic!("expected UnsupportedFormat, got an open store"),
    }
    // The refusal must not mutate the archive: journal mode stays the
    // file's own and no WAL sidecars appear.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete", "a refused archive must not be re-journaled");
    }
    assert!(
        !db.with_extension("db-wal").exists() && !db.with_extension("db-shm").exists(),
        "a refused open must not leave WAL sidecars"
    );
}

/// Regression (acceptance): a store file stamped with a newer format
/// version is refused rather than read leniently.
#[test]
fn a_newer_store_format_is_refused() {
    let root = temp_root("cutover-newer");
    let db = root.join("store.db");
    {
        let _store = SqliteStore::open(&db, 1).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "user_version", 99i64).unwrap();
    }
    match SqliteStore::open(&db, 1) {
        Err(StoreError::UnsupportedFormat { detail }) => {
            assert!(detail.contains("99"), "detail: {detail}");
        }
        Err(e) => panic!("expected UnsupportedFormat, got {e:?}"),
        Ok(_) => panic!("expected UnsupportedFormat, got an open store"),
    }
}

/// Regression: a genuine v1 file upgrades to the current format in
/// place — the new tables, the added columns (invocations.descendants,
/// body_catalog.pin_state, invocation_requests.adapter_binding) appear
/// and stamped rows survive; a second open is a no-op because the
/// migration is idempotent.
#[test]
fn a_v1_store_upgrades_to_the_current_format_preserving_rows() {
    let root = temp_root("upgrade-v1");
    let db = root.join("store.db");
    let request = submit("k-upgrade");
    let (work_id, _) = {
        let store = SqliteStore::open(&db, 1).unwrap();
        accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap())
    };
    // Reshape the file into a real v1 store: drop the tables added
    // since v1 and the added columns (including the request adapter
    // binding), then stamp user_version=1.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE artifact_handoffs;
             DROP TABLE verification_results;
             DROP TABLE worker_request_exports;
             DROP TABLE reclaim_plan_entries;
             DROP TABLE reclaim_plans;
             ALTER TABLE invocations DROP COLUMN descendants;
             ALTER TABLE body_catalog DROP COLUMN pin_state;
             ALTER TABLE invocation_requests DROP COLUMN adapter_binding;",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 1i64).unwrap();
    }
    let store = SqliteStore::open(&db, 1).unwrap();
    store
        .transact(|tx| {
            let work = tx.work(&work_id)?.expect("work row survives the upgrade");
            assert_eq!(work.version, 1);
            Ok(())
        })
        .unwrap();
    // A second open must not re-migrate — the schema is already current.
    let _ = SqliteStore::open(&db, 1).unwrap();
}

/// Regression: a genuine v2 store upgrades to the current format in
/// place — the worker_request_exports table, the reclaim-plan tables,
/// and the pin_state/adapter_binding columns appear and stamped rows
/// survive; a second open is a no-op because the migration is
/// idempotent.
#[test]
fn a_v2_store_upgrades_to_the_current_format_preserving_rows() {
    let root = temp_root("upgrade-v2");
    let db = root.join("store.db");
    let request = submit("k-upgrade-v2");
    let (work_id, _) = {
        let store = SqliteStore::open(&db, 1).unwrap();
        accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap())
    };
    // Reshape the file into a real v2 store: drop the v3 table, the
    // v4 and v6 columns, and the v5 tables, then stamp user_version=2.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE worker_request_exports;
             DROP TABLE reclaim_plan_entries;
             DROP TABLE reclaim_plans;
             ALTER TABLE body_catalog DROP COLUMN pin_state;
             ALTER TABLE invocation_requests DROP COLUMN adapter_binding;
             PRAGMA user_version=2;",
        )
        .unwrap();
    }
    let store = SqliteStore::open(&db, 1).unwrap();
    store
        .transact(|tx| {
            let work = tx.work(&work_id)?.expect("work row survives the upgrade");
            assert_eq!(work.version, 1);
            // The v3 table is installed and usable again.
            assert!(tx.worker_request_export("worker:inv-nobody")?.is_none());
            Ok(())
        })
        .unwrap();
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 25, "the upgrade lands on the current format");
    }
    // A second open must not re-migrate — the schema is already current.
    let _ = SqliteStore::open(&db, 1).unwrap();
}

/// Regression (#139): a v9 store's `recovery_intents` lacks the v10
/// `retirement_generation` column; opening it adds the column inside
/// the idempotent upgrade transaction and preserves existing rows.
#[test]
fn a_v9_store_gains_the_retirement_generation_column() {
    let root = temp_root("upgrade-v9");
    let db = root.join("store.db");
    let (work_id, execution_id) = {
        let store = SqliteStore::open(&db, 1).unwrap();
        let request = submit("k-upgrade-v9");
        accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap())
    };
    let intent_id = "ri-v9-preserved";
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO recovery_intents (intent_id, work_id, execution_id, kind, \
             due_at_unix_seconds, generation, evidence_basis, state, retirement_reason, \
             scheduled_seq) VALUES (?1,?2,?3,'requeue',?4,1,'v9','pending',NULL,0)",
            rusqlite::params![intent_id, work_id.0, execution_id.0, NOW],
        )
        .unwrap();
        conn.execute_batch(
            "ALTER TABLE recovery_intents DROP COLUMN retirement_generation; \
             PRAGMA user_version=9;",
        )
        .unwrap();
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('recovery_intents') \
                 WHERE name='retirement_generation')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!has, "the reshaped file is a real v9 table");
    }
    let store = SqliteStore::open(&db, 1).expect("a v9 store upgrades in place");
    let intent = store
        .transact(|tx| tx.recovery_intents())
        .unwrap()
        .into_iter()
        .find(|i| i.intent_id == intent_id)
        .expect("the v9 intent row survives the upgrade");
    assert_eq!(intent.retirement_generation, None);
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('recovery_intents') \
                 WHERE name='retirement_generation')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(has, "the v9->v10 migration adds retirement_generation");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 25, "the upgrade lands on the current format");
    }
    drop(store);
    // Re-opening after the upgrade is a no-op, not a second migration.
    let _ = SqliteStore::open(&db, 1).unwrap();
}

/// Regression: a store stamped at the pre-index v12 format gains the
/// `observations_execution` lookup on open. The index is installed by
/// the version bump rather than only by a fresh bootstrap, so an
/// upgraded installation's per-pass deferred-report retry does not
/// scan the append-only observation history.
#[test]
fn a_v12_store_gains_the_observation_execution_index() {
    let root = temp_root("upgrade-v12-index");
    let db = root.join("store.db");
    {
        let _store = SqliteStore::open(&db, 1).unwrap();
    }
    // Reshape into a faithful v12 file: no evidence index, stamp 12.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("DROP INDEX observations_execution; PRAGMA user_version=12;")
            .unwrap();
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type='index' AND name='observations_execution')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!present, "the reshaped file is a real pre-index v12 store");
    }
    let store = SqliteStore::open(&db, 1).expect("a v12 store upgrades in place");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master \
                 WHERE type='index' AND name='observations_execution')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            present,
            "the v12->v13 migration installs the evidence index"
        );
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 25, "the upgrade lands on the current format");
    }
    drop(store);
    // Re-opening after the upgrade is a no-op, not a second migration.
    let _ = SqliteStore::open(&db, 1).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// Regression (#379, #506): a v16 store lacks both the v17
/// `invocation_requests.placement_binding` and the v19
/// `artifact_handoffs.verification_placement` columns; opening it adds
/// both inside the idempotent upgrade transaction, request rows survive
/// and read back as pre-placement rows (`placement: None` — their
/// executor is the coordinator host's local one), and handoff rows read
/// back with no pin.
#[test]
fn a_v16_store_gains_the_placement_binding_column() {
    let root = temp_root("upgrade-v16");
    let db = root.join("store.db");
    let request_id = {
        let store = SqliteStore::open(&db, 1).unwrap();
        let request = submit("k-upgrade-v16");
        let (work_id, execution_id) =
            accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap());
        store
            .transact(|tx| {
                tx.apply(&Effect::InsertRequest {
                    request: InvocationRequest {
                        request_id: format!("{}:inv:0", execution_id.0),
                        work_id: work_id.clone(),
                        execution_id: execution_id.clone(),
                        role: InvocationRole::Coding,
                        spec_revision: 1,
                        payload: serde_json::json!({}),
                        adapter_binding: None,
                        placement: None,
                    },
                })?;
                Ok(())
            })
            .unwrap();
        format!("{}:inv:0", execution_id.0)
    };
    // Reshape into a faithful v16 file: both later columns absent, stamp 16.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "ALTER TABLE invocation_requests DROP COLUMN placement_binding; \
             ALTER TABLE artifact_handoffs DROP COLUMN verification_placement; \
             PRAGMA user_version=16;",
        )
        .unwrap();
        let has_placement_binding: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('invocation_requests') \
                 WHERE name='placement_binding')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let has_verification_placement: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('artifact_handoffs') \
                 WHERE name='verification_placement')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !has_placement_binding && !has_verification_placement,
            "the reshaped file is a real v16 table"
        );
    }
    let store = SqliteStore::open(&db, 1).expect("a v16 store upgrades in place");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('invocation_requests') \
                 WHERE name='placement_binding')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(has, "the v16->v17 migration adds placement_binding");
        let has_handoff_pin: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('artifact_handoffs') \
                 WHERE name='verification_placement')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            has_handoff_pin,
            "the v16->v19 path also adds handoff verification_placement"
        );
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 25, "the upgrade lands on the current format");
    }
    // The pre-placement request row reads back unbound — its executor
    // is the coordinator host's local one, never a retarget.
    let request = store
        .transact(|tx| tx.request(&request_id))
        .unwrap()
        .expect("the v16 request row survives the upgrade");
    assert!(request.placement.is_none());
    drop(store);
    // Re-opening after the upgrade is a no-op, not a second migration.
    let _ = SqliteStore::open(&db, 1).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// Regression (#506): a v17 store's `artifact_handoffs` lacks the
/// v19 `verification_placement` column; opening it adds the column
/// inside the idempotent upgrade transaction. A pre-pin handoff row
/// reads back with no placement, ready for the first verification
/// pass to bind it.
#[test]
fn a_v17_store_gains_the_handoff_verification_placement_column() {
    let root = temp_root("upgrade-v17-handoff");
    let db = root.join("store.db");
    {
        let store = SqliteStore::open(&db, 1).unwrap();
        drop(store);
    }
    // Reshape into a faithful v17 file: the column absent, stamp 17.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "ALTER TABLE artifact_handoffs DROP COLUMN verification_placement; \
             PRAGMA user_version=17;",
        )
        .unwrap();
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('artifact_handoffs') \
                 WHERE name='verification_placement')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!has, "the reshaped file is a real v17 table");
    }
    let _store = SqliteStore::open(&db, 1).expect("a v17 store upgrades in place");
    let conn = rusqlite::Connection::open(&db).unwrap();
    let has: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('artifact_handoffs') \
             WHERE name='verification_placement')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(has, "the v17->v19 migration adds verification_placement");
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 25, "the upgrade lands on the current format");
    drop(conn);
    let _ = std::fs::remove_dir_all(&root);
}

/// Regression (acceptance): new-format records survive a reopen — the
/// durable Work row, the recorded decision, and the idempotent replay
/// are all intact on a fresh handle.
#[test]
fn reopened_store_round_trips_new_format_records() {
    let root = temp_root("reopen-integrity");
    let db = root.join("store.db");
    let request = submit("k-reopen");
    let (work_id, execution_id) = {
        let store = SqliteStore::open(&db, 1).unwrap();
        accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap())
    };
    let store = SqliteStore::open(&db, 1).unwrap();
    // The same submission replays the recorded decision — no new Work,
    // no new Execution, no version bump.
    let replayed = handle_command(&store, &config(), &request, NOW + 10).unwrap();
    let (replayed_work, replayed_execution) = accepted_with_execution(&replayed);
    assert_eq!(replayed_work, work_id);
    assert_eq!(replayed_execution, execution_id);
    store
        .transact(|tx| {
            let work = tx.work(&work_id)?.expect("work row survives reopen");
            assert_eq!(work.version, 1);
            assert_eq!(work.binding.repository, repo());
            assert!(tx.spec(&work_id, None)?.is_some());
            Ok(())
        })
        .unwrap();
}

fn issue(number: u64) -> IssueRef {
    IssueRef {
        repository: repo(),
        issue: IssueId::trusted(format!("issue-{number}")),
        display_number: Some(number),
    }
}

fn submit_with_sources(key: &str, sources: Vec<SourceSnapshot>) -> CommandRequest {
    req(
        key,
        CommandBody::Submit {
            intent: "do the thing".into(),
            sources,
            constraints: vec![],
            verification_argv: vec![],
        },
    )
}

fn config_with_issue_read() -> WorkloopConfig {
    let mut c = config();
    c.declared_capabilities.insert(HostCapability::IssueRead);
    c
}

/// Regression: a `DeliveryScope::Local` delivery has no host column, and
/// a NULL key dedupes nothing under SQLite UNIQUE semantics — the
/// dedupe index must still collapse a repeated (scope, source,
/// event_id) delivery.
#[test]
fn repeated_local_delivery_is_deduplicated() {
    let store = SqliteStore::in_memory(1).unwrap();
    let obs = |event_id: &str| Observation {
        delivery: Some(DeliveryId {
            scope: DeliveryScope::Local,
            source: "test".into(),
            event_id: event_id.into(),
        }),
        subject_work_id: None,
        subject_execution_id: None,
        fact: ObservationFact::ChangeHead {
            change: change(),
            head: rev("h-1"),
        },
        observed_unix_seconds: NOW,
    };
    assert_eq!(
        workloop_core::work::handle_observation(&store, &config(), &obs("ev-1"), NOW).unwrap(),
        IngestReceipt::Recorded
    );
    assert_eq!(
        workloop_core::work::handle_observation(&store, &config(), &obs("ev-1"), NOW).unwrap(),
        IngestReceipt::Duplicate,
        "the identical local delivery must dedupe, not insert twice"
    );
    // A different event id under the same scope and source is new data.
    assert_eq!(
        workloop_core::work::handle_observation(&store, &config(), &obs("ev-2"), NOW).unwrap(),
        IngestReceipt::Recorded
    );
}

/// Regression: a delivery that reuses (scope, source, event_id) with a
/// different fact is a producer conflict — rejected and visible, never
/// folded into the recorded row the way a replay is.
#[test]
fn delivery_conflict_with_different_content_is_rejected() {
    let store = SqliteStore::in_memory(1).unwrap();
    let obs = |head: &str| Observation {
        delivery: Some(DeliveryId {
            scope: DeliveryScope::Local,
            source: "test".into(),
            event_id: "ev-conflict".into(),
        }),
        subject_work_id: None,
        subject_execution_id: None,
        fact: ObservationFact::ChangeHead {
            change: change(),
            head: rev(head),
        },
        observed_unix_seconds: NOW,
    };
    assert_eq!(
        workloop_core::work::handle_observation(&store, &config(), &obs("h-1"), NOW).unwrap(),
        IngestReceipt::Recorded
    );
    match workloop_core::work::handle_observation(&store, &config(), &obs("h-2"), NOW).unwrap() {
        IngestReceipt::Rejected(_) => {}
        other => panic!("expected Rejected for conflicting content, got {other:?}"),
    }
    // The recorded row is still the first fact — nothing was folded in.
    store
        .transact(|tx| {
            let obs = tx.all_observations()?;
            assert_eq!(obs.len(), 1);
            assert!(
                matches!(&obs[0].fact, ObservationFact::ChangeHead { head, .. }
                    if head == &rev("h-1")),
                "stored fact: {:?}",
                obs[0].fact
            );
            Ok(())
        })
        .unwrap();
}

/// Regression (source gate): an unverified source defers admission, a
/// matching authoritative read unblocks it, and a changed read pauses
/// the Execution for repair — dispatch never runs on `NeedsCheck` or
/// `Changed` sources.
#[test]
fn source_gate_defers_admits_and_pauses_on_change() {
    let store = SqliteStore::in_memory(1).unwrap();
    let source = SourceSnapshot {
        issue: issue(9),
        source_revision: "rev-1".into(),
        content_digest: "digest-1".into(),
    };
    let d = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-gate", vec![source]),
        NOW,
    )
    .unwrap();
    let (work_id, eid) = accepted_with_execution(&d);
    // NeedsCheck: dispatch owes a source read and defers admission.
    store
        .transact(|tx| dispatch_once(tx, &config_with_issue_read(), NOW).map(|_| ()))
        .unwrap();
    store
        .transact(|tx| {
            assert_eq!(
                tx.execution(&eid)?.unwrap().state,
                ExecutionState::Queued,
                "unverified source holds admission"
            );
            Ok(())
        })
        .unwrap();
    let read = |revision: &str, digest: &str, state: IssueState| Observation {
        delivery: None,
        subject_work_id: Some(work_id.clone()),
        subject_execution_id: None,
        fact: ObservationFact::Issue {
            issue: issue(9),
            source_revision: revision.into(),
            content_digest: digest.into(),
            state,
        },
        observed_unix_seconds: NOW,
    };
    // A matching read resolves the gate to Matches; dispatch admits.
    workloop_core::work::handle_observation(
        &store,
        &config_with_issue_read(),
        &read("rev-1", "digest-1", IssueState::Open),
        NOW,
    )
    .unwrap();
    store
        .transact(|tx| dispatch_once(tx, &config_with_issue_read(), NOW).map(|_| ()))
        .unwrap();
    store
        .transact(|tx| {
            assert_eq!(tx.execution(&eid)?.unwrap().state, ExecutionState::Ready);
            Ok(())
        })
        .unwrap();
    // A later read showing changed content stops the live writer for
    // repair — a live Execution never runs on a stale spec, and the pause
    // lands only after writer-stop proof (lifecycle.md).
    workloop_core::work::handle_observation(
        &store,
        &config_with_issue_read(),
        &read("rev-2", "digest-2", IssueState::Open),
        NOW,
    )
    .unwrap();
    store
        .transact(|tx| {
            let e = tx.execution(&eid)?.unwrap();
            assert_eq!(
                e.state,
                ExecutionState::Stopping,
                "an active Execution stops the writer before pausing"
            );
            assert_eq!(e.desired_action, Some(DesiredAction::Pause));
            assert_eq!(
                e.repair_prerequisites,
                vec![RepairPrerequisite::SpecReapproval]
            );
            Ok(())
        })
        .unwrap();
    // Writer-stop proof settles the Execution to paused, releasing the
    // slot while keeping the recorded continuation.
    workloop_core::work::handle_observation(
        &store,
        &config_with_issue_read(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::ProcessState {
                invocation_id: InvocationId("inv-gate".into()),
                process_identity: "1@1".into(),
                state: ProcessStateFact::Exited,
                exit_code: Some(0),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    store
        .transact(|tx| {
            let e = tx.execution(&eid)?.unwrap();
            assert_eq!(e.state, ExecutionState::Paused);
            assert_eq!(
                e.repair_prerequisites,
                vec![RepairPrerequisite::SpecReapproval]
            );
            assert!(
                e.pause_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("source changed")),
                "the recorded repair reason survives the settle"
            );
            assert!(e.paused_since_unix_seconds.is_some());
            assert!(e.desired_action.is_none());
            assert_eq!(
                tx.slot_holders()?.len(),
                0,
                "the slot is released once writer safety is proven"
            );
            Ok(())
        })
        .unwrap();
}

/// Regression (acceptance): a capability the installation never
/// declared can never be satisfied — submit rejects, never degrades
/// the requirement.
#[test]
fn missing_declared_capability_rejects_submit() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut c = config();
    c.declared_capabilities
        .remove(&HostCapability::ReviewFindingsRead);
    let d = handle_command(&store, &c, &submit("k-cap"), NOW).unwrap();
    assert_eq!(reject_reason(&d), RejectionCode::UnsupportedCapability);
}

/// Regression (acceptance): one Work owns a scoped source issue — a
/// second submission overlapping a live claim is refused and names the
/// owning Work.
#[test]
fn claimed_source_issue_rejects_the_overlap() {
    let store = SqliteStore::in_memory(1).unwrap();
    let source = |n: u64| SourceSnapshot {
        issue: issue(n),
        source_revision: "rev-1".into(),
        content_digest: "digest-1".into(),
    };
    let first = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-own", vec![source(7)]),
        NOW,
    )
    .unwrap();
    let (owner, _) = accepted_with_execution(&first);
    let second = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-overlap", vec![source(7)]),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&second), RejectionCode::Ineligible);
    match &second {
        CommandDecision::Rejected {
            current_work_id,
            evidence,
            ..
        } => {
            assert_eq!(current_work_id.as_ref(), Some(&owner));
            assert!(evidence.iter().any(|e| e.contains(&owner.0)));
        }
        _ => unreachable!(),
    }
    // The display number never participates in identity: naming the
    // same repository/issue id with a different or absent display number
    // still hits the existing claim.
    for (key, display) in [
        ("k-overlap-renumbered", Some(99)),
        ("k-overlap-nodisplay", None),
    ] {
        let renamed = SourceSnapshot {
            issue: IssueRef {
                repository: repo(),
                issue: IssueId::trusted("issue-7"),
                display_number: display,
            },
            source_revision: "rev-1".into(),
            content_digest: "digest-1".into(),
        };
        let d = handle_command(
            &store,
            &config_with_issue_read(),
            &submit_with_sources(key, vec![renamed]),
            NOW,
        )
        .unwrap();
        assert_eq!(
            reject_reason(&d),
            RejectionCode::Ineligible,
            "display_number {display:?} must not bypass the claim"
        );
    }
    // A different issue on the same repository is a distinct identity —
    // it submits cleanly.
    accepted(
        &handle_command(
            &store,
            &config_with_issue_read(),
            &submit_with_sources("k-other", vec![source(8)]),
            NOW,
        )
        .unwrap(),
    );
}

/// Regression (upgrade): claims and immutable membership rows
/// persisted before host canonicalization carry the raw endpoint
/// spelling (`https://api.github.com`). An upgraded store must still
/// enforce one-Issue-one-claim — the reads match the canonical
/// identity, not the stored key bytes.
#[test]
fn legacy_endpoint_spelling_still_hits_the_claim() {
    let dir = temp_root("legacy-claim-spelling");
    let db = dir.join("store.db");
    let store = SqliteStore::open(&db, 1).unwrap();
    let source = |host: &str| SourceSnapshot {
        issue: IssueRef {
            repository: RepositoryRef::new(
                HostInstanceId::trusted(host),
                RepositoryId::trusted("owner/repo"),
            ),
            issue: IssueId::trusted("issue-1"),
            display_number: Some(1),
        },
        source_revision: "rev-1".into(),
        content_digest: "digest-1".into(),
    };
    let canonical_issue = || IssueRef {
        repository: RepositoryRef::new(
            HostInstanceId::trusted("github.com"),
            RepositoryId::trusted("owner/repo"),
        ),
        issue: IssueId::trusted("issue-1"),
        display_number: Some(1),
    };
    // Admission canonicalizes the endpoint spelling into the
    // `github.com` host instance; the claim lands under it.
    let first = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-legacy-first", vec![source("https://api.github.com")]),
        NOW,
    )
    .unwrap();
    let (owner, _) = accepted_with_execution(&first);

    // Rewrite the identity rows to the pre-canonicalization spelling,
    // exactly as a store written before this change persists them.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        for table in ["issue_claims", "work_issue_refs"] {
            conn.execute(
                &format!(
                    "UPDATE {table} SET issue_key = REPLACE(issue_key, 'github.com', \
                     'https://api.github.com'), issue = REPLACE(issue, 'github.com', \
                     'https://api.github.com')"
                ),
                [],
            )
            .unwrap();
        }
    }

    // The tolerant claim read still finds the legacy row: a new
    // submission for the same Issue is refused, naming the owner.
    let second = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-legacy-second", vec![source("github.com")]),
        NOW,
    )
    .unwrap();
    assert_eq!(reject_reason(&second), RejectionCode::Ineligible);
    match &second {
        CommandDecision::Rejected {
            current_work_id, ..
        } => assert_eq!(current_work_id.as_ref(), Some(&owner)),
        _ => unreachable!(),
    }

    // The intake owner reads see the same identity: membership matches
    // the canonical request issue and reports the canonical host.
    store
        .transact(|tx| {
            let owned = tx.intake_owned_issues()?;
            assert_eq!(owned.len(), 1);
            assert_eq!(owned[0].repository.host.as_str(), "github.com");
            let owners = tx.intake_source_owners(&[canonical_issue()])?;
            assert_eq!(owners.len(), 1);
            assert_eq!(owners[0].work_id, owner);
            assert_eq!(owners[0].issue.repository.host.as_str(), "github.com");
            let claim = tx.issue_claim(&canonical_issue())?;
            assert_eq!(claim.as_ref(), Some(&owner));
            Ok(())
        })
        .unwrap();
}

/// Regression: the publish chain advances on the receipt alone — an
/// applied `push_ref` receipt records the `open_change_request` intent
/// without the supervisor re-emitting artifact or process evidence.
#[test]
fn an_applied_push_receipt_records_the_next_stage_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pc1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pc1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pc1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pc1-check"),
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    // Evidence lands: the stage-1 push intent is recorded.
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    let push_id = store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let push = intents
                .iter()
                .find(|i| matches!(i.action, HostAction::PushRef { .. }))
                .expect("stage-1 push intent recorded");
            assert_eq!(push.status, HostActionStatus::Pending);
            assert!(
                !intents
                    .iter()
                    .any(|i| matches!(i.action, HostAction::OpenChangeRequest { .. })),
                "no open intent before the push lands"
            );
            Ok(push.action_id.clone())
        })
        .unwrap();
    // The applied receipt alone advances the chain to stage 2.
    emit(ObservationFact::HostActionResult {
        action_id: push_id,
        authenticated_actor: Some(publisher()),
        status: HostActionStatus::Applied,
        effects: vec![NormalizedEffectFact::RefPublished {
            repository: repo(),
            branch: format!("work/{}", w.0),
            produced: rev("artifact-digest"),
            observed: rev("artifact-digest"),
            relation: RefRelation::Equal,
        }],
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let open = intents
                .iter()
                .find(|i| matches!(i.action, HostAction::OpenChangeRequest { .. }))
                .expect("the receipt recorded the open intent");
            assert_eq!(open.status, HostActionStatus::Pending);
            Ok(())
        })
        .unwrap();
}

/// Regression (#576): a `retired` `open_change_request` intent left by
/// a dead lineage is a tombstone, never an outstanding attempt — the
/// stage gate counts only `pending`/`unknown` as outstanding, so the
/// publish lane mints a fresh open instead of waiting forever for a
/// receipt that can never arrive.
#[test]
fn a_retired_open_intent_does_not_wedge_the_publish_lane() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pr1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pr1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pr1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pr1-check"),
            },
            // The dead lineage's stranded open intent — retired when
            // its owning Execution ended, unreconcilable ever after.
            Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-dead-open".into(),
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: format!("work/{}", w.0),
                        target_branch: "main".into(),
                        title: "change".into(),
                        body: String::new(),
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Retired {
                        reason: "execution_terminal".into(),
                    },
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    let push_id = store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            intents
                .iter()
                .find(|i| matches!(i.action, HostAction::PushRef { .. }))
                .map(|i| i.action_id.clone())
                .ok_or_else(|| StoreError::Internal {
                    detail: "stage-1 push intent recorded".into(),
                })
        })
        .unwrap();
    // The applied receipt advances the chain past the tombstone: a
    // fresh `pending` open intent mints beside it.
    emit(ObservationFact::HostActionResult {
        action_id: push_id,
        authenticated_actor: Some(publisher()),
        status: HostActionStatus::Applied,
        effects: vec![NormalizedEffectFact::RefPublished {
            repository: repo(),
            branch: format!("work/{}", w.0),
            produced: rev("artifact-digest"),
            observed: rev("artifact-digest"),
            relation: RefRelation::Equal,
        }],
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let fresh = intents
                .iter()
                .find(|i| {
                    matches!(i.action, HostAction::OpenChangeRequest { .. })
                        && i.action_id != "act-dead-open"
                })
                .expect("the lane re-minted the open past the tombstone");
            assert_eq!(fresh.status, HostActionStatus::Pending);
            Ok(())
        })
        .unwrap();
}

/// Regression pin (#576): the same tombstone at stage 1 — a `retired`
/// `push_ref` intent is not outstanding evidence either. The stage's
/// per-status match falls `retired` through to the republish arm and
/// mints a fresh push, symmetric with the open stage's gate.
#[test]
fn a_retired_push_intent_does_not_wedge_the_publish_lane() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pr2"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pr2-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pr2-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pr2-check"),
            },
            // The dead lineage's stranded push intent — retired when
            // its owning Execution ended, for the same produced
            // revision this lane still owes.
            Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-dead-push".into(),
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", w.0),
                        produced: rev("artifact-digest"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Retired {
                        reason: "execution_terminal".into(),
                    },
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let fresh = intents
                .iter()
                .find(|i| {
                    matches!(i.action, HostAction::PushRef { .. }) && i.action_id != "act-dead-push"
                })
                .expect("the lane re-minted the push past the tombstone");
            assert_eq!(fresh.status, HostActionStatus::Pending);
            Ok(())
        })
        .unwrap();
}

/// The write drain's admission gate re-reads the intent inside its
/// commit transaction: a receipt settled since the drain's snapshot is
/// never clobbered by a tombstone or an attempt mark, `pending` under
/// a terminal Execution tombstones `retired`, and `unknown` is never
/// tombstoned — only refused the re-attempt (#576).
#[test]
fn the_write_gate_never_clobbers_a_settled_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("gt1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let insert = |action_id: &str, status: HostActionStatus| {
        apply_effects(
            &store,
            &[Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: action_id.into(),
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", w.0),
                        produced: rev("artifact-digest"),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq: 0,
                },
            }],
        );
    };
    let status_of = |action_id: &str| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .find(|i| i.action_id == action_id)
                    .map(|i| i.status))
            })
            .unwrap()
            .expect("intent exists")
    };

    // Live Execution: an unmarked pending proceeds; marking records
    // `unknown{attempt_started}`; the marked intent still proceeds on
    // the re-check but is never re-marked.
    insert("act-pending", HostActionStatus::Pending);
    assert_eq!(
        gate_intent_write(&store, &w, "act-pending", false).unwrap(),
        IntentWriteGate::Proceed
    );
    assert_eq!(status_of("act-pending"), HostActionStatus::Pending);
    assert_eq!(
        gate_intent_write(&store, &w, "act-pending", true).unwrap(),
        IntentWriteGate::Proceed
    );
    assert_eq!(
        status_of("act-pending"),
        HostActionStatus::Unknown {
            reason: "attempt_started".into()
        }
    );
    assert_eq!(
        gate_intent_write(&store, &w, "act-pending", true).unwrap(),
        IntentWriteGate::Proceed
    );
    assert_eq!(
        status_of("act-pending"),
        HostActionStatus::Unknown {
            reason: "attempt_started".into()
        },
        "the re-check never rewrites a settled-or-marked status"
    );

    // Settled intents resolve without a write — a receipt that landed
    // since the drain's snapshot is never clobbered.
    for (action_id, status) in [
        ("act-applied", HostActionStatus::Applied),
        (
            "act-failed",
            HostActionStatus::Failed {
                reason: "denied".into(),
            },
        ),
        (
            "act-retired",
            HostActionStatus::Retired {
                reason: "execution_terminal".into(),
            },
        ),
    ] {
        insert(action_id, status.clone());
        for mark in [false, true] {
            assert_eq!(
                gate_intent_write(&store, &w, action_id, mark).unwrap(),
                IntentWriteGate::Resolve,
                "{action_id} mark={mark}"
            );
            assert_eq!(status_of(action_id), status, "{action_id} mark={mark}");
        }
    }

    // Under a terminal latest Execution a pending intent tombstones
    // `retired`; an unknown intent is refused but never tombstoned.
    insert("act-dead-pending", HostActionStatus::Pending);
    insert(
        "act-dead-unknown",
        HostActionStatus::Unknown {
            reason: "response lost".into(),
        },
    );
    force_state(&store, &e1, ExecutionState::Failed);
    assert_eq!(
        gate_intent_write(&store, &w, "act-dead-pending", false).unwrap(),
        IntentWriteGate::Resolve
    );
    assert_eq!(
        status_of("act-dead-pending"),
        HostActionStatus::Retired {
            reason: "execution_terminal".into()
        }
    );
    assert_eq!(
        gate_intent_write(&store, &w, "act-dead-unknown", false).unwrap(),
        IntentWriteGate::Resolve
    );
    assert_eq!(
        status_of("act-dead-unknown"),
        HostActionStatus::Unknown {
            reason: "response lost".into()
        },
        "a possibly-landed effect stays reconcilable — never retired"
    );
}
#[test]
fn the_push_intent_names_the_acknowledged_produced_commit() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ph1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "ph1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "ph1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "ph1-check"),
            },
            // The durable handoff names the produced commit — the
            // object `push_ref` must target.
            Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: "ph1-coding/artifact.json".into(),
                    invocation_id: invocation.id.clone(),
                    request_id: invocation.request_id.clone(),
                    work_id: w.clone(),
                    execution_id: e1.clone(),
                    base: "base-sha".into(),
                    produced: Some("produced-commit".into()),
                    manifest_digest: Some("manifest-digest".into()),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: 0,
                },
                expected_seq: 0,
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let produced = intents
                .iter()
                .find_map(|i| match &i.action {
                    HostAction::PushRef { produced, .. } => Some(produced.object.clone()),
                    _ => None,
                })
                .expect("stage-1 push intent recorded");
            assert_eq!(
                produced, "produced-commit",
                "the push targets the produced commit, not the artifact digest"
            );
            Ok(())
        })
        .unwrap();
}

/// Publication waits for the produced commit to be durable: an
/// artifact fact lands while the handoff is still unacknowledged, so
/// no push intent records; the acknowledgement's claim check is the
/// wake that re-drives the stage.
#[test]
fn publication_waits_for_the_acknowledged_produced_commit() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ph2"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "ph2-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let handoff = |state: HandoffState| Effect::UpsertHandoff {
        handoff: ArtifactHandoff {
            artifact_id: "ph2-coding/artifact.json".into(),
            invocation_id: invocation.id.clone(),
            request_id: invocation.request_id.clone(),
            work_id: w.clone(),
            execution_id: e1.clone(),
            base: "base-sha".into(),
            produced: Some("produced-commit".into()),
            manifest_digest: Some("manifest-digest".into()),
            state,
            invalid_reason: None,
            attempt: 0,
            verification_placement: None,
            recorded_seq: 0,
        },
        expected_seq: 0,
    };
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "ph2-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "ph2-check"),
            },
            // Imported but not yet acknowledged: the produced commit
            // is quarantined, not yet durable under its artifact ref.
            handoff(HandoffState::Imported),
        ],
    );
    let emit = |fact: ObservationFact| {
        handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![CapabilityEntry {
            capability: HostCapability::PushRef,
            support: CapabilityState::Supported,
            authorization: CapabilityState::Authorized,
        }],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    assert!(
        store
            .transact(|tx| Ok(tx
                .action_intents()?
                .iter()
                .all(|i| !matches!(i.action, HostAction::PushRef { .. }))))
            .unwrap(),
        "no push intent before the produced commit is durable"
    );
    // The handoff acknowledges; its claim check re-drives the stage.
    apply_effects(&store, &[handoff(HandoffState::Acknowledged)]);
    emit(ObservationFact::ClaimedHeadCheck {
        invocation_id: invocation.id.clone(),
        artifact_id: "ph2-coding/artifact.json".into(),
        claimed: "produced-commit".into(),
        produced: "produced-commit".into(),
        agrees: true,
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            let produced = intents
                .iter()
                .find_map(|i| match &i.action {
                    HostAction::PushRef { produced, .. } => Some(produced.object.clone()),
                    _ => None,
                })
                .expect("the claim check re-drove publication");
            assert_eq!(produced, "produced-commit");
            Ok(())
        })
        .unwrap();
}

/// `seal_review` carrying content digests — the review-origin fix path
/// binds only digest-carrying occurrences.
fn seal_review_digested(store: &SqliteStore, work_id: &WorkId, head: &str, source_keys: &[&str]) {
    workloop_core::work::handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Review {
                target: target(head),
                source: "reviewer".into(),
                source_revision: None,
                completeness: Completeness::Complete,
                occurrences: source_keys
                    .iter()
                    .map(|key| OccurrenceInput {
                        source_key: key.to_string(),
                        content_digest: Some(format!("digest-{key}")),
                        severity: None,
                        position: None,
                        thread_id: None,
                        summary: None,
                    })
                    .collect(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// Record an acknowledged produced commit the publish chain never
/// carried — the judged fix's output an unpushed `push_ref` left
/// behind (#589).
fn acknowledge_unpublished_produced(
    store: &SqliteStore,
    work_id: &WorkId,
    eid: &ExecutionId,
    invocation_id: &str,
    produced_object: &str,
) {
    let mut invocation = recorded_invocation(eid, invocation_id);
    invocation.state = InvocationState::Done;
    invocation.role = InvocationRole::Fix;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: format!("{invocation_id}/artifact.json"),
                    invocation_id: invocation.id.clone(),
                    request_id: invocation.request_id.clone(),
                    work_id: work_id.clone(),
                    execution_id: eid.clone(),
                    base: "base-sha".into(),
                    produced: Some(produced_object.into()),
                    manifest_digest: Some("manifest-digest".into()),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: 0,
                },
                expected_seq: 0,
            },
        ],
    );
}

fn authorize_push_ref(store: &SqliteStore, work_id: &WorkId, eid: &ExecutionId) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::CapabilityReport {
                host: host(),
                capabilities: vec![CapabilityEntry {
                    capability: HostCapability::PushRef,
                    support: CapabilityState::Supported,
                    authorization: CapabilityState::Authorized,
                }],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// Seed `next_role` like `admit_judged_role` but return the admission
/// result — the wedge mint is expected to hold, not admit.
fn try_admit_judged_role(
    store: &SqliteStore,
    config: &WorkloopConfig,
    eid: &ExecutionId,
    role: InvocationRole,
) -> Option<Execution> {
    let mut seeded = read_execution(store, eid);
    seeded.next_role = Some(role);
    apply_effects(
        store,
        &[Effect::UpdateExecution {
            execution: seeded.clone(),
            expected_state: seeded.state.clone(),
        }],
    );
    store
        .transact(|tx| workloop_core::work::admit_queued(tx, config, eid, NOW))
        .unwrap()
}

/// Issue #589: a judged fix invocation's produced commit stayed
/// unpublished — no `push_ref` was ever minted — so the follow-on fix
/// mint reached the `request.head_stale` refusal and every `resume`
/// re-minted it. The admission seam now detects the unpublished
/// produced head, binds the republish intent, and parks the mint on
/// the recorded effect's resolution.
#[test]
fn a_fix_mint_on_an_unpublished_produced_head_binds_the_republish_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("up1"), NOW).unwrap());
    // The accepted head h1 is published; the judged fix produced p2
    // which the publish chain never carried.
    seed_change(&store, &w, "h1", NOW);
    seal_review_digested(&store, &w, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(&store, "up2", &w, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    acknowledge_unpublished_produced(&store, &w, &e1, "up1-fix", "p2");
    authorize_push_ref(&store, &w, &e1);

    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(admitted.is_none(), "the mint holds on the unpublished head");

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    let pause = e.pause_reason.expect("the park records its reason");
    assert!(
        pause.contains("p2"),
        "the attention names the unpublished head: {pause}"
    );
    let (intents, requests) = store
        .transact(|tx| Ok((tx.action_intents()?, tx.pending_requests()?)))
        .unwrap();
    let push = intents
        .iter()
        .find(|i| {
            matches!(&i.action, HostAction::PushRef { produced, .. } if produced.object == "p2")
        })
        .expect("the republish intent is bound at mint time");
    match &push.action {
        HostAction::PushRef { branch, .. } => {
            assert_eq!(branch, &format!("work/{}", w.0));
        }
        _ => unreachable!(),
    }
    assert!(
        requests.is_empty(),
        "no fix request reaches dispatch while the head is unpublished"
    );
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::EffectResolution {
            action_id: push.action_id.clone(),
        }],
        "the lane holds on the recorded effect's resolution, so a \
         resume before it lands is refused instead of re-minting"
    );
    assert!(
        store
            .transact(|tx| Ok(tx.recovery_intents()?.iter().any(|i| {
                i.execution_id.as_ref() == Some(&e1)
                    && i.kind == "requeue"
                    && i.state == RecoveryIntentState::Pending
            })))
            .unwrap(),
        "the recorded requeue waits for the prerequisite"
    );
}

/// The unpublished-head hold is scoped to the mints that would refuse
/// `request.head_stale`: a fix without a live review origin — no
/// judged round selects a `fix` disposition — binds mechanical or
/// conflict evidence and mints without the produced-head check.
#[test]
fn a_fix_without_a_review_origin_still_mints_on_an_unpublished_head() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("up3"), NOW).unwrap());
    seed_change(&store, &w, "h1", NOW);
    seal_review_digested(&store, &w, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(&store, "up4", &w, 2, "h1", FindingChoice::Dismiss),
            NOW,
        )
        .unwrap(),
    );
    acknowledge_unpublished_produced(&store, &w, &e1, "up3-fix", "p2");
    authorize_push_ref(&store, &w, &e1);

    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(
        admitted.is_some(),
        "a fix with no `fix` disposition never reaches the produced-head check"
    );
    let requests = store.transact(|tx| tx.pending_requests()).unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].role, InvocationRole::Fix);
}

/// Issue #589, Review arm: a lane/converge Review mint on an
/// unpublished produced head parks on the republish the same way —
/// the wire target check applies to every non-adopted Review.
#[test]
fn a_review_mint_on_an_unpublished_produced_head_binds_the_republish_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("up5"), NOW).unwrap());
    seed_change(&store, &w, "h1", NOW);
    acknowledge_unpublished_produced(&store, &w, &e1, "up5-fix", "p2");
    authorize_push_ref(&store, &w, &e1);

    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Review);
    assert!(admitted.is_none(), "the mint holds on the unpublished head");

    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert!(
        e.pause_reason.as_deref().is_some_and(|p| p.contains("p2")),
        "the attention names the unpublished head"
    );
    let intents = store.transact(|tx| tx.action_intents()).unwrap();
    assert!(
        intents.iter().any(|i| {
            matches!(&i.action, HostAction::PushRef { produced, .. } if produced.object == "p2")
        }),
        "the republish intent is bound at mint time"
    );
}

/// Record a `push_ref` intent for `produced` and deliver its definitive
/// failure receipt — the durable state the #589 republish hold
/// re-decides on. The receipt is the transport account's single
/// charger.
fn fail_push_ref(
    store: &SqliteStore,
    work_id: &WorkId,
    eid: &ExecutionId,
    action_id: &str,
    produced: &str,
) {
    store
        .transact(|tx| {
            let created_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: action_id.into(),
                    work_id: work_id.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::PushRef {
                        branch: format!("work/{}", work_id.0),
                        produced: rev(produced),
                        expected_prior: None,
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Pending,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq,
                },
            })
        })
        .unwrap();
    workloop_core::work::handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: Some(eid.clone()),
            fact: ObservationFact::HostActionResult {
                action_id: action_id.into(),
                authenticated_actor: Some(publisher()),
                status: HostActionStatus::Failed {
                    reason: "declined".into(),
                },
                effects: vec![],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

fn push_ref_intents(store: &SqliteStore) -> Vec<HostActionIntent> {
    store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                .collect::<Vec<_>>())
        })
        .unwrap()
}

fn transport_retries_used(store: &SqliteStore, work_id: &WorkId) -> u32 {
    store
        .transact(|tx| tx.work_usage(work_id))
        .unwrap()
        .map(|u| u.transport_retries_used)
        .unwrap_or(0)
}

/// Issue #589, transport account: one failed push is charged exactly
/// once — at its receipt — no matter which state the owning Execution
/// was in when the resolution landed. A re-issue the admission-side
/// hold performs must never charge the same failure again, or the
/// account exhausts at half the retries the policy granted.
#[test]
fn a_failed_push_is_charged_once_even_when_the_hold_reissues() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rc1"), NOW).unwrap());
    seed_change(&store, &w, "h1", NOW);
    seal_review_digested(&store, &w, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(&store, "rc2", &w, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    acknowledge_unpublished_produced(&store, &w, &e1, "rc1-fix", "p2");
    authorize_push_ref(&store, &w, &e1);

    // The lane's first push resolves Failed while the Execution is
    // queued: the receipt charges the account once; the `retry`
    // schedule is the waiting lane's, so none is persisted here.
    fail_push_ref(&store, &w, &e1, "act-f1", "p2");
    assert_eq!(
        transport_retries_used(&store, &w),
        1,
        "the receipt charges a failed effect resolved off the waiting lane"
    );

    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(admitted.is_none(), "the mint holds on the unpublished head");
    assert_eq!(
        transport_retries_used(&store, &w),
        1,
        "the hold re-issues on the receipt's charge, never a second one"
    );
    let pushes = push_ref_intents(&store);
    assert_eq!(pushes.len(), 2, "one republish intent is minted");
    let minted = pushes
        .iter()
        .find(|i| i.status == HostActionStatus::Pending)
        .expect("the republish intent is outstanding");

    // That republish also resolves Failed while the Execution is parked
    // on it: the receipt charges again — the second failed effect —
    // and the requeue the park scheduled re-drives the admission.
    let repush_id = minted.action_id.clone();
    workloop_core::work::handle_observation(
        &store,
        &config,
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::HostActionResult {
                action_id: repush_id,
                authenticated_actor: Some(publisher()),
                status: HostActionStatus::Failed {
                    reason: "declined".into(),
                },
                effects: vec![],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    assert_eq!(
        transport_retries_used(&store, &w),
        2,
        "each failed effect costs the account exactly once"
    );
    fire_due_recovery(&store, NOW);
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Queued,
        "the resolved effect releases the parked lane back to the queue"
    );
    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(admitted.is_none(), "the hold re-binds the republish");
    assert_eq!(push_ref_intents(&store).len(), 3);
    assert_eq!(
        transport_retries_used(&store, &w),
        2,
        "a re-driven admission must not charge the failure it re-issues"
    );
}

/// Issue #589, retry backoff: a persisted `retry` intent owns the next
/// republish — an admission re-driven while it backs off must neither
/// mint a second push nor charge the account again. A `queued`
/// Execution can never reach the `waiting`-only firing path, so once
/// the backoff elapses the hold itself consumes the due intent and
/// performs the re-issue it gated.
#[test]
fn a_resume_during_retry_backoff_defers_the_republish_to_the_scheduled_retry() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("rb1"), NOW).unwrap());
    seed_change(&store, &w, "h1", NOW);
    seal_review_digested(&store, &w, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(&store, "rb2", &w, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    acknowledge_unpublished_produced(&store, &w, &e1, "rb1-fix", "p2");
    authorize_push_ref(&store, &w, &e1);

    // The push fails while `waiting`: the receipt charges the account
    // and persists the backoff `retry` intent in the same transaction.
    force_state(&store, &e1, ExecutionState::Waiting);
    fail_push_ref(&store, &w, &e1, "act-f1", "p2");
    let retry = store
        .transact(|tx| {
            Ok(tx
                .recovery_intents()?
                .into_iter()
                .find(|i| i.kind == "retry" && i.state == RecoveryIntentState::Pending))
        })
        .unwrap()
        .expect("the waiting receipt persists the scheduled retry");
    assert!(retry.due_at_unix_seconds > NOW);

    // Resume during the backoff: the queued admission sees the failed
    // push but the persisted retry still owns the re-issue.
    force_state(&store, &e1, ExecutionState::Queued);
    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(admitted.is_none());
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Queued,
        "the hold defers — no mint, no park"
    );
    assert_eq!(
        push_ref_intents(&store).len(),
        1,
        "no second push may queue behind the scheduled retry"
    );
    assert_eq!(
        transport_retries_used(&store, &w),
        1,
        "the receipt's charge stands alone"
    );
    assert!(
        store
            .transact(|tx| Ok(
                tx.recovery_intents()?
                    .iter()
                    .any(|i| i.intent_id == retry.intent_id
                        && i.state == RecoveryIntentState::Pending)
            ))
            .unwrap(),
        "the scheduled retry still owns the re-issue"
    );

    // Once the backoff elapses, the queued admission performs the gated
    // re-issue itself — `consumed` recorded before the minted effect.
    let admitted = store
        .transact(|tx| {
            workloop_core::work::admit_queued(tx, &config, &e1, retry.due_at_unix_seconds + 5)
        })
        .unwrap();
    assert!(admitted.is_none(), "the mint holds on the recorded effect");
    let pushes = push_ref_intents(&store);
    assert_eq!(pushes.len(), 2, "exactly one push owns the failure");
    let repush = pushes
        .iter()
        .find(|i| i.status == HostActionStatus::Pending)
        .expect("the republish intent is minted once the backoff elapsed");
    assert!(
        store
            .transact(|tx| Ok(tx.recovery_intents()?.iter().any(|i| i.intent_id
                == retry.intent_id
                && i.state == RecoveryIntentState::Consumed)))
            .unwrap(),
        "the gated intent is consumed by the re-issue it scheduled"
    );
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::EffectResolution {
            action_id: repush.action_id.clone(),
        }]
    );
    assert_eq!(
        transport_retries_used(&store, &w),
        1,
        "the failure was charged by its receipt — the re-issue adds none"
    );
}

/// Issue #589, re-issue ordering: a failed `latest_push` may re-issue
/// only while no effect is outstanding — the same `outstanding` gate
/// `maybe_publish` applies on the `waiting` lane. An unrelated in-flight
/// write (or an older attempt still `pending`) must park the admission
/// on its resolution instead of queuing a republish behind it.
#[test]
fn the_republish_hold_holds_while_another_effect_is_outstanding() {
    let store = SqliteStore::in_memory(1).unwrap();
    let config = config();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config, &submit("os1"), NOW).unwrap());
    seed_change(&store, &w, "h1", NOW);
    seal_review_digested(&store, &w, "h1", &["f1"]);
    accepted(
        &handle_command(
            &store,
            &config,
            &judge_request(&store, "os2", &w, 2, "h1", FindingChoice::Fix),
            NOW,
        )
        .unwrap(),
    );
    acknowledge_unpublished_produced(&store, &w, &e1, "os1-fix", "p2");
    authorize_push_ref(&store, &w, &e1);
    fail_push_ref(&store, &w, &e1, "act-f1", "p2");

    // A second, unrelated effect is still in flight: the hold must not
    // queue a republish behind it.
    store
        .transact(|tx| {
            let created_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-pending".into(),
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: format!("work/{}", w.0),
                        target_branch: "main".into(),
                        title: "seed".into(),
                        body: String::new(),
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Pending,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq,
                },
            })
        })
        .unwrap();

    let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
    assert!(admitted.is_none());
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::EffectResolution {
            action_id: "act-pending".into(),
        }],
        "the lane holds on the outstanding effect's resolution"
    );
    assert_eq!(
        push_ref_intents(&store).len(),
        1,
        "no republish queues behind the outstanding effect"
    );
    assert_eq!(transport_retries_used(&store, &w), 1);
}

/// Issue #589, transport bound parity: the hold's exhaustion threshold
/// is the same `>` the publish lane's `maybe_publish` and the retry
/// firing apply — at `== max` the account still permits the re-issue;
/// past it the park names the unpublished head for an operator.
#[test]
fn the_republish_hold_parks_at_the_same_threshold_the_publish_lane_uses() {
    for (used, expects_mint) in [(3, true), (4, false)] {
        let store = SqliteStore::in_memory(1).unwrap();
        let config = config();
        let (w, e1) =
            accepted_with_execution(&handle_command(&store, &config, &submit("tb1"), NOW).unwrap());
        seed_change(&store, &w, "h1", NOW);
        seal_review_digested(&store, &w, "h1", &["f1"]);
        accepted(
            &handle_command(
                &store,
                &config,
                &judge_request(&store, "tb2", &w, 2, "h1", FindingChoice::Fix),
                NOW,
            )
            .unwrap(),
        );
        acknowledge_unpublished_produced(&store, &w, &e1, "tb1-fix", "p2");
        authorize_push_ref(&store, &w, &e1);
        // The durable counter as the receipts left it: `used` failed
        // pushes already charged. A consumed retry row records that the
        // latest failure's receipt already ran its backoff lane.
        store
            .transact(|tx| {
                let mut usage = tx.work_usage(&w)?.unwrap_or_else(|| WorkUsage::new(&w));
                usage.transport_retries_used = used;
                tx.apply(&Effect::UpdateWorkUsage { usage })?;
                let created_seq = tx.alloc_seq()?;
                tx.apply(&Effect::InsertHostActionIntent {
                    intent: HostActionIntent {
                        action_id: "act-f1".into(),
                        work_id: w.clone(),
                        host: host(),
                        repository: repo(),
                        role: ActorRole::Publication,
                        actor: publisher(),
                        action: HostAction::PushRef {
                            branch: format!("work/{}", w.0),
                            produced: rev("p2"),
                            expected_prior: None,
                        },
                        payload_digest: "test".into(),
                        status: HostActionStatus::Failed {
                            reason: "declined".into(),
                        },
                        authenticated_actor: None,
                        effects: vec![],
                        created_seq,
                    },
                })
            })
            .unwrap();

        let admitted = try_admit_judged_role(&store, &config, &e1, InvocationRole::Fix);
        assert!(admitted.is_none());
        let pushes = push_ref_intents(&store);
        let e = read_execution(&store, &e1);
        if expects_mint {
            assert_eq!(
                pushes.len(),
                2,
                "at `== max` the account still permits the re-issue"
            );
            assert!(
                e.repair_prerequisites
                    .iter()
                    .any(|p| matches!(p, RepairPrerequisite::EffectResolution { .. })),
                "the lane holds on the minted effect's resolution"
            );
        } else {
            assert_eq!(pushes.len(), 1, "past `max` no further push mints");
            assert_eq!(e.state, ExecutionState::Paused);
            assert_eq!(
                e.repair_prerequisites,
                vec![RepairPrerequisite::OperatorDecision],
                "exhaustion parks on the named operator attention"
            );
            assert!(
                e.pause_reason.as_deref().is_some_and(|p| p.contains("p2")),
                "the attention names the unpublished head"
            );
        }
    }
}

/// A v2 producing Invocation whose finish lands before the handoff
/// drive writes its row records no push intent: an empty row set at
/// that moment is the pending window between finish and the drive,
/// not the non-git fallback — the artifact payload digest identifies
/// bytes, never a git object a remote ref can target.
#[test]
fn a_v2_finish_before_the_handoff_row_records_no_push_intent() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ph3"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "ph3-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let body = {
        let value = serde_json::json!({
            "format_version": "taisan.worker.request/2",
            "request_id": invocation.request_id.clone(),
            "invocation_id": invocation.id.0.clone(),
            "store_id": "store-1",
            "work_id": w.0.clone(),
            "execution_id": e1.0.clone(),
            "role": "coding",
            "repository": {"host": "test-host", "repository": "local-repo"},
            "base": {
                "repository": {"host": "test-host", "repository": "local-repo"},
                "object": "0".repeat(40),
            },
            "spec": {"revision": 1, "digest": "a".repeat(64)},
            "workspace": {
                "workspace_id": "ws-1",
                "mount": "/workspace",
                "read_only": false,
            },
            "budget": {
                "deadline_unix_seconds": NOW + 3600,
                "max_runtime_seconds": 1800,
                "max_turns": 200,
                "max_report_bytes": 1_048_576,
                "max_log_bytes": 33_554_432,
                "max_verification_commands": 8,
                "max_continuation_refs": 4,
            },
            "required_capabilities": {
                "role": "coding",
                "protocol_versions": ["taisan.worker.request/2"],
                "capabilities": [],
                "resume": "unsupported",
                "verification_egress_hosts": [],
            },
            "continuation": [],
            "task": {
                "kind": "coding",
                "goal": {
                    "ref": "goal",
                    "media_type": "text/markdown",
                    "bytes": 4_u64,
                    "digest": "b".repeat(64),
                },
                "issues": [],
                "constraints": ["goal"],
                "verification_argv": [],
            },
        });
        let mut value = value;
        value.as_object_mut().unwrap().remove("request_digest");
        let digest = workloop_core::worker_v2::request_v2_digest(&canonical_json(&value));
        value.as_object_mut().unwrap().insert(
            "request_digest".into(),
            serde_json::Value::String(digest.clone()),
        );
        workloop_core::worker_v2::WorkerRequestBody {
            request_id: invocation.request_id.clone(),
            format_version: "taisan.worker.request/2".into(),
            canonical_body: canonical_json(&value),
            body_digest: digest,
        }
    };
    apply_effects(
        &store,
        &[
            Effect::InsertRequest {
                request: InvocationRequest {
                    placement: None,
                    request_id: invocation.request_id.clone(),
                    work_id: w.clone(),
                    execution_id: e1.clone(),
                    role: InvocationRole::Coding,
                    spec_revision: 1,
                    payload: serde_json::json!({}),
                    adapter_binding: None,
                },
            },
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertWorkerRequestBody { body },
        ],
    );
    let emit = |fact: ObservationFact| {
        handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![CapabilityEntry {
            capability: HostCapability::PushRef,
            support: CapabilityState::Supported,
            authorization: CapabilityState::Authorized,
        }],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    assert!(
        store
            .transact(|tx| Ok(tx
                .action_intents()?
                .iter()
                .all(|i| !matches!(i.action, HostAction::PushRef { .. }))))
            .unwrap(),
        "a v2 finish publishes nothing until the handoff row is durable"
    );
}

/// Regression: a capability report persisted under a raw endpoint
/// spelling still authorizes the effect — capability lookup compares
/// canonical host-instance identity, so pre-unification reports keep
/// working after the installation host canonicalizes.
#[test]
fn an_endpoint_spelled_capability_report_still_authorizes() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("pc-cap"), NOW).unwrap(),
    );
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pc-cap-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pc-cap-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pc-cap-check"),
            },
        ],
    );
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::CapabilityReport {
                host: HostInstanceId::trusted("https://test-host"),
                capabilities: vec![
                    CapabilityEntry {
                        capability: HostCapability::PushRef,
                        support: CapabilityState::Supported,
                        authorization: CapabilityState::Authorized,
                    },
                    CapabilityEntry {
                        capability: HostCapability::ChangeRequestCreate,
                        support: CapabilityState::Supported,
                        authorization: CapabilityState::Authorized,
                    },
                ],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::Artifact {
                invocation_id: invocation.id.clone(),
                required_artifact: "artifact.json".into(),
                state: ArtifactFact::Present {
                    digest: "artifact-digest".into(),
                },
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let pushes = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                .count())
        })
        .unwrap();
    assert_eq!(
        pushes, 1,
        "the endpoint-spelled report authorizes the stage-1 push intent"
    );
}

/// Regression: the newest capability report is the host's complete
/// declaration — a capability omitted from it is revoked, so an older
/// report's `Authorized` entry must not keep authorizing the effect.
#[test]
fn a_capability_omitted_from_the_latest_report_is_revoked() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) = accepted_with_execution(
        &handle_command(&store, &config(), &submit("pc-revoke"), NOW).unwrap(),
    );
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pc-revoke-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pc-revoke-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pc-revoke-check"),
            },
        ],
    );
    let report = |capabilities: Vec<CapabilityEntry>, at: i64| Observation {
        delivery: None,
        subject_work_id: Some(w.clone()),
        subject_execution_id: Some(e1.clone()),
        fact: ObservationFact::CapabilityReport {
            host: HostInstanceId::trusted("https://test-host"),
            capabilities,
        },
        observed_unix_seconds: at,
    };
    let entry = |capability: HostCapability| CapabilityEntry {
        capability,
        support: CapabilityState::Supported,
        authorization: CapabilityState::Authorized,
    };
    // The older report authorized both capabilities; the newer one —
    // the operator removed `push_ref` from the declared set — omits
    // it. Omission is revocation: the stale grant must not hold.
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &report(
            vec![
                entry(HostCapability::PushRef),
                entry(HostCapability::ChangeRequestCreate),
            ],
            NOW,
        ),
        NOW,
    )
    .unwrap();
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &report(vec![entry(HostCapability::ChangeRequestCreate)], NOW + 10),
        NOW + 10,
    )
    .unwrap();
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e1.clone()),
            fact: ObservationFact::Artifact {
                invocation_id: invocation.id.clone(),
                required_artifact: "artifact.json".into(),
                state: ArtifactFact::Present {
                    digest: "artifact-digest".into(),
                },
            },
            observed_unix_seconds: NOW + 20,
        },
        NOW + 20,
    )
    .unwrap();
    let pushes = store
        .transact(|tx| {
            Ok(tx
                .action_intents()?
                .into_iter()
                .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                .count())
        })
        .unwrap();
    assert_eq!(
        pushes, 0,
        "the revoked push_ref capability never authorizes an intent"
    );
}

/// Regression: an intent row persisted under a raw endpoint spelling
/// reads back with the canonical host-instance identity — rows written
/// before host unification keep matching the bound adapter.
#[test]
fn an_endpoint_spelled_intent_reads_back_canonical() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, _e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("ih1"), NOW).unwrap());
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-raw-host".into(),
                work_id: w.clone(),
                host: HostInstanceId::trusted("https://test-host"),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", w.0),
                    produced: rev("head-1"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );
    let intents = store.transact(|tx| tx.action_intents()).unwrap();
    let intent = intents
        .iter()
        .find(|i| i.action_id == "act-raw-host")
        .expect("the inserted intent reads back");
    assert_eq!(
        intent.host.as_str(),
        "test-host",
        "the raw endpoint spelling reduces to the canonical host instance"
    );
}

/// Regression: the equivalent-failure streak signs the whole failing set.
/// Two failing required checks must still reach the limit — signing each
/// check separately would alternate the signature and never pause.
#[test]
fn equivalent_failures_pause_on_the_failing_set() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut c = config();
    c.required_checks = vec!["ci".into(), "lint".into()];
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &c, &submit("ef1"), NOW).unwrap());
    store
        .transact(|tx| {
            let mut work = tx.work(&w)?.unwrap();
            let expected = work.version;
            work.policy.equivalent_failure_limit = 2;
            tx.apply(&Effect::UpdateWork { work, expected })
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "ef1-coding");
    invocation.state = InvocationState::Done;
    apply_effects(&store, &[Effect::InsertInvocation { invocation }]);
    seed_change(&store, &w, "sha-1", NOW);
    let check = |check_id: &str, producer: &str| ObservationFact::Check {
        change: change(),
        head: rev("sha-1"),
        check_id: check_id.into(),
        producer: HostActorRef {
            host: host(),
            actor: HostActorId::trusted(producer),
        },
        conclusion: CheckConclusion::Failure,
    };
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &c,
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(check("ci", "ci-agent"));
    emit(check("lint", "ci-agent"));
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "one pass under the limit only counts the streak"
    );
    emit(check("ci", "ci-agent-2"));
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Stopping,
        "the failing set recurring reaches the limit; the writer stops first"
    );
    assert_eq!(e.desired_action, Some(DesiredAction::Pause));
    // Writer-stop proof settles the pause and releases the slot.
    emit(ObservationFact::ProcessState {
        invocation_id: InvocationId("ef1-coding".into()),
        process_identity: "1@1".into(),
        state: ProcessStateFact::Exited,
        exit_code: Some(0),
    });
    let e = read_execution(&store, &e1);
    assert_eq!(e.state, ExecutionState::Paused);
    assert_eq!(
        e.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );
}

/// Regression: `display_number` is presentation metadata — a source read
/// that omits or renumbers it still identifies the same issue and
/// resolves the gate.
#[test]
fn source_read_matches_regardless_of_display_number() {
    let store = SqliteStore::in_memory(1).unwrap();
    let source = SourceSnapshot {
        issue: issue(9),
        source_revision: "rev-1".into(),
        content_digest: "digest-1".into(),
    };
    let d = handle_command(
        &store,
        &config_with_issue_read(),
        &submit_with_sources("k-disp", vec![source]),
        NOW,
    )
    .unwrap();
    let (work_id, eid) = accepted_with_execution(&d);
    let mut renumbered = issue(9);
    renumbered.display_number = None;
    workloop_core::work::handle_observation(
        &store,
        &config_with_issue_read(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::Issue {
                issue: renumbered,
                source_revision: "rev-1".into(),
                content_digest: "digest-1".into(),
                state: IssueState::Open,
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    store
        .transact(|tx| dispatch_once(tx, &config_with_issue_read(), NOW).map(|_| ()))
        .unwrap();
    store
        .transact(|tx| {
            assert_eq!(
                tx.execution(&eid)?.unwrap().state,
                ExecutionState::Ready,
                "an absent display_number still identifies the declared issue"
            );
            Ok(())
        })
        .unwrap();
}

/// Regression: a verified open is a receipt whose action_id names a
/// recorded intent reconciled to `applied`. A receipt carrying
/// `ChangeOpened` under an unrecorded or failed action is an attempt,
/// never a diff target.
#[test]
fn unverified_open_receipt_cannot_create_a_diff_target() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, _e) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("uv1"), NOW).unwrap());
    // A receipt naming no recorded intent — fabricated evidence.
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: "act-fabricated".into(),
                authenticated_actor: Some(publisher()),
                status: HostActionStatus::Applied,
                effects: vec![NormalizedEffectFact::ChangeOpened {
                    change: change(),
                    head: rev("sha-fab"),
                    source_branch: format!("work/{}", w.0),
                    target_branch: "main".into(),
                }],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    // A receipt naming an intent that reconciled to failed.
    store
        .transact(|tx| {
            let created_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: "act-failed".into(),
                    work_id: w.clone(),
                    host: host(),
                    repository: repo(),
                    role: ActorRole::Publication,
                    actor: publisher(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: format!("work/{}", w.0),
                        target_branch: "main".into(),
                        title: "seed".into(),
                        body: String::new(),
                    },
                    payload_digest: "test".into(),
                    status: HostActionStatus::Failed {
                        reason: "declined".into(),
                    },
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq,
                },
            })
        })
        .unwrap();
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: "act-failed".into(),
                authenticated_actor: Some(publisher()),
                status: HostActionStatus::Applied,
                effects: vec![NormalizedEffectFact::ChangeOpened {
                    change: change(),
                    head: rev("sha-fab2"),
                    source_branch: format!("work/{}", w.0),
                    target_branch: "main".into(),
                }],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let value = store
        .transact(|tx| workloop_core::projection::work_detail(tx, &w, NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = value else {
        panic!("expected found")
    };
    assert!(
        value.current_change.is_none(),
        "unverified receipts never establish the diff target"
    );
    store
        .transact(|tx| {
            let failed = tx
                .action_intents()?
                .into_iter()
                .find(|i| i.action_id == "act-failed")
                .unwrap();
            assert!(
                matches!(failed.status, HostActionStatus::Failed { .. }),
                "a late applied claim cannot resurrect a failed intent"
            );
            Ok(())
        })
        .unwrap();
}

/// Regression: a failed push re-issues while retries remain, and the
/// applied retry — not the oldest intent — advances the chain to
/// `open_change_request` without recording a third push.
#[test]
fn an_applied_push_retry_advances_the_chain() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("pr1"), NOW).unwrap());
    store
        .transact(|tx| {
            let mut work = tx.work(&w)?.unwrap();
            let expected = work.version;
            work.policy.transport_max_retries = 3;
            tx.apply(&Effect::UpdateWork { work, expected })
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "pr1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "pr1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "pr1-check"),
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    let pushes = |store: &SqliteStore| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                    .collect::<Vec<_>>())
            })
            .unwrap()
    };
    assert_eq!(pushes(&store).len(), 1);
    // First push fails definitively: the receipt schedules a persisted
    // retry intent on the transport backoff — never an immediate
    // re-issue — and the due intent performs it.
    emit(ObservationFact::HostActionResult {
        action_id: pushes(&store)[0].action_id.clone(),
        authenticated_actor: Some(publisher()),
        status: HostActionStatus::Failed {
            reason: "declined".into(),
        },
        effects: vec![],
    });
    assert_eq!(
        pushes(&store).len(),
        1,
        "no re-issue before the persisted backoff elapses"
    );
    fire_due_recovery(&store, NOW + 10);
    let retry = pushes(&store);
    assert_eq!(
        retry.len(),
        2,
        "the due retry intent re-issues the failed push"
    );
    // The retry's applied receipt advances the chain — the old failed
    // intent must not pin stage 1 open forever.
    emit(ObservationFact::HostActionResult {
        action_id: retry[1].action_id.clone(),
        authenticated_actor: Some(publisher()),
        status: HostActionStatus::Applied,
        effects: vec![NormalizedEffectFact::RefPublished {
            repository: repo(),
            branch: format!("work/{}", w.0),
            produced: rev("artifact-digest"),
            observed: rev("artifact-digest"),
            relation: RefRelation::Equal,
        }],
    });
    store
        .transact(|tx| {
            let intents = tx.action_intents()?;
            assert_eq!(
                intents
                    .iter()
                    .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                    .count(),
                2,
                "no third push once the retry landed"
            );
            let open = intents
                .iter()
                .find(|i| matches!(i.action, HostAction::OpenChangeRequest { .. }))
                .expect("the applied retry records the open intent");
            assert_eq!(open.status, HostActionStatus::Pending);
            Ok(())
        })
        .unwrap();
}

/// Regression: a delayed older `BranchState` delivered after a newer
/// read-back must not move the re-issue guard backward — the freshest
/// position is chosen by (observed_unix_seconds, index), never raw
/// insertion order.
#[test]
fn a_delayed_older_branch_read_never_degrades_the_reissue_guard() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("dg1"), NOW).unwrap());
    store
        .transact(|tx| {
            let mut work = tx.work(&w)?.unwrap();
            let expected = work.version;
            work.policy.transport_max_retries = 3;
            tx.apply(&Effect::UpdateWork { work, expected })
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "dg1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "dg1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "dg1-check"),
            },
        ],
    );
    let branch = format!("work/{}", w.0);
    let emit_at = |fact: ObservationFact, ts: i64| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: ts,
            },
            NOW,
        )
        .unwrap();
    };
    emit_at(
        ObservationFact::CapabilityReport {
            host: host(),
            capabilities: vec![
                CapabilityEntry {
                    capability: HostCapability::PushRef,
                    support: CapabilityState::Supported,
                    authorization: CapabilityState::Authorized,
                },
                CapabilityEntry {
                    capability: HostCapability::ChangeRequestCreate,
                    support: CapabilityState::Supported,
                    authorization: CapabilityState::Authorized,
                },
            ],
        },
        NOW,
    );
    emit_at(
        ObservationFact::Artifact {
            invocation_id: invocation.id.clone(),
            required_artifact: "artifact.json".into(),
            state: ArtifactFact::Present {
                digest: "artifact-digest".into(),
            },
        },
        NOW,
    );
    let pushes = |store: &SqliteStore| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                    .collect::<Vec<_>>())
            })
            .unwrap()
    };
    assert_eq!(pushes(&store).len(), 1);
    // The remote's freshest read reports head-fresh at t=NOW+10.
    emit_at(
        ObservationFact::BranchState {
            repository: repo(),
            branch: branch.clone(),
            state: BranchState::At {
                revision: rev("head-fresh"),
            },
        },
        NOW + 10,
    );
    emit_at(
        ObservationFact::HostActionResult {
            action_id: pushes(&store)[0].action_id.clone(),
            authenticated_actor: Some(publisher()),
            status: HostActionStatus::Failed {
                reason: "declined".into(),
            },
            effects: vec![],
        },
        NOW,
    );
    fire_due_recovery(&store, NOW + 10);
    let retry = pushes(&store);
    assert_eq!(
        retry.len(),
        2,
        "the due retry intent re-issues the failed push"
    );
    match &retry[1].action {
        HostAction::PushRef { expected_prior, .. } => {
            assert_eq!(
                expected_prior.as_ref().map(|p| p.object.as_str()),
                Some("head-fresh"),
                "the re-issue guards on the freshest observed position"
            );
        }
        other => panic!("expected push intent: {other:?}"),
    }
    // A delayed read observed BEFORE the fresh one lands late: it must
    // not overwrite the fresher position.
    emit_at(
        ObservationFact::BranchState {
            repository: repo(),
            branch: branch.clone(),
            state: BranchState::At {
                revision: rev("head-stale"),
            },
        },
        NOW + 1,
    );
    emit_at(
        ObservationFact::HostActionResult {
            action_id: retry[1].action_id.clone(),
            authenticated_actor: Some(publisher()),
            status: HostActionStatus::Failed {
                reason: "declined".into(),
            },
            effects: vec![],
        },
        NOW,
    );
    fire_due_recovery(&store, NOW + 30);
    let retry2 = pushes(&store);
    assert_eq!(
        retry2.len(),
        3,
        "the second failure also re-issues on its due intent"
    );
    match &retry2[2].action {
        HostAction::PushRef { expected_prior, .. } => {
            assert_eq!(
                expected_prior.as_ref().map(|p| p.object.as_str()),
                Some("head-fresh"),
                "a delayed older read never degrades the guard"
            );
        }
        other => panic!("expected push intent: {other:?}"),
    }
}

/// Regression: an authorization/eligibility verdict (`denied`,
/// `ineligible`) is terminal for the intent — it never consumes the
/// transport retry account, never re-issues the push, and pauses with
/// the verdict's own classification rather than transport exhaustion.
#[test]
fn a_denied_stage_effect_is_terminal_not_a_transport_retry() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("az1"), NOW).unwrap());
    store
        .transact(|tx| {
            let mut work = tx.work(&w)?.unwrap();
            let expected = work.version;
            work.policy.transport_max_retries = 3;
            tx.apply(&Effect::UpdateWork { work, expected })
        })
        .unwrap();
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut invocation = recorded_invocation(&e1, "az1-coding");
    invocation.state = InvocationState::Done;
    invocation.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: invocation.clone(),
            },
            Effect::InsertInvocation {
                invocation: recorded_check_invocation(&e1, "az1-check"),
            },
            Effect::InsertObservation {
                observation: check_exit_observation(&e1, "az1-check"),
            },
        ],
    );
    let emit = |fact: ObservationFact| {
        workloop_core::work::handle_observation(
            &store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(w.clone()),
                subject_execution_id: Some(e1.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    };
    emit(ObservationFact::CapabilityReport {
        host: host(),
        capabilities: vec![
            CapabilityEntry {
                capability: HostCapability::PushRef,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
            CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            },
        ],
    });
    emit(ObservationFact::Artifact {
        invocation_id: invocation.id.clone(),
        required_artifact: "artifact.json".into(),
        state: ArtifactFact::Present {
            digest: "artifact-digest".into(),
        },
    });
    let pushes = |store: &SqliteStore| {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .into_iter()
                    .filter(|i| matches!(i.action, HostAction::PushRef { .. }))
                    .collect::<Vec<_>>())
            })
            .unwrap()
    };
    assert_eq!(pushes(&store).len(), 1);
    emit(ObservationFact::HostActionResult {
        action_id: pushes(&store)[0].action_id.clone(),
        authenticated_actor: Some(publisher()),
        status: HostActionStatus::Failed {
            reason: "denied".into(),
        },
        effects: vec![],
    });
    assert_eq!(
        pushes(&store).len(),
        1,
        "a denied verdict never re-issues the intent"
    );
    let usage = store
        .transact(|tx| tx.work_usage(&w))
        .unwrap()
        .unwrap_or_else(|| WorkUsage::new(&w));
    assert_eq!(
        usage.transport_retries_used, 0,
        "an authorization verdict is not a transport failure"
    );
    let e = store.transact(|tx| tx.execution(&e1)).unwrap().unwrap();
    assert_eq!(e.state, ExecutionState::Stopping);
    assert_eq!(e.desired_action, Some(DesiredAction::Pause));
    assert!(
        e.pause_reason
            .as_deref()
            .unwrap_or("")
            .contains("denied or the actor was ineligible"),
        "the verdict's own classification surfaces: {:?}",
        e.pause_reason
    );
}

/// Regression: a `ChangeOpened` effect riding along on a NON-open
/// receipt (e.g. a verified push) cannot establish the diff target —
/// adoption requires an applied `open_change_request` intent whose
/// immutable payload the effect matches.
#[test]
fn a_smuggled_open_effect_in_a_push_receipt_creates_no_diff_target() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, _e) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("sm1"), NOW).unwrap());
    apply_effects(
        &store,
        &[Effect::InsertHostActionIntent {
            intent: HostActionIntent {
                action_id: "act-smuggle".into(),
                work_id: w.clone(),
                host: host(),
                repository: repo(),
                role: ActorRole::Publication,
                actor: publisher(),
                action: HostAction::PushRef {
                    branch: format!("work/{}", w.0),
                    produced: rev("artifact-digest"),
                    expected_prior: None,
                },
                payload_digest: "test".into(),
                status: HostActionStatus::Pending,
                authenticated_actor: None,
                effects: vec![],
                created_seq: 0,
            },
        }],
    );
    // The receipt legitimately verifies the push — and smuggles a
    // fully-formed ChangeOpened alongside it.
    workloop_core::work::handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: "act-smuggle".into(),
                authenticated_actor: Some(publisher()),
                status: HostActionStatus::Applied,
                effects: vec![
                    NormalizedEffectFact::RefPublished {
                        repository: repo(),
                        branch: format!("work/{}", w.0),
                        produced: rev("artifact-digest"),
                        observed: rev("artifact-digest"),
                        relation: RefRelation::Equal,
                    },
                    NormalizedEffectFact::ChangeOpened {
                        change: change(),
                        head: rev("h-smuggled"),
                        source_branch: format!("work/{}", w.0),
                        target_branch: "main".into(),
                    },
                ],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let value = store
        .transact(|tx| workloop_core::projection::work_detail(tx, &w, NOW))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = value else {
        panic!("expected found")
    };
    assert!(
        value.current_change.is_none(),
        "a non-open receipt's ChangeOpened must not establish the diff target"
    );
    // The push itself still reconciled applied — only the smuggled
    // effect is inadmissible.
    store
        .transact(|tx| {
            let push = tx
                .action_intents()?
                .into_iter()
                .find(|i| i.action_id == "act-smuggle")
                .unwrap();
            assert_eq!(push.status, HostActionStatus::Applied);
            Ok(())
        })
        .unwrap();
}

/// Regression: a store file stamped with the CURRENT format version but
/// holding a foreign schema is refused before any mutating pragma — the
/// version stamp alone is not proof of the recognized schema.
#[test]
fn a_versioned_file_without_the_recognized_schema_is_refused() {
    let root = temp_root("cutover-foreign-v1");
    let db = root.join("store.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE foreign_rows (id TEXT);")
            .unwrap();
        conn.pragma_update(None, "user_version", 1i64).unwrap();
    }
    match SqliteStore::open(&db, 1) {
        Err(StoreError::UnsupportedFormat { detail }) => {
            assert!(detail.contains("schema"), "detail: {detail}");
        }
        Err(e) => panic!("expected UnsupportedFormat, got {e:?}"),
        Ok(_) => panic!("expected UnsupportedFormat, got an open store"),
    }
    // The refusal must not mutate the foreign file: journal mode stays
    // the file's own and no WAL sidecars appear.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete", "a refused v1 file must not be re-journaled");
    }
    assert!(
        !db.with_extension("db-wal").exists() && !db.with_extension("db-shm").exists(),
        "a refused open must not leave WAL sidecars"
    );
}

/// Regression: a file stamped v2 but missing v2-era tables is refused —
/// the additive migration may recreate only the post-v2 additions on an
/// honest v2 file, never a damaged one.
#[test]
fn a_versioned_file_missing_the_v2_schema_is_refused() {
    let root = temp_root("cutover-foreign-v2");
    let db = root.join("store.db");
    {
        let _store = SqliteStore::open(&db, 1).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("DROP TABLE artifact_handoffs; PRAGMA user_version=2;")
            .unwrap();
    }
    match SqliteStore::open(&db, 1) {
        Err(StoreError::UnsupportedFormat { detail }) => {
            assert!(detail.contains("v2"), "detail: {detail}");
        }
        Err(e) => panic!("expected UnsupportedFormat, got {e:?}"),
        Ok(_) => panic!("a stamped v2 file missing v2 tables must be refused"),
    }
    let conn = rusqlite::Connection::open(&db).unwrap();
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='artifact_handoffs')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!exists, "a refused open must not recreate dropped tables");
}

/// Regression: a store created by the previous release — stamped v1,
/// full base schema, none of this slice's additive tables — opens and
/// is upgraded in place. Refusing it as "not the recognized schema"
/// would lock every existing installation out of its own store.
#[test]
fn a_previous_release_v1_store_is_upgraded_in_place() {
    let root = temp_root("cutover-previous-v1");
    let db = root.join("store.db");
    let (work_id, execution_id) = {
        let store = SqliteStore::open(&db, 1).unwrap();
        let request = submit("k-prev");
        let (work_id, execution_id) =
            accepted_with_execution(&handle_command(&store, &config(), &request, NOW).unwrap());
        (work_id, execution_id)
    };
    // Roll the file back to the previous release's table set and its
    // v1 stamp: every base table intact, the additive tables this
    // slice added dropped.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "DROP TABLE run_lease; DROP TABLE recovery_intents; DROP TABLE body_catalog; \
             PRAGMA user_version=1;",
        )
        .unwrap();
    }
    // Open upgrades in place instead of refusing the file.
    let store = SqliteStore::open(&db, 1).expect("a previous-release v1 store opens");
    // Base rows survived the upgrade.
    let work = store
        .transact(|tx| tx.work(&work_id))
        .unwrap()
        .expect("base rows survive the upgrade");
    assert_eq!(work.id, work_id);
    let execution = store
        .transact(|tx| tx.execution(&execution_id))
        .unwrap()
        .expect("execution row survives the upgrade");
    assert_eq!(execution.state, ExecutionState::Queued);
    // The additive tables are installed and usable again (`open` itself
    // re-verifies the full expected table set before returning).
    assert!(store.body_state("no-such-body").unwrap().is_none());
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 25, "the upgrade lands on the current format");
    }
    // Re-opening after the upgrade is a no-op, not a second migration.
    drop(store);
    let again = SqliteStore::open(&db, 1).expect("reopen after upgrade");
    assert!(again.body_state("no-such-body").unwrap().is_none());
}

/// #577: a produce that settles `invalid:nothing_produced` can never
/// name a revision — the durable verdict is complete and empty, so
/// the publish lane would hold `waiting` forever. The sweep
/// re-queues the same producing role through the ordinary admission
/// seam: budgets bound the re-drive and name the outcome when the
/// account is spent.
#[test]
fn a_nothing_produced_fix_requeues_the_producing_role() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("np1"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut coding = recorded_invocation(&e1, "np1-coding");
    coding.state = InvocationState::Done;
    coding.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let mut fix = recorded_invocation(&e1, "np1-fix");
    fix.role = InvocationRole::Fix;
    fix.state = InvocationState::Done;
    fix.request_id = format!("{}:inv:1", e1.0);
    fix.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation { invocation: coding },
            Effect::InsertInvocation {
                invocation: fix.clone(),
            },
            // A no-op run still lands the manifest fact; the durable
            // produce record is the terminal `nothing_produced` verdict.
            Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(e1.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: fix.id.clone(),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Present {
                            digest: "artifact-digest".into(),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            },
            Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: "np1-fix/artifact.json".into(),
                    invocation_id: fix.id.clone(),
                    request_id: fix.request_id.clone(),
                    work_id: w.clone(),
                    execution_id: e1.clone(),
                    base: "base-sha".into(),
                    produced: None,
                    manifest_digest: None,
                    state: HandoffState::Invalid,
                    invalid_reason: Some("nothing_produced".into()),
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: 0,
                },
                expected_seq: 0,
            },
        ],
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the empty produce re-queues the producing role: {report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .any(|r| r.execution_id == e1 && r.role == InvocationRole::Fix),
        "a fresh Fix request is durable: {pending:?}"
    );
}

/// #577: the remote form of the same wedge — the bound request's
/// collection row settles `Invalid` on `nothing_produced`, emitting
/// no artifact facts at all. The lane re-queues exactly like the
/// local handoff verdict.
#[test]
fn an_invalid_nothing_produced_collection_requeues_the_producing_role() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (_w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("np2"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut fix = recorded_invocation(&e1, "np2-fix");
    fix.role = InvocationRole::Fix;
    fix.state = InvocationState::Done;
    fix.request_id = format!("{}:inv:1", e1.0);
    fix.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    let binding = workloop_core::executor::ExecutorBinding::new(
        workloop_core::executor::ExecutorBindingFields {
            installation_id: "install-a".into(),
            endpoint_id: "executor-a".into(),
            endpoint_identity_digest: "a".repeat(64),
            bound_incarnation_id: "boot-7f1c".into(),
            protocol_version: workloop_core::executor::EXECUTOR_PROTOCOL_V1.into(),
            capabilities_digest: "e".repeat(64),
            launch_config_digest: "c".repeat(64),
            request_id: fix.request_id.clone(),
            invocation_id: fix.id.0.clone(),
            request_digest: "b".repeat(64),
            deadline_unix_ms: 1_800_000_000_000,
            limits: workloop_core::executor::ExecutorLimits {
                max_input_bytes: 4 * 1024 * 1024,
                max_output_bytes: 4 * 1024 * 1024,
                max_item_count: 64,
                operation_timeout_ms: 3_600_000,
            },
        },
    )
    .unwrap();
    let entries = vec![];
    let collection = workloop_core::executor::ExecutorCollection::new(
        workloop_core::executor::ExecutorCollectionRecord {
            request_id: fix.request_id.clone(),
            invocation_id: fix.id.0.clone(),
            collection_id: "col-1".into(),
            collection_digest: workloop_core::executor::collection_digest(&entries).unwrap(),
            stop_proof: "stop-proof".into(),
            entries,
            artifact_ids: vec![],
            report_truncated: false,
            log_truncated: false,
        },
        workloop_core::executor::ExecutorCollectionState::Invalid,
        Some("nothing_produced".into()),
        0,
    )
    .unwrap();
    apply_effects(
        &store,
        &[
            Effect::InsertRequest {
                request: InvocationRequest {
                    placement: None,
                    request_id: fix.request_id.clone(),
                    work_id: _w.clone(),
                    execution_id: e1.clone(),
                    role: InvocationRole::Fix,
                    spec_revision: 1,
                    payload: serde_json::json!({}),
                    adapter_binding: None,
                },
            },
            Effect::InsertInvocation { invocation: fix },
            Effect::InsertExecutorBinding { binding },
            Effect::UpsertExecutorCollection {
                collection,
                expected_seq: 0,
            },
        ],
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    let e = read_execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the invalid collection re-queues the producing role: {report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending
            .iter()
            .any(|r| r.execution_id == e1 && r.role == InvocationRole::Fix),
        "a fresh Fix request is durable: {pending:?}"
    );
}

/// A produce still resolving is not the wedge: a handoff row that
/// has not reached its terminal `Invalid` verdict keeps the lane
/// waiting — the pending window, never a re-queue.
#[test]
fn an_unresolved_produce_stays_waiting() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("np3"), NOW).unwrap());
    force_state(&store, &e1, ExecutionState::Waiting);
    let mut fix = recorded_invocation(&e1, "np3-fix");
    fix.role = InvocationRole::Fix;
    fix.state = InvocationState::Done;
    fix.required_artifacts = vec![RequiredArtifact {
        kind: "artifact.json".into(),
        path: "artifact.json".into(),
        expected_digest: Some("artifact-digest".into()),
    }];
    apply_effects(
        &store,
        &[
            Effect::InsertInvocation {
                invocation: fix.clone(),
            },
            Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: "np3-fix/artifact.json".into(),
                    invocation_id: fix.id.clone(),
                    request_id: fix.request_id.clone(),
                    work_id: w.clone(),
                    execution_id: e1.clone(),
                    base: "base-sha".into(),
                    produced: None,
                    manifest_digest: None,
                    state: HandoffState::BundleWritten,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: 0,
                },
                expected_seq: 0,
            },
        ],
    );

    let report = sweep(&store, &config(), NOW).unwrap();
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "an in-flight produce keeps waiting: {report:?}"
    );
    let pending = store.transact(|tx| tx.pending_requests()).unwrap();
    assert!(
        pending.iter().all(|r| r.role != InvocationRole::Fix),
        "no re-queue while the produce is unsettled: {pending:?}"
    );
}

/// #578: a bound change request the operator closed out-of-band
/// retires the applied `open_change_request` stage — the receipt
/// stays durable history, but satisfaction re-derives from the
/// newest lifecycle evidence, so publication re-mints the open
/// instead of watching a dead change forever. A reopened change
/// reports a fresh `ChangeHead` and re-satisfies without a re-mint.
#[test]
fn a_closed_bound_change_retires_the_open_stage() {
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e1) =
        accepted_with_execution(&handle_command(&store, &config(), &submit("cc1"), NOW).unwrap());
    seed_completion_evidence_minus_assessment(&store, &w, &e1, "cc1");
    let open_intents = |store: &SqliteStore| -> Vec<(String, HostActionStatus)> {
        store
            .transact(|tx| {
                Ok(tx
                    .action_intents()?
                    .iter()
                    .filter(|i| {
                        i.work_id == w && matches!(i.action, HostAction::OpenChangeRequest { .. })
                    })
                    .map(|i| (i.action_id.clone(), i.status.clone()))
                    .collect())
            })
            .unwrap()
    };
    // The publication effect the re-mint needs authorized.
    emit_work_fact(
        &store,
        &w,
        ObservationFact::CapabilityReport {
            host: host(),
            capabilities: vec![CapabilityEntry {
                capability: HostCapability::ChangeRequestCreate,
                support: CapabilityState::Supported,
                authorization: CapabilityState::Authorized,
            }],
        },
    );
    // A close naming a different change is not this lane's evidence.
    emit_work_fact(
        &store,
        &w,
        ObservationFact::ChangeClosed {
            change: ChangeRequestRef {
                repository: repo(),
                change_request: ChangeRequestId::trusted("cr-other"),
                display_number: Some(99),
            },
        },
    );
    assert_eq!(
        open_intents(&store).len(),
        1,
        "a foreign close never retires the stage"
    );
    // The bound change closes out-of-band; the refresh records it.
    emit_work_fact(
        &store,
        &w,
        ObservationFact::ChangeClosed { change: change() },
    );
    let opens = open_intents(&store);
    assert_eq!(
        opens.iter().map(|(_, status)| status).collect::<Vec<_>>(),
        vec![&HostActionStatus::Applied, &HostActionStatus::Pending],
        "the applied open stays history; a fresh open re-mints"
    );
    assert_eq!(
        read_execution(&store, &e1).state,
        ExecutionState::Waiting,
        "the lane waits on the re-minted open's receipt, not the dead change"
    );

    // The re-minted open applies, binding a fresh change request —
    // the old close is history for `cr-1`, never evidence against it.
    let reminted = opens[1].0.clone();
    let fresh = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-2"),
        display_number: Some(2),
    };
    emit_work_fact(
        &store,
        &w,
        ObservationFact::HostActionResult {
            action_id: reminted,
            authenticated_actor: Some(publisher()),
            status: HostActionStatus::Applied,
            effects: vec![NormalizedEffectFact::ChangeOpened {
                change: fresh.clone(),
                head: rev("sha-2"),
                source_branch: format!("work/{}", w.0),
                target_branch: "main".into(),
            }],
        },
    );
    emit_work_fact(
        &store,
        &w,
        ObservationFact::ChangeHead {
            change: fresh,
            head: rev("sha-2"),
        },
    );
    assert_eq!(
        open_intents(&store).len(),
        2,
        "the stage re-satisfies on the fresh change — no further re-mint"
    );
}
