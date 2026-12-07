//! Per-Invocation v2 request materialization (`docs/v0.3.md` §4): the
//! consume path builds the immutable `taisan.worker.request/2` body
//! from durable Work/spec/evidence, retains every required input body
//! in the CAS catalogue, lays out `request.json`/`input/`/`out/`
//! before launch, and refuses — typed, before any process exists —
//! when a required body is absent, stale, corrupt, oversized, or
//! inconsistent with the approved spec.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use workloop_core::arm::{ArmRequest, ArmSource, arm_review, service_review_arms};
use workloop_core::command::{
    AdoptBinding, CommandBody, CommandDecision, CommandEffect, CommandRequest, FindingChoice,
    FindingDecision,
};
use workloop_core::domain::*;
use workloop_core::executor::{
    EXECUTOR_PROTOCOL_V1, ExecutorBinding, ExecutorBindingFields, ExecutorCollection,
    ExecutorCollectionRecord, ExecutorCollectionState, ExecutorLimits, collection_digest,
};
use workloop_core::identity::*;
use workloop_core::observation::{
    ArtifactFact, AssessmentVerdict, BranchState, CapabilityEntry, CapabilityState, Completeness,
    HostActionStatus, IssueState, NormalizedEffectFact, Observation, ObservationFact,
    ProcessStateFact, RefRelation,
};
use workloop_core::ports::ProcessControlPort;
use workloop_core::store::{
    BodyCatalog, Effect, HostAction, HostActionIntent, RecoveryIntentState, Store, StoreError,
    TxView,
};
use workloop_core::work::{
    HostTemplate, WorkloopConfig, admit_queued, admit_queued_role, classify_failure,
    handle_command, handle_observation, material_progress_basis, sweep,
};
use workloop_core::worker_v2::*;
use workloop_exec::bodies::{BodyStore, CAS_CATEGORY};
use workloop_exec::handoff::{HandoffLayout, artifact_ref};
use workloop_exec::request_v2::{
    InvariantSetConfig, V2BudgetBounds, V2Dispatch, build_request_body, invocation_io_root,
};
use workloop_exec::supervisor::{PosixProcessControl, StopRecord, Supervisor};
use workloop_exec::workspace::RepositorySource;
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-v2dispatch-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// Contract launches are fixture-profile evidence: the reference
/// profile's bwrap boundary is proven by the containment suite, not
/// by these dispatch tests.
fn fixture_sup<P: workloop_core::ports::ProcessControlPort>(
    port: P,
    root: PathBuf,
    argv: Vec<String>,
    cfg: WorkloopConfig,
) -> Supervisor<P> {
    Supervisor::new(port, root, argv, cfg).with_isolation_profile(
        workloop_core::worker::isolation_profile(
            workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID,
        )
        .unwrap(),
    )
}

fn host() -> HostInstanceId {
    HostInstanceId::trusted("fixture")
}

fn repo() -> RepositoryRef {
    RepositoryRef {
        host: host(),
        repository: RepositoryId::trusted("repo"),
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
            HostCapability::IssueRead,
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
    }
}

fn actor() -> Actor {
    Actor {
        kind: ActorKind::Human,
        external_id: "op".into(),
    }
}

fn fixture_bin() -> String {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/workloop-fixture-worker")
        .to_string_lossy()
        .into_owned()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A source repository with two commits: `base` (the spec-bound start)
/// and `newer` (HEAD — the Coding request's base object).
fn git_source(root: &Path) -> (PathBuf, String, String) {
    let dir = root.join("source");
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.email", "t@t"]);
    git(&dir, &["config", "user.name", "t"]);
    std::fs::write(dir.join("seed.txt"), "base").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-m", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    std::fs::write(dir.join("seed.txt"), "newer").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-m", "newer"]);
    let newer = git(&dir, &["rev-parse", "HEAD"]);
    (dir, base, newer)
}

fn issue(number: u64) -> IssueRef {
    IssueRef {
        repository: repo(),
        issue: IssueId::trusted(format!("issue-{number}")),
        display_number: Some(number),
    }
}

fn source_snapshot(number: u64, revision: &str, digest: &str) -> SourceSnapshot {
    SourceSnapshot {
        issue: issue(number),
        source_revision: revision.into(),
        content_digest: digest.into(),
    }
}

/// Submit a Work and drive its source gate to `Matches` with one
/// authoritative Issue read per declared source, then admit the first
/// Execution — the same durable shape a production pass produces.
fn admit(
    store: &SqliteStore,
    key: &str,
    sources: Vec<SourceSnapshot>,
) -> (WorkId, ExecutionId, String) {
    admit_ex(store, key, sources, vec![])
}

/// `admit` with caller-declared `verification_argv` — the spec payload
/// the handoff's independent checks read.
fn admit_ex(
    store: &SqliteStore,
    key: &str,
    sources: Vec<SourceSnapshot>,
    verification_argv: Vec<Vec<String>>,
) -> (WorkId, ExecutionId, String) {
    admit_ex_cfg(store, key, sources, verification_argv, &config())
}

/// `admit_ex` under a caller-shaped config — lane policy and host
/// bindings are spec inputs a test must be able to vary.
fn admit_ex_cfg(
    store: &SqliteStore,
    key: &str,
    sources: Vec<SourceSnapshot>,
    verification_argv: Vec<Vec<String>>,
    cfg: &WorkloopConfig,
) -> (WorkId, ExecutionId, String) {
    let cfg = cfg.clone();
    let d = handle_command(
        store,
        &cfg,
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: key.into(),
            body: CommandBody::Submit {
                intent: format!("intent-{key}"),
                sources,
                constraints: vec![],
                verification_argv,
            },
        },
        NOW,
    )
    .unwrap();
    let (work_id, eid) = match d {
        CommandDecision::Accepted {
            work_id, effect, ..
        } => {
            let eid = match effect {
                CommandEffect::WorkCreated { execution_id } => execution_id,
                other => panic!("unexpected effect {other:?}"),
            };
            (work_id.unwrap(), eid)
        }
        other => panic!("submit rejected: {other:?}"),
    };
    // One matching authoritative read per spec source settles the
    // source gate; an unsourced Work is `NotApplicable` already.
    let spec_sources: Vec<SourceSnapshot> = store
        .transact(|tx| tx.spec(&work_id, Some(1)))
        .unwrap()
        .map(|s| s.payload.sources)
        .unwrap_or_default();
    for source in &spec_sources {
        handle_observation(
            store,
            &cfg,
            &Observation {
                delivery: None,
                subject_work_id: Some(work_id.clone()),
                subject_execution_id: None,
                fact: ObservationFact::Issue {
                    issue: source.issue.clone(),
                    source_revision: source.source_revision.clone(),
                    content_digest: source.content_digest.clone(),
                    state: IssueState::Open,
                },
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    }
    let admitted = store
        .transact(|tx| admit_queued(tx, &cfg, &eid, NOW))
        .unwrap();
    assert!(admitted.is_some(), "execution admitted");
    let request_id = format!("{}:inv:0", eid.0);
    (work_id, eid, request_id)
}

/// Build the snapshot envelope a source refresh would retain for one
/// spec-bound read — the content digest is the real
/// `issue_content_digest(title, body)` the spec's `SourceSnapshot`
/// records — retain it in the CAS catalogue at its deterministic
/// lookup path (the same write `retain_issue_snapshots` performs in
/// phase 1), and return both the spec source and the snapshot body.
fn retained_issue_source(
    store: &SqliteStore,
    state_root: &Path,
    number: u64,
    revision: &str,
    title: &str,
    body: &str,
) -> (SourceSnapshot, IssueSnapshotBody) {
    let digest = issue_content_digest(title, body);
    let source = source_snapshot(number, revision, &digest);
    let snapshot = IssueSnapshotBody::new(
        WireIssue {
            host: source.issue.repository.host.as_str().to_string(),
            repository: source.issue.repository.repository.as_str().to_string(),
            issue: source.issue.issue.as_str().to_string(),
        },
        source.source_revision.clone(),
        title,
        body,
        digest,
    );
    let bodies = BodyStore::new(state_root.to_path_buf());
    bodies
        .retain_at(
            store,
            CAS_CATEGORY,
            &snapshot.retained_path(),
            &snapshot.canonical_bytes(),
            NOW,
            None,
        )
        .unwrap();
    (source, snapshot)
}

fn dispatch_profile(state_root: &Path, src: &Path) -> V2Dispatch {
    V2Dispatch {
        bodies: BodyStore::new(state_root.to_path_buf()),
        sources: vec![RepositorySource {
            repository: repo(),
            path: src.to_path_buf(),
        }],
        invariant_set: Some(InvariantSetConfig {
            id: "invariants-1".into(),
            revision: 1,
            items: vec!["no-todo".into(), "tests-pass".into()],
        }),
        budget: V2BudgetBounds {
            max_turns: 8,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 25,
            max_verification_commands: 4,
            max_continuation_refs: 4,
        },
        capabilities: vec!["artifact_json".into(), "process_control".into()],
        verification_egress_hosts: vec![],
    }
}

fn layout(root: &Path) -> HandoffLayout {
    let bare = root.join("handoff.git");
    git(root, &["init", "--bare", bare.to_str().unwrap()]);
    HandoffLayout {
        repository: bare,
        workspace_root: root.join("ws"),
        out_root: root.join("out"),
        state_root: None,
        verification: None,
        verification_placement: workloop_core::placement::PlacementTarget::Local,
        remote_verification_executor: None,
        remote_verify: None,
    }
}

/// A v2 supervisor whose worker argv selects the fixture's v2 wire:
/// `describe` prints the `taisan.worker.declaration/1` envelope and
/// `run --request/--out` executes the transport. `extra` appends
/// fixture flags (e.g. an empty vec keeps the defaults).
fn supervisor_v2(
    root: &Path,
    state_root: &Path,
    src: &Path,
    mode: &str,
    wire_v2: bool,
) -> Supervisor<PosixProcessControl> {
    let handoff = layout(root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let mut argv = vec![fixture_bin(), mode.to_string()];
    if wire_v2 {
        argv.push("--wire".into());
        argv.push("v2".into());
    }
    fixture_sup(
        PosixProcessControl,
        handoff.workspace_root.clone(),
        argv,
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch_profile(state_root, src))
}

fn execution(store: &SqliteStore, id: &ExecutionId) -> Execution {
    store.transact(|tx| tx.execution(id)).unwrap().unwrap()
}

fn pending_ids(store: &SqliteStore) -> Vec<String> {
    store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .map(|r| r.request_id)
        .collect()
}

fn request_body(store: &SqliteStore, request_id: &str) -> WorkerRequestBody {
    store
        .transact(|tx| tx.worker_request_body(request_id))
        .unwrap()
        .unwrap_or_else(|| panic!("no durable v2 body for {request_id}"))
}

fn invocation_for(store: &SqliteStore, request_id: &str) -> Option<Invocation> {
    store
        .transact(|tx| tx.invocation_for_request(request_id))
        .unwrap()
}

fn invocation_state(store: &SqliteStore, request_id: &str) -> Option<InvocationState> {
    invocation_for(store, request_id).map(|i| i.state)
}

fn execution_invocation(
    store: &SqliteStore,
    execution_id: &ExecutionId,
    id: &InvocationId,
) -> Invocation {
    store
        .transact(|tx| tx.invocations_for_execution(execution_id))
        .unwrap()
        .into_iter()
        .find(|i| i.id == *id)
        .expect("invocation recorded")
}

fn dispatch_refusals(store: &SqliteStore, work_id: &WorkId) -> Vec<(String, String)> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::DispatchRefused { code, detail, .. } => {
                Some((code.clone(), detail.clone()))
            }
            _ => None,
        })
        .collect()
}

fn launch_refusals(store: &SqliteStore, work_id: &WorkId) -> Vec<String> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::LaunchRefused { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

fn insert_request(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    role: InvocationRole,
    payload: serde_json::Value,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertRequest {
                request: InvocationRequest {
                    placement: None,
                    request_id: request_id.into(),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    role: role.clone(),
                    spec_revision: 1,
                    payload,
                    adapter_binding: None,
                },
            })?;
            // Keep the durable attempt counter ahead of the synthetic
            // request exactly as `admit_queued_role` would — the next
            // real admission must never collide with this id.
            let exec = tx.execution(execution_id)?.expect("execution exists");
            let mut next = exec.clone();
            next.invocations_used += 1;
            if role == InvocationRole::Review {
                next.review_rounds_used += 1;
            }
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: exec.state.clone(),
            })?;
            Ok(())
        })
        .unwrap();
}

/// Record the first Execution's Coding request as already consumed by
/// a finished writer and acknowledge its artifact handoff — the
/// durable predecessor every follow-on role binds. Returns the
/// handoff's `artifact_id` (`<invocation>/<kind>`), the shape
/// `latest_acknowledged_handoff` derives.
fn done_writer_with_handoff(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    base: &str,
    produced: &str,
) -> String {
    let invocation_id = "inv-prev".to_string();
    let artifact_id = format!("{invocation_id}/artifact.json");
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId(invocation_id.clone()),
                    request_id: request_id.into(),
                    execution_id: execution_id.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![RequiredArtifact {
                        kind: "artifact.json".into(),
                        path: "artifact.json".into(),
                        expected_digest: None,
                    }],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })?;
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: request_id.into(),
            })?;
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: artifact_id.clone(),
                    invocation_id: InvocationId(invocation_id.clone()),
                    request_id: request_id.into(),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    base: base.into(),
                    produced: Some(produced.into()),
                    manifest_digest: Some("ab".repeat(32)),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })?;
            // The `Present` fact a finished writer's collection always
            // leaves behind for each required artifact — `maybe_publish`
            // reads it to complete the produce evidence set.
            tx.apply(&Effect::InsertObservation {
                observation: Observation {
                    delivery: None,
                    subject_work_id: None,
                    subject_execution_id: Some(execution_id.clone()),
                    fact: ObservationFact::Artifact {
                        invocation_id: InvocationId(invocation_id.clone()),
                        required_artifact: "artifact.json".into(),
                        state: ArtifactFact::Present {
                            digest: "ab".repeat(32),
                        },
                    },
                    observed_unix_seconds: NOW,
                },
            })?;
            Ok(())
        })
        .unwrap();
    artifact_id
}

/// Make `produced` fetchable as the artifact's exact commit: the
/// handoff repository learns the source objects and the artifact ref
/// pins `produced`, the same shape `drive_handoffs` leaves behind.
fn publish_predecessor(layout: &HandoffLayout, src: &Path, artifact_id: &str, produced: &str) {
    git(
        &layout.repository,
        &[
            "fetch",
            src.to_str().unwrap(),
            "+refs/heads/*:refs/taisan/imported/*",
        ],
    );
    git(
        &layout.repository,
        &["update-ref", &artifact_ref(artifact_id), produced],
    );
}

/// Record one failed verification result against the acknowledged
/// artifact — the pre-publication evidence a Fix binds.
fn failed_verification(store: &SqliteStore, artifact_id: &str, produced: &str) {
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertVerificationResult {
                result: VerificationResult {
                    id: "vr-1".into(),
                    artifact_id: artifact_id.into(),
                    requirement: "verification_argv[0]".into(),
                    argv: vec!["true".into()],
                    produced: produced.into(),
                    environment_digest: "env-1".into(),
                    result: VerificationOutcome::Fail,
                    output: "checks failed".into(),
                    recorded_seq: seq,
                },
            })
        })
        .unwrap();
}

/// Record passing, failing, and inconclusive verification results
/// against the acknowledged artifact — the machine evidence an
/// InvariantCheck binds regardless of outcome. The record order is
/// deliberately not the ids' lexical order, and one output overflows
/// the evidence tail bound, so the test can observe both.
fn recorded_verification(store: &SqliteStore, artifact_id: &str, produced: &str) {
    store
        .transact(|tx| {
            for (id, requirement, argv, outcome, output) in [
                (
                    "vr-b",
                    "verification_argv[0]",
                    vec!["cargo".to_string(), "test".to_string()],
                    VerificationOutcome::Pass,
                    "test result: ok. 4 passed".to_string(),
                ),
                (
                    "vr-a",
                    "verification_argv[1]",
                    vec!["cargo".to_string(), "clippy".to_string()],
                    VerificationOutcome::Fail,
                    "error: lint `needless_borrow` failed".to_string(),
                ),
                (
                    "vr-0",
                    "verification_argv[2]",
                    vec!["cargo".to_string(), "doc".to_string()],
                    VerificationOutcome::Inconclusive,
                    format!("{}RUN-TIMEOUT-MARKER", "padding ".repeat(10_000)),
                ),
            ] {
                let seq = tx.alloc_seq()?;
                tx.apply(&Effect::InsertVerificationResult {
                    result: VerificationResult {
                        id: id.into(),
                        artifact_id: artifact_id.into(),
                        requirement: requirement.into(),
                        argv,
                        produced: produced.into(),
                        environment_digest: "env-1".into(),
                        result: outcome,
                        output,
                        recorded_seq: seq,
                    },
                })?;
            }
            Ok(())
        })
        .unwrap();
}

/// Seal a review round on the Work's current diff target and record
/// the exact-set judgment a review-origin Fix binds. `occurrences`
/// are `(source_key, content_digest)` pairs — `None` mirrors a review
/// source that recorded no content identity; `fix_indices` selects
/// which occurrences the judgment marks for repair.
fn judged_round(
    store: &SqliteStore,
    work_id: &WorkId,
    target: &workloop_core::identity::DiffTarget,
    occurrences: &[(&str, Option<&str>)],
    fix_indices: &[usize],
) {
    store
        .transact(|tx| {
            let round_seq = tx.alloc_seq()?;
            let judgment_seq = tx.alloc_seq()?;
            let round = ReviewRound {
                id: "round-1".into(),
                work_id: work_id.clone(),
                target: target.clone(),
                source: "reviewer".into(),
                source_revision: None,
                completeness: "complete".into(),
                set_digest: "set-1".into(),
                generation: 0,
                seq: round_seq,
            };
            let occurrences: Vec<FindingOccurrence> = occurrences
                .iter()
                .enumerate()
                .map(|(i, (key, digest))| FindingOccurrence {
                    id: format!("occ-{}", i + 1),
                    round_id: round.id.clone(),
                    source_key: (*key).to_string(),
                    content_digest: digest.map(|d| d.to_string()),
                    severity: None,
                    position: None,
                    thread_id: None,
                    summary: Some(format!("summary for {key}")),
                })
                .collect();
            let judgment = RoundJudgment {
                id: "jdg-1".into(),
                work_id: work_id.clone(),
                round_id: round.id.clone(),
                set_digest: round.set_digest.clone(),
                decisions: fix_indices
                    .iter()
                    .map(|i| FindingDecision {
                        occurrence_id: format!("occ-{}", i + 1),
                        choice: FindingChoice::Fix,
                        rationale: None,
                    })
                    .collect(),
                actor_id: "reviewer".into(),
                seq: judgment_seq,
            };
            tx.apply(&Effect::InsertReviewRound { round, occurrences })?;
            tx.apply(&Effect::InsertRoundJudgment { judgment })?;
            Ok(())
        })
        .unwrap();
}

/// Open the Work's change request and record the head evidence that
/// makes it the current accepted diff target: an applied
/// `open_change_request` intent, its matching receipt, and the latest
/// `ChangeHead` observation.
fn open_change_target(
    store: &SqliteStore,
    work_id: &WorkId,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    target_branch: &str,
) {
    let cfg = config();
    let action_id = store
        .transact(|tx| {
            let action_id = tx.alloc_id("act")?;
            let created_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: action_id.clone(),
                    work_id: work_id.clone(),
                    host: cfg.host.repository.host.clone(),
                    repository: cfg.host.repository.clone(),
                    role: ActorRole::Publication,
                    actor: cfg.host.actors[0].actor.clone(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: "work/w".into(),
                        target_branch: target_branch.into(),
                        title: "t".into(),
                        body: String::new(),
                    },
                    payload_digest: "digest".into(),
                    status: HostActionStatus::Applied,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq,
                },
            })?;
            Ok(action_id)
        })
        .unwrap();
    let obs = |fact| Observation {
        delivery: None,
        subject_work_id: Some(work_id.clone()),
        subject_execution_id: None,
        fact,
        observed_unix_seconds: NOW,
    };
    handle_observation(
        store,
        &cfg,
        &obs(ObservationFact::HostActionResult {
            action_id,
            authenticated_actor: None,
            status: HostActionStatus::Applied,
            effects: vec![NormalizedEffectFact::ChangeOpened {
                change: change.clone(),
                head: head.clone(),
                source_branch: "work/w".into(),
                target_branch: target_branch.into(),
            }],
        }),
        NOW,
    )
    .unwrap();
    handle_observation(
        store,
        &cfg,
        &obs(ObservationFact::ChangeHead {
            change: change.clone(),
            head: head.clone(),
        }),
        NOW,
    )
    .unwrap();
    // The target-branch state a poller records before any review can
    // dispatch: an absent revision is ignorance, never a bound target.
    handle_observation(
        store,
        &cfg,
        &obs(ObservationFact::BranchState {
            repository: cfg.host.repository.clone(),
            branch: target_branch.into(),
            state: BranchState::At {
                revision: fixture_target_revision(),
            },
        }),
        NOW,
    )
    .unwrap();
}

/// The fixture's observed target-branch revision. Dispatch refuses
/// while the branch state is unobserved — an opened change is only a
/// dispatchable target once the poller has pinned where `main` sits.
fn fixture_target_revision() -> CommitRevision {
    CommitRevision::new(repo(), "0".repeat(40)).unwrap()
}

fn wait_for(mut cond: impl FnMut() -> bool, what: &str) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

fn mode(n: u64) -> String {
    format!("issue-{n}")
}

#[test]
fn coding_dispatch_materializes_the_request_and_per_invocation_io() {
    let root = tmp_root("coding");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-coding", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    // The durable body is the launch record: it verifies, parses, and
    // binds this exact request/work/execution/spec.
    let body = request_body(&store, &rid);
    assert!(body.verifies(), "stored body verifies");
    let wire = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    assert_eq!(wire.request_id, rid);
    assert_eq!(wire.role, InvocationRole::Coding);
    assert_eq!(wire.work_id, w.0);
    assert_eq!(wire.execution_id, e.0);
    assert_eq!(wire.spec.revision, 1);
    assert!(matches!(wire.task, TaskBody::Coding { .. }));
    assert!(!wire.workspace.read_only);
    assert!(
        !wire
            .required_capabilities
            .capabilities
            .iter()
            .any(|capability| capability == "workspace_read_only"),
        "the writer grant never requires the read-only capability"
    );

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let io_root = invocation_io_root(&root.join("ws"));
    let io_dir = io_root.join(&invocation.id.0);
    // request.json is the exact durable bytes, read-only; input/ holds
    // the resolved goal body read-only; out/ is the writable dir.
    let request_file = io_dir.join("request.json");
    assert_eq!(
        std::fs::read(&request_file).unwrap(),
        body.canonical_body,
        "request.json is the stored canonical body verbatim"
    );
    assert_eq!(
        std::fs::metadata(&request_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    let goal = io_dir.join("input").join("goal.md");
    assert!(goal.is_file(), "goal body materialized: {goal:?}");
    assert_eq!(
        std::fs::metadata(&goal).unwrap().permissions().mode() & 0o777,
        0o444,
        "input bodies are read-only to the worker"
    );
    assert!(io_dir.join("out").is_dir(), "out dir exists before spawn");

    // The fixture speaks the real v2 transport: it echoes the request
    // binding into a classified report and writes runtime.log into the
    // per-Invocation out dir.
    let report_path = io_dir.join("out").join("report.json");
    wait_for(|| report_path.is_file(), "worker report.json");
    let report = std::fs::read(&report_path).unwrap();
    let classified = classify_report(
        &report,
        &ReportBinding {
            request_id: &rid,
            invocation_id: &invocation.id.0,
            request_digest: &wire.request_digest,
            role: InvocationRole::Coding,
            invariant_set: None,
        },
        1 << 20,
    );
    assert_eq!(
        classified.classification,
        ReportClassification::Success,
        "the fixture report verifies against the durable request"
    );
    assert!(io_dir.join("out").join("runtime.log").is_file());

    // Drive full passes until the exited worker is collected: the
    // Invocation resolves and the per-Invocation tree is reclaimed by
    // the pass-end sweep — nothing of the request survives outside
    // the durable record and the delivered artifact.
    for _ in 0..100 {
        sup.run_once(&store, NOW).unwrap();
        if invocation_state(&store, &rid) == Some(InvocationState::Done) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        invocation_state(&store, &rid),
        Some(InvocationState::Done),
        "the clean-exit worker resolves Done"
    );
    // Done is only reachable through the recorded process identity:
    // the launch committed `process_identity`/`descendants` with the
    // spawn, and every exit observation inspected that identity — a
    // v2 launch that lost its identity record could never resolve.
    let resolved = invocation_for(&store, &rid).expect("resolved invocation");
    assert!(
        resolved.process_identity.is_some(),
        "the v2 launch recorded its process identity"
    );
    assert!(
        !io_dir.exists(),
        "the resolved invocation's io tree is reclaimed"
    );
}

#[test]
fn grouped_issues_keep_the_spec_order_and_materialize_in_order() {
    let root = tmp_root("issues");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    // Spec order is the submit order — deliberately not sorted by
    // issue number.
    let (s9, snap9) =
        retained_issue_source(&store, &state_root, 9, "rev-9", "title nine", "body nine");
    let (s3, snap3) =
        retained_issue_source(&store, &state_root, 3, "rev-3", "title three", "body three");
    let (_w, _e, rid) = admit(&store, "v2-issues", vec![s9, s3]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid).canonical_body).unwrap();
    let TaskBody::Coding { issues, .. } = &wire.task else {
        panic!("expected coding task: {:?}", wire.task)
    };
    assert_eq!(issues.len(), 2);
    assert_eq!(issues[0].order, 0);
    assert_eq!(issues[0].issue.issue, mode(9));
    assert_eq!(issues[0].source_revision, "rev-9");
    assert_eq!(issues[1].order, 1);
    assert_eq!(issues[1].issue.issue, mode(3));
    assert_eq!(issues[1].source_revision, "rev-3");
    // Each body ref binds the retained snapshot's own wire digest.
    assert_eq!(issues[0].body.digest, snap9.wire_digest());
    assert_eq!(issues[1].body.digest, snap3.wire_digest());

    let invocation = invocation_for(&store, &rid).unwrap();
    let input = invocation_io_root(&root.join("ws"))
        .join(&invocation.id.0)
        .join("input");
    assert_eq!(
        std::fs::read(input.join("issue-0.json")).unwrap(),
        snap9.canonical_bytes()
    );
    assert_eq!(
        std::fs::read(input.join("issue-1.json")).unwrap(),
        snap3.canonical_bytes()
    );
}

#[test]
fn a_missing_issue_snapshot_refuses_dispatch_before_any_process() {
    let root = tmp_root("missing");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    // The spec binds the source but phase 1 never retained its body.
    let (w, e, rid) = admit(
        &store,
        "v2-missing",
        vec![source_snapshot(7, "rev-7", "digest-7")],
    );
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "one typed refusal: {refusals:?}");
    assert_eq!(refusals[0].0, "request.snapshot_missing");
    assert!(
        refusals[0].1.contains("issue-7"),
        "the refusal names the missing issue: {}",
        refusals[0].1
    );
    // No Invocation was ever recorded and no worker ran.
    assert!(invocation_for(&store, &rid).is_none());
    assert!(!pending_ids(&store).contains(&rid));
    let exec = execution(&store, &e);
    assert_eq!(exec.state, ExecutionState::Paused);
    assert!(
        exec.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("dispatch refused request.snapshot_missing")),
        "pause reason carries the typed code: {:?}",
        exec.pause_reason
    );
    // The request is terminal for its id — a second pass does not
    // rebuild or relaunch it.
    sup.consume_requests(&store, NOW + 1).unwrap();
    assert_eq!(dispatch_refusals(&store, &w).len(), 1);
    assert!(invocation_for(&store, &rid).is_none());
}

#[test]
fn a_snapshot_disagreeing_with_the_spec_is_stale_never_dispatched() {
    let root = tmp_root("stale");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let source = source_snapshot(5, "rev-5", "digest-5");
    // Retain a snapshot whose recorded content digest does not
    // recompute from its title/body — the spec-bound identity resolves
    // the path, but the body fails the freshness check.
    let lying = IssueSnapshotBody::new(
        WireIssue {
            host: "fixture".into(),
            repository: "repo".into(),
            issue: "issue-5".into(),
        },
        "rev-5",
        "title",
        "body",
        "digest-5",
    );
    BodyStore::new(state_root.to_path_buf())
        .retain_at(
            &store,
            CAS_CATEGORY,
            &lying.retained_path(),
            &lying.canonical_bytes(),
            NOW,
            None,
        )
        .unwrap();
    let (w, _e, rid) = admit(&store, "v2-stale", vec![source]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.snapshot_stale");
    assert!(invocation_for(&store, &rid).is_none());
    assert!(!pending_ids(&store).contains(&rid));
}

#[test]
fn a_corrupt_snapshot_file_is_body_corrupt_never_partial_input() {
    let root = tmp_root("corrupt");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (source, snapshot) = retained_issue_source(&store, &state_root, 6, "rev-6", "t", "b");
    // Tamper with the retained bytes behind the catalogue's back: the
    // row still says `present`, the file no longer recomputes.
    let file = state_root.join(snapshot.retained_path());
    std::fs::write(&file, b"tampered").unwrap();
    let (w, _e, rid) = admit(&store, "v2-corrupt", vec![source]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.body_corrupt");
    assert!(invocation_for(&store, &rid).is_none());
    assert!(!pending_ids(&store).contains(&rid));
}

#[test]
fn an_oversized_snapshot_body_refuses_dispatch() {
    let root = tmp_root("oversize");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    // One input body past the 8 MiB per-body bound.
    let huge = "x".repeat(8 * 1024 * 1024 + 1);
    let (source, _snap) = retained_issue_source(&store, &state_root, 8, "rev-8", "big", &huge);
    let (w, _e, rid) = admit(&store, "v2-oversize", vec![source]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.body_oversize");
    assert!(invocation_for(&store, &rid).is_none());
    assert!(!pending_ids(&store).contains(&rid));
}

/// Spec input the closed-envelope validation refuses — here a
/// `verification_argv` count past `max_verification_commands` — is a
/// typed `request.invalid` dispatch refusal recorded against the
/// request, never a build fault that leaves the request pending and
/// wedges every later consume pass.
#[test]
fn a_request_failing_envelope_validation_is_a_typed_refusal_never_a_wedge() {
    let root = tmp_root("invalid");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    // The profile bounds verification commands at 4 — five argv
    // entries make the built body fail `WorkerRequestV2` validation.
    let argv: Vec<Vec<String>> = (0..5).map(|i| vec!["true".into(), i.to_string()]).collect();
    let (w, _e, rid) = admit_ex(&store, "v2-invalid", vec![], argv);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.invalid");
    assert!(invocation_for(&store, &rid).is_none());
    assert!(!pending_ids(&store).contains(&rid));
}

#[test]
fn fix_dispatch_binds_the_acknowledged_predecessor_and_failed_evidence() {
    let root = tmp_root("fix");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-fix", vec![]);
    // The producing writer finished and its artifact was acknowledged;
    // one failed verification result is the fix's durable evidence.
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let lo = layout(&root);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    failed_verification(&store, &artifact_id, &produced);
    publish_predecessor(&lo, &src, &artifact_id, &produced);
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Fix,
        serde_json::json!({}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    assert_eq!(wire.role, InvocationRole::Fix);
    let TaskBody::Fix {
        predecessor,
        origin,
        ..
    } = &wire.task
    else {
        panic!("expected fix task: {:?}", wire.task)
    };
    assert_eq!(predecessor.artifact_id, artifact_id);
    assert_eq!(predecessor.produced, produced);
    let FixOrigin::Prepublication { failed_evidence } = origin.as_ref() else {
        panic!("expected prepublication origin: {origin:?}")
    };
    assert_eq!(failed_evidence.len(), 1);
    assert_eq!(failed_evidence[0].kind, "verification");
    assert_eq!(wire.base.object, base, "the fix pins the recorded base");

    let invocation = invocation_for(&store, &rid1).expect("fix invocation");
    let input = invocation_io_root(&root.join("ws"))
        .join(&invocation.id.0)
        .join("input");
    assert!(
        input.join("evidence-0.json").is_file(),
        "the failed-evidence body is materialized read-only"
    );
    assert_eq!(
        std::fs::metadata(input.join("evidence-0.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    for _ in 0..100 {
        sup.run_once(&store, NOW).unwrap();
        if invocation_state(&store, &rid1) == Some(InvocationState::Done) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        invocation_state(&store, &rid1),
        Some(InvocationState::Done),
        "the fix worker resolves Done"
    );
}

#[test]
fn conflict_repair_dispatch_binds_the_reported_pair() {
    let root = tmp_root("conflict-origin");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-conflict-origin", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let lo = layout(&root);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&lo, &src, &artifact_id, &produced);
    let target_revision = "1".repeat(40);
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Fix,
        serde_json::json!({
            "kind": "conflict_repair",
            "schema_version": 1,
            "episode_id": "ep-conflict",
            "repository": repo(),
            "change_request": "change-1",
            "source_revision": CommitRevision::new(repo(), produced.clone()).unwrap(),
            "target_revision": CommitRevision::new(repo(), target_revision.clone()).unwrap(),
            "head": CommitRevision::new(repo(), produced.clone()).unwrap(),
            "base": CommitRevision::new(repo(), target_revision.clone()).unwrap(),
            "conflicting_paths": ["src/a.rs"],
        }),
    );

    // A conflict origin needs neither a review judgment nor failed
    // evidence: the exact pair is the durable repair basis.
    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    let TaskBody::Fix { origin, .. } = &wire.task else {
        panic!("expected fix task: {:?}", wire.task)
    };
    let FixOrigin::Conflict {
        change,
        source_revision,
        target_revision: target,
        paths,
    } = origin.as_ref()
    else {
        panic!("expected conflict origin: {origin:?}")
    };
    assert_eq!(change, "change-1");
    assert_eq!(source_revision, &produced);
    assert_eq!(target, &"1".repeat(40));
    assert_eq!(paths, &["src/a.rs"]);
    assert!(
        invocation_for(&store, &rid1).is_some(),
        "the conflict repair dispatches instead of refusing evidence_missing"
    );
}

fn insert_conflict_request(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    head: &str,
    base: &str,
) {
    insert_request(
        store,
        work_id,
        execution_id,
        request_id,
        InvocationRole::Fix,
        serde_json::json!({
            "kind": "conflict_repair",
            "schema_version": 1,
            "episode_id": "ep-conflict",
            "repository": repo(),
            "change_request": "change-1",
            "source_revision": CommitRevision::new(repo(), head.to_string()).unwrap(),
            "target_revision": CommitRevision::new(repo(), base.to_string()).unwrap(),
            "head": CommitRevision::new(repo(), head.to_string()).unwrap(),
            "base": CommitRevision::new(repo(), base.to_string()).unwrap(),
            "conflicting_paths": ["src/a.rs"],
        }),
    );
}

#[test]
fn a_conflict_source_head_the_workspace_does_not_contain_is_head_stale() {
    let root = tmp_root("conflict-moved-head");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-conflict-moved-head", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // A source head that is not the produced commit the workspace pins
    // names code the mounted workspace does not contain.
    let moved = "a".repeat(40);
    let target_revision = "1".repeat(40);
    let rid1 = format!("{}:inv:1", e.0);
    insert_conflict_request(&store, &w, &e, &rid1, &moved, &target_revision);

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.head_stale", "{refusals:?}");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

#[test]
fn a_conflict_pair_without_exact_commit_ids_is_head_stale() {
    let root = tmp_root("conflict-nonhex");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-conflict-nonhex", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // The source head matches the workspace, but the target revision is
    // not an exact commit id: the pair cannot bind a repair.
    let rid1 = format!("{}:inv:1", e.0);
    insert_conflict_request(&store, &w, &e, &rid1, &produced, "not-a-commit");

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.head_stale", "{refusals:?}");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

#[test]
fn a_fix_without_durable_evidence_refuses_dispatch() {
    let root = tmp_root("fix-noev");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-fixnoev", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // No failed verification and no judged round: the fix has no
    // durable basis to repair against.
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Fix,
        serde_json::json!({}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.evidence_missing");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

/// The accepted diff target every review-bound role shares: the
/// opened change plus its latest head, exactly as `current_target`
/// reconstructs it from the recorded observations.
fn current_diff_target(
    change: &ChangeRequestRef,
    head: &CommitRevision,
) -> workloop_core::identity::DiffTarget {
    workloop_core::identity::DiffTarget {
        change: change.clone(),
        head: head.clone(),
        base: None,
        target_revision: Some(fixture_target_revision()),
    }
}

#[test]
fn a_review_origin_fix_binds_the_judged_findings() {
    let root = tmp_root("fix-review");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-fixreview", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), produced.clone()).unwrap();
    open_change_target(&store, &w, &change, &head, "main");
    let digest = "ab".repeat(32);
    judged_round(
        &store,
        &w,
        &current_diff_target(&change, &head),
        &[("find-1", Some(digest.as_str())), ("find-2", None)],
        &[0],
    );
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Fix,
        serde_json::json!({}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    let TaskBody::Fix { origin, .. } = &wire.task else {
        panic!("expected fix task: {:?}", wire.task)
    };
    let FixOrigin::Review {
        target,
        round,
        judgment,
        findings,
    } = origin.as_ref()
    else {
        panic!("expected review origin: {origin:?}")
    };
    assert_eq!(round, "round-1");
    assert_eq!(judgment, "jdg-1");
    assert_eq!(target.change, "cr-1");
    assert_eq!(target.head, produced);
    assert_eq!(findings.len(), 1, "only the Fix-judged occurrence binds");
    assert_eq!(findings[0].occurrence, "occ-1");
    assert_eq!(findings[0].source, "find-1");
    assert_eq!(findings[0].digest, digest);
    assert_eq!(findings[0].order, 0);
    assert_eq!(
        findings[0].summary.as_deref(),
        Some("summary for find-1"),
        "the sealed claim's finding text reaches the Fix worker"
    );
}

#[test]
fn a_fix_whose_selected_finding_lacks_a_content_digest_refuses_dispatch() {
    let root = tmp_root("fix-nodigest");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-fixnodigest", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), produced.clone()).unwrap();
    open_change_target(&store, &w, &change, &head, "main");
    // The review source recorded the finding without a content
    // digest: there is no immutable content identity for the request
    // to bind, so dispatch refuses rather than fabricate one.
    judged_round(
        &store,
        &w,
        &current_diff_target(&change, &head),
        &[("find-1", None)],
        &[0],
    );
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Fix,
        serde_json::json!({}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.finding_missing");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

#[test]
fn invariant_check_binds_the_approved_set_read_only() {
    let root = tmp_root("ic");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-ic", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // The check runs against a snapshot of the producing workspace —
    // the durable predecessor implies one exists.
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    assert_eq!(wire.role, InvocationRole::InvariantCheck);
    assert!(wire.workspace.read_only, "the check grant is read-only");
    assert!(
        wire.required_capabilities
            .capabilities
            .iter()
            .any(|capability| capability == "workspace_read_only"),
        "the check requires the read-only capability so an adapter that lacks it fails negotiation"
    );
    let TaskBody::InvariantCheck {
        artifact,
        invariant_set,
        verification_evidence,
    } = &wire.task
    else {
        panic!("expected invariant_check task: {:?}", wire.task)
    };
    assert_eq!(artifact.artifact_id, artifact_id);
    assert_eq!(invariant_set.id, "invariants-1");
    assert_eq!(invariant_set.revision, 1);
    assert!(
        verification_evidence.is_empty(),
        "no recorded results means no evidence member"
    );

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let input = invocation_io_root(&root.join("ws"))
        .join(&invocation.id.0)
        .join("input");
    assert!(input.join("invariant-set.json").is_file());
    for _ in 0..100 {
        sup.run_once(&store, NOW).unwrap();
        if invocation_state(&store, &rid1) == Some(InvocationState::Done) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        invocation_state(&store, &rid1),
        Some(InvocationState::Done),
        "the check worker resolves Done"
    );
}

/// The check judges from machine evidence: every recorded
/// verification result on the assessed artifact — pass and fail —
/// rides the wire bound by digest and materializes into the
/// invocation input. A `tests-pass` verdict never needs the
/// read-only worker to run the commands itself.
#[test]
fn invariant_check_binds_recorded_verification_evidence() {
    let root = tmp_root("ic-ev");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-icev", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    recorded_verification(&store, &artifact_id, &produced);
    // The check runs against a snapshot of the producing workspace —
    // the durable predecessor implies one exists.
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    assert!(wire.workspace.read_only, "the check grant is read-only");
    let TaskBody::InvariantCheck {
        verification_evidence,
        ..
    } = &wire.task
    else {
        panic!("expected invariant_check task: {:?}", wire.task)
    };
    assert_eq!(
        verification_evidence.len(),
        3,
        "every recorded result binds, whatever its outcome"
    );
    // recorded_seq order, not the ids' lexical order.
    assert_eq!(verification_evidence[0].evidence_id, "vr-b");
    assert_eq!(verification_evidence[1].evidence_id, "vr-a");
    assert_eq!(verification_evidence[2].evidence_id, "vr-0");
    assert!(
        verification_evidence
            .iter()
            .all(|e| e.kind == "verification")
    );

    // Each ref's digest verifies a retained body, and the
    // materialized input carries the run's argv, outcome, and
    // bounded output.
    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let input = invocation_io_root(&root.join("ws"))
        .join(&invocation.id.0)
        .join("input");
    let mut outcomes = Vec::new();
    for (index, ev) in verification_evidence.iter().enumerate() {
        let body = VerificationEvidenceBody::parse(
            &std::fs::read(input.join(format!("verification-{index}.json")))
                .expect("verification evidence materialized"),
        )
        .expect("verification evidence body parses");
        assert_eq!(body.wire_digest(), ev.digest);
        assert_eq!(body.evidence_id, ev.evidence_id);
        assert_eq!(body.produced, produced);
        assert_eq!(body.artifact_id, artifact_id);
        if body.result == "inconclusive" {
            // An over-bound recorded output degrades to its tail —
            // the marker at the end survives, the padding does not.
            assert!(body.output.len() <= 64 * 1024);
            assert!(body.output.ends_with("RUN-TIMEOUT-MARKER"));
        }
        outcomes.push(body.result);
    }
    assert_eq!(
        outcomes,
        vec![
            "pass".to_string(),
            "fail".to_string(),
            "inconclusive".to_string()
        ]
    );
}

/// A retained evidence body whose bytes no longer recompute — or
/// that is gone entirely between build and launch — refuses the
/// launch before any process exists: the request's evidence refs are
/// never served from bytes the catalogue cannot vouch for.
#[test]
fn a_tampered_verification_evidence_body_is_refused_before_launch() {
    let root = tmp_root("ic-ev-tamper");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-icet", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    recorded_verification(&store, &artifact_id, &produced);
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let body = request_body(&store, &rid1);
    let wire = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    let TaskBody::InvariantCheck {
        verification_evidence,
        ..
    } = &wire.task
    else {
        panic!("expected invariant_check task: {:?}", wire.task)
    };
    let file = state_root.join(format!(
        "bodies/verification-evidence/{}",
        verification_evidence[0].digest
    ));
    let dispatch = dispatch_profile(&state_root, &src);
    let retry_id = format!("{rid1}:retry");

    // Corrupted bytes: the catalogue still says `present`, the file
    // no longer recomputes — a body_corrupt refusal.
    std::fs::write(&file, b"tampered").unwrap();
    let err = workloop_exec::request_v2::materialize_invocation_io(
        &store,
        &dispatch,
        &invocation_io_root(&root.join("ws")),
        &retry_id,
        &body,
    )
    .expect_err("a tampered evidence body refuses the launch");
    assert!(
        matches!(
            err,
            workloop_exec::request_v2::MaterializeError::Refusal(
                DispatchRefusal::BodyCorrupt { .. }
            )
        ),
        "expected body_corrupt refusal, got {err:?}"
    );

    // Reclaimed bytes: the catalogue row outlives the file — an
    // evidence_missing refusal.
    std::fs::remove_file(&file).unwrap();
    let err = workloop_exec::request_v2::materialize_invocation_io(
        &store,
        &dispatch,
        &invocation_io_root(&root.join("ws")),
        &retry_id,
        &body,
    )
    .expect_err("a reclaimed evidence body refuses the launch");
    assert!(
        matches!(
            err,
            workloop_exec::request_v2::MaterializeError::Refusal(
                DispatchRefusal::EvidenceMissing { .. }
            )
        ),
        "expected evidence_missing refusal, got {err:?}"
    );
}

/// The recorded Assessment binds `artifact.produced`: the check's
/// snapshot must be that commit's tree even when the producing
/// workspace holds uncommitted follow-on edits.
#[test]
fn an_invariant_check_snapshots_the_produced_commit_not_the_live_tree() {
    let root = tmp_root("ic-prod");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-icp", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);

    // The producing checkout carries `produced` plus uncommitted
    // edits a follow-on writer left behind.
    let ws = sup.workspace_of(&w);
    git(
        &root,
        &["clone", src.to_str().unwrap(), ws.to_str().unwrap()],
    );
    git(&ws, &["checkout", &produced]);
    std::fs::write(ws.join("seed.txt"), "dirty").unwrap();
    std::fs::write(ws.join("uncommitted.txt"), "x").unwrap();

    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let snap = workloop_exec::isolation::scratch_root(&root.join("ws")).join(format!(
        "check-{}",
        workloop_exec::isolation::sanitize_key(&invocation.id.0)
    ));
    assert_eq!(
        std::fs::read_to_string(snap.join("seed.txt")).unwrap(),
        "newer",
        "the snapshot is the produced commit's tree, not the dirty state"
    );
    assert!(
        !snap.join("uncommitted.txt").exists(),
        "uncommitted files never enter the checked tree"
    );
    assert_eq!(git(&snap, &["rev-parse", "HEAD"]), produced);
}

/// A worker-planted executable git hook inside the producing
/// workspace must never run under the supervisor's own git work: the
/// snapshot is cloned into a fresh `.git`, so `post-checkout` —
/// which a copy would carry executable — never executes.
#[test]
fn an_invariant_check_snapshot_never_runs_a_planted_workspace_hook() {
    let root = tmp_root("ic-hook");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-ichook", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);

    let ws = sup.workspace_of(&w);
    git(
        &root,
        &["clone", src.to_str().unwrap(), ws.to_str().unwrap()],
    );
    git(&ws, &["checkout", &produced]);
    // The planted hook: executable, inside the worker-writable
    // `.git`, and side-effecting outside the scratch tree — exactly
    // what a copied `.git` would run during the produced checkout.
    let marker = root.join("hook-ran");
    let hook = ws.join(".git").join("hooks").join("post-checkout");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();

    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();

    assert!(
        !marker.exists(),
        "the planted workspace hook never executed under the supervisor"
    );
    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let snap = workloop_exec::isolation::scratch_root(&root.join("ws")).join(format!(
        "check-{}",
        workloop_exec::isolation::sanitize_key(&invocation.id.0)
    ));
    assert_eq!(git(&snap, &["rev-parse", "HEAD"]), produced);
}

/// A symlinked `.git` inside the worker-writable workspace can never
/// retarget the supervisor's clone: the snapshot lstat-proves the
/// entry is a real directory and refuses the launch rather than
/// following the link or copying it into the check tree.
#[test]
fn an_invariant_check_snapshot_refuses_a_symlinked_git_dir() {
    let root = tmp_root("ic-gitlink");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-iclink", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);

    let ws = sup.workspace_of(&w);
    git(
        &root,
        &["clone", src.to_str().unwrap(), ws.to_str().unwrap()],
    );
    git(&ws, &["checkout", &produced]);
    // The worker has write access to its own workspace: swap `.git`
    // for a symlink whose target a `Path::is_dir()` check would
    // follow. The target need not even be a repository — the lstat
    // guard refuses before any git work.
    let decoy = root.join("decoy-repo");
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::remove_dir_all(ws.join(".git")).unwrap();
    std::os::unix::fs::symlink(&decoy, ws.join(".git")).unwrap();

    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none(), "no process started");
    assert_eq!(
        launch_refusals(&store, &w).len(),
        1,
        "the symlinked .git refused the launch"
    );
}

/// A v2 check pins its evidence to the produced commit even when the
/// producing workspace has lost its repository: the durable handoff
/// repository — the artifact's own object store, not a
/// worker-writable surface — supplies the commit, so the snapshot is
/// still the produced tree and never the uncommitted live state.
#[test]
fn an_invariant_check_without_a_workspace_git_uses_the_handoff_repo() {
    let root = tmp_root("ic-nogit");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-icnogit", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);

    // The worker has write access to its own workspace — a damaged
    // or stripped tree can lose `.git` entirely and carry
    // uncommitted state a copy would wrongly snapshot.
    let ws = sup.workspace_of(&w);
    git(
        &root,
        &["clone", src.to_str().unwrap(), ws.to_str().unwrap()],
    );
    git(&ws, &["checkout", &produced]);
    std::fs::write(ws.join("seed.txt"), "dirty").unwrap();
    std::fs::remove_dir_all(ws.join(".git")).unwrap();

    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let snap = workloop_exec::isolation::scratch_root(&root.join("ws")).join(format!(
        "check-{}",
        workloop_exec::isolation::sanitize_key(&invocation.id.0)
    ));
    assert_eq!(
        std::fs::read_to_string(snap.join("seed.txt")).unwrap(),
        "newer",
        "the snapshot is the produced commit's tree, not the dirty live state"
    );
    assert_eq!(git(&snap, &["rev-parse", "HEAD"]), produced);
}

/// The same durable fallback covers a workspace repository that
/// exists but no longer carries the produced commit — a successor
/// request re-prepared the workspace at a new base. The launch must
/// still snapshot the produced tree from the handoff repository
/// rather than refusing.
#[test]
fn an_invariant_check_snapshot_falls_back_when_the_workspace_lost_the_commit() {
    let root = tmp_root("ic-lostcommit");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-iclost", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);

    // A real `.git`, but its object store never carried `produced`:
    // the successor request re-prepared the workspace at a different
    // base, exactly the gap between "repository present" and
    // "repository carries the pinned commit".
    let ws = sup.workspace_of(&w);
    let other = root.join("other-src");
    std::fs::create_dir_all(&other).unwrap();
    git(&other, &["init", "--quiet"]);
    std::fs::write(other.join("other.txt"), "unrelated").unwrap();
    git(&other, &["add", "other.txt"]);
    git(
        &other,
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "--quiet",
            "-m",
            "other",
        ],
    );
    git(
        &root,
        &["clone", other.to_str().unwrap(), ws.to_str().unwrap()],
    );

    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    let snap = workloop_exec::isolation::scratch_root(&root.join("ws")).join(format!(
        "check-{}",
        workloop_exec::isolation::sanitize_key(&invocation.id.0)
    ));
    assert_eq!(git(&snap, &["rev-parse", "HEAD"]), produced);
}

#[test]
fn an_invariant_check_without_an_approved_set_refuses_dispatch() {
    let root = tmp_root("ic-noset");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-icnoset", vec![]);
    let mut sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // No approved invariant set configured for this deployment.
    sup.v2.as_mut().unwrap().invariant_set = None;
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.invariant_set_missing");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

#[test]
fn review_dispatch_binds_the_current_target_and_review_source() {
    let root = tmp_root("review");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-review", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // The accepted diff target: opened change + latest head.
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), produced.clone()).unwrap();
    open_change_target(&store, &w, &change, &head, "main");
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let wire = WorkerRequestV2::parse(&request_body(&store, &rid1).canonical_body).unwrap();
    assert_eq!(wire.role, InvocationRole::Review);
    assert!(wire.workspace.read_only, "the review grant is read-only");
    assert!(
        wire.required_capabilities
            .capabilities
            .iter()
            .any(|capability| capability == "workspace_read_only"),
        "the review requires the read-only capability so an adapter that lacks it fails negotiation"
    );
    let TaskBody::CodeReview {
        target,
        review_source,
    } = &wire.task
    else {
        panic!("expected code_review task: {:?}", wire.task)
    };
    assert_eq!(target.change, "cr-1");
    assert_eq!(target.base, base);
    assert_eq!(target.head, produced);
    assert_eq!(review_source.source, "supervisor");
    assert!(review_source.bytes > 0);

    let invocation = invocation_for(&store, &rid1).expect("review invocation");
    let input = invocation_io_root(&root.join("ws"))
        .join(&invocation.id.0)
        .join("input");
    assert!(input.join("review-source.json").is_file());
    for _ in 0..100 {
        sup.run_once(&store, NOW).unwrap();
        if invocation_state(&store, &rid1) == Some(InvocationState::Done) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        invocation_state(&store, &rid1),
        Some(InvocationState::Done),
        "the review worker resolves Done"
    );
}

#[test]
fn a_review_without_a_current_target_is_head_stale_never_dispatched() {
    let root = tmp_root("review-stale");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-reviewstale", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // No opened change, no head: there is no accepted diff target.
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.head_stale");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

#[test]
fn a_review_whose_target_head_moved_past_the_produced_commit_is_head_stale() {
    let root = tmp_root("review-moved");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-reviewmoved", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    // The accepted target head is the base commit — the produced
    // commit the workspace pins no longer matches the current head.
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), base.clone()).unwrap();
    open_change_target(&store, &w, &change, &head, "main");
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );

    sup.consume_requests(&store, NOW).unwrap();

    let refusals = dispatch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].0, "request.head_stale");
    assert!(invocation_for(&store, &rid1).is_none());
    assert!(!pending_ids(&store).contains(&rid1));
}

// The adopted (review-only) Work has no acknowledged handoff — its
// workspace pins at the accepted target's head instead of the handoff
// base a lane Work produced (review-arming.md D2).
#[test]
fn an_adopted_review_pins_the_target_head_as_its_workspace_base() {
    let root = tmp_root("review-adopted");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let base = "1".repeat(40);
    let head = "2".repeat(40);
    let tip = "3".repeat(40);
    let req = ArmRequest {
        change: ChangeRequestRef {
            repository: repo(),
            change_request: ChangeRequestId::trusted("cr-9"),
            display_number: Some(9),
        },
        event_head: CommitRevision::new(repo(), head.clone()).unwrap(),
        source: ArmSource::Webhook,
        author: None,
        delivery: None,
        emitted_at_unix_seconds: Some(NOW),
        source_branch: Some("contributor/feature".into()),
        target_branch: Some("main".into()),
        base: Some(CommitRevision::new(repo(), base.clone()).unwrap()),
        target_revision: Some(CommitRevision::new(repo(), tip.clone()).unwrap()),
    };
    arm_review(&store, &config(), &req, NOW).unwrap();
    service_review_arms(&store, &config(), NOW + 300, &mut || NOW + 300, None, None).unwrap();
    let request = store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .find(|r| r.role == InvocationRole::Review)
        .expect("the adopted arm must mint a Review request");

    let body = build_request_body(
        &store,
        &dispatch_profile(&state_root, &root.join("src")),
        &request,
        "inv-adopted-1",
        NOW,
    )
    .unwrap();

    let wire = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    assert_eq!(
        wire.base.object, head,
        "the adopted workspace pins at the accepted target's head"
    );
    let TaskBody::CodeReview { target, .. } = &wire.task else {
        panic!("expected code_review task: {:?}", wire.task)
    };
    assert_eq!(
        target.base, base,
        "the diff base is the binding's host-read base"
    );
    assert_eq!(target.head, head);
    assert_eq!(target.target_revision.as_deref(), Some(tip.as_str()));
}

#[test]
fn a_restart_replays_the_recorded_invocation_and_stored_body() {
    let root = tmp_root("restart");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-restart", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "hang", true);

    sup.consume_requests(&store, NOW).unwrap();
    wait_for(
        || execution(&store, &e).state == ExecutionState::Running,
        "execution running",
    );
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let body_before = request_body(&store, &rid);
    let io_dir = invocation_io_root(&root.join("ws")).join(&invocation.id.0);
    assert!(io_dir.join("request.json").is_file());
    assert!(io_dir.join("out").is_dir());

    // The restart: a fresh supervisor over the same store and
    // workspace root must reconcile the recorded Invocation — never
    // rebuild the body, never spawn a second worker.
    drop(sup);
    let restarted = supervisor_v2(&root, &state_root, &src, "hang", true);
    restarted.run_once(&store, NOW + 1).unwrap();
    restarted.run_once(&store, NOW + 2).unwrap();

    let invocations: Vec<Invocation> = store
        .transact(|tx| tx.invocations_for_execution(&e))
        .unwrap();
    assert_eq!(invocations.len(), 1, "exactly one Invocation ever");
    assert_eq!(invocations[0].id, invocation.id);
    let body_after = request_body(&store, &rid);
    assert_eq!(
        body_after.canonical_body, body_before.canonical_body,
        "the persisted bytes are replayed verbatim"
    );
    assert_eq!(
        std::fs::read_dir(invocation_io_root(&root.join("ws")))
            .unwrap()
            .count(),
        1,
        "one per-Invocation tree"
    );

    // Stop the fixture so the test does not leak a writer.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-restart-cancel".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    for _ in 0..60 {
        restarted.drive_stops(&store, NOW).unwrap();
        if !execution_invocation(&store, &e, &invocation.id)
            .state
            .is_unresolved_writer()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !execution_invocation(&store, &e, &invocation.id)
            .state
            .is_unresolved_writer(),
        "the writer is stopped"
    );
}

#[test]
fn a_declaration_that_cannot_negotiate_abandons_before_any_worker() {
    let root = tmp_root("negotiation");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-neg", vec![]);
    // No `--wire v2`: `describe` prints the legacy declaration, which
    // is not a `taisan.worker.declaration/1` envelope — the probe
    // answer cannot negotiate the request.
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", false);

    sup.consume_requests(&store, NOW).unwrap();

    // The body and Invocation are still the durable record — the
    // request was consumed — but the attempt is abandoned and the
    // launch refused; no worker process ever existed.
    let body = request_body(&store, &rid);
    assert!(body.verifies());
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    let refusals = launch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("declaration"),
        "the refusal names the declaration: {}",
        refusals[0]
    );
    assert!(
        !pending_ids(&store).contains(&rid),
        "the consumed request is terminal for its binding"
    );
    // The per-Invocation tree a refused launch may have partially
    // written is reclaimed.
    assert!(
        !invocation_io_root(&root.join("ws"))
            .join(&invocation.id.0)
            .exists(),
        "refused launch releases the invocation io tree"
    );
}

#[test]
fn the_invocation_io_sweep_reclaims_orphans_and_keeps_live_trees() {
    let root = tmp_root("sweep");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, _rid) = admit(&store, "v2-sweep", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "hang", true);
    sup.consume_requests(&store, NOW).unwrap();
    wait_for(
        || execution(&store, &e).state == ExecutionState::Running,
        "execution running",
    );
    let live = invocation_for(&store, &_rid).unwrap();

    let io_root = invocation_io_root(&root.join("ws"));
    // An orphan no unresolved Invocation names — the crash-between-
    // materialization-and-commit leftover.
    let orphan = io_root.join("inv-orphan");
    std::fs::create_dir_all(orphan.join("input")).unwrap();
    std::fs::write(orphan.join("request.json"), b"{}").unwrap();
    // A resolved Invocation's tree is equally reclaimable.
    let resolved = io_root.join("inv-resolved");
    std::fs::create_dir_all(&resolved).unwrap();
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-resolved".into()),
                    request_id: format!("{}:inv:9", e.0),
                    execution_id: e.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        })
        .unwrap();
    let keep = io_root.join(&live.id.0);
    assert!(keep.is_dir());

    sup.sweep_invocation_io(&store).unwrap();

    assert!(!orphan.exists(), "the orphan tree is reclaimed");
    assert!(
        !resolved.exists(),
        "a resolved invocation's tree is reclaimed"
    );
    assert!(keep.is_dir(), "the live invocation keeps its tree");

    // Stop the fixture so the test does not leak a writer.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-sweep-cancel".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    for _ in 0..60 {
        sup.drive_stops(&store, NOW).unwrap();
        if !execution_invocation(&store, &e, &live.id)
            .state
            .is_unresolved_writer()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn record_terminal_only_v2_invocation(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    base: &str,
) -> (Invocation, InvocationRequest) {
    let request = store
        .transact(|tx| tx.request(request_id))
        .unwrap()
        .expect("request recorded");
    let repository = WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    };
    let invocation_id = format!("inv-{request_id}");
    let mut wire = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: request_id.into(),
        invocation_id: invocation_id.clone(),
        request_digest: String::new(),
        store_id: store.transact(|tx| tx.store_id()).unwrap().0,
        work_id: work_id.0.clone(),
        execution_id: execution_id.0.clone(),
        role: InvocationRole::Coding,
        repository: repository.clone(),
        base: RequestBase {
            repository,
            object: base.into(),
        },
        spec: SpecRef {
            revision: 1,
            digest: store
                .transact(|tx| tx.spec(work_id, Some(1)))
                .unwrap()
                .unwrap()
                .digest,
        },
        workspace: WorkspaceGrant {
            workspace_id: format!("ws-{}", work_id.0),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: RequestBudget {
            deadline_unix_seconds: NOW + 3600,
            max_runtime_seconds: 1800,
            max_turns: 200,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 25,
            max_verification_commands: 8,
            max_continuation_refs: 4,
        },
        required_capabilities: RequiredCapabilities {
            role: InvocationRole::Coding,
            protocol_versions: vec![WORKER_REQUEST_V2_FORMAT.into()],
            capabilities: vec![],
            resume: "unsupported".into(),
            verification_egress_hosts: vec![],
        },
        continuation: vec![],
        task: TaskBody::Coding {
            goal: GoalRef {
                body_ref: "goal-1".into(),
                media_type: "text/markdown".into(),
                bytes: 4,
                digest: "0".repeat(64),
            },
            issues: vec![],
            constraints: vec![],
            verification_argv: vec![],
        },
    };
    wire.request_digest = wire.digest();
    let identity = ProcessIdentity {
        pid: 4242,
        started_at: "durable-start".into(),
        pgid: None,
    };
    let invocation = Invocation {
        id: InvocationId(invocation_id),
        request_id: request_id.into(),
        execution_id: execution_id.clone(),
        role: InvocationRole::Coding,
        state: InvocationState::Running,
        process_identity: Some(identity),
        required_artifacts: vec![],
        evidence_refs: vec![],
        descendants: vec![],
    };
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertWorkerRequestBody {
                body: WorkerRequestBody {
                    request_id: request_id.into(),
                    format_version: WORKER_REQUEST_V2_FORMAT.into(),
                    canonical_body: wire.to_canonical_bytes(),
                    body_digest: wire.digest(),
                },
            })?;
            tx.apply(&Effect::InsertInvocation {
                invocation: invocation.clone(),
            })?;
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: request_id.into(),
            })?;
            Ok(())
        })
        .unwrap();
    (invocation, request)
}

/// A crash between persisting the running identity and reporting
/// `Running`, followed by a proven exit, must still ingest the bounded
/// report: the Invocation row's durable identity is the launch
/// acceptance the lost observation would have recorded. A scoped
/// `--work` pass must also leave the still-pending out tree alone so a
/// later pass can collect it.
#[test]
fn a_lost_running_report_is_collected_and_survives_a_scoped_io_sweep() {
    let root = tmp_root("report-lost-running");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (_src, base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-lost-running", vec![]);
    let (invocation, _request) = record_terminal_only_v2_invocation(&store, &w, &e, &rid, &base);
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    std::fs::create_dir_all(io_dir.join("out")).unwrap();
    std::fs::write(io_dir.join("out").join("report.json"), b"{}").unwrap();

    // Only the terminal fact for the durable identity is recorded; the
    // `Running` observation was lost with the crashed pass.
    record_process_observation(
        &store,
        &w,
        &e,
        &invocation,
        ProcessStateFact::Exited,
        Some(0),
    );
    assert!(
        report_facts(&store, &e).is_empty(),
        "the terminal fact alone does not collect during the observation transaction"
    );

    let sup = fixture_sup(
        PosixProcessControl,
        root.join("ws"),
        vec![fixture_bin(), "clean-exit".into()],
        config(),
    )
    .with_body_store(BodyStore::new(state_root.clone()));

    // A pass scoped to another Work defers this pending report, but its
    // io sweep must not reclaim the out tree before that collection.
    let other = WorkId("w-unrelated".into());
    sup.run_once_scoped(&store, NOW, Some(&other), &mut || NOW, Some(NOW + 10))
        .unwrap();
    assert!(
        io_dir.join("out").join("report.json").is_file(),
        "a pending report's out tree survives a scoped sweep"
    );

    // The next unscoped pass collects the report from the durable
    // terminal fact despite the lost `Running` observation. Consume any
    // follow-on role request first so this pass only exercises the
    // deferred report collection.
    for request in store.transact(|tx| tx.pending_requests()).unwrap() {
        store
            .transact(|tx| {
                tx.apply(&Effect::MarkRequestConsumed {
                    request_id: request.request_id,
                })
            })
            .unwrap();
    }
    sup.run_once(&store, NOW).unwrap();
    let facts = report_facts(&store, &e);
    let fact = the_report_fact(&facts);
    assert!(
        matches!(fact, ObservationFact::WorkerReport { .. }),
        "the report is ingested from the terminal-plus-durable-identity gate"
    );
}

#[test]
fn a_collector_fault_after_the_terminal_fact_still_reaps_the_child() {
    let root = tmp_root("report-reap");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-report-reap", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let identity = invocation
        .process_identity
        .clone()
        .expect("the running identity is recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    wait_for(
        || io_dir.join("out").join("report.json").is_file(),
        "report.json on disk",
    );
    let port = PosixProcessControl;
    wait_for(
        || {
            matches!(
                port.inspect(&identity),
                workloop_core::ports::ProcessEvidence::Stopped { .. }
            )
        },
        "worker exit before report collection",
    );

    // Make report retention fail after the request bodies were
    // materialized: the CAS bodies root is replaced by a regular file,
    // so retaining the report body faults. The terminal observation is
    // committed before collection, so the Invocation resolves `Done`
    // and no later pass re-enters finish.
    let bodies = state_root.join("bodies");
    std::fs::remove_dir_all(&bodies).unwrap();
    std::fs::write(&bodies, b"not a directory").unwrap();
    assert!(
        sup.poll_invocations(&store, NOW).is_err(),
        "the collector fault surfaces to the pass"
    );
    assert!(
        !std::path::Path::new(&format!("/proc/{}", identity.pid)).exists(),
        "the proven-stopped child is reaped even though collection failed"
    );
}

#[test]
fn a_leftover_io_tree_from_a_crashed_attempt_is_rebuilt_never_trusted() {
    let root = tmp_root("crash-io");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-crashio", vec![]);
    // The crash-between-materialization-and-launch leftover: an orphan
    // tree under the deterministic per-Invocation name carrying bytes
    // no durable record vouches for. The first allocation in a fresh
    // store is `inv-1`.
    let orphan = invocation_io_root(&root.join("ws")).join("inv-1");
    std::fs::create_dir_all(orphan.join("input")).unwrap();
    std::fs::create_dir_all(orphan.join("out")).unwrap();
    std::fs::write(orphan.join("request.json"), b"{\"forged\":true}").unwrap();
    std::fs::write(orphan.join("input").join("goal.md"), b"forged").unwrap();
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    sup.consume_requests(&store, NOW).unwrap();

    // Materialization rebuilt the tree from durable state: the request
    // file is the stored canonical body verbatim, never the leftover.
    let body = request_body(&store, &rid);
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.id.0, "inv-1");
    let io_dir = invocation_io_root(&root.join("ws")).join("inv-1");
    assert_eq!(
        std::fs::read(io_dir.join("request.json")).unwrap(),
        body.canonical_body,
        "the rebuilt request.json is the durable body, not the leftover"
    );
    // The rebuilt goal.md is the catalogue-resolved body the wire ref
    // names — never the leftover bytes.
    let wire = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    let TaskBody::Coding { goal, .. } = &wire.task else {
        panic!("expected coding task")
    };
    let resolved = BodyStore::new(state_root.to_path_buf())
        .resolve_at(store.body_catalog(), CAS_CATEGORY, &goal.body_ref)
        .unwrap()
        .expect("goal body resolves");
    assert_eq!(
        std::fs::read(io_dir.join("input").join("goal.md")).unwrap(),
        resolved.bytes,
        "the rebuilt goal.md is the catalogue body the wire ref names"
    );
}

#[test]
fn without_the_v2_profile_the_v1_path_leaves_no_request_body() {
    let root = tmp_root("v1compat");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v1-compat", vec![]);
    let handoff = layout(&root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let sup = fixture_sup(
        PosixProcessControl,
        handoff.workspace_root.clone(),
        vec![fixture_bin(), "clean-exit".into()],
        config(),
    )
    .with_handoff(handoff);
    let _ = src;

    sup.consume_requests(&store, NOW).unwrap();

    // The legacy path consumes through its own export record — no v2
    // body row is ever fabricated for it.
    assert!(
        store
            .transact(|tx| tx.worker_request_body(&rid))
            .unwrap()
            .is_none(),
        "the v1 path writes no v2 request body"
    );
    let _ = w;
}

/// A store wrapper that commits a `Paused` transition in the first
/// transaction after the consume commit's launch-authorization read —
/// the racing stop/cancel the spawn-boundary recheck exists to catch
/// (`docs/v0.3.md` §14.8). The flip lands after the post-consume
/// `Ready` read returns but before the read-role launch path reaches
/// `port.spawn`, so only the recheck immediately before spawn can
/// still observe it.
struct PauseAfterConsumeRead<'a> {
    inner: &'a SqliteStore,
    request_id: String,
    execution_id: ExecutionId,
    invocation_seen: std::cell::Cell<bool>,
    flipped: std::cell::Cell<bool>,
}

impl Store for PauseAfterConsumeRead<'_> {
    fn transact<R>(
        &self,
        f: impl FnOnce(&mut dyn TxView) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let out = self.inner.transact(f)?;
        if self.flipped.get() {
            return Ok(out);
        }
        if self.invocation_seen.get() {
            // The consume commit already landed; the transact that
            // just returned is the post-consume authorization read.
            // Commit the racing pause now — every later read,
            // including the spawn-boundary recheck, sees it.
            self.flipped.set(true);
            self.inner.transact(|tx| {
                let exec = tx.execution(&self.execution_id)?.expect("execution");
                let mut next = exec.clone();
                next.state = ExecutionState::Paused;
                next.pause_reason = Some("racing stop".into());
                next.paused_since_unix_seconds = Some(NOW);
                tx.apply(&Effect::UpdateExecution {
                    execution: next,
                    expected_state: ExecutionState::Ready,
                })?;
                Ok(())
            })?;
        } else if self
            .inner
            .transact(|tx| tx.invocation_for_request(&self.request_id))?
            .is_some()
        {
            self.invocation_seen.set(true);
        }
        Ok(out)
    }

    fn body_catalog(&self) -> &dyn BodyCatalog {
        self.inner.body_catalog()
    }
}

/// A stop committed in the window between the post-consume
/// authorization read and the spawn itself — while the read-role
/// launch path is still preparing — must block the launch: the
/// recorded Invocation abandons and no worker process ever exists.
/// The InvariantCheck role is the sharp case: its launch path runs
/// no durable `workspace::prepare` gates, so the spawn-boundary
/// recheck is the only authorization read left before `port.spawn`.
#[test]
fn a_stop_racing_launch_preparation_abandons_before_spawn() {
    let root = tmp_root("racing-stop");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-race", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    let racing = PauseAfterConsumeRead {
        inner: &store,
        request_id: rid1.clone(),
        execution_id: e.clone(),
        invocation_seen: std::cell::Cell::new(false),
        flipped: std::cell::Cell::new(false),
    };
    sup.consume_requests(&racing, NOW).unwrap();

    assert!(
        racing.flipped.get(),
        "the racing pause committed inside the launch window"
    );
    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    assert_eq!(
        invocation.state,
        InvocationState::Abandoned,
        "the spawn-boundary recheck abandoned the prepared invocation"
    );
    assert!(invocation.process_identity.is_none(), "no process started");
    assert_eq!(
        execution(&store, &e).state,
        ExecutionState::Paused,
        "the racing stop stands — the launch never revived it"
    );
    assert!(
        !pending_ids(&store).contains(&rid1),
        "the consumed request is terminal for its binding"
    );
}

/// A request deadline that elapses while the launch is being
/// prepared — after the pass-start read `build_request_body`
/// validated against — must still block the spawn: the
/// spawn-boundary recheck reads the clock again, abandons the
/// recorded Invocation, and no worker process ever exists.
#[test]
fn a_deadline_elapsed_during_launch_preparation_abandons_before_spawn() {
    let root = tmp_root("race-deadline");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-dline", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    // The deadline lands inside the launch window: valid against the
    // pass timestamp `build_request_body` checks, elapsed by the time
    // the spawn boundary re-reads the clock.
    store
        .transact(|tx| {
            let mut exec = tx.execution(&e)?.expect("execution");
            exec.budget.runtime_limit_seconds = 60;
            exec.started_unix_seconds = Some(NOW);
            tx.apply(&Effect::UpdateExecution {
                execution: exec,
                expected_state: ExecutionState::Ready,
            })?;
            Ok(())
        })
        .unwrap();
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );

    let mut clock = || NOW + 120;
    sup.consume_requests_scoped(&store, NOW, None, &mut clock, None)
        .unwrap();

    let invocation = invocation_for(&store, &rid1).expect("check invocation");
    assert_eq!(
        invocation.state,
        InvocationState::Abandoned,
        "the spawn-boundary deadline recheck abandoned the prepared invocation"
    );
    assert!(invocation.process_identity.is_none(), "no process started");
    // The consumed request is terminal for its binding — a silent
    // abandon would park the Execution `Ready` with no observation to
    // drive it on, so the boundary reports the refusal.
    assert_eq!(
        launch_refusals(&store, &w),
        vec!["request deadline elapsed during launch preparation".to_string()],
        "the spawn-boundary abandon reports its refusal"
    );
}

/// The review leg launches inside the shared writer checkout — a
/// refused or abandoned review launch must never release `ws-<work>`,
/// the artifact and recovery source `run_recovery_scoped` and
/// `drive_handoffs` still read. The racing stop lands the same
/// abandonment the refuse paths take; the checkout outlives it.
#[test]
fn an_abandoned_review_launch_never_releases_the_shared_checkout() {
    let root = tmp_root("review-ws-kept");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit(&store, "v2-review-race", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), produced.clone()).unwrap();
    open_change_target(&store, &w, &change, &head, "main");
    let rid1 = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid1,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );
    // The checkout the review would have run in — a surviving marker
    // proves the abandonment released nothing.
    let ws = sup.workspace_of(&w);
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("artifact.json"), b"{}").unwrap();

    // The pause lands after the post-consume `Ready` read: the
    // review's workspace resolves, then the spawn-boundary
    // authorization read sees the stopped Execution.
    let racing = PauseAfterConsumeRead {
        inner: &store,
        request_id: rid1.clone(),
        execution_id: e.clone(),
        invocation_seen: std::cell::Cell::new(false),
        flipped: std::cell::Cell::new(false),
    };
    sup.consume_requests(&racing, NOW).unwrap();

    assert!(
        racing.flipped.get(),
        "the racing pause committed inside the launch window"
    );
    let invocation = invocation_for(&store, &rid1).expect("review invocation");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none(), "no process started");
    assert!(
        ws.join("artifact.json").is_file(),
        "the abandoned review launch never releases the shared checkout"
    );
}

/// A request deadline that elapses while the launch is still being
/// prepared — declaration, materialization, workspace — is caught at
/// the spawn boundary: the recorded Invocation abandons and no
/// worker process starts, and the prepared writer workspace goes
/// with it. The tick deadline is unset so the pass's only clock read
/// is the spawn-boundary recheck itself; `now` built the request
/// body while the deadline still held.
#[test]
fn a_deadline_elapsed_during_preparation_releases_the_writer_workspace() {
    let root = tmp_root("racing-deadline");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-deadline", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    let mut clock = || i64::MAX;
    sup.consume_requests_scoped(&store, NOW, None, &mut clock, None)
        .unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none(), "no process started");
    assert!(
        !pending_ids(&store).contains(&rid),
        "the consumed request is terminal for its binding"
    );
    assert!(
        !sup.workspace_of(&_w).exists(),
        "the prepared writer workspace is released — its receipt is bound \
         to the abandoned request and would wedge a Coding retry"
    );
    let receipt = sup
        .workspace_of(&_w)
        .parent()
        .expect("the workspace has a control-area parent")
        .join(".prepare")
        .join(format!(
            "{}.receipt.json",
            workloop_exec::isolation::sanitize_key(&_w.0)
        ));
    assert!(
        !receipt.exists(),
        "the receipt goes with the workspace — a surviving receipt still \
         refuses the retry on 'receipt belongs to another request'"
    );
}

/// The preserved-tree archive travels with the managed workspace: a
/// launch that abandons at the spawn-boundary gate releases `ws-<work>`
/// and reclaims `.archive/ws-<work>` with it — displaced evidence
/// accumulates only while the workspace it documents is alive.
#[test]
fn an_abandoned_writer_launch_reclaims_the_workspace_archive() {
    let root = tmp_root("archive-release");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-arch-rel", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);

    // Evidence a previous retry displaced, held under the same
    // `.archive/ws-<work>` the archive path writes.
    let archive = sup
        .workspace_of(&_w)
        .parent()
        .expect("the workspace has a control-area parent")
        .join(".archive")
        .join(format!("ws-{}", _w.0));
    std::fs::create_dir_all(archive.join("preserved-00000000000000000001-000000-abcdef0123456789"))
        .unwrap();

    let mut clock = || i64::MAX;
    sup.consume_requests_scoped(&store, NOW, None, &mut clock, None)
        .unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(
        !sup.workspace_of(&_w).exists(),
        "the prepared writer workspace is released"
    );
    assert!(
        !archive.exists(),
        "the archive goes with the managed workspace it documents"
    );
}

/// A v2 supervisor over a caller-chosen worker argv — the
/// declaration-drift and transport-failure cases need argv shapes
/// `supervisor_v2`'s fixed `--wire v2` tail does not produce.
fn supervisor_v2_argv(
    root: &Path,
    state_root: &Path,
    src: &Path,
    argv: Vec<String>,
) -> Supervisor<PosixProcessControl> {
    let handoff = layout(root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    fixture_sup(
        PosixProcessControl,
        handoff.workspace_root.clone(),
        argv,
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch_profile(state_root, src))
}

/// A `taisan.worker.declaration/1` envelope with caller-chosen
/// roles/capabilities — the `--decl-file` surface lets a real fixture
/// process declare exactly the drifted surface a test needs.
fn v2_decl(roles: &[&str], capabilities: &[&str]) -> String {
    serde_json::json!({
        "format_version": "taisan.worker.declaration/1",
        "adapter": "workloop-fixture-worker",
        "adapter_version": "1.0.0",
        "runtime": {"product": "fixture-runtime", "version": "fixture-1.0.0"},
        "protocol_versions": [
            "taisan.worker.request/2",
            "taisan.worker.report/2",
        ],
        "roles": roles,
        "capabilities": capabilities,
        "resume": "unsupported",
        "checkpoints": "workspace_commits",
        "runtime_artifact_store": null,
        "local_retries": "runtime_internal",
    })
    .to_string()
}

/// A worker whose `describe` never answers — here a real `/bin/false`
/// child exiting non-zero — is `adapter.declaration_unavailable`: an
/// explicit configuration repair recorded before any launch, never a
/// degraded start.
#[test]
fn an_unanswered_declaration_is_a_configuration_repair() {
    let root = tmp_root("decl-silent");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-silent", vec![]);
    let sup = supervisor_v2_argv(&root, &state_root, &src, vec!["/bin/false".into()]);

    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none());
    let refusals = launch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("declaration_unavailable"),
        "the refusal names the unanswered declaration: {}",
        refusals[0]
    );
    assert!(!pending_ids(&store).contains(&rid));
}

/// A declaration that answers but does not offer the request's role
/// is `adapter.role_mismatch` — the launch is refused before any
/// worker process exists.
#[test]
fn a_declaration_lacking_the_request_role_refuses_launch() {
    let root = tmp_root("decl-role");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-role", vec![]);
    let decl = root.join("decl.json");
    std::fs::write(
        &decl,
        v2_decl(
            &["review"],
            &["workspace_write", "artifact_json", "process_control"],
        ),
    )
    .unwrap();
    let argv = vec![
        fixture_bin(),
        "clean-exit".into(),
        "--decl-file".into(),
        decl.to_string_lossy().into_owned(),
    ];
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv);

    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none());
    let refusals = launch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("role_mismatch"),
        "the refusal names the role mismatch: {}",
        refusals[0]
    );
    assert!(!pending_ids(&store).contains(&rid));
}

/// A declaration missing a required capability is
/// `capability.missing` — the exact §5.2 negotiation, never a
/// best-effort launch.
#[test]
fn a_declaration_missing_a_required_capability_refuses_launch() {
    let root = tmp_root("decl-cap");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-cap", vec![]);
    let decl = root.join("decl.json");
    std::fs::write(
        &decl,
        v2_decl(
            &["coding", "fix", "invariant_check", "review"],
            &["workspace_write", "process_control"],
        ),
    )
    .unwrap();
    let argv = vec![
        fixture_bin(),
        "clean-exit".into(),
        "--decl-file".into(),
        decl.to_string_lossy().into_owned(),
    ];
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv);

    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none());
    let refusals = launch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("capability.missing"),
        "the refusal names the missing capability: {}",
        refusals[0]
    );
    assert!(!pending_ids(&store).contains(&rid));
}

/// A request whose recorded binding no longer matches the freshly
/// declared runtime is a configuration repair — the binding is
/// immutable, the drift is named, and no worker starts under it.
#[test]
fn a_bound_request_whose_runtime_drifts_is_a_configuration_repair() {
    let root = tmp_root("decl-drift");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-drift", vec![]);
    let argv = vec![
        fixture_bin(),
        "clean-exit".into(),
        "--wire".into(),
        "v2".into(),
    ];
    // The binding the request recorded when it bound: the real
    // declaration's capability surface, but a runtime version the
    // worker no longer reports — the upgrade happened after binding.
    let (_declared, surface) = workloop_exec::adapter::observe_worker_declaration_v2(
        &PosixProcessControl,
        &argv,
        &root,
        &workloop_core::ports::WorkerEnv::default(),
    )
    .expect("the fixture declares its v2 surface");
    let mut binding = surface.binding(&argv);
    binding.runtime_version = "fixture-9.9.9".into();
    store
        .transact(|tx| {
            tx.apply(&Effect::BindRequestAdapter {
                request_id: rid.clone(),
                binding: binding.clone(),
            })
        })
        .unwrap();
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv);

    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Abandoned);
    assert!(invocation.process_identity.is_none());
    let refusals = launch_refusals(&store, &w);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].contains("runtime.version_mismatch"),
        "the refusal names the runtime drift: {}",
        refusals[0]
    );
    // The refused request keeps its recorded binding — a later
    // configuration can never retarget it.
    let request = store
        .transact(|tx| tx.request(&rid))
        .unwrap()
        .expect("request row");
    assert_eq!(
        request.adapter_binding.map(|b| b.runtime_version),
        Some("fixture-9.9.9".to_string())
    );
    assert!(!pending_ids(&store).contains(&rid));
}

/// A `taisan.worker.declaration/1` envelope for the scripted port —
/// the same surface the fixture prints under `--wire v2`.
fn scripted_v2_declaration() -> String {
    v2_decl(
        &["coding", "fix", "invariant_check", "review"],
        &["workspace_write", "artifact_json", "process_control"],
    )
}

/// A spawn whose outcome is lost — `SpawnError::Unknown` — leaves the
/// recorded Invocation `Prepared` with no process identity: unknown,
/// never retried. A later pass reconciles the recorded Invocation and
/// re-binds the orphaned writer its launch signature still names; it
/// cannot start a second writer for the consumed request.
#[test]
fn an_unknown_spawn_outcome_stays_unknown_and_never_starts_a_second_writer() {
    use workloop_core::ports::ProbeOutcome;
    use workloop_exec::scripted::{ScriptedProcessControl, SpawnPlan};

    let root = tmp_root("spawn-unknown");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-unknown", vec![]);
    let _ = w;
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: scripted_v2_declaration().into_bytes(),
        success: true,
    }));
    port.push_plan(SpawnPlan::Unknown {
        reason: "identity capture failed".into(),
    });
    let handoff = layout(&root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let sup = fixture_sup(
        port.clone(),
        handoff.workspace_root.clone(),
        vec!["scripted-worker".into()],
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch_profile(&state_root, &src));

    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(
        invocation.state,
        InvocationState::Prepared,
        "an unknown spawn outcome is never guessed"
    );
    assert!(invocation.process_identity.is_none());
    assert_eq!(
        port.spawn_calls(),
        1,
        "the unknown outcome consumed exactly one start attempt"
    );

    // Reconciliation finds the orphaned writer by the v2 transport
    // signature and re-binds it through the same durable commit a
    // normal launch uses — the unknown writer is recovered, never
    // replaced.
    sup.consume_requests(&store, NOW + 1).unwrap();
    sup.run_once(&store, NOW + 2).unwrap();
    assert_eq!(
        port.spawn_calls(),
        1,
        "no second writer ever starts for the consumed request"
    );
    let invocations: Vec<Invocation> = store
        .transact(|tx| tx.invocations_for_execution(&e))
        .unwrap();
    assert_eq!(invocations.len(), 1, "exactly one Invocation ever");
    assert_eq!(
        invocations[0].state,
        InvocationState::Running,
        "the orphaned writer is re-bound, not left unidentified"
    );
    assert!(invocations[0].process_identity.is_some());
    assert!(!pending_ids(&store).contains(&rid));
}

/// A lost v2 launch is re-bound by the command line the spawn
/// actually exec'd — `argv run --request <path> --out <path>`, never
/// the bare adapter argv. Searching only the bare argv leaves the
/// orphaned writer unmatchable: never re-bound, and eventually
/// declared absent on directory occupancy alone while still running.
#[test]
fn a_lost_v2_launch_is_rebound_by_its_transport_signature() {
    use workloop_core::ports::ProbeOutcome;
    use workloop_exec::scripted::{ScriptedProcessControl, SpawnPlan};

    let root = tmp_root("v2-orphan-rebind");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-orphan", vec![]);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: scripted_v2_declaration().into_bytes(),
        success: true,
    }));
    port.push_plan(SpawnPlan::Unknown {
        reason: "identity capture failed".into(),
    });
    let handoff = layout(&root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let sup = fixture_sup(
        port.clone(),
        handoff.workspace_root.clone(),
        vec!["scripted-worker".into()],
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch_profile(&state_root, &src));

    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Prepared);
    assert!(invocation.process_identity.is_none());

    // The orphaned writer is still live carrying the v2 transport
    // command line — reconciliation re-binds it through the same
    // durable commit a normal launch uses.
    sup.poll_invocations(&store, NOW + 1).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(
        invocation.state,
        InvocationState::Running,
        "the orphan is re-bound, never replaced"
    );
    assert!(invocation.process_identity.is_some());
    assert_eq!(
        port.spawn_calls(),
        1,
        "re-binding never starts a second writer"
    );
}

/// A lost v2 launch never re-binds a process running the bare
/// adapter argv: the spawn exec'd only the transport-shaped line, so
/// the bare argv is not a signature — a foreign process carrying just
/// those words inside the launch directory stays an unexplained
/// occupant, never adopted, inspected, or signaled as this launch's
/// writer.
#[test]
fn a_lost_v2_launch_never_binds_a_bare_argv_lookalike() {
    use workloop_core::ports::ProbeOutcome;
    use workloop_exec::scripted::{ScriptedProcessControl, SpawnPlan};

    let root = tmp_root("v2-orphan-lookalike");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, _e, rid) = admit(&store, "v2-lookalike", vec![]);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: scripted_v2_declaration().into_bytes(),
        success: true,
    }));
    port.push_plan(SpawnPlan::Unknown {
        reason: "identity capture failed".into(),
    });
    let handoff = layout(&root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let sup = fixture_sup(
        port.clone(),
        handoff.workspace_root.clone(),
        vec!["scripted-worker".into()],
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch_profile(&state_root, &src));

    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert_eq!(invocation.state, InvocationState::Prepared);
    // The real writer is gone; a foreign process running just the
    // bare adapter argv inside the launch directory is the only live
    // lookalike.
    port.exit_all(0);
    let lost = port.spawned()[0].pid;
    port.adopt_child_with(lost, "scripted-worker");

    sup.poll_invocations(&store, NOW + 1).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert!(
        invocation.process_identity.is_none(),
        "a bare-argv lookalike is never this launch's writer"
    );
    assert_ne!(
        invocation.state,
        InvocationState::Running,
        "the lookalike was never re-bound"
    );
}

// === Worker report evidence collection (`taisan.worker.report/2`,
// docs/v0.3.md §6) ==============================================

/// The `WorkerReport`/`WorkerReportConflict` facts recorded against
/// one Execution, in observation order.
fn report_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_execution(execution_id))
        .unwrap()
        .into_iter()
        .map(|o| o.fact)
        .filter(|f| {
            matches!(
                f,
                ObservationFact::WorkerReport { .. } | ObservationFact::WorkerReportConflict { .. }
            )
        })
        .collect()
}

/// Record one process observation against an Invocation's recorded
/// identity for a direct `report_v2::collect` call.
fn record_process_observation(
    store: &SqliteStore,
    work: &WorkId,
    execution: &ExecutionId,
    invocation: &Invocation,
    state: ProcessStateFact,
    exit_code: Option<i32>,
) {
    let identity = invocation
        .process_identity
        .as_ref()
        .map(|i| format!("{}@{}", i.pid, i.started_at))
        .expect("the writer identity is recorded");
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work.clone()),
            subject_execution_id: Some(execution.clone()),
            fact: ObservationFact::ProcessState {
                invocation_id: invocation.id.clone(),
                process_identity: identity,
                state,
                exit_code,
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// Record the two required process observations for a direct
/// `report_v2::collect` call: the launch-acceptance `Running` fact and
/// the terminal `Exited` fact for the same recorded identity.
fn record_required_process_observations(
    store: &SqliteStore,
    work: &WorkId,
    execution: &ExecutionId,
    invocation: &Invocation,
) {
    record_process_observation(
        store,
        work,
        execution,
        invocation,
        ProcessStateFact::Running,
        None,
    );
    record_process_observation(
        store,
        work,
        execution,
        invocation,
        ProcessStateFact::Exited,
        Some(0),
    );
}

/// Drive passes until the Invocation resolves `Done` — the same loop
/// the materialization test uses.
fn drive_to_done(sup: &Supervisor<PosixProcessControl>, store: &SqliteStore, rid: &str) {
    for _ in 0..100 {
        sup.run_once(store, NOW).unwrap();
        if invocation_state(store, rid) == Some(InvocationState::Done) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("invocation {rid} did not resolve Done");
}

/// Fixture argv for the v2 transport plus report-shaping flags:
/// `[fixture, <mode>, --wire v2, <extra>...]`.
fn v2_argv(mode: &str, extra: &[&str]) -> Vec<String> {
    let mut argv = vec![
        fixture_bin(),
        mode.to_string(),
        "--wire".into(),
        "v2".into(),
    ];
    for flag in extra {
        argv.push((*flag).to_string());
    }
    argv
}

/// Run one v2 dispatch whose fixture worker shapes its report via
/// `--report-mode`, drive it to `Done`, and return the recorded
/// report facts plus the handles a caller needs to resolve evidence.
fn run_report_mode(
    tag: &str,
    mode: &str,
    extra: &[&str],
) -> (
    SqliteStore,
    PathBuf,
    WorkId,
    ExecutionId,
    String,
    Vec<ObservationFact>,
) {
    let root = tmp_root(tag);
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, &format!("v2-report-{tag}"), vec![]);
    let sup = supervisor_v2_argv(&root, &state_root, &src, v2_argv(mode, extra));
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    let facts = report_facts(&store, &e);
    (store, state_root, w, e, rid, facts)
}

/// The single accepted `WorkerReport` fact, panicking on anything
/// else — every class test asserts exactly one report observation.
fn the_report_fact(facts: &[ObservationFact]) -> &ObservationFact {
    assert_eq!(facts.len(), 1, "exactly one report fact: {facts:?}");
    match &facts[0] {
        ObservationFact::WorkerReport { .. } => &facts[0],
        other => panic!("expected WorkerReport, got {other:?}"),
    }
}

#[test]
fn a_finished_v2_invocation_records_classified_report_evidence() {
    let (store, state_root, _w, e, rid, facts) = run_report_mode("ok", "clean-exit", &[]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        invocation_id,
        request_id,
        classification,
        report,
        log,
    } = fact
    else {
        unreachable!()
    };
    assert_eq!(request_id, &rid);
    assert_eq!(*classification, ReportClassification::Success);
    assert!(invocation_id.0.starts_with("inv-"));

    // The retained report bytes resolve through the CAS and parse as
    // the exact envelope the worker wrote — echoing this request.
    let report = report.as_ref().expect("report bytes retained");
    assert!(!report.truncated);
    assert!(report.bytes > 0);
    let bodies = BodyStore::new(state_root.to_path_buf());
    let resolved = bodies
        .resolve(store.body_catalog(), &report.body_id)
        .unwrap()
        .expect("retained report body resolves");
    let reparsed: WorkerReportV2 = serde_json::from_slice(&resolved.bytes).unwrap();
    assert_eq!(reparsed.status, WorkerReportStatus::Success);
    assert_eq!(reparsed.request_id, rid);
    assert_eq!(reparsed.invocation_id, invocation_id.0);

    // The measured runtime.log retention is recorded alongside.
    let log = log.as_ref().expect("runtime.log retained");
    assert!(!log.truncated);
    assert!(log.bytes > 0);

    // Report evidence carries no lifecycle authority: it is neither
    // material progress nor a failure class — exit-zero and worker
    // claims cannot move the Execution by themselves.
    assert_eq!(material_progress_basis(fact), None);
    assert_eq!(classify_failure(fact), None);
    let _ = e;
}

#[test]
fn a_negative_report_is_recorded_distinct_from_success() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("neg", "clean-exit", &["--report-mode", "negative"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = fact
    else {
        unreachable!()
    };
    assert_eq!(*classification, ReportClassification::Negative);
    assert!(report.is_some(), "the negative envelope is retained");
}

#[test]
fn an_unavailable_report_is_recorded_distinct_from_negative() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("unavail", "clean-exit", &["--report-mode", "unavailable"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(*classification, ReportClassification::Unavailable);
}

#[test]
fn a_provider_refusal_is_a_typed_failure_not_a_retry() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("refused", "clean-exit", &["--report-mode", "refused"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Failure {
            code: "provider_refused".into()
        }
    );
}

#[test]
fn a_missing_report_is_absent_never_empty_success() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("skip", "clean-exit", &["--report-mode", "skip"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        log,
        ..
    } = fact
    else {
        unreachable!()
    };
    assert_eq!(*classification, ReportClassification::Absent);
    assert!(report.is_none(), "absent carries no report body");
    assert!(log.is_some(), "the runtime.log evidence is still kept");
}

#[test]
fn a_malformed_report_is_invalid_with_its_raw_bytes_retained() {
    let (store, state_root, _w, _e, _rid, facts) =
        run_report_mode("malformed", "clean-exit", &["--report-mode", "malformed"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = fact
    else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r.starts_with("report.malformed")),
        "malformed reason recorded: {reasons:?}"
    );
    let report = report.as_ref().expect("invalid raw bytes retained");
    let bodies = BodyStore::new(state_root.to_path_buf());
    let resolved = bodies
        .resolve(store.body_catalog(), &report.body_id)
        .unwrap()
        .expect("retained invalid body resolves");
    assert_eq!(resolved.bytes, b"{not json");
}

#[test]
fn a_report_for_another_invocation_is_invalid_and_never_adopted() {
    let (_store, _state_root, _w, _e, _rid, facts) = run_report_mode(
        "wrongid",
        "clean-exit",
        &["--report-mode", "wrong_identity"],
    );
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r == "report.wrong_invocation"),
        "wrong_invocation reason recorded: {reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| r == "report.wrong_request"),
        "the request binding itself matched: {reasons:?}"
    );
}

#[test]
fn an_oversize_report_is_invalid_before_parsing() {
    let (store, state_root, _w, _e, _rid, facts) =
        run_report_mode("oversize", "clean-exit", &["--report-mode", "oversize"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = fact
    else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r == "report.oversize"),
        "oversize reason recorded: {reasons:?}"
    );
    // Only the bounded prefix is retained, marked truncated — never
    // the unbounded tail.
    let report = report.as_ref().expect("bounded prefix retained");
    assert!(report.truncated);
    assert_eq!(report.bytes, 1 << 20, "the dispatch max_report_bytes");
    let bodies = BodyStore::new(state_root.to_path_buf());
    let resolved = bodies
        .resolve(store.body_catalog(), &report.body_id)
        .unwrap()
        .expect("prefix body resolves");
    assert_eq!(resolved.bytes.len() as u64, 1 << 20);
}

/// The declared fan-out ceiling is enforced at ingestion, not only
/// later by the gate binder: a valid envelope carrying more member
/// claims than the contract bound is `invalid(report.oversize)` and
/// retains no parsed claim.
#[test]
fn an_oversize_verdict_member_set_is_invalid_at_ingestion() {
    let flood = serde_json::Value::Array(
        (0..=MAX_REPORT_MEMBERS)
            .map(|i| serde_json::json!({"key": format!("f-{i}"), "summary": "s"}))
            .collect(),
    )
    .to_string();
    let (_store, _state_root, _w, _e, _rid, facts) = run_report_mode(
        "member-overflow",
        "clean-exit",
        &["--report-mode", "findings", "--findings", &flood],
    );
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = fact
    else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Invalid {
            reasons: vec!["report.oversize".into()]
        }
    );
    assert!(
        report.as_ref().is_some_and(|r| !r.truncated),
        "the whole under-byte-bound report is retained as invalid evidence"
    );
}

#[test]
fn a_symlinked_report_is_unsafe_never_followed() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("symlink", "clean-exit", &["--report-mode", "symlink"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        log,
        ..
    } = fact
    else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r == "report.unsafe_path"),
        "unsafe_path reason recorded: {reasons:?}"
    );
    assert!(report.is_none(), "a symlink is never read as evidence");
    assert!(log.is_some(), "the regular runtime.log is still kept");
}

#[test]
fn an_unreadable_report_is_invalid_and_the_invocation_still_finishes() {
    let (_store, _state_root, _w, _e, _rid, facts) =
        run_report_mode("unreadable", "clean-exit", &["--report-mode", "unreadable"]);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport {
        classification,
        report,
        log,
        ..
    } = fact
    else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r == "report.unreadable"),
        "unreadable reason recorded: {reasons:?}"
    );
    assert!(
        report.is_none(),
        "no bytes retained from an unreadable file"
    );
    assert!(log.is_some(), "the regular runtime.log is still kept");
}

#[test]
fn an_overbound_log_is_retained_truncated_and_marked() {
    let root = tmp_root("logcap");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, e, rid) = admit(&store, "v2-logcap", vec![]);
    let mut dispatch = dispatch_profile(&state_root, &src);
    dispatch.budget.max_log_bytes = 256;
    let handoff = layout(&root);
    std::fs::create_dir_all(&handoff.workspace_root).unwrap();
    let sup = fixture_sup(
        PosixProcessControl,
        handoff.workspace_root.clone(),
        v2_argv("clean-exit", &["--log-bytes", "4096"]),
        config(),
    )
    .with_handoff(handoff)
    .with_v2_dispatch(dispatch);
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);

    let facts = report_facts(&store, &e);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { log, .. } = fact else {
        unreachable!()
    };
    let log = log.as_ref().expect("log retained");
    assert!(log.truncated, "the over-bound log is marked truncated");
    assert_eq!(log.bytes, 256, "only the bounded prefix is kept");
}

#[test]
fn a_report_is_not_ingested_before_the_process_tree_proves_stopped() {
    let root = tmp_root("report-gate");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-gate", vec![]);
    // `hang` writes report.json/runtime.log and then loops forever —
    // the out dir is complete on disk while the writer still lives.
    let sup = supervisor_v2(&root, &state_root, &src, "hang", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    wait_for(
        || io_dir.join("out").join("report.json").is_file(),
        "report.json on disk",
    );

    // Poll passes observe the live writer but must not ingest the
    // report — collection begins only after the tree proves stopped.
    for _ in 0..5 {
        sup.poll_invocations(&store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        report_facts(&store, &e).is_empty(),
        "no report evidence while the writer lives"
    );

    // Cancel drives the stop path; the proven exit collects the
    // already-written report exactly once.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-report-gate-cancel".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    for _ in 0..60 {
        sup.drive_stops(&store, NOW).unwrap();
        if !execution_invocation(&store, &e, &invocation.id)
            .state
            .is_unresolved_writer()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let facts = report_facts(&store, &e);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Success,
        "the completed report is collected at the proven stop"
    );
}

#[test]
fn duplicate_collection_is_idempotent_and_changed_bytes_are_a_retained_conflict() {
    let root = tmp_root("report-conflict");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-conflict", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let request = store
        .transact(|tx| tx.request(&rid))
        .unwrap()
        .expect("request recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    let report_path = io_dir.join("out").join("report.json");
    wait_for(|| report_path.is_file(), "report.json on disk");
    record_required_process_observations(&store, &w, &e, &invocation);
    let bodies = BodyStore::new(state_root.to_path_buf());
    let ws_root = root.join("ws");
    let collect = |store: &SqliteStore| {
        workloop_exec::report_v2::collect(
            store,
            Some(&bodies),
            &ws_root,
            &invocation,
            &request,
            NOW,
        )
    };

    // First collection yields the accepted WorkerReport fact; deliver
    // it through the same observation path the supervisor uses.
    let first = collect(&store)
        .unwrap()
        .expect("first collection produces the report fact");
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e.clone()),
            fact: first,
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    // Identical bytes re-collect to nothing — idempotent replay.
    assert!(
        collect(&store).unwrap().is_none(),
        "identical evidence is never re-recorded"
    );

    // Different bytes under the same identity — here the same
    // semantic report with a trailing byte — are a retained conflict;
    // the accepted evidence is never overwritten.
    let mut changed = std::fs::read(&report_path).unwrap();
    changed.push(b' ');
    std::fs::write(&report_path, &changed).unwrap();
    let conflict = collect(&store)
        .unwrap()
        .expect("changed bytes produce a conflict fact");
    let ObservationFact::WorkerReportConflict {
        accepted_report,
        observed_report,
        ..
    } = &conflict
    else {
        panic!("expected WorkerReportConflict, got {conflict:?}")
    };
    assert!(accepted_report.is_some(), "accepted evidence named");
    assert!(observed_report.is_some(), "conflicting evidence named");
    assert_ne!(
        accepted_report, observed_report,
        "the conflict names two different byte identities"
    );
    // The conflicting bytes themselves are retained in the CAS.
    let observed = observed_report.as_ref().unwrap();
    let resolved = bodies
        .resolve(store.body_catalog(), &observed.body_id)
        .unwrap()
        .expect("conflicting body resolves");
    assert_eq!(resolved.bytes, changed);

    // Deliver the conflict through the observation path — it is
    // retained as evidence, never a replacement for the accepted
    // report.
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e.clone()),
            fact: conflict.clone(),
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
    let facts = report_facts(&store, &e);
    let reports = facts
        .iter()
        .filter(|f| matches!(f, ObservationFact::WorkerReport { .. }))
        .count();
    assert_eq!(reports, 1, "one accepted report fact survives");
    assert!(
        facts
            .iter()
            .any(|f| matches!(f, ObservationFact::WorkerReportConflict { .. })),
        "the conflict is retained as evidence"
    );

    // Let the pass finish the Invocation; the automatic collection at
    // the proven stop sees the same conflict and dedupes against it.
    drive_to_done(&sup, &store, &rid);
}

/// Collection is deferred — not failed — until both required process
/// observations are recorded in order: the launch-acceptance `Running`
/// fact and then the terminal `Exited` fact for the same identity.
#[test]
fn report_collection_is_deferred_until_required_process_observations_exist() {
    let root = tmp_root("report-gate-observations");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-gate-observations", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let request = store
        .transact(|tx| tx.request(&rid))
        .unwrap()
        .expect("request recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    wait_for(
        || io_dir.join("out").join("report.json").is_file(),
        "report.json on disk",
    );
    let bodies = BodyStore::new(state_root.to_path_buf());
    let ws_root = root.join("ws");
    let collect = |store: &SqliteStore| {
        workloop_exec::report_v2::collect(
            store,
            Some(&bodies),
            &ws_root,
            &invocation,
            &request,
            NOW,
        )
    };

    // No observations yet: the report file exists but is not ingested.
    assert!(
        collect(&store).unwrap().is_none(),
        "collection is deferred before launch acceptance"
    );

    // Launch acceptance alone is not enough — a live writer's bytes
    // must not be read as final evidence.
    record_process_observation(&store, &w, &e, &invocation, ProcessStateFact::Running, None);
    assert!(
        collect(&store).unwrap().is_none(),
        "collection is deferred until the terminal observation"
    );

    // The terminal fact for the same identity makes the gate ready.
    record_process_observation(
        &store,
        &w,
        &e,
        &invocation,
        ProcessStateFact::Exited,
        Some(0),
    );
    let fact = collect(&store)
        .unwrap()
        .expect("both required observations make collection ready");
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = &fact
    else {
        panic!("expected WorkerReport, got {fact:?}")
    };
    assert_eq!(*classification, ReportClassification::Success);
    assert!(report.is_some(), "the validated report is retained");
}

/// A pass that crashed after committing the terminal observation but
/// before ingesting the report leaves a durable candidate the next pass
/// collects — the terminal fact is the deferral point, never a lost
/// report.
#[test]
fn a_crash_between_terminal_observation_and_collection_is_retried() {
    let root = tmp_root("report-retry");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-retry", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    wait_for(
        || io_dir.join("out").join("report.json").is_file(),
        "report.json on disk",
    );
    std::thread::sleep(Duration::from_millis(100));

    // Simulate the crash window: both required process observations
    // are recorded, but the report fact was never delivered.
    record_required_process_observations(&store, &w, &e, &invocation);
    assert!(report_facts(&store, &e).is_empty());
    let pending = store
        .transact(|tx| tx.pending_report_invocations())
        .unwrap();
    assert!(
        pending.iter().any(|i| i.id == invocation.id),
        "the terminal-without-report invocation is a retry candidate"
    );

    sup.run_once(&store, NOW).unwrap();
    let facts = report_facts(&store, &e);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(*classification, ReportClassification::Success);
}

/// An `absent` first report followed by an unreadable report path is
/// not an idempotent replay: both observations carry no report
/// evidence, but the classification changed, and the fact record must
/// retain the conflict rather than silently dropping the second read.
#[test]
fn an_absent_then_unreadable_report_is_a_conflict_not_a_replay() {
    let root = tmp_root("report-class-conflict");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-class-conflict", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "clean-exit", true);
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let request = store
        .transact(|tx| tx.request(&rid))
        .unwrap()
        .expect("request recorded");
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    let out_dir = io_dir.join("out");
    let report_path = out_dir.join("report.json");
    wait_for(|| report_path.is_file(), "report.json on disk");
    record_required_process_observations(&store, &w, &e, &invocation);
    let bodies = BodyStore::new(state_root.join("bodies"));
    let ws_root = root.join("ws");
    let collect = |store: &SqliteStore| {
        workloop_exec::report_v2::collect(
            store,
            Some(&bodies),
            &ws_root,
            &invocation,
            &request,
            NOW,
        )
    };

    // Remove the report before the first collection: the accepted
    // fact is `absent` with no retained evidence.
    std::fs::remove_file(&report_path).unwrap();
    let first = collect(&store)
        .unwrap()
        .expect("first collection produces the absent report fact");
    let ObservationFact::WorkerReport {
        classification,
        report,
        ..
    } = &first
    else {
        panic!("expected WorkerReport, got {first:?}")
    };
    assert_eq!(
        *classification,
        ReportClassification::Absent,
        "a missing report file classifies absent"
    );
    assert!(report.is_none(), "absent carries no report evidence");
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: Some(e.clone()),
            fact: first,
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();

    // Replace the out directory with a link: the second read is
    // `report.unsafe_path` — also evidence-free, but a different
    // class. Equal evidence under a different class is a conflict.
    std::fs::remove_dir_all(&out_dir).unwrap();
    let elsewhere = root.join("elsewhere-out");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &out_dir).unwrap();
    let conflict = collect(&store)
        .unwrap()
        .expect("a class change with equal evidence is a conflict fact");
    let ObservationFact::WorkerReportConflict {
        accepted_report,
        observed_report,
        ..
    } = &conflict
    else {
        panic!("expected WorkerReportConflict, got {conflict:?}")
    };
    assert!(accepted_report.is_none(), "the accepted class was absent");
    assert!(
        observed_report.is_none(),
        "an unsafe path retains no report evidence"
    );
}

// === Produced-commit handoff and independent verification
// (docs/v0.3.md §6.3) ==============================================

/// The managed workspace directory for one Work — where the worker's
/// commits live before handoff exports them.
fn managed_workspace(root: &Path, work_id: &WorkId) -> PathBuf {
    root.join("ws").join(format!("ws-{}", work_id.0))
}

/// The durable handoff row for `<invocation>/artifact.json`.
fn handoff_row(store: &SqliteStore, invocation_id: &InvocationId) -> ArtifactHandoff {
    store
        .transact(|tx| tx.artifact_handoff(&format!("{}/artifact.json", invocation_id.0)))
        .unwrap()
        .expect("handoff row recorded")
}

/// The `ClaimedHeadCheck` facts recorded against one Execution.
fn claim_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_execution(execution_id))
        .unwrap()
        .into_iter()
        .map(|o| o.fact)
        .filter(|f| matches!(f, ObservationFact::ClaimedHeadCheck { .. }))
        .collect()
}

/// Drive only the poll phase until the Invocation resolves `Done` —
/// no handoff pass runs, so a test can mutate the workspace in the
/// gap between stop-proof and export exactly like a crashed or
/// adversarial interleaving would.
fn poll_to_done(sup: &Supervisor<PosixProcessControl>, store: &SqliteStore, rid: &str) {
    for _ in 0..100 {
        sup.poll_invocations(store, NOW).unwrap();
        if invocation_state(store, rid) == Some(InvocationState::Done) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("invocation {rid} did not resolve Done");
}

/// A v2 Coding dispatch whose fixture commits its artifact on the
/// managed branch hands the produced commit through the durable
/// export → quarantine-import → acknowledge path: the acknowledged
/// ref resolves exactly that commit, the recorded base is the
/// request's pinned fork point (never a workspace ref), and the
/// manifest binds the exact `base..produced` object set.
#[test]
fn a_v2_coding_invocation_hands_off_the_produced_commit() {
    let root = tmp_root("handoff-ok");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-handoff-ok", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let produced = row.produced.clone().expect("produced recorded");
    assert!(row.manifest_digest.is_some(), "manifest bound");

    // The produced commit is exactly the managed branch's head — the
    // commit the worker made — and it descends from the pinned base.
    let ws = managed_workspace(&root, &w);
    let head = git(&ws, &["rev-parse", &format!("work/{}", w.0)]);
    assert_eq!(produced, head);
    assert_eq!(row.base, newer, "the base is the request's pin");
    git(&ws, &["merge-base", "--is-ancestor", &newer, &produced]);

    // Promote once: the acknowledged ref in the installation handoff
    // repository resolves the produced commit, the exact change
    // objects are present, and the row is terminal — a repeated
    // drive is a no-op.
    let lay = layout(&root);
    assert_eq!(
        git(
            &lay.repository,
            &["rev-parse", "--verify", &artifact_ref(&row.artifact_id)]
        ),
        produced
    );
    let changes = git(
        &lay.repository,
        &["rev-list", "--objects", &format!("{newer}..{produced}")],
    );
    assert!(
        changes.lines().any(|l| l.starts_with(&produced)),
        "the produced commit is in the promoted object set: {changes}"
    );
    assert!(workloop_exec::handoff::reclaimable(&lay, &row));
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();
    let again = handoff_row(&store, &inv.id);
    assert_eq!(again.produced, Some(produced));
    assert_eq!(again.state, HandoffState::Acknowledged);
}

/// A `claimed_head` naming the commit the handoff promoted is
/// recorded as an agreeing verdict — evidence that survives beside
/// the artifact, changing nothing about it.
#[test]
fn a_claimed_head_matching_the_produced_commit_records_agreement() {
    let root = tmp_root("claim-agree");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, e, rid) = admit(&store, "v2-claim-agree", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit", "--claim-head", "HEAD"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let facts = claim_facts(&store, &e);
    assert_eq!(facts.len(), 1, "one verdict fact: {facts:?}");
    let ObservationFact::ClaimedHeadCheck {
        claimed,
        produced,
        agrees,
        ..
    } = &facts[0]
    else {
        unreachable!()
    };
    assert!(agrees, "the claim named the promoted commit");
    assert_eq!(claimed, produced);
    // The verdict carries no authority either way: material progress
    // and failure classification stay empty for it.
    assert_eq!(material_progress_basis(&facts[0]), None);
    assert_eq!(classify_failure(&facts[0]), None);
}

/// A `claimed_head` naming a different commit — here the produced
/// commit's own parent — is retained as a disagreeing verdict and
/// never adopted: the handoff still promotes the real produced
/// commit and the ref resolves it, not the claim.
#[test]
fn a_claimed_head_disagreeing_with_produced_is_retained_never_adopted() {
    let root = tmp_root("claim-differ");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-claim-differ", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit", "--claim-head", "HEAD^"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let produced = row.produced.clone().unwrap();

    let facts = claim_facts(&store, &e);
    assert_eq!(facts.len(), 1, "one verdict fact: {facts:?}");
    let ObservationFact::ClaimedHeadCheck {
        claimed,
        produced: checked,
        agrees,
        artifact_id,
        ..
    } = &facts[0]
    else {
        unreachable!()
    };
    assert!(
        !agrees,
        "the claim named the parent, not the produced commit"
    );
    assert_eq!(claimed, &newer, "HEAD^ resolved to the base commit");
    assert_eq!(checked, &produced);
    assert_eq!(artifact_id, &row.artifact_id);

    // The disagreement moved nothing: the acknowledged ref still
    // resolves the real produced commit.
    let lay = layout(&root);
    assert_eq!(
        git(
            &lay.repository,
            &["rev-parse", "--verify", &artifact_ref(&row.artifact_id)]
        ),
        produced
    );
    let _ = w;
}

/// A report carrying no `claimed_head` records no verdict — but the
/// acknowledgement itself is still observed as `HandoffAcknowledged`,
/// so the waiting Execution's publish chain is re-driven instead of
/// sitting until the stage budget expires.
#[test]
fn a_report_without_claimed_head_still_records_the_acknowledgement() {
    let root = tmp_root("claim-none");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (_w, e, rid) = admit(&store, "v2-claim-none", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs(&store).unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");

    let facts = claim_facts(&store, &e);
    assert_eq!(facts.len(), 0, "no claim means no verdict: {facts:?}");
    let acks: Vec<_> = store
        .transact(|tx| tx.observations_for_execution(&e))
        .unwrap()
        .into_iter()
        .map(|o| o.fact)
        .filter(|f| matches!(f, ObservationFact::HandoffAcknowledged { .. }))
        .collect();
    assert_eq!(acks.len(), 1, "one acknowledgement fact: {acks:?}");
    let ObservationFact::HandoffAcknowledged {
        artifact_id,
        produced,
    } = &acks[0]
    else {
        unreachable!()
    };
    assert_eq!(artifact_id, &row.artifact_id);
    assert_eq!(produced, &row.produced.clone().unwrap());
}

/// A produced commit on foreign root history — with a worker-planted
/// `aaa-decoy` branch that a *derived* base would prefer over
/// `taisan-base` — is `stale_base` invalid: the pinned request base
/// bounds ancestry, never a ref the Worker controls.
#[test]
fn a_produced_commit_not_descending_from_the_pinned_base_is_invalid() {
    let root = tmp_root("handoff-stale");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-handoff-stale", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    poll_to_done(&sup, &store, &rid);

    // After the proven stop but before any handoff pass, rewrite the
    // managed branch onto foreign root history and plant a decoy ref
    // sorting before `taisan-base` — exactly what `derive_base`
    // would have bounded against.
    let ws = managed_workspace(&root, &w);
    let tree = git(&ws, &["rev-parse", "HEAD^{tree}"]);
    let foreign_root = git(
        &ws,
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit-tree",
            &tree,
            "-m",
            "foreign root",
        ],
    );
    let foreign_work = git(
        &ws,
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit-tree",
            &tree,
            "-p",
            &foreign_root,
            "-m",
            "foreign work",
        ],
    );
    git(&ws, &["branch", "aaa-decoy", &foreign_root]);
    git(
        &ws,
        &[
            "update-ref",
            &format!("refs/heads/work/{}", w.0),
            &foreign_work,
        ],
    );

    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();
    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Invalid, "{row:?}");
    assert_eq!(row.invalid_reason.as_deref(), Some("stale_base"));
    assert_eq!(row.base, newer, "the recorded base stayed the pin");
    assert!(row.produced.is_none(), "nothing was promoted");
}

/// A produced revision that cannot be resolved at export time — the
/// managed branch is gone by the time the handoff pass runs — is a
/// transport loss charged to the recovery bound, never a promoted
/// artifact: the row settles `recovery_exhausted` with no produced
/// commit and no ref ever written into the installation handoff
/// repository.
#[test]
fn an_unresolvable_produced_commit_fails_closed_never_promotes() {
    let root = tmp_root("handoff-missing");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-handoff-missing", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    poll_to_done(&sup, &store, &rid);

    // The writer is proven stopped; before any handoff pass the
    // produced revision disappears — `rev-parse --verify` can no
    // longer resolve it.
    let ws = managed_workspace(&root, &w);
    git(
        &ws,
        &["update-ref", "-d", &format!("refs/heads/work/{}", w.0)],
    );

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    for _ in 0..8 {
        sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
            .unwrap();
        if handoff_row(&store, &inv.id).state == HandoffState::Invalid {
            break;
        }
    }
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Invalid, "{row:?}");
    assert_eq!(row.invalid_reason.as_deref(), Some("recovery_exhausted"));
    assert!(row.produced.is_none(), "nothing was promoted");

    // No artifact ref was ever written into the installation
    // repository.
    let lay = layout(&root);
    let refs = git(&lay.repository, &["for-each-ref", "refs/taisan/artifacts"]);
    assert!(refs.is_empty(), "no artifact ref: {refs}");
}

/// A handoff row interrupted at `export_started` — the durable state
/// a crash between row creation and bundle write leaves — resumes on
/// the next pass from its committed stage and identity: one row, one
/// produced commit, acknowledged once.
#[test]
fn an_interrupted_v2_handoff_resumes_from_its_durable_stage() {
    let root = tmp_root("handoff-resume");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-handoff-resume", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    poll_to_done(&sup, &store, &rid);

    // Crash residue: the row exists at its first durable stage with
    // the pinned base already recorded — no bundle, no produced.
    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let aid = format!("{}/artifact.json", inv.id.0);
    let mut residue = ArtifactHandoff {
        artifact_id: aid.clone(),
        invocation_id: inv.id.clone(),
        request_id: inv.request_id.clone(),
        work_id: w.clone(),
        execution_id: e.clone(),
        base: newer.clone(),
        produced: None,
        manifest_digest: None,
        state: HandoffState::ExportStarted,
        invalid_reason: None,
        attempt: 0,
        verification_placement: None,
        recorded_seq: 0,
    };
    store
        .transact(|tx| {
            residue.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: residue.clone(),
                expected_seq: 0,
            })
        })
        .unwrap();

    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let ws = managed_workspace(&root, &w);
    assert_eq!(
        row.produced.as_deref(),
        Some(git(&ws, &["rev-parse", &format!("work/{}", w.0)]).as_str())
    );
}

/// Mutating the managed branch after acknowledgement cannot move the
/// artifact: the ref still resolves the produced commit, the row is
/// unchanged, and the workspace stays reclaimable — post-run writes
/// are WIP evidence at most, never artifact motion.
#[test]
fn a_post_acknowledgement_workspace_mutation_cannot_move_the_artifact() {
    let root = tmp_root("handoff-postmut");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, _e, rid) = admit(&store, "v2-handoff-postmut", vec![]);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let produced = row.produced.clone().unwrap();

    // A later commit lands on the managed branch — the artifact does
    // not follow it.
    let ws = managed_workspace(&root, &w);
    git(
        &ws,
        &[
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "--allow-empty",
            "-m",
            "post-ack mutation",
        ],
    );
    let moved = git(&ws, &["rev-parse", &format!("work/{}", w.0)]);
    assert_ne!(moved, produced, "the branch really moved");

    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();
    let again = handoff_row(&store, &inv.id);
    assert_eq!(again.state, HandoffState::Acknowledged);
    assert_eq!(again.produced.as_deref(), Some(produced.as_str()));
    let lay = layout(&root);
    assert_eq!(
        git(
            &lay.repository,
            &["rev-parse", "--verify", &artifact_ref(&row.artifact_id)]
        ),
        produced
    );
    assert!(workloop_exec::handoff::reclaimable(&lay, &again));
}

/// Declared verification argv runs on a clean detached worktree of
/// the exact produced commit in the installation handoff repository:
/// exit-0 with empty output is a legitimate Pass, non-zero is Fail,
/// a >64KiB writer proves the v2 8 MiB output bound (the recorded v1
/// 64 KiB cap would have truncated it), and a command outliving its
/// bound is Inconclusive — never a pass.
#[test]
fn v2_verification_runs_on_the_produced_commit_with_bounded_output() {
    let root = tmp_root("verify-v2");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let argv: Vec<Vec<String>> = [
        vec![
            "sh".to_string(),
            "-c".to_string(),
            "git rev-parse HEAD".to_string(),
        ],
        vec!["sh".to_string(), "-c".to_string(), "true".to_string()],
        vec!["sh".to_string(), "-c".to_string(), "false".to_string()],
        vec![
            "sh".to_string(),
            "-c".to_string(),
            "head -c 200000 /dev/zero | tr '\\0' 'x'; echo tail-marker".to_string(),
        ],
    ]
    .to_vec();
    let (_w, _e, rid) = admit_ex(&store, "v2-verify", vec![], argv.clone());
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let produced = row.produced.clone().unwrap();
    let results = store
        .transact(|tx| tx.verification_results(&row.artifact_id))
        .unwrap();
    assert_eq!(
        results.len(),
        4,
        "every declared argv recorded: {results:?}"
    );
    let by_req: std::collections::HashMap<_, _> =
        results.iter().map(|r| (r.requirement.clone(), r)).collect();

    // The check ran inside a detached worktree at the exact produced
    // commit — `git rev-parse HEAD` there names it.
    let head_check = by_req["verification_argv[0]"];
    assert_eq!(head_check.result, VerificationOutcome::Pass);
    assert_eq!(head_check.produced, produced);
    assert_eq!(head_check.output.trim(), produced);
    assert_eq!(head_check.argv, argv[0]);

    // Empty legitimate output is a Pass, recorded verbatim.
    let empty = by_req["verification_argv[1]"];
    assert_eq!(empty.result, VerificationOutcome::Pass);
    assert!(empty.output.is_empty(), "empty output stays empty");

    // A failing check is Fail — evidence, not a retry.
    let failed = by_req["verification_argv[2]"];
    assert_eq!(failed.result, VerificationOutcome::Fail);

    // ~200 KiB of output exceeds the recorded v1 64 KiB cap: the v2
    // 8 MiB bound retained the whole tail.
    let loud = by_req["verification_argv[3]"];
    assert_eq!(loud.result, VerificationOutcome::Pass);
    assert!(
        loud.output.len() > 64 * 1024,
        "v2 bound retained past the v1 cap: {}",
        loud.output.len()
    );
    assert!(loud.output.len() <= 8 * 1024 * 1024);
    assert!(loud.output.contains("tail-marker"));

    // A command outliving its bound is Inconclusive — the injected
    // short timeout stands in for the profile's; timeout can never
    // pass.
    let lay = layout(&root);
    let scratch = root.join("verify-scratch");
    let timed_out = workloop_exec::handoff::verify_with_timeout(
        &store,
        &lay,
        &row.artifact_id,
        "verification_argv[9]",
        &["sh".into(), "-c".into(), "sleep 30".into()],
        &scratch,
        Duration::from_millis(300),
        64 * 1024,
        &[],
        &Ok(None),
    )
    .unwrap();
    assert_eq!(timed_out.result, VerificationOutcome::Inconclusive);
    assert!(timed_out.output.contains("exceeded"));
}

// -------------------------------------------------------------------
// Issue #264 — v2 assessment binding: IC/Review reports → gate facts
// -------------------------------------------------------------------

/// Shared rig for assessment-role tests: an admitted Work whose first
/// request is already consumed by a synthetic acknowledged handoff
/// (`base`→`produced`), the published artifact ref, and — when asked —
/// the accepted diff target (`open_change_target`) a bound fact needs.
struct AssessRig {
    store: SqliteStore,
    sup: Supervisor<PosixProcessControl>,
    work_id: WorkId,
    execution_id: ExecutionId,
    base: String,
    produced: String,
    change: ChangeRequestRef,
    head: CommitRevision,
}

fn assess_rig(tag: &str, argv: Vec<String>, with_target: bool) -> AssessRig {
    assess_rig_cfg(tag, argv, with_target, &config())
}

fn assess_rig_cfg(
    tag: &str,
    argv: Vec<String>,
    with_target: bool,
    cfg: &WorkloopConfig,
) -> AssessRig {
    let root = tmp_root(tag);
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit_ex_cfg(&store, &format!("v2-assess-{tag}"), vec![], vec![], cfg);
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), produced.clone()).unwrap();
    if with_target {
        open_change_target(&store, &w, &change, &head, "main");
    }
    AssessRig {
        store,
        sup,
        work_id: w,
        execution_id: e,
        base,
        produced,
        change,
        head,
    }
}

/// Dispatch one assessment-role request through the v2 transport and
/// drive its worker to `Done`. InvariantCheck snapshots the producing
/// workspace, so the durable predecessor's tree must exist first —
/// exactly what a real handoff leaves behind.
fn run_assessment_role(rig: &AssessRig, seq: u64, role: InvocationRole) -> String {
    if role == InvocationRole::InvariantCheck {
        std::fs::create_dir_all(rig.sup.workspace_of(&rig.work_id)).unwrap();
    }
    let rid = format!("{}:inv:{seq}", rig.execution_id.0);
    insert_request(
        &rig.store,
        &rig.work_id,
        &rig.execution_id,
        &rid,
        role,
        serde_json::json!({"required_artifacts": []}),
    );
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    drive_to_done(&rig.sup, &rig.store, &rid);
    rid
}

/// `(complete, [(item id, verdict)])` for every `Assessment` fact the
/// Work carries, in observation order.
fn assessment_facts(
    store: &SqliteStore,
    work_id: &WorkId,
) -> Vec<(bool, Vec<(String, AssessmentVerdict)>)> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .into_iter()
        .filter_map(|o| match o.fact {
            ObservationFact::Assessment {
                complete, items, ..
            } => Some((
                complete,
                items
                    .into_iter()
                    .map(|i| (i.id, i.verdict))
                    .collect::<Vec<_>>(),
            )),
            _ => None,
        })
        .collect()
}

/// `(completeness, occurrence count)` for every `Review` fact.
fn review_facts(store: &SqliteStore, work_id: &WorkId) -> Vec<(Completeness, usize)> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .into_iter()
        .filter_map(|o| match o.fact {
            ObservationFact::Review {
                completeness,
                occurrences,
                ..
            } => Some((completeness, occurrences.len())),
            _ => None,
        })
        .collect()
}

fn sealed_rounds(store: &SqliteStore, work_id: &WorkId) -> Vec<ReviewRound> {
    store.transact(|tx| tx.rounds_for_work(work_id)).unwrap()
}

/// The v2 argv for an InvariantCheck whose report claims `items` as
/// its `invariant_items` members.
fn ic_argv(items_json: &str) -> Vec<String> {
    v2_argv("clean-exit", &["--invariant-items", items_json])
}

/// Both approved set ids (`no-todo`, `tests-pass`) conforming.
const IC_CONFORMS: &str =
    r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"}]"#;

#[test]
fn an_invariant_check_binds_assessment_only_once_its_artifact_is_the_current_head() {
    // No accepted target yet: the check ran pre-publication, so its
    // evidence cannot bind — and must not be lost either.
    let rig = assess_rig("ic-bind", ic_argv(IC_CONFORMS), false);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "no target, no binding"
    );

    // Publication makes the produced commit the accepted head; the
    // next pass binds the retained report to it — deferred, never
    // dropped, never duplicated.
    open_change_target(&rig.store, &rig.work_id, &rig.change, &rig.head, "main");
    rig.sup.run_once(&rig.store, NOW).unwrap();
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    let (complete, items) = &facts[0];
    assert!(*complete, "exact coverage is complete: {items:?}");
    assert_eq!(
        items.as_slice(),
        [
            ("no-todo".to_string(), AssessmentVerdict::Positive),
            ("tests-pass".to_string(), AssessmentVerdict::Positive),
        ],
        "items bind in the approved set's declared order"
    );
    // The fact binds the exact accepted target and the approved set's
    // wire digest.
    let bound = rig
        .store
        .transact(|tx| tx.observations_for_work(&rig.work_id))
        .unwrap()
        .into_iter()
        .find_map(|o| match o.fact {
            ObservationFact::Assessment {
                target, set_digest, ..
            } => Some((target, set_digest)),
            _ => None,
        })
        .unwrap();
    assert_eq!(bound.0.head.object, rig.produced);
    let set = InvariantSetBody::new(
        "invariants-1",
        1,
        vec!["no-todo".into(), "tests-pass".into()],
    );
    assert_eq!(bound.1, set.wire_digest());

    // Replays dedupe: another pass records no second assessment.
    rig.sup.run_once(&rig.store, NOW).unwrap();
    assert_eq!(assessment_facts(&rig.store, &rig.work_id).len(), 1);
}

/// #660 batch A: a judgment-status report whose members do not
/// exactly cover the approved set classifies `invalid` at ingestion —
/// it was `complete: false` evidence before the batch. The retained
/// report body remains the diagnostic record; nothing binds an
/// Assessment fact from claims that never verified.
#[test]
fn an_invariant_check_with_incomplete_coverage_is_invalid_and_binds_nothing() {
    // Missing member: `tests-pass` is never claimed.
    let rig = assess_rig(
        "ic-missing",
        ic_argv(r#"[{"id":"no-todo","verdict":"conforms"}]"#),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let reports = report_facts(&rig.store, &rig.execution_id);
    let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("incomplete coverage is invalid, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r.starts_with("report.unverifiable")),
        "unverifiable reason recorded: {reasons:?}"
    );
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "an unverifiable report binds no assessment fact"
    );
}

#[test]
fn an_invariant_check_with_unknown_or_duplicate_members_is_invalid() {
    for (tag, items) in [
        (
            "ic-unknown",
            r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"},{"id":"bogus","verdict":"conforms"}]"#,
        ),
        (
            "ic-dup",
            r#"[{"id":"no-todo","verdict":"conforms"},{"id":"no-todo","verdict":"violates"}]"#,
        ),
        // A member outside the closed grammar is malformed evidence.
        (
            "ic-malformed",
            r#"[{"id":"no-todo","verdict":"maybe"},{"id":"tests-pass","verdict":"conforms"}]"#,
        ),
    ] {
        let rig = assess_rig(tag, ic_argv(items), true);
        run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
        let reports = report_facts(&rig.store, &rig.execution_id);
        let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
            unreachable!()
        };
        assert!(
            matches!(classification, ReportClassification::Invalid { .. }),
            "{tag}: unverifiable coverage classifies invalid, got {classification:?}"
        );
        assert!(
            assessment_facts(&rig.store, &rig.work_id).is_empty(),
            "{tag}: an unverifiable report binds no assessment fact"
        );
    }
}

/// #660 batch A: `status: success` carrying a verified `violates`
/// member is demoted to the member-derived `negative` class at
/// ingestion — the report is the members' verdict, never the
/// status's. The verified items still bind as recorded evidence, but
/// a Negative classification is never a complete assessment.
#[test]
fn invariant_item_verdicts_map_to_assessment_verdicts() {
    let rig = assess_rig(
        "ic-verdicts",
        ic_argv(
            r#"[{"id":"no-todo","verdict":"violates"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
        ),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert!(
        !facts[0].0,
        "a verified violation under an over-claiming status is never complete"
    );
    assert_eq!(
        facts[0].1.as_slice(),
        [
            ("no-todo".to_string(), AssessmentVerdict::Negative),
            ("tests-pass".to_string(), AssessmentVerdict::Inconclusive),
        ]
    );
}

/// #660: an `inconclusive`/`completed` report is the
/// completed-but-unproven class — the binder mints a complete
/// assessment carrying the honest per-item verdicts, the report fact
/// records `unproven`, and the lane settles the `invariant_unproven`
/// terminal (#575) instead of reading the items as a positive claim.
#[test]
fn an_inconclusive_invariant_check_binds_a_complete_unproven_assessment() {
    let rig = assess_rig(
        "ic-unproven",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
            ],
        ),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert!(
        facts[0].0,
        "a completed unproven pass is complete evidence: {facts:?}"
    );
    assert_eq!(
        facts[0].1.as_slice(),
        [
            ("no-todo".to_string(), AssessmentVerdict::Positive),
            ("tests-pass".to_string(), AssessmentVerdict::Inconclusive),
        ]
    );
    // The classification is recorded on the report fact itself — the
    // durable evidence names the settled class the worker claimed.
    let classifications: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&rig.execution_id))
        .unwrap()
        .into_iter()
        .filter_map(|o| match o.fact {
            ObservationFact::WorkerReport { classification, .. } => Some(classification),
            _ => None,
        })
        .collect();
    assert!(
        classifications.contains(&ReportClassification::Unproven),
        "the report fact records the unproven class: {classifications:?}"
    );
    // The lane settles the named terminal — settled evidence, never
    // a publish and never an open-ended hold.
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Failed, "{e:?}");
    assert_eq!(e.terminal_code.as_deref(), Some("invariant_unproven"));
}

/// #660: an `inconclusive` report carrying a `violates` member
/// contradicts its own status — `classify_report` classifies the
/// carried violation claim `negative` (the member outranks the
/// status's "no violation" implication), so the assessment never
/// seals complete; the violation claim itself is still recorded
/// evidence the lane dispositions as `invariant_violation`.
#[test]
fn an_inconclusive_report_carrying_a_violation_is_contradictory() {
    let rig = assess_rig(
        "ic-inc-viol",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"violates"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
            ],
        ),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert!(
        !facts[0].0,
        "a contradictory claim never seals complete: {facts:?}"
    );
    assert_eq!(
        facts[0].1.as_slice(),
        [
            ("no-todo".to_string(), AssessmentVerdict::Negative),
            ("tests-pass".to_string(), AssessmentVerdict::Inconclusive),
        ],
        "the claim evidence is retained, complete:false"
    );
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_violation"),
        "the recorded violation claim settles the lane: {decisions:?}"
    );
}

/// #660: an `inconclusive` report whose members all `conforms`
/// contradicts its own status just as a carried `violates` does —
/// the pass claims at least one unproven item its members do not
/// name. `classify_report` refuses the contradictory claim at
/// ingestion (`invalid`, `report.contradictory`): no assessment
/// binds, and the lane takes the bounded re-check path on every
/// subject the way it does for any rejected report — never a wedge,
/// never a publish.
#[test]
fn an_inconclusive_report_with_no_unproven_member_is_contradictory() {
    let rig = assess_rig(
        "ic-inc-conform",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"}]"#,
            ],
        ),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "a contradictory claim binds no assessment"
    );
    assert!(
        report_facts(&rig.store, &rig.execution_id)
            .iter()
            .any(|f| matches!(
                f,
                ObservationFact::WorkerReport {
                    classification: ReportClassification::Invalid { reasons },
                    ..
                } if reasons.iter().any(|r| r.starts_with("report.contradictory"))
            )),
        "the contradictory claim records the invalid classification"
    );
    // The incomplete assessment re-drives the lane through the bounded
    // recheck mint — never the publish gate, never an open-ended
    // `waiting` that only the work-wide time limit would break.
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the contradictory report re-drives the lane: {e:?}"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.role == InvocationRole::InvariantCheck),
        "a fresh check is minted under the lane bound"
    );
}

/// #660 pre-publication shape: the check judged the pending produced
/// revision and honestly reported it unproven — the publish it judged
/// never lands; the lane settles `invariant_unproven` directly rather
/// than minting a publication intent over an unproven revision.
#[test]
fn a_pending_inconclusive_check_settles_invariant_unproven() {
    let rig = assess_rig(
        "ic-pend-unproven",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
            ],
        ),
        false,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Failed, "{e:?}");
    assert_eq!(e.terminal_code.as_deref(), Some("invariant_unproven"));
    assert!(
        rig.store
            .transact(|tx| tx.action_intents())
            .unwrap()
            .iter()
            .all(|i| i.work_id != rig.work_id),
        "no publication intent mints over an unproven revision"
    );
}

/// #660 pre-publication shape: a `violates` member inside an
/// `inconclusive` report is classified `negative` at ingestion —
/// the carried violation claim settles the pending revision as
/// `invariant_violation` paused for an operator decision, exactly
/// the disposition the identical report earns on the current head.
/// The status's "no violation" implication never downgrades a
/// member's violation claim to `invariant_unproven`.
#[test]
fn a_pending_inconclusive_check_carrying_a_violation_pauses_invariant_violation() {
    let rig = assess_rig(
        "ic-pend-inc-viol",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"violates"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
            ],
        ),
        false,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_violation"),
        "the pending revision's violation claim pauses the lane: {decisions:?}"
    );
}

/// #660 pre-publication shape: an `inconclusive` report backing no
/// `inconclusive` member is `invalid` at ingestion — the pending
/// revision takes the same bounded re-check the rejected report
/// earns on the current head instead of settling `invariant_unproven`
/// on a claim no member backs.
#[test]
fn a_pending_inconclusive_check_with_no_unproven_member_rechecks() {
    let rig = assess_rig(
        "ic-pend-inc-conform",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"}]"#,
            ],
        ),
        false,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_ne!(
        e.state,
        ExecutionState::Failed,
        "a contradictory claim never settles a terminal code: {e:?}"
    );
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the rejected report re-drives the lane: {e:?}"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.role == InvocationRole::InvariantCheck),
        "a fresh check is minted under the lane bound"
    );
}

/// #660 pre-publication shape: an `inconclusive` report that never
/// claims `tests-pass` does not back the status's "judged every
/// approved item" claim — `invalid` at ingestion, and the pending
/// revision takes the same bounded re-check the identical report
/// earns on the current head.
#[test]
fn a_pending_inconclusive_check_with_partial_coverage_rechecks() {
    let rig = assess_rig(
        "ic-pend-inc-partial",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "inconclusive",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"inconclusive"}]"#,
            ],
        ),
        false,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the coverage-contradictory report re-drives the lane: {e:?}"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.role == InvocationRole::InvariantCheck),
        "a fresh check is minted under the lane bound"
    );
}

// ------------------------------------------------------------------
// #660 bounded fix batch — evidence-authority counterexamples.
// A judgment status (`success`/`negative`/`inconclusive`) is only a
// claim until its `invariant_items` verify against the approved set
// the request bound: member verification decides the classification,
// never the status alone.
// ------------------------------------------------------------------

/// Consume the lane-minted invariant-check request and drive it to
/// `Done` — the `waiting → ready` re-mint's real dispatch, not a
/// synthetic request.
fn drive_minted_check(rig: &AssessRig) -> String {
    let rid = rig
        .store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .find(|r| r.role == InvocationRole::InvariantCheck)
        .expect("the lane minted a check request")
        .request_id;
    std::fs::create_dir_all(rig.sup.workspace_of(&rig.work_id)).unwrap();
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    drive_to_done(&rig.sup, &rig.store, &rid);
    rid
}

/// This Work's recorded host-action intents.
fn work_intents(rig: &AssessRig) -> Vec<HostActionIntent> {
    rig.store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .filter(|i| i.work_id == rig.work_id)
        .collect()
}

/// The produced revision a pending check request binds once dispatched.
fn check_bound_produced(rig: &AssessRig, request_id: &str) -> String {
    let body = request_body(&rig.store, request_id);
    let wire = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    let TaskBody::InvariantCheck { artifact, .. } = wire.task else {
        panic!("expected invariant_check task: {:?}", wire.task)
    };
    artifact.produced
}

/// Move the producing Invocation's acknowledged result to a different
/// produced revision — the shape an amended produced commit leaves:
/// the acknowledged row's `produced` advances while requests minted
/// earlier keep the revision they bound. The `HandoffAcknowledged`
/// observation rides with it — the same durable moment that re-drives
/// `maybe_publish` for a waiting Execution in production.
fn rehandoff_produced(rig: &AssessRig, artifact_id: &str, produced: &str) {
    rig.store
        .transact(|tx| {
            let row = tx.artifact_handoff(artifact_id)?.expect("handoff recorded");
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    produced: Some(produced.into()),
                    recorded_seq: seq,
                    ..row.clone()
                },
                expected_seq: row.recorded_seq,
            })
        })
        .unwrap();
    handle_observation(
        &rig.store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(rig.work_id.clone()),
            subject_execution_id: Some(rig.execution_id.clone()),
            fact: ObservationFact::HandoffAcknowledged {
                artifact_id: artifact_id.into(),
                produced: produced.into(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// Resolve the newest PushRef intent as `Applied` — the receipt a
/// successful push lands, with the `RefPublished` effect the stage
/// re-derives satisfaction from. The intent names the produced
/// revision it was minted for.
fn apply_push_intent(rig: &AssessRig) {
    let intent = work_intents(rig)
        .into_iter()
        .rev()
        .find(|i| matches!(i.action, HostAction::PushRef { .. }))
        .expect("a push intent exists");
    let HostAction::PushRef {
        produced, branch, ..
    } = &intent.action
    else {
        unreachable!("filtered to PushRef")
    };
    handle_observation(
        &rig.store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(rig.work_id.clone()),
            subject_execution_id: Some(rig.execution_id.clone()),
            fact: ObservationFact::HostActionResult {
                action_id: intent.action_id.clone(),
                authenticated_actor: None,
                status: HostActionStatus::Applied,
                effects: vec![NormalizedEffectFact::RefPublished {
                    repository: repo(),
                    branch: branch.clone(),
                    produced: produced.clone(),
                    observed: produced.clone(),
                    relation: RefRelation::Equal,
                }],
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// #660 batch A/C pre-publication: `status: success` alone never
/// certifies the positive claim — the verified members say the
/// pending revision is unproven, so the lane settles
/// `invariant_unproven` and no PushRef mints.
#[test]
fn a_pending_success_report_with_an_unproven_member_never_publishes() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    let rig = assess_rig_cfg(
        "ic-pend-succ-inc",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "success",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"inconclusive"}]"#,
            ],
        ),
        false,
        &cfg,
    );
    authorize_push(&rig.store);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Failed, "{e:?}");
    assert_eq!(e.terminal_code.as_deref(), Some("invariant_unproven"));
    assert!(
        work_intents(&rig).is_empty(),
        "a success label never publishes a verified-unproven claim"
    );
}

/// #660 batch A/C: `status: success` carrying a verified `violates`
/// member is the confirmed `negative` class — the pending revision's
/// violation pauses the lane for an operator decision, never a
/// publish.
#[test]
fn a_pending_success_report_with_a_violation_never_publishes() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    let rig = assess_rig_cfg(
        "ic-pend-succ-viol",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "success",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"violates"},{"id":"tests-pass","verdict":"conforms"}]"#,
            ],
        ),
        false,
        &cfg,
    );
    authorize_push(&rig.store);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_violation"),
        "the verified violation pauses the lane: {decisions:?}"
    );
    assert!(
        work_intents(&rig).is_empty(),
        "a success label never publishes a verified violation"
    );
}

/// #660 batch A/C: `status: success` with coverage that fails
/// verification — a missing id, an unknown id, or a member the closed
/// grammar rejects — is `invalid`: the lane takes the bounded
/// recheck, never a publish, never a settled verdict.
#[test]
fn a_pending_success_report_with_unverifiable_coverage_never_publishes() {
    for (tag, items) in [
        (
            "ic-pend-succ-missing",
            r#"[{"id":"no-todo","verdict":"conforms"}]"#,
        ),
        (
            "ic-pend-succ-unknown",
            r#"[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"},{"id":"bogus","verdict":"conforms"}]"#,
        ),
        ("ic-pend-succ-malformed", r#"[{"id":"no-todo"}]"#),
    ] {
        let mut cfg = config();
        cfg.allowed_effects.host_write = true;
        let rig = assess_rig_cfg(
            tag,
            v2_argv(
                "clean-exit",
                &["--report-mode", "success", "--invariant-items", items],
            ),
            false,
            &cfg,
        );
        authorize_push(&rig.store);
        run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
        for _ in 0..10 {
            if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
                break;
            }
            rig.sup.run_once(&rig.store, NOW).unwrap();
        }
        let e = execution(&rig.store, &rig.execution_id);
        assert_eq!(
            e.state,
            ExecutionState::Ready,
            "{tag}: the unverifiable claim re-drives the lane: {e:?}"
        );
        assert!(
            rig.store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .any(|r| r.role == InvocationRole::InvariantCheck),
            "{tag}: a fresh check is minted under the lane bound"
        );
        assert!(
            work_intents(&rig).is_empty(),
            "{tag}: no publication over an unverifiable claim"
        );
    }
}

/// #660 M02 pre-publication: a `violates` member inside a report that
/// does not cover the approved set is diagnostic evidence only — it
/// never mints the confirmed `invariant_violation` disposition. The
/// lane takes the bounded recheck and exhausts it into
/// `invariant_check_unsatisfied`, and the incomplete report never
/// publishes either.
#[test]
fn a_pending_violation_with_incomplete_coverage_is_only_diagnostic() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    let rig = assess_rig_cfg(
        "ic-pend-neg-partial",
        v2_argv(
            "clean-exit",
            &[
                "--report-mode",
                "violated",
                "--invariant-items",
                r#"[{"id":"no-todo","verdict":"violates"}]"#,
            ],
        ),
        false,
        &cfg,
    );
    authorize_push(&rig.store);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    // The lane re-mints bounded checks over the same subject until
    // the recheck bound spends — every minted check re-reports the
    // same unverifiable claim.
    for _ in 0..8 {
        if execution(&rig.store, &rig.execution_id).state == ExecutionState::Paused {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
        if execution(&rig.store, &rig.execution_id).state == ExecutionState::Ready {
            drive_minted_check(&rig);
        }
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_check_unsatisfied"),
        "the unverifiable report exhausts the bounded recheck: {decisions:?}"
    );
    assert!(
        !decisions
            .iter()
            .any(|d| d.classification == "invariant_violation"),
        "an unverified violation never mints the confirmed pause: {decisions:?}"
    );
    assert!(
        work_intents(&rig).is_empty(),
        "the incomplete report never publishes either"
    );
}

/// #660 M03: a check that judged the accepted head can never settle
/// the *newer* produced revision the publish would land. When the
/// producing Invocation's acknowledged result moves past it, the
/// check's evidence is superseded-for-publication — the lane owes the
/// pending revision its own bounded judgment; no PushRef authorizes
/// the unjudged revision.
#[test]
fn a_check_on_a_superseded_head_never_authorizes_the_new_pending() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    let rig = assess_rig_cfg("ic-superseded-head", ic_argv(IC_CONFORMS), true, &cfg);
    authorize_push(&rig.store);
    // The check judged `produced` — the accepted head at dispatch —
    // and its positive assessment bound.
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    assert_eq!(
        assessment_facts(&rig.store, &rig.work_id).len(),
        1,
        "the check's verdict bound the head it judged"
    );
    // The judged revision's publish legitimately lands — the intent
    // names `produced`, the exact revision the check judged.
    apply_push_intent(&rig);
    // The producing Invocation's acknowledged result then moves to a
    // newer produced revision — the pending the republish would land.
    rehandoff_produced(&rig, "inv-prev/artifact.json", &rig.base);
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    // No intent may name `rig.base` — the pending revision no check
    // ever judged. The stale head's evidence is superseded-for-
    // publication, never carried forward.
    assert!(
        !work_intents(&rig).iter().any(|i| matches!(
            &i.action,
            HostAction::PushRef { produced, .. } if produced.object == rig.base
        )),
        "a check on the accepted head never publishes the unjudged pending revision: {:?}",
        work_intents(&rig)
    );
    let pending = rig.store.transact(|tx| tx.pending_requests()).unwrap();
    let recheck = pending
        .iter()
        .find(|r| r.role == InvocationRole::InvariantCheck)
        .expect("the lane owes the pending revision a fresh check");
    std::fs::create_dir_all(rig.sup.workspace_of(&rig.work_id)).unwrap();
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    assert_eq!(
        check_bound_produced(&rig, &recheck.request_id),
        rig.base,
        "the recheck judges the pending revision, not the head"
    );
}

/// #660 M03: the bounded recheck is per judged subject — rechecks a
/// superseded produced revision spent do not consume the fresh
/// subject's bound. A pending subject that moves mid-lane earns the
/// full bound again against its own revisions; the lane still
/// converges into the named hold.
#[test]
fn a_new_pending_subject_gets_its_own_recheck_bound() {
    let rig = assess_rig(
        "ic-subject-budget",
        v2_argv("clean-exit", &["--report-mode", "malformed"]),
        true,
    );
    // Subject `produced` spends its first recheck: the malformed
    // report classifies `invalid` and the lane re-mints.
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    drive_minted_check(&rig);
    // The pending produced revision moves while the second recheck is
    // minted-but-undispatched: it binds the new subject at dispatch,
    // and the rechecks the old subject spent stay with it.
    rehandoff_produced(&rig, "inv-prev/artifact.json", &rig.base);
    let mut rechecks = 0;
    for _ in 0..8 {
        match execution(&rig.store, &rig.execution_id).state {
            ExecutionState::Paused => break,
            ExecutionState::Ready => {
                drive_minted_check(&rig);
                rechecks += 1;
            }
            _ => rig.sup.run_once(&rig.store, NOW).unwrap(),
        }
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    // The new subject earned its own full bound — more than the count
    // the superseded subject had already spent — and the lane still
    // converged into the named hold.
    assert!(
        rechecks >= 3,
        "the fresh subject's own bound, not the inherited count: {rechecks}"
    );
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_check_unsatisfied"),
        "the exhausted bound still pauses the lane: {decisions:?}"
    );
}

// -------------------------------------------------------------------
// #660 batch D (M05): the real `taisan-worker-claude` serializer's
// report — produced by the reference adapter binary driving a
// scriptable fake runtime through the same dispatch path the fixture
// worker uses, never a hand-shaped body — runs the whole pipeline:
// envelope validation, approved-set resolution, exact-coverage
// verification, member-derived classification, assessment binding,
// and the gate's disposition. Local collection shares the classifier
// and binding the remote inline/chunked/terminal and replay paths
// call with the identical `ReportBinding`, so one real-serializer
// body proves the contract across every collection surface.
// -------------------------------------------------------------------

/// The reference-adapter binary this dispatch path launches.
fn shim_bin() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/taisan-worker-claude")
        .to_string_lossy()
        .into_owned()
}

/// A scriptable fake `claude` runtime: answers the `--version` probe,
/// then emits one stream-json `result` event whose text carries the
/// fenced `taisan-result` block the real serializer extracts.
fn fake_claude_result(dir: &Path, result_block_json: &str) -> PathBuf {
    let path = dir.join("fake-claude");
    let event = serde_json::json!({
        "type": "result",
        "subtype": "success",
        "is_error": false,
        "result": format!("assessed\n\n```taisan-result\n{result_block_json}\n```"),
        "num_turns": 2,
        "duration_ms": 10,
    });
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"--version\" ]; then echo \"fake-claude 9.9.9\"; exit 0; fi\ndone\nprintf '%s\\n' '{event}'\nexit 0\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// An `assess_rig` whose worker is the reference shim driving the
/// fake runtime — every report its invocations collect is the real
/// serializer's output.
fn assess_shim_rig(
    tag: &str,
    result_block_json: &str,
    with_target: bool,
    cfg: &WorkloopConfig,
) -> AssessRig {
    let dir = tmp_root(&format!("{tag}-fake"));
    let fake = fake_claude_result(&dir, result_block_json);
    assess_rig_cfg(
        tag,
        vec![
            shim_bin(),
            "--runtime".into(),
            fake.to_string_lossy().into_owned(),
        ],
        with_target,
        cfg,
    )
}

/// A complete conforming claim from the real serializer classifies
/// `success`, binds the complete assessment, and leaves the lane
/// ready to publish — the same disposition a fixture body earns.
#[test]
fn a_reference_serializer_success_runs_the_full_pipeline() {
    let mut cfg = config();
    // The request deadline anchors at the Execution's recorded start
    // (the test clock's NOW) — the shim's real wall clock must still
    // see it in the future, so the limit spans both clocks.
    cfg.budget.runtime_limit_seconds = 100 * 365 * 24 * 3600;
    let rig = assess_shim_rig(
        "ic-shim-ok",
        r#"{"invariant_items":[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"conforms"}]}"#,
        true,
        &cfg,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let reports = report_facts(&rig.store, &rig.execution_id);
    let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Success,
        "the real serializer's exact claim classifies positive"
    );
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert!(facts[0].0, "exact verified coverage binds complete");
    assert_eq!(
        facts[0].1.as_slice(),
        [
            ("no-todo".to_string(), AssessmentVerdict::Positive),
            ("tests-pass".to_string(), AssessmentVerdict::Positive),
        ]
    );
}

/// A complete-but-unproven claim from the real serializer classifies
/// `unproven` and settles the pending lane into the named
/// `invariant_unproven` terminal — a normal complete Unproven reaches
/// its proper end, never a publish and never a silent pass.
#[test]
fn a_reference_serializer_unproven_settles_the_pending_lane() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.budget.runtime_limit_seconds = 100 * 365 * 24 * 3600;
    let rig = assess_shim_rig(
        "ic-shim-inc",
        r#"{"invariant_items":[{"id":"no-todo","verdict":"conforms"},{"id":"tests-pass","verdict":"inconclusive"}]}"#,
        false,
        &cfg,
    );
    authorize_push(&rig.store);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let reports = report_facts(&rig.store, &rig.execution_id);
    let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Unproven,
        "the real serializer's unproven claim classifies unproven"
    );
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Failed, "{e:?}");
    assert_eq!(e.terminal_code.as_deref(), Some("invariant_unproven"));
    assert!(
        work_intents(&rig).is_empty(),
        "a verified unproven never publishes"
    );
}

/// A partial claim from the real serializer is the shim's own typed
/// failure (the member-contract cross-check), which the lane records
/// as `invariant_check_failed` — a repair pause, never a publish and
/// never a settled verdict.
#[test]
fn a_reference_serializer_typed_failure_pauses_for_repair() {
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.budget.runtime_limit_seconds = 100 * 365 * 24 * 3600;
    let rig = assess_shim_rig(
        "ic-shim-partial",
        r#"{"invariant_items":[{"id":"no-todo","verdict":"conforms"}]}"#,
        false,
        &cfg,
    );
    authorize_push(&rig.store);
    let rid = run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let _ = rid;
    let reports = report_facts(&rig.store, &rig.execution_id);
    let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
        unreachable!()
    };
    assert!(
        matches!(classification, ReportClassification::Failure { .. }),
        "the shim's member-contract failure classifies failure: {classification:?}"
    );
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(e.state, ExecutionState::Paused, "{e:?}");
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_check_failed"),
        "the typed failure pauses for repair: {decisions:?}"
    );
    assert!(
        work_intents(&rig).is_empty(),
        "a member-contract failure never publishes"
    );
}

#[test]
fn an_invariant_check_on_a_moved_head_never_binds() {
    let rig = assess_rig("ic-stale", ic_argv(IC_CONFORMS), true);
    // Split dispatch from completion: the accepted head moves to a
    // different commit while the check worker runs — the check covered
    // `produced`, not this head, so its evidence binds nothing.
    std::fs::create_dir_all(rig.sup.workspace_of(&rig.work_id)).unwrap();
    let rid = format!("{}:inv:1", rig.execution_id.0);
    insert_request(
        &rig.store,
        &rig.work_id,
        &rig.execution_id,
        &rid,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    let moved = CommitRevision::new(repo(), rig.base.clone()).unwrap();
    open_change_target(&rig.store, &rig.work_id, &rig.change, &moved, "main");
    drive_to_done(&rig.sup, &rig.store, &rid);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "a stale artifact's assessment never binds the moved head"
    );
}

#[test]
fn invalid_and_absent_reports_emit_no_assessment_facts() {
    for (tag, mode) in [("ic-invalid", "malformed"), ("ic-absent", "skip")] {
        let argv = v2_argv(
            "clean-exit",
            &["--report-mode", mode, "--invariant-items", IC_CONFORMS],
        );
        let rig = assess_rig(tag, argv, true);
        run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
        for _ in 0..3 {
            rig.sup.run_once(&rig.store, NOW).unwrap();
        }
        assert!(
            assessment_facts(&rig.store, &rig.work_id).is_empty(),
            "{tag}: {mode} classification emits no gate fact"
        );
    }
}

/// #653 regression, T-1b producing path: the lane's check refused the
/// request `failed/invalid_request` — the wire shape the external
/// worker emitted when it rejected the malformed request
/// (coding-worker#514). A `Done`+exit0 check with no usable
/// Assessment parked the Execution `waiting|reconciliation` while a
/// minted publish intent sat undelivered: the failed report is the
/// contract's no-automatic-retry class (v0.3 §6.1), so the lane
/// settles to a named repair pause before any publication intent is
/// recorded.
#[test]
fn a_refused_invariant_check_pauses_the_lane() {
    let rig = assess_rig(
        "ic-refused",
        v2_argv("clean-exit", &["--report-mode", "failed:invalid_request"]),
        false,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    // The report's collection pass lands a sweep later than `Done` —
    // then the lane's disposition settles.
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the refused check settles the lane to a named hold, not the waiting park: {e:?}"
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("invalid_request")),
        "the pause names the closed reason code: {:?}",
        e.pause_reason
    );
    let decisions = rig
        .store
        .transact(|tx| tx.recovery_decisions(&rig.work_id))
        .unwrap();
    assert!(
        decisions
            .iter()
            .any(|d| d.classification == "invariant_check_failed"),
        "the decision ledger names the disposition: {decisions:?}"
    );
    assert!(
        rig.store
            .transact(|tx| tx.action_intents())
            .unwrap()
            .iter()
            .all(|i| i.work_id != rig.work_id),
        "no publication intent mints ahead of the settled verdict"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.role != InvocationRole::InvariantCheck),
        "§6.1 authorizes no automatic retry mint"
    );
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "no Assessment evidence is manufactured for a refused check"
    );
}

/// #653 regression, T-1b post-publish shape: the check ran against
/// the accepted head and reported `failed/internal_error`. Same gate,
/// same named pause — the disposition does not depend on which side
/// of publication the report lands.
#[test]
fn a_failed_invariant_check_pauses_the_lane() {
    let rig = assess_rig(
        "ic-failed",
        v2_argv("clean-exit", &["--report-mode", "failed"]),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the failed check settles the lane, not the park: {e:?}"
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("internal_error")),
        "{:?}",
        e.pause_reason
    );
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "no Assessment evidence is manufactured for a failed check"
    );
}

/// #653 regression, T-1b adopted path: an `adopt`-bound Work's check
/// ran against the adopted head and reported `failed/internal_error`
/// — the exact wedge Track B observed. The adopted scope reads every
/// recorded check the same way: the named pause, never the
/// `waiting|reconciliation` park.
#[test]
fn a_failed_invariant_check_pauses_the_adopted_lane() {
    let root = tmp_root("ic-adopted-fail");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, head) = git_source(&root);
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-adopt-fail"),
        display_number: Some(5),
    };
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "ic-adopted-fail".into(),
            body: CommandBody::Adopt {
                intent: "converge the adopted change".into(),
                sources: vec![],
                constraints: vec![],
                verification_argv: vec![],
                binding: Box::new(AdoptBinding {
                    change: change.clone(),
                    source_branch: "feat/adopted".into(),
                    target_branch: "main".into(),
                    head: CommitRevision::new(repo(), head.clone()).unwrap(),
                    base: CommitRevision::new(repo(), base).unwrap(),
                }),
            },
        },
        NOW,
    )
    .unwrap();
    let (w, e1) = match d {
        CommandDecision::Accepted {
            work_id: Some(work_id),
            effect: CommandEffect::WorkCreated { execution_id },
            ..
        } => (work_id, execution_id),
        other => panic!("adopt rejected: {other:?}"),
    };
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--report-mode", "failed"]),
    );
    // The check snapshot pins its evidence to the produced (adopted)
    // commit and clones it from the durable handoff repository — the
    // same object store `publish_predecessor` seeds for a produced
    // lane.
    publish_predecessor(&layout(&root), &src, "adopted/artifact.json", &head);
    let rid = format!("{}:inv:1", e1.0);
    insert_request(
        &store,
        &w,
        &e1,
        &rid,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    // InvariantCheck snapshots the producing workspace — the dir must
    // exist even though this adopted Execution never launched a writer.
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    // Adopt leaves the Execution `Queued`; the dispatch gate only
    // launches for `Ready`. The terminal `Exited` fact then re-drives
    // `Ready → waiting|reconciliation` exactly as on the real lane.
    store
        .transact(|tx| {
            let exec = tx.execution(&e1)?.expect("execution exists");
            let mut next = exec.clone();
            next.state = ExecutionState::Ready;
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: exec.state.clone(),
            })
        })
        .unwrap();
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..3 {
        sup.run_once(&store, NOW).unwrap();
    }

    let e = execution(&store, &e1);
    assert_eq!(
        e.state,
        ExecutionState::Paused,
        "the adopted lane settles the failed check, not the park: {e:?}"
    );
    assert!(
        e.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("internal_error")),
        "{:?}",
        e.pause_reason
    );
}

/// #653 D6 — an `unavailable` check report is settled non-positive
/// evidence: the lane answers with the bounded recheck (#456's class
/// shares this one mechanism) instead of counting `Done`+exit0 as
/// `checked` and parking on the missing Assessment.
#[test]
fn an_unavailable_invariant_check_rechecks_the_lane() {
    let rig = assess_rig(
        "ic-unavail",
        v2_argv("clean-exit", &["--report-mode", "unavailable"]),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    // Drain until the report's recheck mint leaves `waiting` — but no
    // further: the next pass would consume the minted request and the
    // unavailable fixture would spend the recheck bound.
    for _ in 0..10 {
        if execution(&rig.store, &rig.execution_id).state != ExecutionState::Waiting {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    let e = execution(&rig.store, &rig.execution_id);
    assert_eq!(
        e.state,
        ExecutionState::Ready,
        "the unavailable check re-drives the lane: {e:?}"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.role == InvocationRole::InvariantCheck),
        "a fresh check is minted under the lane bound"
    );
    assert!(
        assessment_facts(&rig.store, &rig.work_id)
            .iter()
            .all(|(complete, _)| !complete),
        "no completed Assessment is manufactured for an unavailable check"
    );
}

#[test]
fn a_code_review_with_findings_seals_occurrences_for_judgment() {
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "findings",
            "--findings",
            r#"[{"key":"f-1","summary":"off by one in the bound check","severity":"high","position":"handoff.rs:12"}]"#,
        ],
    );
    let rig = assess_rig("review-findings", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);

    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert_eq!(reviews[0].0, Completeness::Complete);
    assert_eq!(reviews[0].1, 1);

    // The fact sealed an immutable round whose occurrence carries the
    // supervisor-derived content digest a judgment/Fix origin binds.
    let rounds = sealed_rounds(&rig.store, &rig.work_id);
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let round = &rounds[0];
    assert_eq!(round.completeness, "complete");
    assert_eq!(round.target.head.object, rig.produced);
    let occurrences = rig.store.transact(|tx| tx.occurrences(&round.id)).unwrap();
    assert_eq!(occurrences.len(), 1);
    assert_eq!(occurrences[0].source_key, "f-1");
    assert_eq!(occurrences[0].severity.as_deref(), Some("high"));
    assert_eq!(
        occurrences[0].summary.as_deref(),
        Some("off by one in the bound check")
    );
    let digest = occurrences[0]
        .content_digest
        .clone()
        .expect("worker findings carry a content digest");
    assert_eq!(digest.len(), 64);
}

#[test]
fn a_clean_code_review_seals_a_zero_finding_round() {
    let rig = assess_rig("review-clean", v2_argv("clean-exit", &[]), true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert_eq!(reviews[0], (Completeness::Complete, 0));
    let rounds = sealed_rounds(&rig.store, &rig.work_id);
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].completeness, "complete");
    assert!(
        rig.store
            .transact(|tx| tx.occurrences(&rounds[0].id))
            .unwrap()
            .is_empty()
    );
}

/// A Negative review report that names no findings — `checks_failed`
/// or `invariant_violated` — records partial evidence under its own
/// reason code and never seals a clean round, so a report that
/// explicitly failed can never authorize completion. A negative
/// report carrying findings still seals them as occurrences: the
/// lane then stands on the judgment path, never the report's claim.
#[test]
fn a_negative_review_report_is_partial_and_never_seals_a_round() {
    // `checks_failed` is the writer-role negative vocabulary — a
    // Review worker reporting it claims checks failed, not that a
    // review ran. It must never seal a complete zero-occurrence
    // round that satisfies the review gate.
    let rig = assess_rig(
        "review-negative",
        v2_argv("clean-exit", &["--report-mode", "negative"]),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert!(
        matches!(&reviews[0].0, Completeness::Partial { reason } if reason == "checks_failed"),
        "a non-review negative is partial, never complete: {:?}",
        reviews[0].0
    );
    assert_eq!(reviews[0].1, 0);
    assert!(
        sealed_rounds(&rig.store, &rig.work_id).is_empty(),
        "a negative report never seals a round"
    );
}

#[test]
fn a_review_with_malformed_findings_records_partial_and_never_seals() {
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "findings",
            // `summary` missing — outside the closed member grammar.
            "--findings",
            r#"[{"key":"f-1"},{"key":"f-2","summary":"ok"}]"#,
        ],
    );
    let rig = assess_rig("review-partial", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert!(
        matches!(reviews[0].0, Completeness::Partial { .. }),
        "malformed members degrade to partial: {:?}",
        reviews[0].0
    );
    assert!(
        sealed_rounds(&rig.store, &rig.work_id).is_empty(),
        "a partial review never seals a round"
    );
}

#[test]
fn a_review_reported_unavailable_records_unavailable_never_seals() {
    let rig = assess_rig(
        "review-unavailable",
        v2_argv("clean-exit", &["--report-mode", "unavailable"]),
        true,
    );
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert!(
        matches!(reviews[0].0, Completeness::Unavailable { .. }),
        "{:?}",
        reviews[0].0
    );
    assert!(sealed_rounds(&rig.store, &rig.work_id).is_empty());
}

#[test]
fn a_review_for_a_moved_head_emits_no_gate_fact() {
    let rig = assess_rig("review-stale", v2_argv("clean-exit", &[]), true);
    // Dispatch binds the target current *now*; the head moves before
    // the report binds — the review covers a superseded target.
    let rid = format!("{}:inv:1", rig.execution_id.0);
    insert_request(
        &rig.store,
        &rig.work_id,
        &rig.execution_id,
        &rid,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    let moved = CommitRevision::new(repo(), rig.base.clone()).unwrap();
    open_change_target(&rig.store, &rig.work_id, &rig.change, &moved, "main");
    drive_to_done(&rig.sup, &rig.store, &rid);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    assert!(
        review_facts(&rig.store, &rig.work_id).is_empty(),
        "a stale-head review binds no gate fact"
    );
    assert!(sealed_rounds(&rig.store, &rig.work_id).is_empty());
}

/// A Negative report claiming failure while every member verifies
/// `conforms` is a contradictory claim — #660 batch A classifies it
/// `invalid` at ingestion (the members verified less than the status
/// claims, so neither is certifiable). It binds no Assessment fact;
/// the retained report body stays the diagnostic record.
#[test]
fn a_negative_invariant_report_is_never_a_complete_assessment() {
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "violated",
            "--invariant-items",
            IC_CONFORMS,
        ],
    );
    let rig = assess_rig("ic-negative", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let reports = report_facts(&rig.store, &rig.execution_id);
    let ObservationFact::WorkerReport { classification, .. } = the_report_fact(&reports) else {
        unreachable!()
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("a self-contradicting report is invalid, got {classification:?}")
    };
    assert!(
        reasons
            .iter()
            .any(|r| r.starts_with("report.contradictory")),
        "contradictory reason recorded: {reasons:?}"
    );
    assert!(
        assessment_facts(&rig.store, &rig.work_id).is_empty(),
        "a contradictory report binds no assessment fact"
    );
}

/// A Negative review report whose reason is not `findings_reported`
/// but which still carries findings seals those members for the
/// judgment path — the reason code describes the report's claim, not
/// the member set's disposition. Silently dropping the members would
/// lose real findings a judgment must answer.
#[test]
fn a_negative_review_report_with_findings_seals_them_as_occurrences() {
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "negative",
            "--findings",
            r#"[{"key":"f-1","summary":"dropped bound check","severity":"high"}]"#,
        ],
    );
    let rig = assess_rig("review-negative-findings", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let reviews = review_facts(&rig.store, &rig.work_id);
    assert_eq!(reviews.len(), 1, "{reviews:?}");
    assert_eq!(reviews[0].0, Completeness::Complete, "{:?}", reviews[0].0);
    assert_eq!(reviews[0].1, 1, "the member seals as an occurrence");
    let rounds = sealed_rounds(&rig.store, &rig.work_id);
    assert_eq!(rounds.len(), 1, "{rounds:?}");
    let occurrences = rig
        .store
        .transact(|tx| tx.occurrences(&rounds[0].id))
        .unwrap();
    assert_eq!(occurrences.len(), 1);
    assert_eq!(occurrences[0].source_key, "f-1");
}

/// A review whose report carries more members than the ceiling never
/// reaches the gate binder: ingestion classifies the envelope
/// `invalid(report.oversize)`, so no `Review` fact and no occurrence is
/// recorded for a verdict that exceeded the declared fan-out bound.
#[test]
fn a_review_over_the_member_cap_is_invalid_and_binds_no_review() {
    let flood = serde_json::Value::Array(
        (0..=MAX_REPORT_MEMBERS)
            .map(|i| serde_json::json!({"key": format!("f-{i}"), "summary": "s"}))
            .collect(),
    )
    .to_string();
    // A success report carrying more members than the cap is invalid
    // evidence at ingestion; the gate binder emits nothing from it.
    let argv = v2_argv("clean-exit", &["--findings", &flood]);
    let rig = assess_rig("review-flood", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    assert!(
        review_facts(&rig.store, &rig.work_id).is_empty(),
        "an over-cap verdict binds no Review fact"
    );
    assert!(sealed_rounds(&rig.store, &rig.work_id).is_empty());
    let facts = report_facts(&rig.store, &rig.execution_id);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Invalid {
            reasons: vec!["report.oversize".into()]
        }
    );
}

/// Record a target-branch revision observation — the axis
/// `DiffTarget.target_revision` tracks so a target-branch-only move
/// changes the diff target.
fn observe_branch_state(store: &SqliteStore, work_id: &WorkId, revision: &CommitRevision) {
    let cfg = config();
    handle_observation(
        store,
        &cfg,
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::BranchState {
                repository: cfg.host.repository.clone(),
                branch: "main".into(),
                state: BranchState::At {
                    revision: revision.clone(),
                },
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// The review binds the exact dispatch-time target — including the
/// target-branch revision: a target-branch-only move supersedes it
/// just as a head move does, and the retained report seals no round
/// for a target it never examined.
#[test]
fn a_review_binds_only_to_the_dispatch_time_target_revision() {
    let rev_a = CommitRevision::new(repo(), "a".repeat(40)).unwrap();
    let rev_b = CommitRevision::new(repo(), "b".repeat(40)).unwrap();

    // Control: the dispatch-time revision still holds at bind time.
    let rig = assess_rig("review-rev-stable", v2_argv("clean-exit", &[]), true);
    observe_branch_state(&rig.store, &rig.work_id, &rev_a);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    assert_eq!(
        review_facts(&rig.store, &rig.work_id),
        vec![(Completeness::Complete, 0)]
    );
    assert_eq!(sealed_rounds(&rig.store, &rig.work_id).len(), 1);

    // Same change and head, a new target-branch revision: the report
    // binds nothing.
    let rig = assess_rig("review-rev-moved", v2_argv("clean-exit", &[]), true);
    observe_branch_state(&rig.store, &rig.work_id, &rev_a);
    let rid = format!("{}:inv:1", rig.execution_id.0);
    insert_request(
        &rig.store,
        &rig.work_id,
        &rig.execution_id,
        &rid,
        InvocationRole::Review,
        serde_json::json!({"required_artifacts": []}),
    );
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    observe_branch_state(&rig.store, &rig.work_id, &rev_b);
    drive_to_done(&rig.sup, &rig.store, &rid);
    for _ in 0..3 {
        rig.sup.run_once(&rig.store, NOW).unwrap();
    }
    assert!(
        review_facts(&rig.store, &rig.work_id).is_empty(),
        "a target-branch-only move supersedes the review's target"
    );
    assert!(sealed_rounds(&rig.store, &rig.work_id).is_empty());
}

/// Drive the real human-judgment path over the newest sealed round:
/// `JudgeFindings` with one decision per occurrence (in sealed
/// order), then `ReleaseJudgment` — leaving the Execution `queued`
/// for the next admission exactly as an operator release does.
fn judge_and_release(rig: &AssessRig, choices: &[FindingChoice]) {
    // Undecided findings pause gracefully: `Stopping` drains to
    // `Paused` on the stop sweep, and only `Paused` releases.
    for _ in 0..100 {
        let state = rig
            .store
            .transact(|tx| tx.execution(&rig.execution_id))
            .unwrap()
            .unwrap()
            .state;
        if state == ExecutionState::Paused {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    let state = rig
        .store
        .transact(|tx| tx.execution(&rig.execution_id))
        .unwrap()
        .unwrap()
        .state;
    assert_eq!(state, ExecutionState::Paused, "findings pause for judgment");

    let (version, head, occurrences) = rig
        .store
        .transact(|tx| {
            let work = tx.work(&rig.work_id)?.unwrap();
            let round = tx.latest_round(&rig.work_id)?.unwrap();
            let occurrences = tx.occurrences(&round.id)?;
            Ok::<_, StoreError>((work.version, round.target.head, occurrences))
        })
        .unwrap();
    assert_eq!(
        occurrences.len(),
        choices.len(),
        "one decision per occurrence"
    );
    let d = handle_command(
        &rig.store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "judge-1".into(),
            body: CommandBody::JudgeFindings {
                work_id: rig.work_id.clone(),
                expected_work_version: version,
                expected_head: head,
                decisions: occurrences
                    .iter()
                    .zip(choices.iter())
                    .map(|(occ, choice)| FindingDecision {
                        occurrence_id: occ.id.clone(),
                        // `dismiss`/`accept` dispositions must record
                        // their rationale verbatim.
                        rationale: matches!(choice, FindingChoice::Accept | FindingChoice::Dismiss)
                            .then(|| "operator reviewed the claim".to_string()),
                        choice: choice.clone(),
                    })
                    .collect(),
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");

    let version = rig
        .store
        .transact(|tx| tx.work(&rig.work_id).map(|w| w.unwrap().version))
        .unwrap();
    let head = rig
        .store
        .transact(|tx| {
            tx.latest_round(&rig.work_id)
                .map(|r| r.unwrap().target.head)
        })
        .unwrap();
    let d = handle_command(
        &rig.store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "release-1".into(),
            body: CommandBody::ReleaseJudgment {
                work_id: rig.work_id.clone(),
                expected_work_version: version,
                expected_head: head,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
}

/// The request id `admit_queued*` just created for the Execution.
fn admitted_request_id(rig: &AssessRig) -> String {
    rig.store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .find(|r| r.execution_id == rig.execution_id)
        .expect("admission left a pending request")
        .request_id
}

#[test]
fn same_head_finding_growth_seals_a_new_round() {
    // `--findings-file` is read at report time, so two sequential
    // review Invocations under one argv can carry different claims.
    let root = tmp_root("review-growth");
    let findings_path = root.join("findings.json");
    std::fs::write(&findings_path, r#"[{"key":"f-1","summary":"first"}]"#).unwrap();
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "findings",
            "--findings-file",
            findings_path.to_str().unwrap(),
        ],
    );
    let rig = assess_rig("review-growth", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let first = sealed_rounds(&rig.store, &rig.work_id);
    assert_eq!(first.len(), 1);
    // Undecided findings on the current target stop the Execution
    // for human judgment — the gate the second review must pass
    // through, not around. The pause is level-triggered: the lane's
    // minted check may spend one bounded attempt ahead of it, so
    // drain passes until the Execution comes back to `waiting` and
    // the sealed round holds it there.
    std::fs::create_dir_all(rig.sup.workspace_of(&rig.work_id)).unwrap();
    let mut state = rig
        .store
        .transact(|tx| tx.execution(&rig.execution_id))
        .unwrap()
        .unwrap()
        .state;
    for _ in 0..10 {
        if matches!(state, ExecutionState::Stopping | ExecutionState::Paused) {
            break;
        }
        rig.sup.run_once(&rig.store, NOW).unwrap();
        state = rig
            .store
            .transact(|tx| tx.execution(&rig.execution_id))
            .unwrap()
            .unwrap()
            .state;
    }
    assert!(
        matches!(state, ExecutionState::Stopping | ExecutionState::Paused),
        "findings stop the Execution for judgment, got {state:?}"
    );

    // Same head, more findings: the operator accepts round 1's
    // finding, releases the judgment gate, and Core admits another
    // review — the occurrence set differs, so the seal records a NEW
    // round, never a silent overwrite of the judged one.
    judge_and_release(&rig, &[FindingChoice::Accept]);
    rig.store
        .transact(|tx| {
            admit_queued_role(
                tx,
                &config(),
                &rig.execution_id,
                InvocationRole::Review,
                NOW,
            )
        })
        .unwrap();
    std::fs::write(
        &findings_path,
        r#"[{"key":"f-1","summary":"first"},{"key":"f-2","summary":"second"}]"#,
    )
    .unwrap();
    let rid2 = admitted_request_id(&rig);
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    drive_to_done(&rig.sup, &rig.store, &rid2);

    let rounds = sealed_rounds(&rig.store, &rig.work_id);
    assert_eq!(rounds.len(), 2, "{rounds:?}");
    let latest = rounds
        .iter()
        .max_by_key(|r| r.generation)
        .expect("a latest round");
    assert_eq!(latest.generation, 1);
    assert_ne!(
        latest.set_digest, first[0].set_digest,
        "different occurrence sets seal different rounds"
    );
    assert_eq!(
        rig.store
            .transact(|tx| tx.occurrences(&latest.id))
            .unwrap()
            .len(),
        2
    );
    // Both review facts bind the same accepted target.
    assert_eq!(review_facts(&rig.store, &rig.work_id).len(), 2);
}

#[test]
fn sealed_findings_feed_the_bounded_fix_origin() {
    let argv = v2_argv(
        "clean-exit",
        &[
            "--report-mode",
            "findings",
            "--findings",
            r#"[{"key":"f-1","summary":"off by one","severity":"high"}]"#,
        ],
    );
    let rig = assess_rig("review-fix", argv, true);
    run_assessment_role(&rig, 1, InvocationRole::Review);
    let round = sealed_rounds(&rig.store, &rig.work_id)
        .into_iter()
        .next()
        .expect("findings sealed a round");
    let occurrences = rig.store.transact(|tx| tx.occurrences(&round.id)).unwrap();
    assert_eq!(occurrences.len(), 1);

    // The real human path: the operator judges the finding for repair,
    // releases the gate, and admission routes the bounded Fix request.
    judge_and_release(&rig, &[FindingChoice::Fix]);
    let admitted = rig
        .store
        .transact(|tx| admit_queued(tx, &config(), &rig.execution_id, NOW))
        .unwrap();
    assert!(admitted.is_some(), "fix disposition admits a Fix request");
    let rid2 = admitted_request_id(&rig);
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    let wire = WorkerRequestV2::parse(&request_body(&rig.store, &rid2).canonical_body).unwrap();
    let TaskBody::Fix { origin, .. } = &wire.task else {
        panic!("expected fix task: {:?}", wire.task)
    };
    let FixOrigin::Review {
        round: bound_round,
        judgment,
        findings,
        ..
    } = origin.as_ref()
    else {
        panic!("expected review origin: {origin:?}")
    };
    let recorded = rig
        .store
        .transact(|tx| tx.judgment_for_round(&round.id))
        .unwrap()
        .expect("the judgment is durable");
    assert_eq!(bound_round, &round.id);
    assert_eq!(judgment.as_str(), recorded.id.as_str());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].occurrence, occurrences[0].id);
    assert_eq!(
        findings[0].digest,
        occurrences[0].content_digest.clone().unwrap(),
        "the Fix origin binds the worker-derived occurrence digest"
    );
}

#[test]
fn assessment_facts_bind_identically_with_lanes_disabled() {
    // Lane policy lives in the completion gate, not the binder: with
    // both lanes off the spec records it, and the same durable report
    // still binds the same evidence — the gate alone decides whether
    // the lane requires it.
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let rig = assess_rig_cfg("lanes-off", ic_argv(IC_CONFORMS), true, &cfg);
    run_assessment_role(&rig, 1, InvocationRole::InvariantCheck);
    let facts = assessment_facts(&rig.store, &rig.work_id);
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert!(facts[0].0);
    let spec = rig
        .store
        .transact(|tx| {
            let work = tx.work(&rig.work_id)?.unwrap();
            tx.spec(&rig.work_id, Some(work.approved_spec))
        })
        .unwrap()
        .unwrap();
    assert!(!spec.payload.lanes.invariant_check);
    assert!(!spec.payload.lanes.code_review);
}

/// A supervisor that dies after spawn but before report collection
/// still collects the exited writer's report exactly once: the
/// restarted supervisor reconciles the recorded identity, proves the
/// tree stopped, and ingests the same durable report — never a
/// second writer, never a duplicate fact.
#[test]
fn a_restart_before_report_collection_ingests_the_same_report_once() {
    let root = tmp_root("report-restart");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-report-restart", vec![]);
    // `hang` writes report.json/runtime.log then loops forever: the
    // out dir is complete on disk while the writer still lives.
    let argv = v2_argv("hang", &[]);
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv.clone());
    sup.consume_requests(&store, NOW).unwrap();
    sup.run_once(&store, NOW).unwrap();
    wait_for(
        || invocation_for(&store, &rid).is_some_and(|i| i.process_identity.is_some()),
        "writer launched",
    );
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");

    // The crash: the writer keeps running under the recorded identity
    // while a fresh supervisor takes over the same store and roots.
    drop(sup);
    let restarted = supervisor_v2_argv(&root, &state_root, &src, argv);
    assert!(
        report_facts(&store, &e).is_empty(),
        "no report evidence before the tree proves stopped"
    );

    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-report-restart-cancel".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    for _ in 0..60 {
        restarted.run_once(&store, NOW).unwrap();
        if !execution_invocation(&store, &e, &invocation.id)
            .state
            .is_unresolved_writer()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !execution_invocation(&store, &e, &invocation.id)
            .state
            .is_unresolved_writer(),
        "the restarted supervisor resolved the same writer"
    );
    let facts = report_facts(&store, &e);
    let fact = the_report_fact(&facts);
    let ObservationFact::WorkerReport { classification, .. } = fact else {
        unreachable!()
    };
    assert_eq!(
        *classification,
        ReportClassification::Success,
        "the completed report is collected exactly once after restart"
    );
}

/// The stop path persists its intent and descendant snapshot before
/// the first signal; a supervisor that dies inside that window leaves
/// the durable intent behind, and the restarted supervisor resumes
/// signaling and inspection from it — never re-deriving the tree,
/// never spawning a writer.
#[test]
fn a_durable_stop_intent_resumes_the_stop_after_a_supervisor_restart() {
    let root = tmp_root("stop-restart");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-stop-restart", vec![]);
    let argv = v2_argv("hang", &[]);
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv.clone());
    sup.consume_requests(&store, NOW).unwrap();
    sup.run_once(&store, NOW).unwrap();
    wait_for(
        || invocation_for(&store, &rid).is_some_and(|i| i.process_identity.is_some()),
        "writer launched",
    );
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let leader = invocation
        .process_identity
        .clone()
        .expect("the writer identity is recorded");

    // Cancel, then crash inside the stop window: the intent — with
    // the descendant snapshot — is durable but no signal was sent.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-stop-restart-cancel".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    let record = sup
        .record_stop_intent(&store, &invocation, &leader)
        .unwrap();
    assert!(
        matches!(record, StopRecord::Recorded(_)),
        "the intent persisted before the crash: {record:?}"
    );
    drop(sup);

    // The restarted supervisor holds no memory of the stop; the stop
    // pass must resume signaling and inspection from the durable
    // intent alone — never re-deriving the tree, never spawning.
    let restarted = supervisor_v2_argv(&root, &state_root, &src, argv);
    for _ in 0..60 {
        restarted.run_once(&store, NOW).unwrap();
        if execution(&store, &e).state == ExecutionState::Cancelled {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        execution(&store, &e).state,
        ExecutionState::Cancelled,
        "the durable intent carried the stop across the restart"
    );
}

/// A terminally failed Execution keeps its cumulative Work-wide
/// accounting: charged usage, a retry into a successor Execution,
/// and a fresh real worker dispatch preserve every counter — nothing
/// is refunded by the succession — while the failed Execution keeps
/// surfacing actionable Attention and its collected evidence.
#[test]
fn a_retry_launches_a_successor_execution_without_refunding_cumulative_usage() {
    let root = tmp_root("retry-successor");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-retry-successor", vec![]);
    // `exit-no-artifact` exits cleanly without producing the required
    // artifact: bounded recovery exhausts and the Execution fails.
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..40 {
        sup.run_once(&store, NOW).unwrap();
        sweep(&store, &config(), NOW).unwrap();
        if execution(&store, &e).state == ExecutionState::Failed {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        execution(&store, &e).state,
        ExecutionState::Failed,
        "bounded artifact recovery exhausted"
    );

    // The failure surfaces actionable Attention for the operator.
    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&w), NOW + 60))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value, .. } = attention else {
        panic!("attention query found nothing")
    };
    assert!(
        value.iter().any(|a| a.reason == "confirmed_failure"),
        "the failed Execution surfaces confirmed_failure: {value:?}"
    );

    // Charge the cumulative counters the way spent transport retries
    // and fix dispatches would have.
    store
        .transact(|tx| {
            let mut usage = tx.work_usage(&w)?.unwrap();
            usage.transport_retries_used = 2;
            usage.fix_invocations_used = 1;
            usage.equivalent_failure_streak = 1;
            tx.apply(&Effect::UpdateWorkUsage { usage })
        })
        .unwrap();

    // Retry: the successor Execution is a new row on the same Work.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-retry-successor-1".into(),
            body: CommandBody::Retry {
                work_id: w.clone(),
                expected_work_version: version,
                expected_execution_id: e.clone(),
            },
        },
        NOW,
    )
    .unwrap();
    let e2 = match d {
        CommandDecision::Accepted { effect, .. } => match effect {
            CommandEffect::ExecutionCreated { execution_id } => execution_id,
            other => panic!("unexpected retry effect {other:?}"),
        },
        other => panic!("retry rejected: {other:?}"),
    };
    assert_ne!(e2, e, "the successor is a distinct Execution");
    assert_eq!(
        execution(&store, &e2).ordinal,
        execution(&store, &e).ordinal + 1,
        "the successor advances the Execution ordinal"
    );

    // The successor admits and dispatches a fresh real worker; its
    // durable request identity is new, never a replay of the failed
    // one's.
    let admitted = store
        .transact(|tx| admit_queued(tx, &config(), &e2, NOW))
        .unwrap();
    assert!(admitted.is_some(), "the successor admits");
    sup.consume_requests(&store, NOW).unwrap();
    sup.run_once(&store, NOW).unwrap();
    for _ in 0..200 {
        if store
            .transact(|tx| tx.invocations_for_execution(&e2))
            .unwrap()
            .iter()
            .any(|i| i.process_identity.is_some())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let successor_invocations = store
        .transact(|tx| tx.invocations_for_execution(&e2))
        .unwrap();
    assert_eq!(successor_invocations.len(), 1);
    assert!(
        successor_invocations[0].process_identity.is_some(),
        "the successor's writer launched"
    );
    assert_ne!(
        successor_invocations[0].request_id, rid,
        "a fresh durable request identity"
    );

    // Cumulative Work-wide usage survived the succession untouched.
    let usage = store.transact(|tx| tx.work_usage(&w)).unwrap().unwrap();
    assert_eq!(usage.transport_retries_used, 2, "no refund");
    assert_eq!(usage.fix_invocations_used, 1, "no refund");
    assert_eq!(usage.equivalent_failure_streak, 1, "no refund");
    assert_eq!(
        usage.first_dispatch_unix_seconds,
        Some(NOW),
        "the budget anchor is never re-armed"
    );
    // The failed Execution's collected report evidence is retained.
    assert_eq!(report_facts(&store, &e).len(), 1);
}

/// A manifest a previous round left at the workspace root is stale
/// output, never this Invocation's evidence: bound to a different
/// request and invocation it reads exactly like a file that was never
/// written — recovery may find and promote it, but it is never
/// reported `Present`.
#[test]
fn a_stale_manifest_is_never_present_for_the_new_invocation() {
    let root = tmp_root("stale-manifest");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-stale-manifest", vec![]);
    // The writer exits with no artifact: the Execution waits on the
    // bounded recovery pass.
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..40 {
        let exec = execution(&store, &e);
        if exec.state == ExecutionState::Waiting
            && exec.waiting_reason == Some(WaitingReason::ArtifactRecovery)
        {
            break;
        }
        sup.run_once(&store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    let exec = execution(&store, &e);
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "bounded recovery entered: {exec:?}"
    );

    // A manifest bound to another request and invocation — the shape a
    // reused workspace carries over from the previous round — is found
    // at the root and promoted, but its binding is not this
    // Invocation's: it must never surface as `Present` evidence.
    let ws = sup.workspace_of(&w);
    std::fs::write(
        ws.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": "other-execution:inv:0",
            "invocation_id": "inv-foreign",
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    sup.run_recovery(&store, NOW).unwrap();
    let present = store
        .transact(|tx| tx.observations_for_execution(&e))
        .unwrap()
        .iter()
        .any(|o| {
            matches!(
                &o.fact,
                ObservationFact::Artifact {
                    state: workloop_core::observation::ArtifactFact::Present { .. },
                    ..
                }
            )
        });
    assert!(
        !present,
        "a manifest bound to another invocation is stale, never Present"
    );
}

/// A tracked workspace-root `artifact.json` is repository content the
/// shim never rewrites. Under a v2 dispatch that slot must hold the
/// bound handoff manifest, so the declared required artifact is
/// unfulfillable by construction: the first finish fails the Execution
/// with a distinct collision code instead of entering — and eventually
/// exhausting — bounded artifact recovery.
#[test]
fn a_tracked_artifact_json_fails_unfulfillable_on_the_first_finish() {
    let root = tmp_root("tracked-artifact");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    // The source repository tracks the workspace-root manifest path, so
    // the prepared workspace inherits it as repository content.
    std::fs::write(src.join("artifact.json"), "repository content\n").unwrap();
    git(&src, &["add", "artifact.json"]);
    git(&src, &["commit", "-m", "track artifact.json"]);
    let (_w, e, rid) = admit(&store, "v2-tracked-artifact", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Failed,
        "the first finish fails the request: {exec:?}"
    );
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("artifact_unfulfillable"),
        "the tracked collision is a distinct, diagnosable failure: {exec:?}"
    );
    assert_ne!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "no ArtifactRecovery budget is burned: {exec:?}"
    );
    assert_eq!(
        exec.recovery_attempts_used, 0,
        "the collision never charges a recovery attempt"
    );
    let outcome = exec.outcome.as_ref().expect("failed terminal outcome");
    assert!(
        outcome
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("tracked repository content")),
        "the failure keeps the collision reason for diagnosis: {outcome:?}"
    );
}

/// A tracked `artifact.json` whose worktree entry is *absent* is not
/// the collision — nothing at the slot proves different bytes, and
/// the worker-runtime artifact store may still hold this
/// invocation's bound manifest. The finish reports `missing`, the
/// Execution enters bounded recovery, and the recovery pass promotes
/// the store copy into the root and reports `Present`: an outcome
/// the fast-fail on absence would have made unreachable.
#[test]
fn an_absent_tracked_artifact_json_stays_on_the_recovery_path() {
    let root = tmp_root("tracked-artifact-absent");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    std::fs::write(src.join("artifact.json"), "repository content\n").unwrap();
    git(&src, &["add", "artifact.json"]);
    git(&src, &["commit", "-m", "track artifact.json"]);
    let (w, e, rid) = admit(&store, "v2-tracked-absent", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();

    // The workspace is prepared and the writer launched. The tracked
    // worktree entry disappears while the index still tracks it — a
    // deletion, not a foreign file — and the runtime's artifact store
    // holds this invocation's bound manifest.
    let ws = sup.workspace_of(&w);
    std::fs::remove_file(ws.join("artifact.json")).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let store_dir = ws.join(".artifact-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": rid,
            "invocation_id": invocation.id.0,
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    drive_to_done(&sup, &store, &rid);

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "absent tracked slot enters bounded recovery, not fast-fail: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the finish reported `missing`, never `unfulfillable`: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        invocation_id,
                        state: workloop_core::observation::ArtifactFact::Present { .. },
                        ..
                    } if invocation_id == &invocation.id
                )
            }),
        "recovery promoted the bound store copy and reported Present"
    );
    assert!(
        !store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        state: workloop_core::observation::ArtifactFact::Unfulfillable { .. },
                        ..
                    }
                )
            }),
        "no unfulfillable refusal was ever recorded"
    );
}

/// A store copy bound to another producer, promoted onto a tracked
/// slot, is the same structural refusal the finish path reports: the
/// slot can never hold this invocation's bound manifest, so the
/// recovery pass reports `Unfulfillable` instead of dropping it —
/// the Execution settles `artifact_unfulfillable` at once rather
/// than charging the bounded-recovery bound into
/// `artifact_recovery_exhausted`.
#[test]
fn a_promoted_foreign_copy_on_a_tracked_slot_fails_unfulfillable() {
    let root = tmp_root("tracked-artifact-foreign");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    std::fs::write(src.join("artifact.json"), "repository content\n").unwrap();
    git(&src, &["add", "artifact.json"]);
    git(&src, &["commit", "-m", "track artifact.json"]);
    let (w, e, rid) = admit(&store, "v2-tracked-foreign", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();

    // The tracked worktree entry is absent while the index still
    // tracks it, and the runtime's artifact store holds a manifest
    // bound to a DIFFERENT producer — the stale copy recovery
    // promotes onto the tracked slot, where it can never become this
    // invocation's bound evidence.
    let ws = sup.workspace_of(&w);
    std::fs::remove_file(ws.join("artifact.json")).unwrap();
    let store_dir = ws.join(".artifact-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": "other-execution:inv:0",
            "invocation_id": "inv-foreign",
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    drive_to_done(&sup, &store, &rid);

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Failed,
        "the structural refusal settles at once: {exec:?}"
    );
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("artifact_unfulfillable"),
        "the collision code is recorded, never recovery-exhausted: {exec:?}"
    );
    assert_eq!(
        exec.recovery_attempts_used, 0,
        "a pass that decides a refused slot never consumes the bound: {exec:?}"
    );
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    assert!(
        store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        invocation_id,
                        state: workloop_core::observation::ArtifactFact::Unfulfillable { .. },
                        ..
                    } if invocation_id == &invocation.id
                )
            }),
        "the recovery pass reported the structural refusal to Core"
    );
}

/// A symlinked slot is never written through: the store holds this
/// invocation's bound manifest and recovery would promote it, but the
/// destination is a symlink a writer could have planted — copying
/// onto it would overwrite a file outside the workspace. The
/// promotion is refused, the target is left untouched, and no
/// evidence is fabricated: the Execution stays on the bounded
/// recovery path.
#[test]
fn a_symlinked_slot_is_never_written_through_by_recovery() {
    let root = tmp_root("symlink-slot");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-symlink-slot", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();

    // The slot is a symlink pointing at a file outside the workspace,
    // while the runtime store holds this invocation's bound manifest —
    // the promotion copy's destination must never follow the link.
    let ws = sup.workspace_of(&w);
    let victim = root.join("victim-outside-workspace.json");
    std::fs::write(&victim, "original content\n").unwrap();
    std::os::unix::fs::symlink(&victim, ws.join("artifact.json")).unwrap();
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let store_dir = ws.join(".artifact-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": rid,
            "invocation_id": invocation.id.0,
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..20 {
        if execution(&store, &e).recovery_attempts_used > 0 {
            break;
        }
        sup.run_once(&store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "original content\n",
        "the symlink target outside the workspace is untouched"
    );
    assert!(
        ws.join("artifact.json").is_symlink(),
        "the slot symlink is never replaced by a copy"
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "a symlinked slot reports no fabricated evidence: {exec:?}"
    );
    assert!(
        !store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        state: ArtifactFact::Present { .. },
                        ..
                    }
                )
            }),
        "no Present fact was ever recorded through the link"
    );
}

/// A caller-declared artifact path may nest: `out/report.json` is a
/// valid declaration the workspace gate normalizes verbatim. A writer
/// can then plant `out/` as a link to a directory outside the
/// workspace — every ancestor is still followed by a leaf-only check.
/// The promotion copy's destination resolves through that link, so
/// copying the store's bound manifest would create a file on the
/// host. The component-wise walk refuses the promotion, the outside
/// directory gains nothing, and no evidence is fabricated: the
/// Execution stays on the bounded recovery path.
#[test]
fn a_symlinked_ancestor_dir_is_never_written_through_by_recovery() {
    let root = tmp_root("symlink-ancestor-write");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-symlink-ancestor-write", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();

    // Rebind the durable Invocation to the nested declaration — the
    // same record `required_artifacts` parsing would write for a
    // caller-supplied `path` object.
    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let expected_state = invocation.state.clone();
    store
        .transact(|tx| {
            tx.apply(&Effect::UpdateInvocation {
                invocation: Invocation {
                    required_artifacts: vec![RequiredArtifact {
                        kind: "report".into(),
                        path: "out/report.json".into(),
                        expected_digest: None,
                    }],
                    ..invocation.clone()
                },
                expected_state,
            })
        })
        .unwrap();

    // `out/` is a symlink to an empty directory outside the workspace,
    // while the runtime store holds this invocation's bound manifest
    // under the same nested name — the promotion copy's destination
    // must never follow the ancestor link.
    let ws = sup.workspace_of(&w);
    let outside = root.join("outside-workspace");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("out")).unwrap();
    let store_dir = ws.join(".artifact-store").join("out");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("report.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": rid,
            "invocation_id": invocation.id.0,
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..20 {
        if execution(&store, &e).recovery_attempts_used > 0 {
            break;
        }
        sup.run_once(&store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(
        !outside.join("report.json").exists(),
        "the promotion copy never creates a file through the link"
    );
    assert!(
        ws.join("out").is_symlink(),
        "the ancestor link is never replaced by a real directory"
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "a refused promotion reports no fabricated evidence: {exec:?}"
    );
    assert!(
        !store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        state: ArtifactFact::Present { .. },
                        ..
                    }
                )
            }),
        "no Present fact was ever recorded through the link"
    );
}

/// The mirror image on the read path: `out/` is a link to a host
/// directory that holds a readable `report.json` — even one carrying
/// this invocation's bound manifest. A leaf-only check would lstat
/// through the link and report the outside file as `Present`
/// evidence; the component-wise walk refuses the path instead, the
/// slot records `missing`, and the Execution stays on bounded
/// recovery. The outside file is never read and never touched.
#[test]
fn a_symlinked_ancestor_dir_is_never_read_through_as_evidence() {
    let root = tmp_root("symlink-ancestor-read");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit(&store, "v2-symlink-ancestor-read", vec![]);
    let sup = supervisor_v2(&root, &state_root, &src, "exit-no-artifact", true);
    sup.consume_requests(&store, NOW).unwrap();

    let invocation = invocation_for(&store, &rid).expect("invocation recorded");
    let expected_state = invocation.state.clone();
    store
        .transact(|tx| {
            tx.apply(&Effect::UpdateInvocation {
                invocation: Invocation {
                    required_artifacts: vec![RequiredArtifact {
                        kind: "report".into(),
                        path: "out/report.json".into(),
                        expected_digest: None,
                    }],
                    ..invocation.clone()
                },
                expected_state,
            })
        })
        .unwrap();

    // The strongest case: the outside file is this invocation's own
    // bound manifest — following the link would read it as `Present`.
    let ws = sup.workspace_of(&w);
    let outside = root.join("outside-workspace");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join("report.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": rid,
            "invocation_id": invocation.id.0,
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();
    let outside_bytes = std::fs::read(outside.join("report.json")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("out")).unwrap();
    drive_to_done(&sup, &store, &rid);
    for _ in 0..20 {
        if execution(&store, &e).recovery_attempts_used > 0 {
            break;
        }
        sup.run_once(&store, NOW).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        std::fs::read(outside.join("report.json")).unwrap(),
        outside_bytes,
        "the outside file is never touched"
    );
    assert!(
        ws.join("out").is_symlink(),
        "the ancestor link is never replaced"
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "a refused read reports no fabricated evidence: {exec:?}"
    );
    let observations = store
        .transact(|tx| tx.observations_for_execution(&e))
        .unwrap();
    assert!(
        !observations.iter().any(|o| {
            matches!(
                &o.fact,
                ObservationFact::Artifact {
                    state: ArtifactFact::Present { .. },
                    ..
                }
            )
        }),
        "the outside file was never reported as evidence"
    );
    assert!(
        observations.iter().any(|o| {
            matches!(
                &o.fact,
                ObservationFact::Artifact {
                    required_artifact,
                    state: ArtifactFact::Missing,
                    ..
                } if required_artifact.as_str() == "report"
            )
        }),
        "the linked slot records missing, like a failed write"
    );
}

/// Insert a resolved writer bound to `request_id` requiring the
/// workspace-root `artifact.json` — the durable shape the artifact
/// gates read when they pick the producing Invocation.
fn insert_writer(
    store: &SqliteStore,
    execution_id: &ExecutionId,
    invocation_id: &str,
    request_id: &str,
    state: InvocationState,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId(invocation_id.into()),
                    request_id: request_id.into(),
                    execution_id: execution_id.clone(),
                    role: InvocationRole::Coding,
                    state,
                    process_identity: None,
                    descendants: vec![],
                    required_artifacts: vec![RequiredArtifact {
                        kind: "artifact.json".into(),
                        path: "artifact.json".into(),
                        expected_digest: None,
                    }],
                    evidence_refs: vec![],
                },
            })
        })
        .unwrap();
}

/// Move the admitted Execution into the `waiting` settle position a
/// finished writer leaves — the only state `assess_completion` acts on.
fn park_waiting(store: &SqliteStore, execution_id: &ExecutionId) {
    store
        .transact(|tx| {
            let mut next = tx.execution(execution_id)?.expect("execution exists");
            let expected = next.state.clone();
            next.state = ExecutionState::Waiting;
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: expected,
            })
        })
        .unwrap();
}

/// Authorize `push_ref` on the fixture host: the capability report the
/// publish chain's guard reads before recording a stage-effect intent.
fn authorize_push(store: &SqliteStore) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: None,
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

/// Record one `Artifact` fact the finish or recovery path reports for
/// an Invocation's required `artifact.json` kind — the append-only
/// evidence the artifact gates order by `(observed_unix_seconds,
/// index)`.
fn record_artifact_fact(
    store: &SqliteStore,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    state: ArtifactFact,
    at: i64,
) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(execution_id.clone()),
            fact: ObservationFact::Artifact {
                invocation_id: invocation_id.clone(),
                required_artifact: "artifact.json".into(),
                state,
            },
            observed_unix_seconds: at,
        },
        at,
    )
    .unwrap();
}

/// The collision refusal binds to its producing Invocation: an
/// `Unfulfillable` recorded under a superseded writer is stale
/// evidence, never the current writer's outcome. Artifact
/// observations survive the pause/resume and requeue that replace a
/// writer, so the settle pass reads the CURRENT producing
/// Invocation's latest fact per required kind — the same binding
/// `artifact_digests` applies to satisfying evidence (WC-REV-01).
#[test]
fn a_superseded_writers_collision_never_fails_the_current_writer() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (_w, e, rid) = admit_ex_cfg(&store, "v2-unfulfillable-stale", vec![], vec![], &cfg);
    // The superseded writer whose finish recorded the tracked-artifact
    // collision, and the current writer admitted after the path was
    // untracked — both resolved `Done`.
    insert_writer(
        &store,
        &e,
        "inv-stale",
        &format!("{rid}:prev"),
        InvocationState::Done,
    );
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting(&store, &e);
    authorize_push(&store);
    // The stale collision's durable fact lands ahead of the current
    // writer's evidence, exactly as a pause/resume replay delivers it.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-stale".into()),
        ArtifactFact::Unfulfillable {
            reason: "required artifact path is tracked repository content".into(),
        },
        NOW,
    );
    let exec = execution(&store, &e);
    assert_ne!(
        exec.state,
        ExecutionState::Failed,
        "a superseded writer's collision is stale evidence: {exec:?}"
    );
    // The current writer's own `Present` — not the stale refusal —
    // drives the publish chain.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Present {
            digest: "cd".repeat(32),
        },
        NOW + 1,
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::HostWrite),
        "the current writer's evidence advanced publication: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.action_intents())
            .unwrap()
            .iter()
            .any(|i| matches!(i.action, HostAction::PushRef { .. })),
        "the publish intent is authorized by the current writer's artifact"
    );
}

/// Within one producing Invocation the latest fact per required kind
/// is the current evidence: a later `Present` for the same kind
/// supersedes an earlier `Unfulfillable`. The observation log is
/// append-only — the finish path can report a collision while the
/// writer is still unresolved, and a later recovery pass over the
/// same workspace then promotes a now-valid manifest under the same
/// Invocation identity. The gate reads the newest fact, never the
/// first.
#[test]
fn a_writers_later_present_supersedes_its_earlier_collision() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (_w, e, rid) = admit_ex_cfg(&store, "v2-unfulfillable-supersede", vec![], vec![], &cfg);
    // The writer is still unresolved while its finish path reports
    // the collision — the settle pass defers to a live writer's later
    // evidence, never settling on a mid-flight fact.
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Running);
    authorize_push(&store);
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Unfulfillable {
            reason: "required artifact path is tracked repository content".into(),
        },
        NOW,
    );
    // The path is untracked and the recovery pass promotes a valid
    // manifest under the same Invocation: the writer resolves `Done`
    // and the Execution waits for the settle pass.
    store
        .transact(|tx| {
            let mut writer = tx
                .invocations_for_execution(&e)?
                .into_iter()
                .next()
                .expect("writer recorded");
            let expected_writer = writer.state.clone();
            writer.state = InvocationState::Done;
            tx.apply(&Effect::UpdateInvocation {
                invocation: writer,
                expected_state: expected_writer,
            })?;
            Ok(())
        })
        .unwrap();
    park_waiting(&store, &e);
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Present {
            digest: "ef".repeat(32),
        },
        NOW + 1,
    );
    let exec = execution(&store, &e);
    assert_ne!(
        exec.state,
        ExecutionState::Failed,
        "a superseded collision is not the Invocation's evidence: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::HostWrite),
        "the latest fact — `Present` — drove publication: {exec:?}"
    );
}

/// An `artifact_unfulfillable` settle honors the terminal-settle rule
/// every other failure path applies: a delivery-bound intent that may
/// still be drained must not land under an already-recorded failure.
/// While the publish chain's `push_ref` intent stays `pending`, the
/// collision defers as `outbox_reconciliation` instead of failing;
/// the reconciling receipt then re-drives the settle and the failure
/// lands — never ahead of it.
#[test]
fn an_unfulfillable_settle_defers_until_the_outstanding_write_reconciles() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (w, e, rid) = admit_ex_cfg(&store, "v2-unfulfillable-defer", vec![], vec![], &cfg);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting(&store, &e);
    authorize_push(&store);
    // The producing writer's evidence lands: the publish chain records
    // a `push_ref` intent that stays `pending` — an effect whose
    // receipt may still arrive.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Present {
            digest: "ab".repeat(32),
        },
        NOW,
    );
    let pending = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| matches!(i.action, HostAction::PushRef { .. }))
        .expect("the publish chain recorded a push_ref intent");
    assert_eq!(pending.status, HostActionStatus::Pending);

    // The collision fact lands while the write is still outstanding:
    // the settle defers, it does not fail.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Unfulfillable {
            reason: "required artifact path is tracked repository content".into(),
        },
        NOW + 1,
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "the outstanding host write defers the terminal failure: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e && d.reason == "outbox_reconciliation"),
        "the deferred settle explains itself as outbox reconciliation"
    );

    // The reconciling receipt re-drives the settle: with the outbox
    // resolved, the same collision now fails the request.
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(w.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: pending.action_id.clone(),
                authenticated_actor: None,
                status: HostActionStatus::Failed {
                    reason: "transport lost".into(),
                },
                effects: vec![],
            },
            observed_unix_seconds: NOW + 2,
        },
        NOW + 2,
    )
    .unwrap();
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Failed,
        "the deferred failure lands once the outbox reconciles: {exec:?}"
    );
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("artifact_unfulfillable")
    );
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .all(|d| d.execution_id != e),
        "a terminal Execution carries no stale deferral"
    );
}

/// `park_waiting` at a named `waiting_reason` — the reconciliation
/// park a finished writer leaves when its collection resolved no
/// produce evidence for the declared set.
fn park_waiting_reason(store: &SqliteStore, execution_id: &ExecutionId, reason: WaitingReason) {
    store
        .transact(|tx| {
            let mut next = tx.execution(execution_id)?.expect("execution exists");
            let expected = next.state.clone();
            next.state = ExecutionState::Waiting;
            next.waiting_reason = Some(reason);
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: expected,
            })
        })
        .unwrap();
}

/// Emit the `WorkerReport` fact a collection commits for one finished
/// Invocation — the classification the envelope earned against the
/// exact request binding; the retained body references stay `None`,
/// exactly as an absent or unretained report's fact carries.
fn record_worker_report(
    store: &SqliteStore,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    request_id: &str,
    classification: ReportClassification,
) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: None,
            subject_execution_id: Some(execution_id.clone()),
            fact: ObservationFact::WorkerReport {
                invocation_id: invocation_id.clone(),
                request_id: request_id.to_string(),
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

/// A collected terminal report is the produce lane's own verdict: a
/// `failure` classification on the latest `Done` writer means its
/// declared set can never be satisfied from this Invocation, and the
/// report contract's failure class authorizes no automatic retry —
/// parked at `waiting|reconciliation` the Execution would hold until
/// the runtime bound with no lane in flight (#641). The Execution
/// settles `failed` naming the closed classification, and the
/// derived `confirmed_failure` attention carries the retry/repair
/// decision `taisan retry` requires.
#[test]
fn a_collected_failure_report_settles_failed_instead_of_parking() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (w, e, rid) = admit_ex_cfg(&store, "v2-terminal-failure", vec![], vec![], &cfg);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting_reason(&store, &e, WaitingReason::Reconciliation);

    record_worker_report(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        &rid,
        ReportClassification::Failure {
            code: "unsupported_role".into(),
        },
    );

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Failed,
        "a terminal report settles the parked Execution: {exec:?}"
    );
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("worker_report_failure"),
        "the failure names the report class: {exec:?}"
    );
    let outcome = exec.outcome.as_ref().expect("failed terminal outcome");
    assert!(
        outcome
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("unsupported_role")),
        "the closed report reason is retained for diagnosis: {outcome:?}"
    );
    let attention = store
        .transact(|tx| workloop_core::projection::attention(tx, Some(&w), NOW + 1))
        .unwrap();
    let workloop_core::projection::QueryResult::Found { value: views, .. } = attention else {
        panic!("attention query must resolve")
    };
    assert!(
        views.iter().any(|v| v.reason == "confirmed_failure"),
        "the settle produces the retry/repair attention: {views:?}"
    );
}

/// `unavailable` is the report contract's other no-retry terminal
/// class (`docs/v0.3.md` §6.1), but its closed reason set —
/// `auth_unavailable`, `provider_unavailable`,
/// `missing_required_input` — is all environment repair in the
/// protocol's failure mapping (`docs/worker-protocol.md`), never a
/// permanent failure: the parked Execution pauses with an operator
/// prerequisite over the writer's already-recorded stop proof and
/// schedules its potential requeue, so an operator repair plus
/// `resume` — not cancel+resubmit — is the bounded exit (#641).
#[test]
fn a_collected_unavailable_report_pauses_for_environment_repair() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (_w, e, rid) = admit_ex_cfg(&store, "v2-terminal-unavailable", vec![], vec![], &cfg);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting_reason(&store, &e, WaitingReason::Reconciliation);

    record_worker_report(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        &rid,
        ReportClassification::Unavailable,
    );

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Paused,
        "an unavailable report pauses the parked Execution for repair: {exec:?}"
    );
    assert!(
        exec.pause_reason
            .as_deref()
            .is_some_and(|r| r.contains("worker report classified unavailable")),
        "the pause names the closed report class: {exec:?}"
    );
    assert!(
        exec.repair_prerequisites
            .contains(&RepairPrerequisite::OperatorDecision),
        "the resume is the recorded prerequisite: {exec:?}"
    );
    assert!(
        exec.terminal_code.is_none() && exec.outcome.is_none(),
        "a repair pause is never a terminal outcome: {exec:?}"
    );
    let intents = store.transact(|tx| tx.recovery_intents()).unwrap();
    assert!(
        intents.iter().any(|i| i.execution_id.as_ref() == Some(&e)
            && i.kind == "requeue"
            && i.state == RecoveryIntentState::Pending),
        "the pause schedules its potential requeue: {intents:?}"
    );
}

/// The report contract's remaining classes are the lane's own
/// evidence question, never a settle verdict: an `absent` report's
/// `collection_incomplete` park is deliberate until the bounded
/// recovery policy or the runtime bound owns it (the issue's e-25
/// evidence), and an `invalid` or `negative` report still owes the
/// lane its own disposition. None of them route to the terminal
/// failure.
#[test]
fn a_non_terminal_report_keeps_the_reconciliation_park() {
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    for (key, classification) in [
        ("v2-report-absent", ReportClassification::Absent),
        (
            "v2-report-invalid",
            ReportClassification::Invalid {
                reasons: vec!["collection_incomplete".into()],
            },
        ),
        ("v2-report-negative", ReportClassification::Negative),
    ] {
        // One store per scenario: a parked Execution still holds its
        // capacity slot, so the next admit needs a fresh coordinator.
        let store = SqliteStore::in_memory(1).unwrap();
        let (_w, e, rid) = admit_ex_cfg(&store, key, vec![], vec![], &cfg);
        insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
        park_waiting_reason(&store, &e, WaitingReason::Reconciliation);
        record_worker_report(
            &store,
            &e,
            &InvocationId("inv-current".into()),
            &rid,
            classification.clone(),
        );
        let exec = execution(&store, &e);
        assert_eq!(
            exec.state,
            ExecutionState::Waiting,
            "{key}: a non-terminal report keeps the deliberate park: {exec:?}"
        );
        assert_eq!(
            exec.waiting_reason,
            Some(WaitingReason::Reconciliation),
            "{key}: still the reconciliation wait, not a settled outcome: {exec:?}"
        );
    }
}

/// Seal the durable `nothing_produced` collection the remote produce
/// records when the writer's validated collection carried no
/// revision — the terminally-empty wedge #577's bounded requeue owns.
fn seed_nothing_produced_collection(store: &SqliteStore, request_id: &str, invocation_id: &str) {
    store
        .transact(|tx| {
            let binding = ExecutorBinding::new(ExecutorBindingFields {
                installation_id: "install-a".into(),
                endpoint_id: "executor-a".into(),
                endpoint_identity_digest: "a".repeat(64),
                bound_incarnation_id: "boot-7f1c".into(),
                protocol_version: EXECUTOR_PROTOCOL_V1.into(),
                capabilities_digest: "e".repeat(64),
                launch_config_digest: "c".repeat(64),
                request_id: request_id.into(),
                invocation_id: invocation_id.into(),
                request_digest: "b".repeat(64),
                deadline_unix_ms: 1_800_000_000_000,
                limits: ExecutorLimits {
                    max_input_bytes: 4 * 1024 * 1024,
                    max_output_bytes: 4 * 1024 * 1024,
                    max_item_count: 64,
                    operation_timeout_ms: 3_600_000,
                },
            })
            .map_err(|e| StoreError::Internal {
                detail: e.to_string(),
            })?;
            tx.apply(&Effect::InsertExecutorBinding { binding })?;
            let record = ExecutorCollectionRecord {
                request_id: request_id.into(),
                invocation_id: invocation_id.into(),
                collection_id: "col-1".into(),
                collection_digest: collection_digest(&[]).unwrap(),
                stop_proof: "stop-proof".into(),
                entries: vec![],
                artifact_ids: vec![],
                report_truncated: false,
                log_truncated: false,
            };
            let mut row = ExecutorCollection::new(
                record,
                ExecutorCollectionState::Invalid,
                Some("nothing_produced".into()),
                0,
            )
            .map_err(|e| StoreError::Internal {
                detail: e.to_string(),
            })?;
            row.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertExecutorCollection {
                collection: row,
                expected_seq: 0,
            })
        })
        .unwrap();
}

/// A non-terminal report over a terminally empty produce — every
/// durable produce record settled `nothing_produced` — is the
/// bounded-requeue wedge #577 owns: the report carries no disposition
/// of its own, so the clean-exit verdict re-drives the producing role
/// through the ordinary admission seam on the invocation budget.
#[test]
fn a_non_terminal_report_over_nothing_produced_requeues_the_producing_role() {
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    for (key, classification) in [
        ("v2-empty-success", ReportClassification::Success),
        ("v2-empty-absent", ReportClassification::Absent),
    ] {
        // One store per scenario: a re-queued Execution still holds
        // its capacity slot, so the next admit needs a fresh
        // coordinator.
        let store = SqliteStore::in_memory(1).unwrap();
        let (_w, e, rid) = admit_ex_cfg(&store, key, vec![], vec![], &cfg);
        insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
        seed_nothing_produced_collection(&store, &rid, "inv-current");
        park_waiting_reason(&store, &e, WaitingReason::Reconciliation);

        record_worker_report(
            &store,
            &e,
            &InvocationId("inv-current".into()),
            &rid,
            classification.clone(),
        );

        let exec = execution(&store, &e);
        assert_eq!(
            exec.state,
            ExecutionState::Ready,
            "{key}: the empty-produce requeue owns a report with no terminal disposition: {exec:?}"
        );
        assert_eq!(
            exec.terminal_code, None,
            "{key}: no terminal outcome rides the requeue: {exec:?}"
        );
        let pending = store.transact(|tx| tx.pending_requests()).unwrap();
        assert!(
            pending.iter().any(|r| r.execution_id == e
                && r.role == InvocationRole::Coding
                && r.request_id != rid),
            "{key}: the admission seam minted the producing role's re-drive: {pending:?}"
        );
    }
}

/// A terminal report keeps its own disposition over a terminally
/// empty produce: `settled_empty_produce`'s premise is a clean exit,
/// so the requeue never rescues a report that says otherwise — a
/// `failure` authorizes no automatic outer retry (v0.3 §6: the
/// Execution settles `failed` with the confirmed-failure attention),
/// and `unavailable` is environment repair, paused with an operator
/// prerequisite after stop proof, never retried into the same broken
/// environment (worker-protocol.md §failure mapping).
#[test]
fn a_terminal_report_over_nothing_produced_keeps_the_reports_disposition() {
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    for (key, classification, expected) in [
        (
            "v2-empty-failure",
            ReportClassification::Failure {
                code: "max_turns_reached".into(),
            },
            "failed",
        ),
        (
            "v2-empty-unavailable",
            ReportClassification::Unavailable,
            "paused",
        ),
    ] {
        // One store per scenario: a settled Execution still holds its
        // capacity slot, so the next admit needs a fresh coordinator.
        let store = SqliteStore::in_memory(1).unwrap();
        let (_w, e, rid) = admit_ex_cfg(&store, key, vec![], vec![], &cfg);
        insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
        seed_nothing_produced_collection(&store, &rid, "inv-current");
        park_waiting_reason(&store, &e, WaitingReason::Reconciliation);

        record_worker_report(
            &store,
            &e,
            &InvocationId("inv-current".into()),
            &rid,
            classification.clone(),
        );

        let exec = execution(&store, &e);
        match expected {
            "failed" => {
                assert_eq!(
                    exec.state,
                    ExecutionState::Failed,
                    "{key}: a permanent failure settles on the report's own disposition: {exec:?}"
                );
                assert_eq!(
                    exec.terminal_code.as_deref(),
                    Some("worker_report_failure"),
                    "{key}: the failure names the report class: {exec:?}"
                );
            }
            _ => {
                assert_eq!(
                    exec.state,
                    ExecutionState::Paused,
                    "{key}: environment unavailability pauses for repair: {exec:?}"
                );
                assert!(
                    exec.repair_prerequisites
                        .contains(&RepairPrerequisite::OperatorDecision),
                    "{key}: the resume is the recorded prerequisite: {exec:?}"
                );
                assert!(
                    exec.terminal_code.is_none() && exec.outcome.is_none(),
                    "{key}: a repair pause is never a terminal outcome: {exec:?}"
                );
            }
        }
        assert!(
            store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .all(|r| r.execution_id != e || r.request_id == rid),
            "{key}: the report's disposition mints no re-drive request"
        );
    }
}

/// The same wedge observed by the sweep's own ordering: `sweep_one`
/// runs the level-triggered `maybe_publish` ahead of
/// `assess_completion`, so a report fact already durable when the pass
/// begins must earn the identical disposition — the empty-produce
/// requeue inside `maybe_publish` can never outrun the terminal
/// report's verdict (#641). The observation is seeded directly so no
/// ingest-side assessment runs first: only the sweep pass decides.
#[test]
fn a_terminal_report_over_nothing_produced_holds_through_the_sweep_pass() {
    let mut cfg = config();
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    for (key, classification, expected) in [
        (
            "v2-sweep-empty-failure",
            ReportClassification::Failure {
                code: "max_turns_reached".into(),
            },
            "failed",
        ),
        (
            "v2-sweep-empty-unavailable",
            ReportClassification::Unavailable,
            "paused",
        ),
    ] {
        // One store per scenario: a settled Execution still holds its
        // capacity slot, so the next admit needs a fresh coordinator.
        let store = SqliteStore::in_memory(1).unwrap();
        let (_w, e, rid) = admit_ex_cfg(&store, key, vec![], vec![], &cfg);
        insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
        seed_nothing_produced_collection(&store, &rid, "inv-current");
        park_waiting_reason(&store, &e, WaitingReason::Reconciliation);
        // The report fact is already durable when the sweep pass
        // begins: `InsertObservation` bypasses ingest, so no
        // `assess_completion` can decide ahead of the sweep's own
        // `maybe_publish` — this exercises the pass's real ordering.
        store
            .transact(|tx| {
                tx.apply(&Effect::InsertObservation {
                    observation: Observation {
                        delivery: None,
                        subject_work_id: None,
                        subject_execution_id: Some(e.clone()),
                        fact: ObservationFact::WorkerReport {
                            invocation_id: InvocationId("inv-current".into()),
                            request_id: rid.clone(),
                            classification: classification.clone(),
                            report: None,
                            log: None,
                        },
                        observed_unix_seconds: NOW,
                    },
                })
            })
            .unwrap();

        sweep(&store, &config(), NOW + 5).unwrap();

        let exec = execution(&store, &e);
        match expected {
            "failed" => {
                assert_eq!(
                    exec.state,
                    ExecutionState::Failed,
                    "{key}: the sweep's own pass keeps the report's disposition: {exec:?}"
                );
                assert_eq!(
                    exec.terminal_code.as_deref(),
                    Some("worker_report_failure"),
                    "{key}: the failure names the report class: {exec:?}"
                );
            }
            _ => {
                assert_eq!(
                    exec.state,
                    ExecutionState::Paused,
                    "{key}: environment unavailability pauses for repair through the sweep: {exec:?}"
                );
                assert!(
                    exec.repair_prerequisites
                        .contains(&RepairPrerequisite::OperatorDecision),
                    "{key}: the resume is the recorded prerequisite: {exec:?}"
                );
                assert!(
                    exec.terminal_code.is_none() && exec.outcome.is_none(),
                    "{key}: a repair pause is never a terminal outcome: {exec:?}"
                );
            }
        }
        assert!(
            store
                .transact(|tx| tx.pending_requests())
                .unwrap()
                .iter()
                .all(|r| r.execution_id != e || r.request_id == rid),
            "{key}: the sweep pass mints no re-drive request"
        );
    }
}

/// The empty-produce requeue drains behind the same outstanding-outbox
/// rule the terminal arms apply (`maybe_publish` holds the ordering by
/// sitting behind its own outstanding gate): a pending delivery-bound
/// intent reconciles before the producing role is re-driven — the
/// requeue never mints a fresh request ahead of the write the lane
/// still owes (#641). Once the receipt settles the intent the
/// level-triggered re-assessment re-runs and the requeue proceeds.
#[test]
fn an_empty_produce_requeue_defers_behind_the_outstanding_outbox() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (w, e, rid) = admit_ex_cfg(&store, "v2-empty-defer", vec![], vec![], &cfg);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    seed_nothing_produced_collection(&store, &rid, "inv-current");
    park_waiting_reason(&store, &e, WaitingReason::Reconciliation);
    // A pending delivery-bound intent the lane still owes — the
    // outbox write the requeue must wait behind (`host_write`
    // granted, so the intent is still attemptable).
    let action_id = store
        .transact(|tx| {
            let action_id = tx.alloc_id("act")?;
            let created_seq = tx.alloc_seq()?;
            tx.apply(&Effect::InsertHostActionIntent {
                intent: HostActionIntent {
                    action_id: action_id.clone(),
                    work_id: w.clone(),
                    host: cfg.host.repository.host.clone(),
                    repository: cfg.host.repository.clone(),
                    role: ActorRole::Publication,
                    actor: cfg.host.actors[0].actor.clone(),
                    action: HostAction::OpenChangeRequest {
                        source_branch: "work/w".into(),
                        target_branch: "main".into(),
                        title: "t".into(),
                        body: String::new(),
                    },
                    payload_digest: "digest".into(),
                    status: HostActionStatus::Pending,
                    authenticated_actor: None,
                    effects: vec![],
                    created_seq,
                },
            })?;
            Ok(action_id)
        })
        .unwrap();

    record_worker_report(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        &rid,
        ReportClassification::Success,
    );

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "the requeue defers behind the outstanding intent: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e && d.reason == "outbox_reconciliation"),
        "the deferral is recorded against the Execution"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .all(|r| r.execution_id != e || r.request_id == rid),
        "no re-drive request mints ahead of the write"
    );

    // The reconciled receipt retires the intent (durable update — a
    // `HostActionResult` observation would also move the publish
    // lane's own stages, which is not what this arm isolates); the
    // level-triggered sweep then re-runs the requeue.
    store
        .transact(|tx| {
            tx.apply(&Effect::UpdateHostActionIntent {
                action_id,
                status: HostActionStatus::Applied,
                authenticated_actor: None,
                effects: vec![],
            })
        })
        .unwrap();
    sweep(&store, &config(), NOW + 5).unwrap();

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Ready,
        "the drained outbox releases the requeue: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.pending_requests())
            .unwrap()
            .iter()
            .any(|r| r.execution_id == e
                && r.role == InvocationRole::Coding
                && r.request_id != rid),
        "the re-drive mints once the write reconciled"
    );
}

/// A `failure` report whose writer's produce evidence already landed
/// never fails the Execution: the produce lane owns its outcome — a
/// `max_turns_reached` writer can still have committed a publishable head
/// (v0.3 §6.4). The gate keys on the recorded artifact digests, not
/// the wait reason: even with the reason pinned to the gate's
/// `reconciliation` precondition, the landed `Present` holds the
/// report as evidence — no settle is attempted and no outbox
/// deferral is recorded while the pending host write still owns the
/// stage.
#[test]
fn a_terminal_report_never_fails_a_writer_whose_produce_landed() {
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (_w, e, rid) = admit_ex_cfg(&store, "v2-terminal-produced", vec![], vec![], &cfg);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting(&store, &e);
    authorize_push(&store);
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Present {
            digest: "cd".repeat(32),
        },
        NOW,
    );
    let pending = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| matches!(i.action, HostAction::PushRef { .. }))
        .expect("the landed produce recorded a push_ref intent");
    assert_eq!(pending.status, HostActionStatus::Pending);
    // Pin the gate's wait-reason precondition so the digest check —
    // not the reason ordering — is what holds the report back.
    park_waiting_reason(&store, &e, WaitingReason::Reconciliation);

    record_worker_report(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        &rid,
        ReportClassification::Failure {
            code: "max_turns_reached".into(),
        },
    );

    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "produce evidence keeps the publish lane's ownership: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::Reconciliation),
        "the pinned reason stands — the report changed nothing: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .all(|d| d.execution_id != e),
        "the digest guard skipped the settle before the outbox deferral ran"
    );
}

/// A collision detected on the bounded-recovery lane that defers for
/// an outstanding host write is no longer a recovery wait: the
/// refused slot can never hold the bound evidence, so the deferred
/// settle takes the Execution off `artifact_recovery` at once. The
/// recovery pass stops charging attempts and the sweep can never
/// settle the slot as `artifact_recovery_exhausted` — the reconciling
/// receipt lands `artifact_unfulfillable`, the same terminal outcome
/// the finish path records.
#[test]
fn a_deferred_unfulfillable_refusal_leaves_the_recovery_lane() {
    let root = tmp_root("unfulfillable-defer-recovery");
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (_w, e, rid) = admit_ex_cfg(
        &store,
        "v2-unfulfillable-defer-recovery",
        vec![],
        vec![],
        &cfg,
    );
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    park_waiting(&store, &e);

    // The recovery lane: a Missing fact parks the Execution in
    // `artifact_recovery` exactly as a finish-time recoverable absence
    // does.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Missing,
        NOW,
    );
    assert_eq!(
        execution(&store, &e).waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the missing artifact parked the Execution on the recovery lane"
    );

    // The publish chain records a `push_ref` intent that stays
    // `pending` — the delivery-bound effect the settle must wait on.
    authorize_push(&store);
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Present {
            digest: "ab".repeat(32),
        },
        NOW + 1,
    );
    let pending = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| matches!(i.action, HostAction::PushRef { .. }))
        .expect("the publish chain recorded a push_ref intent");
    assert_eq!(pending.status, HostActionStatus::Pending);

    // The artifact is lost again while the write drains: the Execution
    // re-enters the recovery lane with the intent still outstanding.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Missing,
        NOW + 2,
    );
    assert_eq!(
        execution(&store, &e).waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the re-lost artifact re-parked the Execution on the recovery lane"
    );

    // The recovery pass reports the structural refusal while the write
    // is outstanding: the settle defers — and the Execution leaves the
    // recovery lane at once, waiting on the outbox like every other
    // deferred terminal outcome.
    record_artifact_fact(
        &store,
        &e,
        &InvocationId("inv-current".into()),
        ArtifactFact::Unfulfillable {
            reason: "required artifact path is tracked repository content".into(),
        },
        NOW + 3,
    );
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "the outstanding host write defers the terminal failure: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::Reconciliation),
        "the deferred settle waits on the outbox, not on recovery: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.deferrals())
            .unwrap()
            .iter()
            .any(|d| d.execution_id == e && d.reason == "outbox_reconciliation"),
        "the deferred settle explains itself as outbox reconciliation"
    );

    // The recovery pass no longer selects it: the refused slot never
    // consumes the bounded-recovery budget.
    let sup = Supervisor::new(
        PosixProcessControl,
        root.join("workspaces"),
        vec!["true".into()],
        config(),
    );
    sup.run_recovery(&store, NOW + 4).unwrap();
    assert_eq!(
        execution(&store, &e).recovery_attempts_used,
        0,
        "a decided refusal is never charged a recovery attempt"
    );

    // Even fully spent, the lane no longer applies: the sweep cannot
    // settle the refused slot as exhausted recovery.
    store
        .transact(|tx| {
            let mut next = tx.execution(&e)?.expect("execution exists");
            let expected = next.state.clone();
            next.recovery_attempts_used = next.budget.artifact_recovery_attempts;
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: expected,
            })
        })
        .unwrap();
    sweep(&store, &config(), NOW + 5).unwrap();
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "a refused slot never settles as artifact_recovery_exhausted: {exec:?}"
    );

    // The reconciling receipt lands the deferred refusal: same
    // terminal outcome as the finish path.
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(exec.work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: pending.action_id.clone(),
                authenticated_actor: None,
                status: HostActionStatus::Failed {
                    reason: "transport lost".into(),
                },
                effects: vec![],
            },
            observed_unix_seconds: NOW + 6,
        },
        NOW + 6,
    )
    .unwrap();
    let exec = execution(&store, &e);
    assert_eq!(exec.state, ExecutionState::Failed);
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("artifact_unfulfillable"),
        "the deferred refusal, never recovery exhaustion: {exec:?}"
    );
}

/// Persist the durable v2 request body for `request_id` — the marker
/// `worker_request_body` reads to classify the dispatch as v2 for the
/// `artifact.json` manifest-slot rule. Same stored shape
/// `record_terminal_only_v2_invocation` writes, minus the Invocation:
/// the caller owns the writer row.
fn save_v2_request_body(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    invocation_id: &str,
    base: &str,
) {
    let repository = WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    };
    let mut wire = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: request_id.into(),
        invocation_id: invocation_id.into(),
        request_digest: String::new(),
        store_id: store.transact(|tx| tx.store_id()).unwrap().0,
        work_id: work_id.0.clone(),
        execution_id: execution_id.0.clone(),
        role: InvocationRole::Coding,
        repository: repository.clone(),
        base: RequestBase {
            repository,
            object: base.into(),
        },
        spec: SpecRef {
            revision: 1,
            digest: store
                .transact(|tx| tx.spec(work_id, Some(1)))
                .unwrap()
                .unwrap()
                .digest,
        },
        workspace: WorkspaceGrant {
            workspace_id: format!("ws-{}", work_id.0),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: RequestBudget {
            deadline_unix_seconds: NOW + 3600,
            max_runtime_seconds: 1800,
            max_turns: 200,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 25,
            max_verification_commands: 8,
            max_continuation_refs: 4,
        },
        required_capabilities: RequiredCapabilities {
            role: InvocationRole::Coding,
            protocol_versions: vec![WORKER_REQUEST_V2_FORMAT.into()],
            capabilities: vec![],
            resume: "unsupported".into(),
            verification_egress_hosts: vec![],
        },
        continuation: vec![],
        task: TaskBody::Coding {
            goal: GoalRef {
                body_ref: "goal-1".into(),
                media_type: "text/markdown".into(),
                bytes: 4,
                digest: "0".repeat(64),
            },
            issues: vec![],
            constraints: vec![],
            verification_argv: vec![],
        },
    };
    wire.request_digest = wire.digest();
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertWorkerRequestBody {
                body: WorkerRequestBody {
                    request_id: request_id.into(),
                    format_version: WORKER_REQUEST_V2_FORMAT.into(),
                    canonical_body: wire.to_canonical_bytes(),
                    body_digest: wire.digest(),
                },
            })
        })
        .unwrap();
}

/// The recovery-detected half of the refused slot's zero-burn rule:
/// when the bounded-recovery pass itself uncovers the collision — a
/// foreign store copy promoted onto a tracked slot — the refusal
/// takes the Execution off the lane exactly like a finish-detected
/// one. The discovering pass charges no attempt: the settle defers
/// onto the outstanding write as outbox reconciliation, no further
/// pass selects the Execution, and the reconciling receipt lands
/// `artifact_unfulfillable`.
#[test]
fn a_recovery_detected_refusal_charges_no_attempt() {
    let root = tmp_root("unfulfillable-recovery-defer");
    let store = SqliteStore::in_memory(1).unwrap();
    let mut cfg = config();
    cfg.allowed_effects.host_write = true;
    cfg.lanes = LanePolicy {
        invariant_check: false,
        code_review: false,
    };
    let (w, e, rid) = admit_ex_cfg(
        &store,
        "v2-unfulfillable-recovery-defer",
        vec![],
        vec![],
        &cfg,
    );
    let (_src, base, newer) = git_source(&root);
    let inv_current = InvocationId("inv-current".into());
    // The v2 durable shape: the saved request body is what marks the
    // `artifact.json` slot as bound-manifest territory for the
    // collision rule, and the acknowledged handoff names the produced
    // commit the pending push intent carries.
    save_v2_request_body(&store, &w, &e, &rid, "inv-current", &base);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: "inv-current/artifact.json".into(),
                    invocation_id: inv_current.clone(),
                    request_id: rid.clone(),
                    work_id: w.clone(),
                    execution_id: e.clone(),
                    base: base.clone(),
                    produced: Some(newer.clone()),
                    manifest_digest: Some("ab".repeat(32)),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();
    park_waiting(&store, &e);

    // A recoverable absence parks the Execution on the lane; the
    // publish chain then leaves a delivery-bound intent outstanding —
    // the write the terminal settle must defer behind — and a second
    // loss re-parks the lane.
    record_artifact_fact(&store, &e, &inv_current, ArtifactFact::Missing, NOW);
    authorize_push(&store);
    record_artifact_fact(
        &store,
        &e,
        &inv_current,
        ArtifactFact::Present {
            digest: "ab".repeat(32),
        },
        NOW + 1,
    );
    let pending = store
        .transact(|tx| tx.action_intents())
        .unwrap()
        .into_iter()
        .find(|i| matches!(i.action, HostAction::PushRef { .. }))
        .expect("the publish chain recorded a push_ref intent");
    assert_eq!(pending.status, HostActionStatus::Pending);
    record_artifact_fact(&store, &e, &inv_current, ArtifactFact::Missing, NOW + 2);
    assert_eq!(
        execution(&store, &e).waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the re-lost artifact re-parked the Execution on the recovery lane"
    );

    // A real workspace whose index still tracks `artifact.json` while
    // the worktree entry is absent, and a foreign bound manifest the
    // recovery pass promotes onto the slot.
    let sup = Supervisor::new(
        PosixProcessControl,
        root.join("workspaces"),
        vec!["true".into()],
        config(),
    );
    let ws = sup.workspace_of(&w);
    std::fs::create_dir_all(&ws).unwrap();
    git(&ws, &["init", "-b", "main"]);
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("artifact.json"), "repository content\n").unwrap();
    git(&ws, &["add", "artifact.json"]);
    git(&ws, &["commit", "-m", "track artifact.json"]);
    std::fs::remove_file(ws.join("artifact.json")).unwrap();
    let store_dir = ws.join(".artifact-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": "other-execution:inv:0",
            "invocation_id": "inv-foreign",
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();

    // The discovering pass: the promoted foreign copy reports the
    // structural refusal, the settle defers onto the outstanding
    // write, and the refused slot never consumes the policy — no
    // attempt is charged.
    sup.run_recovery(&store, NOW + 3).unwrap();
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "the outstanding host write defers the terminal failure: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::Reconciliation),
        "the deferred settle waits on the outbox, not on recovery: {exec:?}"
    );
    assert_eq!(
        exec.recovery_attempts_used, 0,
        "a refused slot is never charged a recovery attempt: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        invocation_id,
                        state: ArtifactFact::Unfulfillable { .. },
                        ..
                    } if invocation_id == &inv_current
                )
            }),
        "the recovery pass reported the structural refusal to Core"
    );

    // Off the lane, the pass selects nothing and still charges nothing.
    sup.run_recovery(&store, NOW + 4).unwrap();
    assert_eq!(
        execution(&store, &e).recovery_attempts_used,
        0,
        "the decided refusal keeps consuming no recovery attempts"
    );

    // The reconciling receipt lands the deferred refusal: the same
    // terminal outcome the finish path records.
    handle_observation(
        &store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(exec.work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::HostActionResult {
                action_id: pending.action_id.clone(),
                authenticated_actor: None,
                status: HostActionStatus::Failed {
                    reason: "transport lost".into(),
                },
                effects: vec![],
            },
            observed_unix_seconds: NOW + 5,
        },
        NOW + 5,
    )
    .unwrap();
    let exec = execution(&store, &e);
    assert_eq!(exec.state, ExecutionState::Failed);
    assert_eq!(
        exec.terminal_code.as_deref(),
        Some("artifact_unfulfillable"),
        "the deferred refusal, never recovery exhaustion: {exec:?}"
    );
}

/// The bound keeps pricing a refusal that does not end the wait: a
/// collision recorded under a superseded Invocation is stale
/// evidence — the producing writer's own record carries no refusal,
/// so `assess_completion` cannot settle and the Execution stays on
/// the lane. That pass is still bounded recovery, charged after its
/// reports prove the wait continued, and every later pass that
/// re-finds the stale collision is charged again — the attempt
/// bound, not only the deadline, prices the loop.
#[test]
fn a_lane_bound_refusal_still_charges_an_attempt() {
    let root = tmp_root("lane-bound-refusal");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid) = admit(&store, "v2-lane-bound-refusal", vec![]);
    let (_src, base, _newer) = git_source(&root);
    let inv_current = InvocationId("inv-current".into());
    // Two resolved writers share the `artifact.json` requirement, but
    // only the superseded one's request carries the durable v2 body —
    // the tracked-slot collision rule reads it — so the promoted
    // foreign manifest is a structural refusal under `inv-stale` and
    // an opaque foreign file under the producing `inv-current`.
    insert_writer(&store, &e, "inv-stale", "rid-stale", InvocationState::Done);
    insert_writer(&store, &e, "inv-current", &rid, InvocationState::Done);
    insert_request(
        &store,
        &w,
        &e,
        "rid-stale",
        InvocationRole::Coding,
        serde_json::json!({}),
    );
    save_v2_request_body(&store, &w, &e, "rid-stale", "inv-stale", &base);
    park_waiting(&store, &e);
    record_artifact_fact(&store, &e, &inv_current, ArtifactFact::Missing, NOW);
    assert_eq!(
        execution(&store, &e).waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the producing writer's missing artifact parked the lane"
    );

    // A tracked slot whose worktree entry is absent, and a foreign
    // bound manifest the pass promotes onto it.
    let sup = Supervisor::new(
        PosixProcessControl,
        root.join("workspaces"),
        vec!["true".into()],
        config(),
    );
    let ws = sup.workspace_of(&w);
    std::fs::create_dir_all(&ws).unwrap();
    git(&ws, &["init", "-b", "main"]);
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("artifact.json"), "repository content\n").unwrap();
    git(&ws, &["add", "artifact.json"]);
    git(&ws, &["commit", "-m", "track artifact.json"]);
    std::fs::remove_file(ws.join("artifact.json")).unwrap();
    let store_dir = ws.join(".artifact-store");
    std::fs::create_dir_all(&store_dir).unwrap();
    std::fs::write(
        store_dir.join("artifact.json"),
        serde_json::json!({
            "format_version": "taisan.worker.artifact/1",
            "worker": "taisan-worker-claude",
            "request_id": "other-execution:inv:0",
            "invocation_id": "inv-foreign",
            "status": "success",
        })
        .to_string(),
    )
    .unwrap();

    // The pass reports the refusal under the superseded Invocation;
    // the producing writer's record decides nothing, the Execution
    // stays on the lane, and the attempt is charged after the
    // reports — in-flight recovery like any other.
    sup.run_recovery(&store, NOW + 1).unwrap();
    let exec = execution(&store, &e);
    assert_eq!(
        exec.state,
        ExecutionState::Waiting,
        "a stale refusal settles nothing for the producing writer: {exec:?}"
    );
    assert_eq!(
        exec.waiting_reason,
        Some(WaitingReason::ArtifactRecovery),
        "the Execution stays on the recovery lane: {exec:?}"
    );
    assert_eq!(
        exec.recovery_attempts_used, 1,
        "a refusal that leaves the Execution on the lane is charged: {exec:?}"
    );
    assert!(
        store
            .transact(|tx| tx.observations_for_execution(&e))
            .unwrap()
            .iter()
            .any(|o| {
                matches!(
                    &o.fact,
                    ObservationFact::Artifact {
                        invocation_id,
                        state: ArtifactFact::Unfulfillable { .. },
                        ..
                    } if invocation_id.0 == "inv-stale"
                )
            }),
        "the refusal was recorded under the superseded Invocation"
    );

    // The stale collision is re-found on every pass; the attempt
    // bound keeps applying until it — not the deadline — prices the
    // loop out.
    sup.run_recovery(&store, NOW + 2).unwrap();
    assert_eq!(
        execution(&store, &e).recovery_attempts_used,
        2,
        "each lane-bound refusal pass keeps consuming the bound"
    );
}

/// A cancel committed while declared verification work is pending
/// does not skip the owned child: the bounded verification run still
/// executes and records its result while the Execution is stopping,
/// and the terminal release comes only afterwards — never while a
/// child could still be running.
#[test]
fn a_cancel_with_pending_verification_accounts_for_the_owned_child_before_release() {
    let root = tmp_root("cancel-verify");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let (w, e, rid) = admit_ex(
        &store,
        "v2-cancel-verify",
        vec![],
        vec![vec!["git".into(), "rev-parse".into(), "HEAD".into()]],
    );
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    poll_to_done(&sup, &store, &rid);

    // Cancel while the acknowledged artifact's declared verification
    // has not run yet: the Execution enters stopping but is not
    // released — the writer proof and the owned child both precede
    // the terminal commit.
    let version = store.transact(|tx| tx.work(&w)).unwrap().unwrap().version;
    let d = handle_command(
        &store,
        &config(),
        &CommandRequest {
            actor: actor(),
            origin: Origin("cli".into()),
            idempotency_key: "v2-cancel-verify-1".into(),
            body: CommandBody::Cancel {
                work_id: w.clone(),
                expected_work_version: version,
                execution_id: None,
            },
        },
        NOW,
    )
    .unwrap();
    assert!(matches!(d, CommandDecision::Accepted { .. }), "{d:?}");
    assert_ne!(
        execution(&store, &e).state,
        ExecutionState::Cancelled,
        "cancel is not an immediate release"
    );

    // The handoff sweep still drives the acknowledged artifact's
    // declared verification — the owned child runs inside its
    // bounded call and its result is recorded as evidence before any
    // release.
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();
    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let aid = format!("{}/artifact.json", inv.id.0);
    let results = store.transact(|tx| tx.verification_results(&aid)).unwrap();
    assert_eq!(results.len(), 1, "the verification child was accounted");
    assert_eq!(
        results[0].result,
        VerificationOutcome::Pass,
        "{:?}",
        results[0]
    );

    // Only now can the Execution settle: the writer was already
    // proven stopped and every owned child is accounted.
    for _ in 0..40 {
        sup.run_once(&store, NOW).unwrap();
        sweep(&store, &config(), NOW).unwrap();
        if execution(&store, &e).state == ExecutionState::Cancelled {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(execution(&store, &e).state, ExecutionState::Cancelled);
    // The recorded verification is final: a later sweep never
    // duplicates the child or its evidence.
    let results = store.transact(|tx| tx.verification_results(&aid)).unwrap();
    assert_eq!(results.len(), 1, "recorded terminal results are final");
}

/// §14.5 bounds the 30 min verification profile by the Execution
/// deadline: the immutable wire `deadline_unix_seconds` clamps the
/// per-command timeout, so a command can never outlive the budget the
/// request granted. A spent deadline bounds the run to zero — the
/// command times out immediately and records `Inconclusive`, the same
/// evidence a real timeout reports, never a pass.
#[test]
fn v2_verification_timeout_is_bounded_by_the_execution_deadline() {
    let root = tmp_root("verify-v2-deadline");
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _newer) = git_source(&root);
    let argv: Vec<Vec<String>> = vec![vec!["sh".into(), "-c".into(), "true".into()]];
    let (_w, _e, rid) = admit_ex(&store, "v2-verify-deadline", vec![], argv);
    let sup = supervisor_v2_argv(
        &root,
        &state_root,
        &src,
        v2_argv("clean-exit", &["--git-commit"]),
    );
    sup.consume_requests(&store, NOW).unwrap();
    drive_to_done(&sup, &store, &rid);
    sup.drive_handoffs_scoped(&store, None, &mut || NOW, None)
        .unwrap();

    let inv = invocation_for(&store, &rid).expect("invocation recorded");
    let row = handoff_row(&store, &inv.id);
    assert_eq!(row.state, HandoffState::Acknowledged, "{row:?}");
    let wire = WorkerRequestV2::parse(&request_body(&store, &rid).canonical_body).unwrap();
    let deadline = wire.budget.deadline_unix_seconds;

    let bounds = |now| {
        workloop_exec::handoff::verification_bounds(&store, &row.artifact_id, now)
            .unwrap()
            .0
    };
    // The request's whole budget remains: the full 30 min profile.
    assert_eq!(bounds(NOW), Duration::from_secs(30 * 60));
    // One second remains: the deadline clamps below the profile.
    assert_eq!(bounds(deadline - 1), Duration::from_secs(1));
    // The deadline is spent: no command may run at all.
    assert_eq!(bounds(deadline), Duration::ZERO);
    assert_eq!(bounds(deadline + 600), Duration::ZERO);
}
