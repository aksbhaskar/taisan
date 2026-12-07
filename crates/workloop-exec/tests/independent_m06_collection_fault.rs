//! Independent counterexample tests for PR #661 (issue #660),
//! Priority B — Collection Failure and Recovery (M06).
//!
//! The bounded fix batch routes `failed`/`unavailable` classification
//! so it does not depend on invariant-set resolution — but
//! `report_v2::collect` still runs `resolve_invariant_set(...)?`
//! BEFORE `classify_report` for every `TaskBody::InvariantCheck`
//! report whose bytes are present. `resolve_invariant_set` maps only
//! `BodyError::Unavailable` to `Ok(None)`; a catalogue `Corrupt`
//! (bytes that no longer recompute to the content identity) or any
//! `Fault` propagates as `ExecError::Fault` and aborts collection
//! before the report is classified at all.
//!
//! These tests put a legitimate `--report-mode failed` report on disk
//! for a dispatched InvariantCheck, corrupt the retained
//! `bodies/invariant-set/<digest>` body between launch and collection,
//! and observe:
//!
//! 1. `collect` returns `Err(ExecError::Fault)` — the legitimate
//!    `WorkerReport { Failure }` fact is never produced.
//! 2. The invocation stays in `pending_report_invocations`, so the
//!    deferred sweep re-attempts it every pass.
//! 3. Every `run_once` pass returns the identical `Err` — the sweep's
//!    `?` aborts the phase and there is no per-invocation bound on the
//!    repeated fault (the remote driver's per-binding
//!    `reconcile.faults` path is a separate, better-isolated route).
//!
//! A control arm proves the same report records cleanly when the CAS
//! body is intact.

use std::path::{Path, PathBuf};
use std::time::Duration;

use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::observation::{ArtifactFact, Observation, ObservationFact, ProcessStateFact};
use workloop_core::store::{Effect, Store};
use workloop_core::work::{
    HostTemplate, WorkloopConfig, admit_queued, handle_command, handle_observation,
};
use workloop_core::worker_v2::*;
use workloop_exec::bodies::BodyStore;
use workloop_exec::handoff::{HandoffLayout, artifact_ref};
use workloop_exec::request_v2::{
    InvariantSetConfig, V2BudgetBounds, V2Dispatch, invocation_io_root,
};
use workloop_exec::supervisor::{PosixProcessControl, Supervisor};
use workloop_exec::workspace::RepositorySource;
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-m06-{}-{}-{}",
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
        declared_capabilities: std::collections::BTreeSet::from([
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

fn admit_ex_cfg(
    store: &SqliteStore,
    key: &str,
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
                sources: vec![],
                constraints: vec![],
                verification_argv: vec![],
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
    let admitted = store
        .transact(|tx| admit_queued(tx, &cfg, &eid, NOW))
        .unwrap();
    assert!(admitted.is_some(), "execution admitted");
    let request_id = format!("{}:inv:0", eid.0);
    (work_id, eid, request_id)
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
            let exec = tx.execution(execution_id)?.expect("execution exists");
            let mut next = exec.clone();
            next.invocations_used += 1;
            tx.apply(&Effect::UpdateExecution {
                execution: next,
                expected_state: exec.state.clone(),
            })?;
            Ok(())
        })
        .unwrap();
}

/// The durable predecessor every follow-on role binds — identical to
/// the dispatch test rig's `done_writer_with_handoff`.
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

fn invocation_for(store: &SqliteStore, request_id: &str) -> Option<Invocation> {
    store
        .transact(|tx| tx.invocation_for_request(request_id))
        .unwrap()
}

fn request_body(store: &SqliteStore, request_id: &str) -> WorkerRequestBody {
    store
        .transact(|tx| tx.worker_request_body(request_id))
        .unwrap()
        .unwrap_or_else(|| panic!("no durable v2 body for {request_id}"))
}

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

fn wait_for(mut cond: impl FnMut() -> bool, what: &str) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

/// One dispatched InvariantCheck whose fixture worker wrote its
/// report; the process gate is satisfied by recorded observations so
/// `collect` is ready. Returns everything the scenarios need.
struct IcRig {
    root: PathBuf,
    state_root: PathBuf,
    store: SqliteStore,
    sup: Supervisor<PosixProcessControl>,
    execution_id: ExecutionId,
    invocation: Invocation,
    request: InvocationRequest,
    set_path: PathBuf,
}

fn dispatch_ic(tag: &str, argv: Vec<String>) -> IcRig {
    dispatch_ic_cap(tag, argv, 1)
}

fn dispatch_ic_cap(tag: &str, argv: Vec<String>, capacity: u32) -> IcRig {
    let root = tmp_root(tag);
    let state_root = root.join("state");
    std::fs::create_dir_all(&state_root).unwrap();
    let store = SqliteStore::in_memory(capacity).unwrap();
    let (src, base, produced) = git_source(&root);
    let (w, e, rid0) = admit_ex_cfg(&store, &format!("m06-{tag}"), &config());
    let sup = supervisor_v2_argv(&root, &state_root, &src, argv);
    let artifact_id = done_writer_with_handoff(&store, &w, &e, &rid0, &base, &produced);
    publish_predecessor(&layout(&root), &src, &artifact_id, &produced);
    std::fs::create_dir_all(sup.workspace_of(&w)).unwrap();
    let rid = format!("{}:inv:1", e.0);
    insert_request(
        &store,
        &w,
        &e,
        &rid,
        InvocationRole::InvariantCheck,
        serde_json::json!({"required_artifacts": []}),
    );
    sup.consume_requests(&store, NOW).unwrap();
    let invocation = invocation_for(&store, &rid).expect("ic invocation recorded");
    let request = store
        .transact(|tx| tx.request(&rid))
        .unwrap()
        .expect("ic request recorded");
    // The durable request body names the set the collect path resolves.
    let body = request_body(&store, &rid);
    let wire = WorkerRequestV2::parse(&body.canonical_body).expect("durable body parses");
    let TaskBody::InvariantCheck { invariant_set, .. } = &wire.task else {
        panic!("ic request body is not an InvariantCheck task")
    };
    let set_path = state_root
        .join("bodies")
        .join("invariant-set")
        .join(&invariant_set.digest);
    assert!(
        set_path.is_file(),
        "the approved set body is retained in the CAS: {}",
        set_path.display()
    );
    let io_dir = invocation_io_root(&root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&invocation.id.0));
    wait_for(
        || io_dir.join("out").join("report.json").is_file(),
        "report.json on disk",
    );
    record_required_process_observations(&store, &w, &e, &invocation);
    IcRig {
        root,
        state_root,
        store,
        sup,
        execution_id: e,
        invocation,
        request,
        set_path,
    }
}

fn corrupt_set_body(set_path: &Path) {
    let bytes = std::fs::read(set_path).unwrap();
    assert!(
        !bytes.is_empty(),
        "the retained set body is a real CAS object"
    );
    // Flip bytes without changing length semantics: any rewrite that
    // no longer recomputes to the catalogue identity is `Corrupt`.
    std::fs::write(set_path, b"corrupt-invariant-set").unwrap();
}

fn collect(rig: &IcRig) -> Result<Option<ObservationFact>, workloop_exec::supervisor::ExecError> {
    let bodies = BodyStore::new(rig.state_root.clone());
    workloop_exec::report_v2::collect(
        &rig.store,
        Some(&bodies),
        &rig.root.join("ws"),
        &rig.invocation,
        &rig.request,
        NOW,
    )
}

fn pending_contains(store: &SqliteStore, invocation: &Invocation) -> bool {
    store
        .transact(|tx| tx.pending_report_invocations())
        .unwrap()
        .iter()
        .any(|i| i.id == invocation.id)
}

// === Control arm =====================================================

/// Control: with the CAS intact, the same `failed` report records a
/// `WorkerReport { Failure }` fact — the report itself is legitimate
/// and the collection path works.
#[test]
fn m06_control_failure_report_records_when_set_intact() {
    let rig = dispatch_ic(
        "control",
        v2_argv("clean-exit", &["--report-mode", "failed"]),
    );
    let fact = collect(&rig)
        .unwrap()
        .expect("an intact set collects the failure report");
    let ObservationFact::WorkerReport { classification, .. } = &fact else {
        panic!("expected WorkerReport, got {fact:?}")
    };
    assert_eq!(
        *classification,
        ReportClassification::Failure {
            code: "internal_error".into()
        },
        "the fixture's failed report classifies as a typed failure"
    );
}

// === M06 counterexample =============================================

/// THE CONTRACT UNDER TEST: a legitimate `failed` report is recorded
/// regardless of invariant-set resolution (the fix's own decision
/// table: Failure/Unavailable do not depend on set resolution).
///
/// The set body is corrupted between launch and collection. This is
/// the counterexample: if `resolve_invariant_set(...)?` still aborts
/// collection before the report is classified, this test FAILS — the
/// typed fault reaches past the point where the report could be
/// recorded, and the invariant-set fault is not "unverifiable
/// coverage" but a pass-aborting error for a report that never needed
/// the set.
#[test]
fn m06_failure_report_is_recorded_despite_corrupt_set_body() {
    let rig = dispatch_ic(
        "corrupt",
        v2_argv("clean-exit", &["--report-mode", "failed"]),
    );
    corrupt_set_body(&rig.set_path);
    let fact = collect(&rig)
        .expect("a hard set fault must not abort recording a failure report")
        .expect("the failure report produces a WorkerReport fact");
    let ObservationFact::WorkerReport { classification, .. } = &fact else {
        panic!("expected WorkerReport, got {fact:?}")
    };
    assert_eq!(
        *classification,
        ReportClassification::Failure {
            code: "internal_error".into()
        },
    );
}

/// THE CONTRACT UNDER TEST (judgment arm): an approved set that
/// cannot resolve is *unverifiable coverage* — the report classifies
/// `Invalid { report.unverifiable }` and the fact is RECORDED, per
/// the same decision table that maps soft set absence (`Unavailable`)
/// to that class. A CAS `Corrupt` is a harder fault than `Unavailable`
/// but must land on the same classification, never an unrecorded
/// pass-aborting error — today the `?` skips classification entirely
/// and this test fails.
#[test]
fn m06_judgment_report_classifies_unverifiable_on_corrupt_set_body() {
    let rig = dispatch_ic(
        "corrupt-judgment",
        v2_argv("clean-exit", &["--report-mode", "inconclusive"]),
    );
    corrupt_set_body(&rig.set_path);
    let fact = collect(&rig)
        .expect("a hard set fault must not abort collection of a judgment report")
        .expect("the judgment report produces a WorkerReport fact");
    let ObservationFact::WorkerReport { classification, .. } = &fact else {
        panic!("expected WorkerReport, got {fact:?}")
    };
    let ReportClassification::Invalid { reasons } = classification else {
        panic!("expected Invalid classification, got {classification:?}")
    };
    assert!(
        reasons.iter().any(|r| r.contains("unverifiable")),
        "unverifiable coverage is the recorded class: {reasons:?}"
    );
}

/// Soft absence arm of the same contract: a missing set body — the
/// catalogue row's file reclaimed or never written — is `Unavailable`
/// soft absence, the same `report.unverifiable` class the resolved-
/// `None` path already records. A `failed` report records
/// identically; the set is never consulted for it either.
#[test]
fn m06_reports_record_despite_missing_set_body() {
    for (tag, mode, expect_failure) in [
        ("missing-failure", "failed", true),
        ("missing-judgment", "inconclusive", false),
    ] {
        let rig = dispatch_ic(tag, v2_argv("clean-exit", &["--report-mode", mode]));
        // Reclaim the retained body — the catalogue row stays
        // `present`, the file's absence resolves as `Unavailable`.
        std::fs::remove_file(&rig.set_path).unwrap();
        let fact = collect(&rig)
            .expect("a missing set body must not abort collection")
            .expect("the report produces a WorkerReport fact");
        let ObservationFact::WorkerReport { classification, .. } = &fact else {
            panic!("expected WorkerReport, got {fact:?}")
        };
        if expect_failure {
            assert!(
                matches!(classification, ReportClassification::Failure { .. }),
                "{tag}: a legitimate failure records regardless of set state: {classification:?}"
            );
        } else {
            let ReportClassification::Invalid { reasons } = classification else {
                panic!("{tag}: expected Invalid, got {classification:?}")
            };
            assert!(
                reasons.iter().any(|r| r.contains("unverifiable")),
                "{tag}: unverifiable coverage is the recorded class: {reasons:?}"
            );
        }
    }
}

/// An `unavailable` report — the check could not run — is the third
/// non-judgment class: it records regardless of the set's state,
/// including a corrupt body.
#[test]
fn m06_unavailable_report_records_despite_corrupt_set_body() {
    let rig = dispatch_ic(
        "unavailable",
        v2_argv("clean-exit", &["--report-mode", "unavailable"]),
    );
    corrupt_set_body(&rig.set_path);
    let fact = collect(&rig)
        .expect("a corrupt set must not abort an unavailable report")
        .expect("the report produces a WorkerReport fact");
    assert!(
        matches!(
            fact,
            ObservationFact::WorkerReport {
                classification: ReportClassification::Unavailable,
                ..
            }
        ),
        "unavailable records its own class: {fact:?}"
    );
}

/// BOUNDED RECOVERY under the M06 contract — this test's original
/// (preserved verbatim alongside this file's history and described
/// here for audit) characterized the defect: `collect` returned the
/// identical `Err(ExecError::Fault)` on every pass, the invocation
/// never left `pending_report_invocations`, and the sweep's `?`
/// aborted the phase so siblings queued behind it forever.
///
/// The fixed contract: the per-body fault is recorded once — the
/// `failed` report never needed the set — and the invocation leaves
/// the retry set durably, so repeated passes neither re-attempt the
/// fault nor wedge sibling work.
#[test]
fn m06_corrupt_set_body_collection_is_bounded() {
    let rig = dispatch_ic("wedge", v2_argv("clean-exit", &["--report-mode", "failed"]));
    corrupt_set_body(&rig.set_path);

    // One pass records the legitimate failure report — the corrupt
    // set is never consulted for a non-judgment status.
    rig.sup
        .run_once(&rig.store, NOW)
        .expect("a corrupt set body no longer wedges the pass");
    let facts = report_facts(&rig.store, &rig.execution_id);
    assert_eq!(facts.len(), 1, "one terminal WorkerReport fact: {facts:?}");
    assert!(
        matches!(
            facts[0],
            ObservationFact::WorkerReport {
                classification: ReportClassification::Failure { .. },
                ..
            }
        ),
        "the failure report records despite the corrupt set: {:?}",
        facts[0]
    );
    assert!(
        !pending_contains(&rig.store, &rig.invocation),
        "the recorded fact resolves the report slot — the invocation leaves the retry set"
    );

    // Repeated passes are quiet: no repeated fault, no duplicated
    // fact, and a supervisor rebuilt over the same durable state —
    // the restart case — stays bounded identically.
    for pass in 1..=3 {
        rig.sup
            .run_once(&rig.store, NOW)
            .unwrap_or_else(|e| panic!("pass {pass} must not re-fault: {e:?}"));
        assert_eq!(
            report_facts(&rig.store, &rig.execution_id).len(),
            1,
            "pass {pass}: the identical fault is never re-recorded"
        );
    }
    let restarted = supervisor_v2_argv(
        &rig.root,
        &rig.state_root,
        &rig.root.join("source"),
        v2_argv("clean-exit", &["--report-mode", "failed"]),
    );
    restarted
        .run_once(&rig.store, NOW)
        .expect("a restarted supervisor inherits the bounded state");
    assert_eq!(
        report_facts(&rig.store, &rig.execution_id).len(),
        1,
        "restart: the recorded fact still owns the slot"
    );
}

/// Sibling isolation: a corrupt set body on one execution's check
/// never wedges a sibling execution's collection — the corrupt
/// invocation records its terminal class and the sibling's report
/// lands in the same pass. Under the defect, the corrupt
/// invocation's `Err` aborted the sweep before the sibling was
/// reached, and the pass itself failed.
#[test]
fn m06_corrupt_set_body_does_not_block_sibling_collection() {
    let rig = dispatch_ic_cap(
        "sibling",
        v2_argv("clean-exit", &["--report-mode", "inconclusive"]),
        2,
    );
    // A second execution in the same store and workspace: its
    // admitted `:inv:0` coding request launches for real, and its
    // `success` report needs no invariant set at all — the strongest
    // non-interference arm.
    let (w2, e2, rid2) = admit_ex_cfg(&rig.store, "m06-sibling-b", &config());
    rig.sup.consume_requests(&rig.store, NOW).unwrap();
    let sibling = invocation_for(&rig.store, &rid2).expect("sibling invocation recorded");
    let io_dir2 = invocation_io_root(&rig.root.join("ws"))
        .join(workloop_exec::isolation::sanitize_key(&sibling.id.0));
    wait_for(
        || io_dir2.join("out").join("report.json").is_file(),
        "sibling report.json on disk",
    );
    record_required_process_observations(&rig.store, &w2, &e2, &sibling);
    corrupt_set_body(&rig.set_path);

    rig.sup
        .run_once(&rig.store, NOW)
        .expect("one invocation's corrupt set never aborts the sweep");
    let broken = report_facts(&rig.store, &rig.execution_id);
    assert_eq!(
        broken.len(),
        1,
        "the corrupt-set judgment records its unverifiable class"
    );
    assert!(
        matches!(
            broken[0],
            ObservationFact::WorkerReport {
                classification: ReportClassification::Invalid { .. },
                ..
            }
        ),
        "{broken:?}"
    );
    let sib = report_facts(&rig.store, &e2);
    assert_eq!(sib.len(), 1, "the sibling's report lands in the same pass");
    assert!(
        matches!(
            &sib[0],
            ObservationFact::WorkerReport {
                classification: ReportClassification::Invalid { reasons },
                ..
            } if reasons.iter().all(|r| r.starts_with("report.malformed"))
        ),
        "the sibling's report classifies on its own evidence — `malformed` \
         (inconclusive is not a Coding status), never the corrupt set's \
         `unverifiable`: {sib:?}"
    );
    assert!(
        !pending_contains(&rig.store, &rig.invocation) && !pending_contains(&rig.store, &sibling),
        "both report slots resolve — nothing stays in the retry set"
    );
}
