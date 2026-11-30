//! Remote artifact-verification drive contract (#383,
//! `docs/remote-executor.md` §5): a remote-pinned handoff's declared
//! verification argv is driven over the executor transport as a
//! supervisor-authorized `verify/<artifact_id>` request —
//! bind → prepare → start → observe → collect → record →
//! acknowledge — against a scripted `RemoteSessionFactory`.
//!
//! Fixtures prove contracts only: the endpoint is a scripted
//! `RemoteTransport` answering canned receipts — no live deploy, no
//! credentials, no spawned verifier. The coordinator side runs the
//! real `remote_verify::drive` against durable rows and a real git
//! object closure.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::executor::{
    CollectionEntry, EXECUTOR_PROTOCOL_V1, ExecutorCommandV1, ExecutorIdentity, ExecutorLimits,
    ExecutorReceiptV1, HandoffRepository, OperationKind, VERIFY_RESULT_V1_FORMAT,
    VerificationRunRecord, VerifyCommandEvidence, VerifyEnvironmentReport, VerifyResultV1,
    VerifyTaskV1, collection_digest, item_content_digest, verify_argv_digest,
    verify_command_set_digest, verify_environment_digest, verify_result_set_digest,
};
use workloop_core::identity::*;
use workloop_core::placement::{BoundEndpoint, PlacementTarget};
use workloop_core::store::{Effect, Store};
use workloop_core::work::{HostTemplate, WorkloopConfig, admit_queued, handle_command};
use workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID;
use workloop_exec::handoff::{self, HandoffLayout, HandoffSeed, artifact_ref};
use workloop_exec::remote_dispatch::{RemoteDispatch, RemoteDispatchError};
use workloop_exec::remote_driver::{ProtocolDriver, RemoteSessionFactory};
use workloop_exec::remote_reconcile::{RemoteTransport, TransportError};
use workloop_exec::remote_verify::{self, RemoteVerifyDrive};
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;
const INCARNATION: &str = "boot-1";
const EXECUTOR: &str = "executor-a";

// ---------------------------------------------------------------------
// Rig: durable rows plus a real git object closure
// ---------------------------------------------------------------------

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-remote-verify-{tag}-{}-{}",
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

fn repo() -> RepositoryRef {
    RepositoryRef {
        host: HostInstanceId::trusted("fixture"),
        repository: RepositoryId::trusted("repo"),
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
                    host: HostInstanceId::trusted("fixture"),
                    actor: HostActorId::trusted("pub"),
                },
                credential_ref: CredentialRef::trusted("cred"),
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

/// Submit+admit so `works`/`executions` rows exist for FK integrity.
fn admit(
    store: &SqliteStore,
    key: &str,
    verification_argv: Vec<Vec<String>>,
) -> (WorkId, ExecutionId) {
    let req = CommandRequest {
        actor: Actor {
            kind: ActorKind::Human,
            external_id: "op".into(),
        },
        origin: Origin("cli".into()),
        idempotency_key: key.into(),
        body: CommandBody::Submit {
            intent: "produce an artifact".into(),
            sources: vec![],
            constraints: vec![],
            verification_argv,
        },
    };
    let d = handle_command(store, &config(), &req, NOW).unwrap();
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
    assert!(
        store
            .transact(|tx| admit_queued(tx, &config(), &eid, NOW))
            .unwrap()
            .is_some(),
        "execution admitted"
    );
    (work_id, eid)
}

fn done_invocation(eid: &ExecutionId, id: &str) -> Invocation {
    Invocation {
        id: InvocationId(id.into()),
        request_id: format!("{}:inv:0", eid.0),
        execution_id: eid.clone(),
        role: InvocationRole::Coding,
        state: InvocationState::Done,
        process_identity: None,
        required_artifacts: vec![RequiredArtifact {
            kind: "patch".into(),
            path: "artifact.json".into(),
            expected_digest: None,
        }],
        evidence_refs: vec![],
        descendants: vec![],
    }
}

/// One acknowledged, remote-pinned artifact whose produced commit sits
/// under `refs/taisan/artifacts/<aid>` in the layout's repository —
/// the durable shape `remote_verify::drive` binds.
struct Fixture {
    root: PathBuf,
    store: SqliteStore,
    layout: HandoffLayout,
    handoff: ArtifactHandoff,
    seed: HandoffSeed,
    base: String,
    produced: String,
}

fn fixture(tag: &str, argv_set: Vec<Vec<String>>, egress: Vec<String>) -> Fixture {
    let root = tmp_root(tag);
    let store = SqliteStore::in_memory(1).unwrap();
    let (work_id, eid) = admit(&store, &format!("k-{tag}"), argv_set.clone());
    let ws_root = root.join("ws");
    let ws_dir = ws_root.join(format!("ws-{}", work_id.0));
    std::fs::create_dir_all(&ws_dir).unwrap();
    git(&ws_dir, &["init", "-b", "main"]);
    git(&ws_dir, &["config", "user.email", "fixture@example"]);
    git(&ws_dir, &["config", "user.name", "fixture"]);
    std::fs::write(ws_dir.join("seed.txt"), "base").unwrap();
    git(&ws_dir, &["add", "."]);
    git(&ws_dir, &["commit", "-qm", "base"]);
    let base = git(&ws_dir, &["rev-parse", "HEAD"]);
    let branch = format!("work/{}", work_id.0);
    git(&ws_dir, &["checkout", "-qb", &branch]);
    std::fs::write(ws_dir.join("artifact.json"), "{\"ok\":true}").unwrap();
    git(&ws_dir, &["add", "."]);
    git(&ws_dir, &["commit", "-qm", "produced"]);
    let produced = git(&ws_dir, &["rev-parse", "HEAD"]);

    let repository = root.join("artifacts.git");
    git(&root, &["init", "--bare", "artifacts.git"]);

    let invocation = done_invocation(&eid, &format!("inv-{tag}"));
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: invocation.clone(),
            })
        })
        .unwrap();
    let aid = format!("{}/patch", invocation.id.0);
    // The durable artifact ref the bundle builder resolves — the
    // produced commit is pushed under it before any drive runs.
    git(
        &ws_dir,
        &[
            "push",
            repository.to_str().unwrap(),
            &format!("{produced}:{}", artifact_ref(&aid)),
        ],
    );

    let handoff = ArtifactHandoff {
        artifact_id: aid.clone(),
        invocation_id: invocation.id.clone(),
        request_id: invocation.request_id.clone(),
        work_id: work_id.clone(),
        execution_id: eid.clone(),
        base: base.clone(),
        produced: Some(produced.clone()),
        manifest_digest: Some("ab".repeat(32)),
        state: HandoffState::Acknowledged,
        invalid_reason: None,
        attempt: 0,
        verification_placement: Some(VerificationPlacement {
            target: PlacementTarget::Remote,
            executor: EXECUTOR.into(),
        }),
        recorded_seq: 0,
    };
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut row = handoff.clone();
            row.recorded_seq = seq;
            tx.apply(&Effect::UpsertHandoff {
                handoff: row,
                expected_seq: 0,
            })
        })
        .unwrap();

    let layout = HandoffLayout {
        repository: repository.clone(),
        workspace_root: ws_root,
        out_root: root.join("out"),
        state_root: None,
        verification: None,
        verification_placement: PlacementTarget::Remote,
        remote_verification_executor: Some(EXECUTOR.into()),
        remote_verify: None,
    };
    let seed = HandoffSeed {
        invocation,
        base: base.clone(),
        branch_start: String::new(),
        branch,
        work_id,
        verification_argv: argv_set,
        verification_egress_hosts: egress,
    };
    Fixture {
        root,
        store,
        layout,
        handoff,
        seed,
        base,
        produced,
    }
}

fn bound_endpoint(endpoint_id: &str) -> BoundEndpoint {
    BoundEndpoint {
        installation_id: "install-a".into(),
        endpoint_id: endpoint_id.into(),
        kind: "ssh".into(),
        host: "executor.internal".into(),
        port: 22,
        expected_identity_digest: "e".repeat(64),
        endpoint_credential_ref: "env:EXECUTOR_CRED".into(),
        coordinator_credential_ref: "env:COORDINATOR_CRED".into(),
        allowed_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
    }
}

fn limits() -> ExecutorLimits {
    ExecutorLimits {
        max_input_bytes: 64 * 1024 * 1024,
        max_output_bytes: 64 * 1024 * 1024,
        max_item_count: 4096,
        operation_timeout_ms: 120_000,
    }
}

fn drive_with(fixture: &Fixture, driver: Arc<ProtocolDriver>) -> RemoteVerifyDrive {
    RemoteVerifyDrive {
        port: driver as Arc<dyn RemoteDispatch>,
        endpoint: bound_endpoint(EXECUTOR),
        limits: limits(),
        scratch_root: fixture.root.join("io"),
        profile_id: FIXTURE_ISOLATION_PROFILE_ID.into(),
    }
}

fn recorded(fixture: &Fixture) -> HashMap<String, VerificationResult> {
    fixture
        .store
        .transact(|tx| tx.verification_results(&fixture.handoff.artifact_id))
        .unwrap()
        .into_iter()
        .map(|r| (r.requirement.clone(), r))
        .collect()
}

fn runs(fixture: &Fixture) -> Vec<VerificationRunRecord> {
    let mut runs = fixture
        .store
        .transact(|tx| tx.verification_runs_for_artifact(&fixture.handoff.artifact_id))
        .unwrap();
    runs.sort_by_key(|r| r.updated_seq);
    runs
}

fn result_for(fixture: &Fixture, requirement: &str) -> Option<VerificationResult> {
    fixture
        .store
        .transact(|tx| tx.verification_results(&fixture.handoff.artifact_id))
        .unwrap()
        .into_iter()
        .find(|r| r.requirement == requirement)
}

// ---------------------------------------------------------------------
// The scripted transport: one endpoint incarnation answering a fixed
// result script; every command that reached the wire is recorded.
// ---------------------------------------------------------------------

struct Shared {
    script: VecDeque<Value>,
    sent: Vec<ExecutorCommandV1>,
    down: bool,
}

#[derive(Clone)]
struct ScriptedFactory {
    incarnation: Arc<Mutex<String>>,
    shared: Arc<Mutex<Shared>>,
}

impl ScriptedFactory {
    fn up(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        Self::new(script, false)
    }

    fn down() -> (Arc<ProtocolDriver>, Self) {
        Self::new(Vec::new(), true)
    }

    fn new(script: Vec<Value>, down: bool) -> (Arc<ProtocolDriver>, Self) {
        let factory = Self {
            incarnation: Arc::new(Mutex::new(INCARNATION.to_string())),
            shared: Arc::new(Mutex::new(Shared {
                script: script.into(),
                sent: Vec::new(),
                down,
            })),
        };
        let driver = Arc::new(ProtocolDriver::new(Arc::new(factory.clone())));
        (driver, factory)
    }

    fn feed(&self, answers: Vec<Value>) {
        self.shared.lock().unwrap().script.extend(answers);
    }

    /// The endpoint restarts: sessions from here answer under a
    /// different responder incarnation.
    fn restart_as(&self, incarnation: &str) {
        *self.incarnation.lock().unwrap() = incarnation.to_string();
    }

    fn sent(&self) -> Vec<ExecutorCommandV1> {
        self.shared.lock().unwrap().sent.clone()
    }
}

impl RemoteSessionFactory for ScriptedFactory {
    fn open(
        &self,
        _endpoint: &BoundEndpoint,
        _now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError> {
        if self.shared.lock().unwrap().down {
            return Err(RemoteDispatchError::Unavailable {
                detail: "endpoint session refused".into(),
            });
        }
        Ok(Box::new(ScriptedTransport {
            incarnation: self.incarnation.lock().unwrap().clone(),
            capabilities: vec!["artifact_verification".to_string()],
            shared: self.shared.clone(),
        }))
    }
}

struct ScriptedTransport {
    incarnation: String,
    capabilities: Vec<String>,
    shared: Arc<Mutex<Shared>>,
}

fn command_identity(command: &ExecutorCommandV1) -> ExecutorIdentity {
    ExecutorIdentity {
        installation_id: command.installation_id.clone(),
        endpoint_id: command.endpoint_id.clone(),
        endpoint_identity_digest: command.endpoint_identity_digest.clone(),
        bound_incarnation_id: command.bound_incarnation_id.clone(),
        request_id: command.request_id.clone(),
        invocation_id: command.invocation_id.clone(),
        request_digest: command.request_digest.clone(),
    }
}

impl RemoteTransport for ScriptedTransport {
    fn session_incarnation(&self) -> &str {
        &self.incarnation
    }

    fn protocol_version(&self) -> &str {
        EXECUTOR_PROTOCOL_V1
    }

    fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    fn issue_recorded(
        &mut self,
        command: &ExecutorCommandV1,
    ) -> Result<ExecutorReceiptV1, TransportError> {
        let mut shared = self.shared.lock().unwrap();
        shared.sent.push(command.clone());
        match shared.script.pop_front() {
            Some(result) => ExecutorReceiptV1::new(
                command_identity(command),
                self.incarnation.clone(),
                command.operation_id.clone(),
                command.operation_kind,
                command.payload_digest.clone(),
                command.command_digest.clone(),
                result,
            )
            .map_err(|e| TransportError {
                detail: format!("scripted receipt cannot seal: {e}"),
            }),
            // An exhausted script is a transport that stopped
            // answering — the bounded-fault path, not a panic.
            None => Err(TransportError {
                detail: "scripted transport fault".into(),
            }),
        }
    }
}

// ---------------------------------------------------------------------
// Wire result builders (the endpoint's answers)
// ---------------------------------------------------------------------

fn prepared() -> Value {
    json!({"status": "prepared", "prepared_id": "prep-1"})
}

fn started() -> Value {
    json!({
        "status": "started",
        "process": {"evidence_ref": "ev-1", "identity_digest": "f".repeat(64)}
    })
}

fn running() -> Value {
    json!({"status": "running"})
}

fn stopped(incarnation: &str) -> Value {
    json!({
        "status": "stopped",
        "sequence": 1,
        "proof": {
            "incarnation_id": incarnation,
            "manner": "signal",
            "proof_digest": "p".repeat(64),
            "snapshot_digest": "s".repeat(64),
            "proven_at_unix_seconds": NOW,
        },
    })
}

fn acknowledged() -> Value {
    json!({"status": "acknowledged"})
}

/// The URL-safe no-pad base64 the receipt's inline item bodies carry.
fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

/// One `collected` receipt result carrying the `verification.json`
/// item — the collection digest computed exactly as the deployed
/// endpoint computes it.
fn collected(collection_id: &str, evidence: &[u8]) -> Value {
    let entries = vec![CollectionEntry {
        item_id: "verification.json".into(),
        bytes: evidence.len() as u64,
        content_digest: item_content_digest(evidence),
        source: "out/verification.json".into(),
    }];
    json!({
        "status": "collected",
        "collection_id": collection_id,
        "collection_digest": collection_digest(&entries).unwrap(),
        "items": [json!({
            "item_id": "verification.json",
            "path": "verification.json",
            "bytes": evidence.len(),
            "content_digest": item_content_digest(evidence),
            "data_b64": b64(evidence),
            "source": "out/verification.json",
        })],
    })
}

/// A `taisan.executor.verify-result/1` body binding one outcome per
/// declared argv — every digest computed by the same recipe the
/// endpoint's verifier uses.
fn verify_result(
    verification_id: &str,
    artifact_id: &str,
    produced: &str,
    argv_set: &[Vec<String>],
    outcome: &str,
) -> Vec<u8> {
    verify_result_with_env(
        verification_id,
        artifact_id,
        produced,
        argv_set,
        outcome,
        VerifyEnvironmentReport {
            profile_id: FIXTURE_ISOLATION_PROFILE_ID.into(),
            enforcement: "hygiene".into(),
            egress_hosts: vec![],
            toolchain_digest: None,
            cache_digests: vec![],
        },
    )
}

/// The same evidence body under a caller-chosen environment report —
/// the re-binding tests' forged/drifted descriptor.
fn verify_result_with_env(
    verification_id: &str,
    artifact_id: &str,
    produced: &str,
    argv_set: &[Vec<String>],
    outcome: &str,
    environment: VerifyEnvironmentReport,
) -> Vec<u8> {
    let command_set_digest = verify_command_set_digest(argv_set).unwrap();
    let environment_digest = verify_environment_digest(
        &environment,
        artifact_id,
        produced,
        &command_set_digest,
        verification_id,
    )
    .unwrap();
    let results: Vec<VerifyCommandEvidence> = argv_set
        .iter()
        .map(|argv| {
            let tail = format!("{outcome} output");
            VerifyCommandEvidence {
                argv_digest: verify_argv_digest(argv).unwrap(),
                argv: argv.clone(),
                outcome: outcome.into(),
                detail: String::new(),
                exit_code: Some(if outcome == "pass" { 0 } else { 1 }),
                signal: None,
                elapsed_ms: 3,
                output_bytes: tail.len() as u64,
                output_digest: item_content_digest(tail.as_bytes()),
                output_tail: tail,
            }
        })
        .collect();
    let result = VerifyResultV1 {
        format_version: VERIFY_RESULT_V1_FORMAT.into(),
        verification_id: verification_id.into(),
        artifact_id: artifact_id.into(),
        repository: HandoffRepository {
            host: "local".into(),
            repository: artifact_id.into(),
        },
        produced_commit: produced.into(),
        command_set_digest,
        environment,
        environment_digest,
        status: "complete".into(),
        refusal_reason: None,
        result_set_digest: verify_result_set_digest(&results).unwrap(),
        results,
    };
    result.to_canonical_bytes().unwrap()
}

fn drive(fixture: &Fixture, remote: &RemoteVerifyDrive) {
    remote_verify::drive(
        &fixture.store,
        &fixture.layout,
        remote,
        &fixture.handoff,
        &fixture.seed,
        &recorded(fixture),
        NOW,
    )
    .unwrap();
}

// ---------------------------------------------------------------------
// INV-001/INV-002/INV-012 — the bound happy path: one sealed task,
// six bound operations, terminal evidence recorded.
// ---------------------------------------------------------------------

#[test]
fn a_remote_run_binds_prepares_and_lands_terminal_evidence() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("happy", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
        acknowledged(),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.verification_id, verification_id);
    assert_eq!(run.phase, "acknowledged");
    assert_eq!(run.bound_incarnation_id, INCARNATION);
    assert_eq!(run.endpoint_id, EXECUTOR);

    // The wire saw the six bound operations in order — every command
    // names the verify request identity, not an Invocation.
    let sent = factory.sent();
    let kinds: Vec<OperationKind> = sent.iter().map(|c| c.operation_kind).collect();
    assert_eq!(
        kinds,
        vec![
            OperationKind::Prepare,
            OperationKind::Start,
            OperationKind::Observe,
            OperationKind::Collect,
            OperationKind::Acknowledge
        ]
    );
    for command in &sent {
        assert_eq!(command.request_id, verification_id);
        assert_eq!(command.invocation_id, verification_id);
    }

    // The staged request item is the verify task — it re-parses,
    // binds the artifact/produced/argv/environment, and its digest
    // is the request digest every command sealed.
    let items = sent[0].payload["items"].as_array().unwrap();
    let task_item = items.iter().find(|i| i["item_id"] == "request").unwrap();
    let task_bytes = decode_b64(task_item["data_b64"].as_str().unwrap());
    let task = VerifyTaskV1::parse(&task_bytes).unwrap();
    assert_eq!(task.verification_id, verification_id);
    assert_eq!(task.artifact_id, *aid);
    assert_eq!(task.produced_commit, fixture.produced);
    assert_eq!(task.base_commit, fixture.base);
    assert_eq!(task.argv, argv_set);
    assert_eq!(task.environment.profile_id, FIXTURE_ISOLATION_PROFILE_ID);
    assert_eq!(task.digest().unwrap(), sent[0].request_digest);

    // The workspace item is the produced object closure — a real git
    // bundle naming the artifact ref.
    let bundle_item = items
        .iter()
        .find(|i| i["item_id"] == "source-bundle")
        .unwrap();
    let bundle = decode_b64(bundle_item["data_b64"].as_str().unwrap());
    let bundle_path = fixture.root.join("staged.bundle");
    std::fs::write(&bundle_path, &bundle).unwrap();
    let listed = git(&fixture.root, &["ls-remote", bundle_path.to_str().unwrap()]);
    let resolved = listed
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let (sha, name) = (parts.next()?, parts.next()?);
            (name == artifact_ref(aid)).then_some(sha)
        })
        .unwrap_or_default();
    assert_eq!(resolved, fixture.produced.as_str());

    // Terminal evidence landed: Pass under the reported environment
    // digest — never the placement marker.
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Pass));
    assert_eq!(result.argv, argv_set[0]);
    assert_eq!(result.produced, fixture.produced);
    let parsed = VerifyResultV1::parse(&evidence, 64).unwrap();
    assert_eq!(result.environment_digest, parsed.environment_digest);

    let _ = std::fs::remove_dir_all(&fixture.root);
}

/// URL-safe no-pad base64 decode for fixture-side assertions.
fn decode_b64(text: &str) -> Vec<u8> {
    let mut table = [255u8; 256];
    for (i, b) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*b as usize] = i as u8;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n |= (table[c as usize] as u32) << (18 - 6 * i);
        }
        let pad = 4 - chunk.len();
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    out
}

/// Terminal evidence is final: a requirement already holding a Pass
/// for this argv and produced is never re-driven — the next pass
/// sends nothing.
#[test]
fn settled_requirements_are_never_re_driven() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("settled", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
        acknowledged(),
    ]);
    let remote = drive_with(&fixture, driver);
    drive(&fixture, &remote);
    assert!(matches!(
        result_for(&fixture, "verification_argv[0]").unwrap().result,
        VerificationOutcome::Pass
    ));

    // The settled requirement owes nothing: a second pass never even
    // opens the session (the factory is already drained anyway).
    drive(&fixture, &remote);
    let sent = factory.sent();
    assert_eq!(sent.len(), 5, "no further command reached the wire");
    assert_eq!(runs(&fixture).len(), 1, "no second attempt is minted");
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// INV-003 — a transport fault mid-drive leaves the run resumable:
// the next pass mints a fresh operation id, never a conflicting replay.
// ---------------------------------------------------------------------

#[test]
fn a_faulted_send_resumes_under_a_fresh_operation_id() {
    let argv_set = vec![vec!["make".to_string(), "check".to_string()]];
    let fixture = fixture("replay", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");

    // Pass 1: prepare lands, then the wire goes silent mid-start.
    let (driver, factory) = ScriptedFactory::up(vec![prepared()]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "prepared");

    // Pass 2: the same run resumes — the start re-mints under a fresh
    // operation id, then the drive completes.
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    factory.feed(vec![
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
        acknowledged(),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "acknowledged");
    let sent = factory.sent();
    let starts: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Start)
        .collect();
    assert_eq!(
        starts.len(),
        2,
        "the faulted start never reached the wire's answer"
    );
    assert_eq!(starts[0].operation_id, format!("{verification_id}:start:1"));
    assert_eq!(starts[1].operation_id, format!("{verification_id}:start:2"));
    assert_eq!(
        starts[0].request_digest, starts[1].request_digest,
        "the request content is byte-identical across the re-minted op id"
    );
    assert!(matches!(
        result_for(&fixture, "verification_argv[0]").unwrap().result,
        VerificationOutcome::Pass
    ));

    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// INV-011 — an endpoint restart loses the bound run: its possibly-live
// verifier's evidence is never adopted; a fresh attempt mints under a
// new verification identity.
// ---------------------------------------------------------------------

#[test]
fn a_foreign_incarnation_loses_the_bound_run_and_mints_a_new_identity() {
    let argv_set = vec![vec!["cargo".to_string(), "build".to_string()]];
    let fixture = fixture("incarnation", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;

    // Pass 1: the run starts under inc-1 and stays running.
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), running()]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    assert_eq!(runs(&fixture).pop().unwrap().phase, "started");

    // The endpoint restarts. The next session answers under inc-2 —
    // run 1 is lost, and a fresh attempt mints as verify/<aid>/1.
    factory.restart_as("boot-2");
    let v2_id = format!("verify/{aid}/1");
    let evidence = verify_result(&v2_id, aid, &fixture.produced, &argv_set, "pass");
    factory.feed(vec![
        prepared(),
        started(),
        stopped("boot-2"),
        collected("col-2", &evidence),
        acknowledged(),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));

    let all = runs(&fixture);
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].verification_id, format!("verify/{aid}"));
    assert_eq!(all[0].phase, "lost");
    assert_eq!(all[1].verification_id, v2_id);
    assert_eq!(all[1].phase, "acknowledged");
    assert_eq!(all[1].bound_incarnation_id, "boot-2");

    // The lost run's never-adopted evidence: the recorded row is the
    // second run's Pass under its own verification identity.
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Pass));
    let parsed = VerifyResultV1::parse(&evidence, 64).unwrap();
    assert_eq!(result.environment_digest, parsed.environment_digest);
    assert_eq!(parsed.verification_id, v2_id);

    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// INV-012 — a refused prepare: the run goes terminal and every
// unsettled requirement records one bounded Inconclusive naming the
// bound executor — never a fabricated environment.
// ---------------------------------------------------------------------

#[test]
fn a_refused_prepare_records_bounded_inconclusive() {
    let argv_set = vec![
        vec!["cargo".to_string(), "test".to_string()],
        vec!["cargo".to_string(), "clippy".to_string()],
    ];
    let fixture = fixture("refused", argv_set, vec![]);
    let (driver, factory) = ScriptedFactory::up(vec![json!({
        "status": "refused",
        "reason": "capability_missing",
        "diagnostic": "endpoint lacks artifact_verification",
    })]);
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let marker = handoff::placement_bound_marker(EXECUTOR);
    for i in 0..2 {
        let result = result_for(&fixture, &format!("verification_argv[{i}]")).unwrap();
        assert!(matches!(result.result, VerificationOutcome::Inconclusive));
        assert_eq!(result.environment_digest, marker);
        assert!(
            result.output.contains("capability_missing")
                || result.output.contains("terminated unproven"),
            "the recorded output names the bounded refusal: {}",
            result.output
        );
    }
    // One prepare reached the wire; nothing else was issued.
    assert_eq!(factory.sent().len(), 1);
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// Placement is the row's pin: a live run bound to another executor is
// never retargeted to the configured endpoint — it stays pending.
// ---------------------------------------------------------------------

#[test]
fn a_run_pinned_to_another_executor_is_never_retargeted() {
    let argv_set = vec![vec!["true".to_string()]];
    let fixture = fixture("retarget", argv_set, vec![]);
    let aid = &fixture.handoff.artifact_id;
    fixture
        .store
        .transact(|tx| {
            tx.apply(&Effect::UpsertVerificationRun {
                run: run_row(aid, "executor-b", "boot-9", "started"),
                expected_seq: 0,
            })
        })
        .unwrap();

    // Even with the endpoint down, a mismatched pin never reaches the
    // session call — the drive answers to the row, not the config.
    let (driver, factory) = ScriptedFactory::down();
    drive(&fixture, &drive_with(&fixture, driver));
    assert!(factory.sent().is_empty());
    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.endpoint_id, "executor-b");
    assert_eq!(run.phase, "started");
    let _ = std::fs::remove_dir_all(&fixture.root);
}

/// A durable run row seeded at a chosen phase/endpoint.
fn run_row(aid: &str, endpoint: &str, incarnation: &str, phase: &str) -> VerificationRunRecord {
    VerificationRunRecord {
        verification_id: format!("verify/{aid}"),
        artifact_id: aid.into(),
        endpoint_id: endpoint.into(),
        bound_incarnation_id: incarnation.into(),
        endpoint_identity_digest: "e".repeat(64),
        protocol_version: EXECUTOR_PROTOCOL_V1.into(),
        capabilities_digest: "c".repeat(64),
        launch_config_digest: "l".repeat(64),
        request_digest: "r".repeat(64),
        deadline_unix_seconds: NOW + 3600,
        phase: phase.into(),
        stop_intent: false,
        collection_body: None,
        collection_digest: None,
        detail: None,
        updated_seq: 0,
    }
}

// ---------------------------------------------------------------------
// Evidence binds before it records: a collected body naming a foreign
// artifact is a refused run, not evidence.
// ---------------------------------------------------------------------

#[test]
fn evidence_naming_a_foreign_artifact_is_refused() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("foreign-evidence", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    // The evidence answers a different artifact's verification.
    let evidence = verify_result(
        &verification_id,
        "other-artifact",
        &fixture.produced,
        &argv_set,
        "pass",
    );
    let (driver, _factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(
        result.environment_digest,
        handoff::placement_bound_marker(EXECUTOR)
    );
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// The attempt bound: three spent attempts leave the pending markers
// standing — verification never retries forever.
// ---------------------------------------------------------------------

#[test]
fn the_attempt_bound_leaves_pending_markers() {
    let argv_set = vec![vec!["true".to_string()]];
    let fixture = fixture("bound", argv_set, vec![]);
    let aid = &fixture.handoff.artifact_id;
    for attempt in 0..3usize {
        let mut row = run_row(aid, EXECUTOR, INCARNATION, "refused");
        row.verification_id = if attempt == 0 {
            format!("verify/{aid}")
        } else {
            format!("verify/{aid}/{attempt}")
        };
        fixture
            .store
            .transact(|tx| {
                tx.apply(&Effect::UpsertVerificationRun {
                    run: row.clone(),
                    expected_seq: 0,
                })
            })
            .unwrap();
    }

    let (driver, factory) = ScriptedFactory::down();
    drive(&fixture, &drive_with(&fixture, driver));
    assert!(factory.sent().is_empty());
    assert_eq!(runs(&fixture).len(), 3, "no fourth attempt is minted");
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// The staged bundle bound: an artifact closure larger than the
// inline-item bound refuses before a byte is staged — no prepare is
// minted, no memory-bound read happens, and the deterministic refusal
// never spends a second attempt identity.
// ---------------------------------------------------------------------

#[test]
fn an_oversized_source_bundle_is_refused_before_staging() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("oversize", argv_set, vec![]);
    let aid = fixture.handoff.artifact_id.clone();

    // Re-anchor the artifact ref at a produced commit whose object
    // closure exceeds the 448 KiB staged-item bound.
    let ws_dir = fixture
        .root
        .join("ws")
        .join(format!("ws-{}", fixture.handoff.work_id.0));
    // Incompressible content — a compressible blob would shrink the
    // bundle back under the bound.
    let mut state = 0x9e3779b9u64;
    let big: Vec<u8> = (0..600 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        })
        .collect();
    std::fs::write(ws_dir.join("big.bin"), big).unwrap();
    git(&ws_dir, &["add", "."]);
    git(&ws_dir, &["commit", "-qm", "big"]);
    let produced = git(&ws_dir, &["rev-parse", "HEAD"]);
    git(
        &ws_dir,
        &[
            "push",
            "-f",
            fixture.layout.repository.to_str().unwrap(),
            &format!("{produced}:{}", artifact_ref(&aid)),
        ],
    );
    let current = fixture
        .store
        .transact(|tx| tx.artifact_handoff(&aid))
        .unwrap()
        .unwrap();
    fixture
        .store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut row = current.clone();
            row.produced = Some(produced.clone());
            row.recorded_seq = seq;
            tx.apply(&Effect::UpsertHandoff {
                handoff: row,
                expected_seq: current.recorded_seq,
            })
        })
        .unwrap();
    let mut handoff = fixture.handoff.clone();
    handoff.produced = Some(produced);
    let fixture = Fixture { handoff, ..fixture };

    let (driver, factory) = ScriptedFactory::up(Vec::new());
    drive(&fixture, &drive_with(&fixture, driver));

    // The run refused before any prepare minted — nothing reached the
    // wire.
    assert!(factory.sent().is_empty(), "no operation was issued");
    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let detail: Value = serde_json::from_str(run.detail.as_deref().unwrap()).unwrap();
    let note = detail["note"].as_str().unwrap();
    assert!(
        note.contains("exceeds the staged-item bound"),
        "the refusal names the bound: {note}"
    );
    let marker = handoff::placement_bound_marker(EXECUTOR);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(result.environment_digest, marker);

    // The deterministic refusal never mints a second attempt — the
    // identical task would refuse identically.
    drive(
        &fixture,
        &drive_with(&fixture, ScriptedFactory::up(Vec::new()).0),
    );
    assert_eq!(runs(&fixture).len(), 1, "no second attempt is minted");
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// Environment re-binding (review FIND-002): evidence reporting an
// egress set other than the task's declared set is a refused run, not
// evidence.
// ---------------------------------------------------------------------

#[test]
fn evidence_reporting_foreign_egress_invalidates_the_record() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("foreign-egress", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    // The evidence reports an egress host the task never declared.
    let evidence = verify_result_with_env(
        &verification_id,
        aid,
        &fixture.produced,
        &argv_set,
        "pass",
        VerifyEnvironmentReport {
            profile_id: FIXTURE_ISOLATION_PROFILE_ID.into(),
            enforcement: "hygiene".into(),
            egress_hosts: vec!["unlisted.example".into()],
            toolchain_digest: None,
            cache_digests: vec![],
        },
    );
    let (driver, _factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(
        result.environment_digest,
        handoff::placement_bound_marker(EXECUTOR)
    );
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// The pre-start deadline guard (review FIND-006): a run the endpoint
// never starts — a persistently faulting prepare — refuses once its
// authorized window elapses instead of retrying forever.
// ---------------------------------------------------------------------

#[test]
fn a_stuck_prepare_does_not_retry_forever() {
    let argv_set = vec![vec!["make".to_string(), "check".to_string()]];
    let fixture = fixture("stuck", argv_set, vec![]);

    // Pass 1: the wire is silent — the prepare mint persists but no
    // receipt ever lands, so the run stays `bound`.
    let (driver, factory) = ScriptedFactory::up(Vec::new());
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    assert_eq!(runs(&fixture).pop().unwrap().phase, "bound");

    // The deadline elapses: the next pass refuses the run rather than
    // minting another prepare.
    let deadline = runs(&fixture).pop().unwrap().deadline_unix_seconds;
    remote_verify::drive(
        &fixture.store,
        &fixture.layout,
        &drive_with(&fixture, driver),
        &fixture.handoff,
        &fixture.seed,
        &recorded(&fixture),
        deadline + 1,
    )
    .unwrap();

    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let detail: Value = serde_json::from_str(run.detail.as_deref().unwrap()).unwrap();
    assert!(
        detail["note"]
            .as_str()
            .unwrap()
            .contains("deadline elapsed"),
        "the refusal names the elapsed window"
    );
    // Exactly one prepare mint ever reached the wire — the retry loop
    // is bounded by the deadline, not by the attempt counter.
    let prepares = factory
        .sent()
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Prepare)
        .count();
    assert_eq!(prepares, 1);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// Evidence replay (review FIND-005): a faulted acknowledge leaves the
// run `collected` — the next pass re-derives the same evidence rows
// and must not duplicate them.
// ---------------------------------------------------------------------

#[test]
fn a_retried_acknowledge_does_not_duplicate_evidence() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("ack-retry", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    // An inconclusive outcome: Pass/Fail rows were already dedup
    // keys, this exercises the identical-row replay path.
    let evidence = verify_result(
        &verification_id,
        aid,
        &fixture.produced,
        &argv_set,
        "inconclusive",
    );

    // Pass 1: collection lands, the acknowledge mint faults — the run
    // holds durable evidence but never tombstoned.
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-1", &evidence),
    ]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    assert_eq!(runs(&fixture).pop().unwrap().phase, "collected");
    let rows_after_collect = fixture
        .store
        .transact(|tx| tx.verification_results(aid))
        .unwrap()
        .len();
    assert_eq!(rows_after_collect, 1);

    // Pass 2: evidence re-derives — the identical row is a replay,
    // not a second record — then the acknowledge lands.
    factory.feed(vec![acknowledged()]);
    drive(&fixture, &drive_with(&fixture, driver));
    assert_eq!(runs(&fixture).pop().unwrap().phase, "acknowledged");
    let rows = fixture
        .store
        .transact(|tx| tx.verification_results(aid))
        .unwrap();
    assert_eq!(
        rows.len(),
        1,
        "a retried record lands no duplicate evidence rows"
    );
    assert!(matches!(rows[0].result, VerificationOutcome::Inconclusive));
    let _ = std::fs::remove_dir_all(&fixture.root);
}
