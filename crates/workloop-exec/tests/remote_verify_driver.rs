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
    CollectionEntry, EXECUTOR_PROTOCOL_V1, ExecutorChunkV1, ExecutorCommandV1, ExecutorIdentity,
    ExecutorLimits, ExecutorReceiptV1, ExecutorTransferV1, HandoffRepository, OperationKind,
    TransferItemV1, VERIFY_RESULT_V1_FORMAT, VerificationRunRecord, VerifyCommandEvidence,
    VerifyEnvironmentReport, VerifyResultV1, VerifyTaskV1, collection_digest, input_transfer_id,
    item_content_digest, output_transfer_id, request_collection_id, verify_argv_digest,
    verify_command_set_digest, verify_environment_digest, verify_result_set_digest,
};
use workloop_core::identity::*;
use workloop_core::placement::{BoundEndpoint, PlacementTarget};
use workloop_core::store::{Effect, Store};
use workloop_core::work::{HostTemplate, WorkloopConfig, admit_queued, handle_command};
use workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID;
use workloop_core::worker_v2::{
    GoalRef, RequestBase, RequestBudget, RequiredCapabilities, SpecRef, TaskBody,
    WORKER_REQUEST_V2_FORMAT, WireRepository, WorkerRequestBody, WorkerRequestV2, WorkspaceGrant,
};
use workloop_exec::handoff::{self, HandoffLayout, HandoffSeed, artifact_ref};
use workloop_exec::remote_dispatch::{RemoteDispatch, RemoteDispatchError};
use workloop_exec::remote_driver::{ProtocolDriver, RemoteSessionFactory};
use workloop_exec::remote_reconcile::{CredentialDeliveryOutcome, RemoteTransport, TransportError};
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
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: 300,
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
    fixture_filled(tag, argv_set, egress, 0)
}

/// The same fixture with `fill_bytes` of incompressible staged
/// content in the produced tree — the bundle the verify run exports
/// grows past `MAX_COMMAND_BYTES`, which is what engages the chunked
/// prepare legs (#658). xorshift bytes defeat pack compression.
fn fixture_filled(
    tag: &str,
    argv_set: Vec<Vec<String>>,
    egress: Vec<String>,
    fill_bytes: usize,
) -> Fixture {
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
    if fill_bytes > 0 {
        let mut state = 0x9E3779B97F4A7C15u64;
        let big: Vec<u8> = (0..fill_bytes)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        std::fs::write(ws_dir.join("fill.bin"), &big).unwrap();
    }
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
        request_digest: String::new(),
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
    drive_with_endpoint(fixture, driver, EXECUTOR)
}

/// The same drive bound to a caller-named endpoint — a config reload
/// pointing verification at another executor.
fn drive_with_endpoint(
    fixture: &Fixture,
    driver: Arc<ProtocolDriver>,
    endpoint_id: &str,
) -> RemoteVerifyDrive {
    RemoteVerifyDrive {
        port: driver as Arc<dyn RemoteDispatch>,
        endpoint: bound_endpoint(endpoint_id),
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
    opens: usize,
    down: bool,
}

#[derive(Clone)]
struct ScriptedFactory {
    incarnation: Arc<Mutex<String>>,
    capabilities: Vec<String>,
    shared: Arc<Mutex<Shared>>,
}

impl ScriptedFactory {
    fn up(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        Self::new(script, false, vec!["artifact_verification"])
    }

    /// The same session endpoint under a caller-named capability set —
    /// the chunked-transfer gates' descriptor (#658).
    fn capable(script: Vec<Value>, capabilities: Vec<&str>) -> (Arc<ProtocolDriver>, Self) {
        Self::new(script, false, capabilities)
    }

    fn down() -> (Arc<ProtocolDriver>, Self) {
        Self::new(Vec::new(), true, vec!["artifact_verification"])
    }

    fn new(script: Vec<Value>, down: bool, capabilities: Vec<&str>) -> (Arc<ProtocolDriver>, Self) {
        let factory = Self {
            incarnation: Arc::new(Mutex::new(INCARNATION.to_string())),
            capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
            shared: Arc::new(Mutex::new(Shared {
                script: script.into(),
                sent: Vec::new(),
                opens: 0,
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

    fn opens(&self) -> usize {
        self.shared.lock().unwrap().opens
    }
}

impl RemoteSessionFactory for ScriptedFactory {
    fn open(
        &self,
        _endpoint: &BoundEndpoint,
        _now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError> {
        let mut shared = self.shared.lock().unwrap();
        if shared.down {
            return Err(RemoteDispatchError::Unavailable {
                detail: "endpoint session refused".into(),
            });
        }
        shared.opens += 1;
        Ok(Box::new(ScriptedTransport {
            incarnation: self.incarnation.lock().unwrap().clone(),
            capabilities: self.capabilities.clone(),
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

    fn deliver_credential(
        &mut self,
        _request_id: &str,
        _invocation_id: &str,
        _launch_config_digest: &str,
        _secret: &[u8],
    ) -> Result<CredentialDeliveryOutcome, TransportError> {
        Ok(CredentialDeliveryOutcome::Staged)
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

/// A `pending` answer reporting the journaled position a transfer
/// leg's `next_offset` member carries.
fn transfer_pending(transfer_id: &str, next_offset: u64) -> Value {
    json!({"status": "pending", "transfer_id": transfer_id, "next_offset": next_offset})
}

/// The declared output transfer a chunked collect pull serves — the
/// endpoint's `tr-out-` counterpart over the same derived collection.
fn verify_output_manifest(verification_id: &str, evidence: &[u8]) -> ExecutorTransferV1 {
    ExecutorTransferV1::declared(
        output_transfer_id(verification_id),
        request_collection_id(verification_id),
        384 * 1024,
        vec![TransferItemV1 {
            item_id: "verification.json".into(),
            path: "verification.json".into(),
            bytes: evidence.len() as u64,
            digest: item_content_digest(evidence),
        }],
    )
    .unwrap()
}

/// The endpoint's `declare` answer — a `pending` receipt carrying the
/// declared manifest the pull coordinates under.
fn collect_declared(manifest: &ExecutorTransferV1) -> Value {
    json!({
        "status": "pending",
        "transfer_id": manifest.transfer_id,
        "next_offset": 0,
        "manifest": manifest,
    })
}

/// A `chunk` answer — the served header plus its slice body.
fn collect_chunk(manifest: &ExecutorTransferV1, item_id: &str, offset: u64, body: &[u8]) -> Value {
    let chunk = ExecutorChunkV1::new(
        manifest.transfer_id.clone(),
        manifest.collection_id.clone(),
        item_id,
        offset,
        body,
    );
    json!({
        "status": "pending",
        "transfer_id": manifest.transfer_id,
        "next_offset": offset + body.len() as u64,
        "chunk": chunk,
        "data_b64": b64(body),
    })
}

/// The bare `collect` refusal that engages the pull — the inline
/// receipt cannot carry the collection.
fn collect_limit_exceeded() -> Value {
    json!({"status": "incomplete", "reason": "limit_exceeded", "diagnostic": "inline budget"})
}

/// A `collected` receipt carrying item descriptors only — the
/// chunked-pull finalize seal whose bodies live in the coordinator's
/// transfer store rather than `data_b64`.
fn collected_descriptors(collection_id: &str, evidence: &[u8]) -> Value {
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

/// A stored v2 request body for the fixture's request — the wire
/// deadline `verification_bounds` clamps the per-command timeout to.
fn save_v2_body(fixture: &Fixture, deadline_unix_seconds: i64) {
    let repository = WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    };
    let mut wire = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: fixture.handoff.request_id.clone(),
        invocation_id: fixture.handoff.invocation_id.0.clone(),
        request_digest: String::new(),
        store_id: fixture.store.transact(|tx| tx.store_id()).unwrap().0,
        work_id: fixture.seed.work_id.0.clone(),
        execution_id: fixture.handoff.execution_id.0.clone(),
        role: InvocationRole::Coding,
        repository: repository.clone(),
        base: RequestBase {
            repository,
            object: fixture.base.clone(),
        },
        spec: SpecRef {
            revision: 1,
            digest: fixture
                .store
                .transact(|tx| tx.spec(&fixture.seed.work_id, Some(1)))
                .unwrap()
                .unwrap()
                .digest,
        },
        workspace: WorkspaceGrant {
            workspace_id: format!("ws-{}", fixture.seed.work_id.0),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: RequestBudget {
            deadline_unix_seconds,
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
    fixture
        .store
        .transact(|tx| {
            tx.apply(&Effect::InsertWorkerRequestBody {
                body: WorkerRequestBody {
                    request_id: fixture.handoff.request_id.clone(),
                    format_version: WORKER_REQUEST_V2_FORMAT.into(),
                    canonical_body: wire.to_canonical_bytes(),
                    body_digest: wire.digest(),
                },
            })
        })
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
// The declared input bound: an artifact closure larger than the
// launch limits' `max_input_bytes` refuses before a byte is staged —
// no prepare is minted, no memory-bound read happens, and the
// deterministic refusal never spends a second attempt identity. The
// transfer legs only lift the *wire* bound (#658); the declared
// input bound still decides what may be staged at all.
// ---------------------------------------------------------------------

#[test]
fn an_oversized_source_bundle_is_refused_before_staging() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("oversize", argv_set, vec![]);
    let aid = fixture.handoff.artifact_id.clone();

    // Re-anchor the artifact ref at a produced commit whose object
    // closure exceeds the input bound the drive declares.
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
    let mut remote = drive_with(&fixture, driver);
    remote.limits.max_input_bytes = 256 * 1024;
    drive(&fixture, &remote);

    // The run refused before any prepare minted — nothing reached the
    // wire.
    assert!(factory.sent().is_empty(), "no operation was issued");
    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    let detail: Value = serde_json::from_str(run.detail.as_deref().unwrap()).unwrap();
    let note = detail["note"].as_str().unwrap();
    assert!(
        note.contains("exceeds the declared input bound"),
        "the refusal names the bound: {note}"
    );
    let marker = handoff::placement_bound_marker(EXECUTOR);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(result.environment_digest, marker);

    // The deterministic refusal never mints a second attempt — the
    // re-derived material under the same limits still refuses.
    let mut remote = drive_with(&fixture, ScriptedFactory::up(Vec::new()).0);
    remote.limits.max_input_bytes = 256 * 1024;
    drive(&fixture, &remote);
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

// ---------------------------------------------------------------------
// Placement pin on the mint path (INV-010, shadow verdict F1): the
// drive answers to the executor the row pinned — a config reload
// naming another endpoint leaves every run pending, never mints under
// the reloaded one.
// ---------------------------------------------------------------------

#[test]
fn a_reloaded_endpoint_never_retargets_the_pin() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("reloaded", argv_set.clone(), vec![]);

    // Fresh artifact, executor-b drive: the pin never lets the
    // reloaded endpoint open a session, let alone mint an attempt.
    let (driver_b, factory_b) = ScriptedFactory::up(vec![prepared()]);
    drive(
        &fixture,
        &drive_with_endpoint(&fixture, driver_b, "executor-b"),
    );
    assert!(
        runs(&fixture).is_empty(),
        "no attempt mints under a foreign endpoint"
    );
    assert_eq!(
        factory_b.opens(),
        0,
        "no session opens toward the foreign endpoint"
    );

    // The pinned executor runs to a refused terminal on executor-a.
    let (driver_a, factory_a) = ScriptedFactory::up(vec![json!({
        "status": "refused",
        "reason": "capability_missing",
    })]);
    drive(&fixture, &drive_with(&fixture, driver_a));
    let run = runs(&fixture).pop().unwrap();
    assert_eq!(run.phase, "refused");
    assert_eq!(run.endpoint_id, EXECUTOR);
    assert_eq!(factory_a.opens(), 1);

    // A reload to executor-b leaves even the terminal row untouched —
    // no fresh attempt binds the reloaded endpoint.
    let (driver_b2, factory_b2) = ScriptedFactory::up(vec![]);
    drive(
        &fixture,
        &drive_with_endpoint(&fixture, driver_b2, "executor-b"),
    );
    assert_eq!(
        runs(&fixture).len(),
        1,
        "no second attempt mints under the reloaded endpoint"
    );
    assert_eq!(factory_b2.opens(), 0);
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// ---------------------------------------------------------------------
// Bounded material (INV-006, shadow verdict F2): a declaration the
// wire schema can never validate stays pending — no session, no run —
// and a spent request deadline mints a terminal refused run with
// bounded markers instead of faulting the pass.
// ---------------------------------------------------------------------

#[test]
fn a_declaration_outside_the_wire_bounds_is_refused() {
    let assert_refused = |fixture: &Fixture| {
        let run = runs(fixture).pop().expect("a run row exists");
        assert_eq!(run.phase, "refused");
        let detail = run.detail.as_deref().unwrap();
        assert!(
            detail.contains("\"deterministic_refusal\":true"),
            "an unvalidatable declaration is durable knowledge: {detail}"
        );
        let marker = handoff::placement_bound_marker(EXECUTOR);
        let result = result_for(fixture, "verification_argv[0]").unwrap();
        assert!(matches!(result.result, VerificationOutcome::Inconclusive));
        assert_eq!(result.environment_digest, marker);
        assert!(
            result.output.contains("terminated unproven"),
            "the bounded marker output: {}",
            result.output
        );
    };

    // An argv element over the string bound.
    let fixture_long = fixture("decl-long", vec![vec!["x".repeat(4097)]], vec![]);
    let (driver, factory) = ScriptedFactory::up(vec![prepared()]);
    drive(&fixture_long, &drive_with(&fixture_long, driver.clone()));
    assert_refused(&fixture_long);
    // The refusal is deterministic — a second pass mints nothing,
    // opens no session, and duplicates no evidence row.
    drive(&fixture_long, &drive_with(&fixture_long, driver.clone()));
    assert_eq!(runs(&fixture_long).len(), 1);
    assert_eq!(factory.opens(), 1);
    let rows = fixture_long
        .store
        .transact(|tx| tx.verification_results(&fixture_long.handoff.artifact_id))
        .unwrap();
    assert_eq!(rows.len(), 1, "no duplicate marker rows");
    let _ = std::fs::remove_dir_all(&fixture_long.root);

    // An argv over the element bound.
    let fixture_many = fixture(
        "decl-many",
        vec![(0..65).map(|i| format!("arg{i}")).collect()],
        vec![],
    );
    let (driver2, _factory2) = ScriptedFactory::up(vec![prepared()]);
    drive(&fixture_many, &drive_with(&fixture_many, driver2));
    assert_refused(&fixture_many);
    let _ = std::fs::remove_dir_all(&fixture_many.root);
}

#[test]
fn an_oversized_task_body_is_refused_before_staging() {
    // Every element is inside the shape bounds, but the canonical
    // task body exceeds MAX_VERIFY_TASK_BYTES — the prepare frame
    // could never carry it inline, so the mint lands a deterministic
    // refusal instead of a bound run faulting on send every pass.
    let args: Vec<String> = (0..40)
        .map(|i| format!("arg{i}-{}", "x".repeat(3960)))
        .collect();
    let fixture = fixture("huge-task", vec![args.clone(), args], vec![]);
    let (driver, factory) = ScriptedFactory::up(vec![prepared()]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused");
    assert!(
        run.detail
            .as_deref()
            .unwrap()
            .contains("\"deterministic_refusal\":true"),
        "an unsendable task is durable knowledge"
    );
    let marker = handoff::placement_bound_marker(EXECUTOR);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(result.environment_digest, marker);
    // A second pass mints nothing, opens no session, duplicates no row.
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    assert_eq!(runs(&fixture).len(), 1);
    assert_eq!(factory.opens(), 1);
    let _ = std::fs::remove_dir_all(&fixture.root);
}

#[test]
fn a_spent_deadline_records_a_bounded_refusal() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("spent-deadline", argv_set.clone(), vec![]);
    // The wire deadline already passed: the per-command bound clamps
    // to zero and no validator accepts the task — the drive records
    // the bounded refusal instead of faulting the sweep pass.
    save_v2_body(&fixture, NOW - 10);

    let (driver, factory) = ScriptedFactory::up(vec![]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused");
    let detail = run.detail.as_deref().unwrap();
    assert!(
        detail.contains("\"deterministic_refusal\":true"),
        "a spent deadline is durable knowledge, not a retryable fault: {detail}"
    );
    let marker = handoff::placement_bound_marker(EXECUTOR);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(result.environment_digest, marker);
    assert!(
        result.output.contains("terminated unproven"),
        "the bounded marker output: {}",
        result.output
    );

    // The refusal is deterministic — a second pass mints no attempt,
    // opens no session, and duplicates no evidence row.
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    assert_eq!(runs(&fixture).len(), 1);
    assert_eq!(factory.opens(), 1, "only the first pass's session exists");
    let rows = fixture
        .store
        .transact(|tx| tx.verification_results(&fixture.handoff.artifact_id))
        .unwrap();
    assert_eq!(rows.len(), 1, "no duplicate marker rows");
    let _ = std::fs::remove_dir_all(&fixture.root);
}

// =====================================================================
// #658 — staged inputs past the inline `MAX_COMMAND_BYTES` frame ride
// the §6 `ExecutorTransferV1` legs; a `verify/...` request id carries
// `/`, so its collection identity is the derived `col-<digest>` token
// both peers compute. The collection side pulls over the same legs
// when the inline receipt cannot carry the evidence.
// =====================================================================

/// A produced tree the exported bundle cannot deflate below the
/// inline prepare bound — ~1.4 MiB of incompressible content.
const BIG_FILL: usize = 1400 * 1024;

/// The `transfer` phases one command kind sent, in wire order.
fn transfer_phases(sent: &[ExecutorCommandV1], kind: OperationKind) -> Vec<String> {
    sent.iter()
        .filter(|c| c.operation_kind == kind)
        .map(|c| {
            c.payload["transfer"]["phase"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect()
}

#[test]
fn an_inline_prepare_stays_the_inline_wire_shape() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("inline-shape", argv_set.clone(), vec![]);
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
    let sent = factory.sent();
    let prepare = sent.first().expect("the prepare command");
    assert!(
        prepare.payload.get("transfer").is_none(),
        "an in-bound prepare carries no transfer member"
    );
    assert!(
        prepare.payload["items"]
            .as_array()
            .is_some_and(|i| !i.is_empty()),
        "the inline prepare carries its staged items"
    );
    assert_eq!(runs(&fixture).pop().unwrap().phase, "acknowledged");
}

#[test]
fn an_overbound_prepare_rides_the_chunked_transfer() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture_filled("chunked-prepare", argv_set.clone(), vec![], BIG_FILL);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let transfer_id = input_transfer_id(&verification_id);
    let (driver, factory) = ScriptedFactory::capable(
        vec![
            // declare, one answered chunk per declared item, finalize.
            transfer_pending(&transfer_id, 0),
            transfer_pending(&transfer_id, u64::MAX / 2),
            transfer_pending(&transfer_id, u64::MAX / 2),
            prepared(),
            started(),
            stopped(INCARNATION),
            collected("col-x", &evidence),
            acknowledged(),
        ],
        vec![
            "artifact_verification",
            "chunked_prepare",
            "chunked_collect",
        ],
    );
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "acknowledged", "{run:?}");

    let sent = factory.sent();
    let phases = transfer_phases(&sent, OperationKind::Prepare);
    assert_eq!(phases, vec!["declare", "chunk", "chunk", "finalize"]);
    // The declare leg names the derived collection identity — the raw
    // `verify/...` request id can never seal inside the transfer-id
    // grammar.
    let declare = sent
        .iter()
        .find(|c| c.payload["transfer"]["phase"] == "declare")
        .unwrap();
    let manifest = &declare.payload["transfer"]["manifest"];
    assert_eq!(
        manifest["transfer_id"].as_str().unwrap(),
        input_transfer_id(&verification_id)
    );
    assert_eq!(
        manifest["collection_id"].as_str().unwrap(),
        request_collection_id(&verification_id)
    );
    assert!(
        manifest["collection_id"]
            .as_str()
            .unwrap()
            .starts_with("col-"),
        "the verify identity derives a col- token: {manifest}"
    );
    for command in sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Prepare)
    {
        assert!(
            command.payload.get("items").is_none(),
            "a transfer leg carries no inline items member"
        );
    }
    // The staged task still seals the verify request: every command's
    // digest binding names the task body the finalize committed.
    assert_eq!(sent[0].request_id, verification_id);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Pass));
}

#[test]
fn a_faulted_chunked_prepare_resumes_the_journaled_position() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture_filled("chunked-resume", argv_set.clone(), vec![], BIG_FILL);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let transfer_id = input_transfer_id(&verification_id);
    let (driver, factory) = ScriptedFactory::capable(
        // declare + the request item's chunk land; the bundle's first
        // chunk answers then the wire goes silent mid-sequence.
        vec![
            transfer_pending(&transfer_id, 0),
            transfer_pending(&transfer_id, u64::MAX / 2),
            transfer_pending(&transfer_id, 384 * 1024),
        ],
        vec![
            "artifact_verification",
            "chunked_prepare",
            "chunked_collect",
        ],
    );
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    let first = factory.sent();
    assert_eq!(
        transfer_phases(&first, OperationKind::Prepare),
        vec!["declare", "chunk", "chunk", "chunk"],
        "declare, the request chunk, one bundle chunk, then the minted leg the fault ate"
    );
    assert_eq!(runs(&fixture).pop().unwrap().phase, "bound");

    // The next pass re-declares and resumes the bundle item at the
    // position the endpoint journaled — 384 KiB, never a resend of
    // the landed request item or the first bundle slice.
    factory.feed(vec![
        transfer_pending(&transfer_id, 384 * 1024),
        transfer_pending(&transfer_id, u64::MAX / 2),
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-x", &evidence),
        acknowledged(),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));
    let second: Vec<ExecutorCommandV1> = factory.sent().into_iter().skip(first.len()).collect();
    let phases = transfer_phases(&second, OperationKind::Prepare);
    assert_eq!(phases, vec!["declare", "chunk", "finalize"], "{phases:?}");
    let resumed = second
        .iter()
        .find(|c| c.payload["transfer"]["phase"] == "chunk")
        .unwrap();
    let chunk = &resumed.payload["transfer"]["chunk"];
    assert_eq!(chunk["item_id"].as_str().unwrap(), "source-bundle");
    assert_eq!(chunk["offset"].as_u64().unwrap(), 384 * 1024);
    assert_eq!(runs(&fixture).pop().unwrap().phase, "acknowledged");
}

#[test]
fn an_overbound_prepare_without_the_capability_refuses() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture_filled("chunked-nocap", argv_set.clone(), vec![], BIG_FILL);
    // The endpoint never declared `chunked_prepare` — the over-bound
    // staged input refuses before a single leg mints: the same
    // terminal verdict the inline bound itself was, never a wire
    // shape the endpoint cannot answer.
    let (driver, factory) = ScriptedFactory::capable(vec![], vec!["artifact_verification"]);
    drive(&fixture, &drive_with(&fixture, driver));
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused", "{run:?}");
    assert!(
        factory.sent().is_empty(),
        "no operation mints against an endpoint that cannot answer it"
    );
    let marker = handoff::placement_bound_marker(EXECUTOR);
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
    assert_eq!(result.environment_digest, marker);
}

#[test]
fn a_limit_exceeded_collect_pulls_the_evidence_chunked() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("chunked-collect", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let manifest = verify_output_manifest(&verification_id, &evidence);
    let (driver, factory) = ScriptedFactory::capable(
        vec![
            prepared(),
            started(),
            stopped(INCARNATION),
            collect_limit_exceeded(),
            collect_declared(&manifest),
            collect_chunk(&manifest, "verification.json", 0, &evidence),
            collected_descriptors(&manifest.collection_id, &evidence),
            acknowledged(),
        ],
        vec![
            "artifact_verification",
            "chunked_prepare",
            "chunked_collect",
        ],
    );
    drive(&fixture, &drive_with(&fixture, driver));

    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "acknowledged", "{run:?}");
    let sent = factory.sent();
    let phases = transfer_phases(&sent, OperationKind::Collect);
    assert_eq!(
        phases,
        vec!["", "declare", "chunk", "finalize"],
        "the bare probe, then the pull legs: {phases:?}"
    );
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(
        matches!(result.result, VerificationOutcome::Pass),
        "the pulled evidence records: {result:?}"
    );
}

#[test]
fn a_limit_exceeded_collect_without_the_capability_refuses() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("collect-nocap", argv_set.clone(), vec![]);
    // `chunked_prepare` declared but `chunked_collect` absent — the
    // over-budget collection is the same terminal verdict it was
    // before the pull existed.
    let (driver, factory) = ScriptedFactory::capable(
        vec![
            prepared(),
            started(),
            stopped(INCARNATION),
            collect_limit_exceeded(),
        ],
        vec!["artifact_verification", "chunked_prepare"],
    );
    drive(&fixture, &drive_with(&fixture, driver));
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused", "{run:?}");
    let collects = factory
        .sent()
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .count();
    assert_eq!(collects, 1, "only the bare probe ran");
}

#[test]
fn a_resumed_collect_pull_never_mints_on_a_non_capable_session() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("collect-pull-nocap", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    // A pull recorded in flight under a session that declared
    // `chunked_collect`: the row resumes straight into the pull on
    // the next pass, skipping the bare probe — the live session's
    // capability set is what licenses `transfer` members, never the
    // recording session's (#650 honesty rule, #658 verify pull).
    let run = VerificationRunRecord {
        verification_id: verification_id.clone(),
        artifact_id: aid.clone(),
        endpoint_id: EXECUTOR.into(),
        bound_incarnation_id: INCARNATION.into(),
        endpoint_identity_digest: "e".repeat(64),
        protocol_version: EXECUTOR_PROTOCOL_V1.into(),
        capabilities_digest: "0".repeat(64),
        launch_config_digest: "0".repeat(64),
        request_digest: "0".repeat(64),
        deadline_unix_seconds: NOW + 3600,
        phase: "stopping".into(),
        stop_intent: true,
        collection_body: None,
        collection_digest: None,
        detail: Some(json!({"stop_receipt": "d".repeat(64), "collect_pull": true}).to_string()),
        updated_seq: 0,
    };
    fixture
        .store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut row = run.clone();
            row.updated_seq = seq;
            tx.apply(&Effect::UpsertVerificationRun {
                run: row,
                expected_seq: 0,
            })
        })
        .unwrap();
    // `chunked_prepare` declared but `chunked_collect` absent — the
    // resume mints no leg at all; the pull waits for a session that
    // can serve it, bounded by the run's deadline.
    let (driver, factory) =
        ScriptedFactory::capable(vec![], vec!["artifact_verification", "chunked_prepare"]);
    drive(&fixture, &drive_with(&fixture, driver.clone()));
    drive(&fixture, &drive_with(&fixture, driver));
    assert!(
        factory.sent().is_empty(),
        "a non-capable session sees no transfer legs: {:?}",
        factory.sent()
    );
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "stopping", "{run:?}");
}

#[test]
fn a_collect_pull_outstanding_past_the_run_deadline_refuses() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("collect-pull-overdue", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    // Same in-flight pull as the resume regression, but the run's
    // deadline — which prices staging and collection into its margin
    // — is already spent: a session that can never serve the pull
    // leaves the run waiting forever, so the collect tail refuses at
    // the deadline instead.
    let run = VerificationRunRecord {
        verification_id: verification_id.clone(),
        artifact_id: aid.clone(),
        endpoint_id: EXECUTOR.into(),
        bound_incarnation_id: INCARNATION.into(),
        endpoint_identity_digest: "e".repeat(64),
        protocol_version: EXECUTOR_PROTOCOL_V1.into(),
        capabilities_digest: "0".repeat(64),
        launch_config_digest: "0".repeat(64),
        request_digest: "0".repeat(64),
        deadline_unix_seconds: NOW - 1,
        phase: "stopping".into(),
        stop_intent: true,
        collection_body: None,
        collection_digest: None,
        detail: Some(json!({"stop_receipt": "d".repeat(64), "collect_pull": true}).to_string()),
        updated_seq: 0,
    };
    fixture
        .store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut row = run.clone();
            row.updated_seq = seq;
            tx.apply(&Effect::UpsertVerificationRun {
                run: row,
                expected_seq: 0,
            })
        })
        .unwrap();
    let (driver, factory) =
        ScriptedFactory::capable(vec![], vec!["artifact_verification", "chunked_prepare"]);
    drive(&fixture, &drive_with(&fixture, driver));
    assert!(
        factory.sent().is_empty(),
        "a spent deadline mints nothing: {:?}",
        factory.sent()
    );
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused", "{run:?}");
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
}

#[test]
fn a_served_body_failing_the_manifest_refuses_the_collection() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("collect-corrupt", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    let verification_id = format!("verify/{aid}");
    let evidence = verify_result(&verification_id, aid, &fixture.produced, &argv_set, "pass");
    let manifest = verify_output_manifest(&verification_id, &evidence);
    // The served slice fails the descriptor the declare leg named —
    // bytes that are not the endpoint's own evidence are
    // `collection_invalid`, never recorded.
    let mut forged = evidence.clone();
    forged[0] ^= 0xFF;
    let (driver, _factory) = ScriptedFactory::capable(
        vec![
            prepared(),
            started(),
            stopped(INCARNATION),
            collect_limit_exceeded(),
            collect_declared(&manifest),
            collect_chunk(&manifest, "verification.json", 0, &forged),
        ],
        vec![
            "artifact_verification",
            "chunked_prepare",
            "chunked_collect",
        ],
    );
    drive(&fixture, &drive_with(&fixture, driver));
    let run = runs(&fixture).pop().expect("a run row exists");
    assert_eq!(run.phase, "refused", "{run:?}");
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Inconclusive));
}

// =====================================================================
// #658 recovery: a `deterministic_refusal` row written under the old
// inline bound is durable knowledge only while the material still
// refuses — the next pass re-derives the attempt's material before it
// stands down, and a now-buildable attempt mints under its own
// verification identity.
// =====================================================================

/// A terminal `refused` row carrying the deterministic marker — the
/// shape a pre-fix pass persisted for an over-bound staged input.
fn refused_tombstone(fixture: &Fixture, verification_id: &str) {
    let run = VerificationRunRecord {
        verification_id: verification_id.into(),
        artifact_id: fixture.handoff.artifact_id.clone(),
        endpoint_id: EXECUTOR.into(),
        bound_incarnation_id: INCARNATION.into(),
        endpoint_identity_digest: "e".repeat(64),
        protocol_version: EXECUTOR_PROTOCOL_V1.into(),
        capabilities_digest: "0".repeat(64),
        launch_config_digest: "0".repeat(64),
        request_digest: "0".repeat(64),
        deadline_unix_seconds: NOW + 3600,
        phase: "refused".into(),
        stop_intent: false,
        collection_body: None,
        collection_digest: None,
        detail: Some(r#"{"deterministic_refusal":true}"#.into()),
        updated_seq: 0,
    };
    fixture
        .store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            let mut row = run.clone();
            row.updated_seq = seq;
            tx.apply(&Effect::UpsertVerificationRun {
                run: row,
                expected_seq: 0,
            })
        })
        .unwrap();
}

#[test]
fn a_deterministic_refusal_re_derives_and_stands_down_when_still_refused() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("detref-still", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    refused_tombstone(&fixture, &format!("verify/{aid}"));
    // The re-derived attempt still refuses — a declared input bound
    // below every staged byte — so the pass stands down before a
    // session ever opens and no second attempt mints.
    let mut drive = drive_with(&fixture, ScriptedFactory::up(vec![]).0);
    drive.limits.max_input_bytes = 1;
    remote_verify::drive(
        &fixture.store,
        &fixture.layout,
        &drive,
        &fixture.handoff,
        &fixture.seed,
        &recorded(&fixture),
        NOW,
    )
    .unwrap();
    assert_eq!(runs(&fixture).len(), 1, "no fresh attempt mints");
}

#[test]
fn a_deterministic_refusal_recovers_when_the_material_now_builds() {
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let fixture = fixture("detref-recover", argv_set.clone(), vec![]);
    let aid = &fixture.handoff.artifact_id;
    // The pre-fix row: the >448KiB inline bound refused this bundle
    // deterministically. Under the transfer machinery the identical
    // material builds — the recovery is minting a fresh attempt, not
    // mutating the recorded refusal.
    refused_tombstone(&fixture, &format!("verify/{aid}"));
    let recovered_id = format!("verify/{aid}/1");
    let evidence = verify_result(&recovered_id, aid, &fixture.produced, &argv_set, "pass");
    let (driver, _factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        collected("col-r", &evidence),
        acknowledged(),
    ]);
    drive(&fixture, &drive_with(&fixture, driver));
    let rows = runs(&fixture);
    assert_eq!(rows.len(), 2, "the recovered attempt mints a new row");
    let run = rows.last().unwrap();
    assert_eq!(run.verification_id, recovered_id);
    assert_eq!(run.phase, "acknowledged");
    let result = result_for(&fixture, "verification_argv[0]").unwrap();
    assert!(matches!(result.result, VerificationOutcome::Pass));
}
