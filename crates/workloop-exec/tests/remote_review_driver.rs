//! Remote Review driver scenarios (#380, `docs/remote-executor.md`
//! §2.2): the normal-driver remote Review slice proven end-to-end
//! against a scripted `RemoteSessionFactory` — the read-only launch
//! shape (`workspace_grant`, `required_capabilities`,
//! `runtime_auth_mount`), the inline `prepare` snapshot export, the
//! collect/acknowledge drive feeding bounded findings into the
//! existing review-round machinery, and the evidence classes the AC
//! names: stale-head invalidation, an attempted write on a read-only
//! grant, an endpoint outage, and one real remote finding.
//!
//! Fixtures prove contracts only: every endpoint is a scripted
//! `RemoteTransport` over durable rows — no live deploy, no
//! credentials, no GitHub, no spawned worker.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::executor::{
    CollectionEntry, EXECUTOR_PROTOCOL_V1, ExecutorCollection, ExecutorCollectionRecord,
    ExecutorCollectionState, ExecutorCommandV1, ExecutorIdentity, ExecutorLimits,
    ExecutorOperation, ExecutorReceiptV1, ExecutorReconcile, OperationKind, collection_digest,
    item_content_digest,
};
use workloop_core::identity::*;
use workloop_core::observation::{
    BranchState, Completeness, HostActionStatus, NormalizedEffectFact, Observation,
    ObservationFact, RemoteFenceClass,
};
use workloop_core::placement::{BoundEndpoint, PlacementBinding, PlacementTarget};
use workloop_core::store::{Effect, HostAction, HostActionIntent, Store};
use workloop_core::work::{
    HostTemplate, WorkloopConfig, admit_queued, handle_command, handle_observation,
};
use workloop_core::worker_v2::{WorkerRequestV2, report_canonical_body, report_v2_digest};
use workloop_exec::bodies::BodyStore;
use workloop_exec::boundary::{BoundaryConfig, RuntimeBoundary};
use workloop_exec::handoff::HandoffLayout;
use workloop_exec::remote_dispatch::RemoteDispatchError;
use workloop_exec::remote_driver::{
    ProtocolDriver, RemoteSessionFactory, RemoteSweepEnv, drive_remote,
};
use workloop_exec::remote_reconcile::{CredentialDeliveryOutcome, RemoteTransport, TransportError};
use workloop_exec::request_v2::{InvariantSetConfig, V2BudgetBounds, V2Dispatch};
use workloop_exec::supervisor::{PosixProcessControl, Supervisor};
use workloop_exec::workspace::RepositorySource;
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;
const INCARNATION: &str = "boot-1";

// ---------------------------------------------------------------------
// Rig: coordinator-side roots plus a git source mirror
// ---------------------------------------------------------------------

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-remote-review-{tag}-{}-{}",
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

/// A source mirror with two commits: `base` (the fork point the
/// review's acknowledged handoff records) and `head` (the produced
/// commit the change's accepted head names).
fn source_repo(root: &Path) -> (PathBuf, String, String) {
    let dir = root.join("source");
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.email", "fixture@example"]);
    git(&dir, &["config", "user.name", "fixture"]);
    std::fs::write(dir.join("seed.txt"), "base").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    std::fs::write(dir.join("seed.txt"), "head").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "head"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    (dir, base, head)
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
        // Zero backoff keeps the bounded-fault assertions on
        // consecutive passes.
        policy: WorkPolicy {
            transport_max_retries: 3,
            transport_backoff_seconds: vec![0],
            ..WorkPolicy::default()
        },
    }
}

fn limits() -> ExecutorLimits {
    ExecutorLimits {
        max_input_bytes: 64 * 1024 * 1024,
        max_output_bytes: 64 * 1024 * 1024,
        max_item_count: 32,
        operation_timeout_ms: 3_600_000,
    }
}

/// The one static endpoint every seeded remote binding names.
fn bound_endpoint() -> BoundEndpoint {
    BoundEndpoint {
        installation_id: "install-a".into(),
        endpoint_id: "executor-a".into(),
        kind: "ssh".into(),
        host: "executor.internal".into(),
        port: 22,
        expected_identity_digest: "e".repeat(64),
        endpoint_credential_ref: "env:EXECUTOR_CRED".into(),
        coordinator_credential_ref: "env:COORDINATOR_CRED".into(),
        allowed_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
    }
}

fn remote_placement() -> PlacementBinding {
    PlacementBinding {
        executor: "executor-a".into(),
        target: PlacementTarget::Remote,
        endpoint: Some(bound_endpoint()),
        schema_version: 1,
        config_digest: "p".repeat(64),
    }
}

struct Rig {
    root: PathBuf,
    store: SqliteStore,
    bodies: BodyStore,
    source: PathBuf,
    handoff_repo: PathBuf,
    scratch: PathBuf,
    base: String,
    head: String,
}

fn rig(tag: &str) -> Rig {
    let root = tmp_root(tag);
    let (source, base, head) = source_repo(&root);
    let store = SqliteStore::open(&root.join("store.db"), 1).unwrap();
    let bodies = BodyStore::new(root.join("state"));
    let handoff_repo = root.join("artifacts.git");
    git(&root, &["init", "--bare", "artifacts.git"]);
    Rig {
        scratch: root.join("io"),
        store,
        bodies,
        source,
        handoff_repo,
        root,
        base,
        head,
    }
}

fn sweep_env(rig: &Rig) -> RemoteSweepEnv<'_> {
    RemoteSweepEnv {
        bodies: Some(&rig.bodies),
        repository: &rig.handoff_repo,
        scratch_root: &rig.scratch,
        verification_placement: PlacementTarget::Local,
        remote_verification_executor: None,
    }
}

/// A supervisor carrying the remote dispatch port (`ProtocolDriver`
/// over the scripted session factory) plus the v2 dispatch profile
/// `dispatch_remote` builds the request body under — the normal
/// driver path, never a shortcut around it.
fn remote_supervisor(rig: &Rig, driver: Arc<ProtocolDriver>) -> Supervisor<PosixProcessControl> {
    remote_supervisor_bounded(
        rig,
        driver,
        V2BudgetBounds {
            max_turns: 8,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 25,
            max_verification_commands: 4,
            max_continuation_refs: 4,
        },
    )
}

/// The same supervisor with an overridden report/log budget — the
/// request body `dispatch_remote` builds carries these bounds, so a
/// small `max_report_bytes` exercises the over-bound report path
/// inside the 1 MiB receipt bound.
fn remote_supervisor_bounded(
    rig: &Rig,
    driver: Arc<ProtocolDriver>,
    budget: V2BudgetBounds,
) -> Supervisor<PosixProcessControl> {
    std::fs::create_dir_all(rig.root.join("ws")).unwrap();
    Supervisor::new(
        PosixProcessControl,
        rig.root.join("ws"),
        vec!["unused".to_string()],
        config(),
    )
    .with_isolation_profile(
        workloop_core::worker::isolation_profile(
            workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID,
        )
        .unwrap(),
    )
    .with_handoff(HandoffLayout {
        repository: rig.handoff_repo.clone(),
        workspace_root: rig.root.join("ws"),
        out_root: rig.root.join("out"),
        state_root: None,
        verification: None,
        verification_placement: PlacementTarget::Local,
        remote_verification_executor: None,
        remote_verify: None,
    })
    .with_v2_dispatch(V2Dispatch {
        bodies: rig.bodies.clone(),
        sources: vec![RepositorySource {
            repository: repo(),
            path: rig.source.clone(),
        }],
        invariant_set: Some(InvariantSetConfig {
            id: "invariants-1".into(),
            revision: 1,
            items: vec!["no-todo".into()],
        }),
        budget,
        capabilities: vec!["artifact_json".into(), "process_control".into()],
        verification_egress_hosts: vec![],
    })
    .with_remote_dispatch(driver)
    .with_remote_limits(limits())
}

// ---------------------------------------------------------------------
// The scripted transport: one endpoint incarnation answering a fixed
// result script; every command that reached the wire is recorded.
// ---------------------------------------------------------------------

struct Shared {
    script: VecDeque<Value>,
    sent: Vec<ExecutorCommandV1>,
    /// Credential deliveries the driver attempted — the reference and
    /// secret *length*, never the bytes, plus the operations already
    /// on the wire when delivery ran (the before-`start` proof).
    credentials: Vec<CredentialDelivery>,
    /// Script a delivery refusal: `Some(reason)` makes the next
    /// `deliver_credential` answer refused instead of staged.
    credential_refusal: Option<String>,
    /// `open` fails — the endpoint is unreachable (the outage case).
    down: bool,
}

/// One recorded `credential/1` delivery attempt.
struct CredentialDelivery {
    request_id: String,
    launch_config_digest: String,
    secret_len: usize,
    ops_before: Vec<OperationKind>,
}

#[derive(Clone)]
struct ScriptedFactory {
    incarnation: String,
    shared: Arc<Mutex<Shared>>,
}

impl ScriptedFactory {
    fn up(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        let factory = Self {
            incarnation: INCARNATION.into(),
            shared: Arc::new(Mutex::new(Shared {
                script: script.into(),
                sent: Vec::new(),
                credentials: Vec::new(),
                credential_refusal: None,
                down: false,
            })),
        };
        let driver = Arc::new(ProtocolDriver::new(Arc::new(factory.clone())));
        (driver, factory)
    }

    fn down() -> (Arc<ProtocolDriver>, Self) {
        let factory = Self {
            incarnation: INCARNATION.into(),
            shared: Arc::new(Mutex::new(Shared {
                script: VecDeque::new(),
                sent: Vec::new(),
                credentials: Vec::new(),
                credential_refusal: None,
                down: true,
            })),
        };
        let driver = Arc::new(ProtocolDriver::new(Arc::new(factory.clone())));
        (driver, factory)
    }

    /// Feed the next sweep pass's answers — a shared script lets one
    /// endpoint answer across the passes the driver runs.
    fn feed(&self, answers: Vec<Value>) {
        self.shared.lock().unwrap().script.extend(answers);
    }

    /// Drop the endpoint mid-flight: the shared flag makes every
    /// session the driver opens from here refuse.
    fn go_down(&self) {
        self.shared.lock().unwrap().down = true;
    }

    /// Every command the wire saw, in order — replay-verbatim and
    /// operation-sequence assertions read it.
    fn sent(&self) -> Vec<ExecutorCommandV1> {
        self.shared.lock().unwrap().sent.clone()
    }

    /// Every credential delivery the wire saw, in order.
    fn credentials(&self) -> Vec<CredentialDelivery> {
        self.shared
            .lock()
            .unwrap()
            .credentials
            .iter()
            .map(|c| CredentialDelivery {
                request_id: c.request_id.clone(),
                launch_config_digest: c.launch_config_digest.clone(),
                secret_len: c.secret_len,
                ops_before: c.ops_before.clone(),
            })
            .collect()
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
            incarnation: self.incarnation.clone(),
            capabilities: vec!["workspace_read_only".to_string()],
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
        request_id: &str,
        _invocation_id: &str,
        launch_config_digest: &str,
        secret: &[u8],
    ) -> Result<CredentialDeliveryOutcome, TransportError> {
        let mut shared = self.shared.lock().unwrap();
        let ops_before = shared.sent.iter().map(|c| c.operation_kind).collect();
        shared.credentials.push(CredentialDelivery {
            request_id: request_id.into(),
            launch_config_digest: launch_config_digest.into(),
            secret_len: secret.len(),
            ops_before,
        });
        if let Some(reason) = shared.credential_refusal.take() {
            return Ok(CredentialDeliveryOutcome::Refused { reason });
        }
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

/// The URL-safe no-pad base64 the receipt's inline item bodies carry
/// (the same alphabet `remote_driver`'s encoder produces).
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

/// One `collected` receipt result: `items` are `(endpoint_item_id,
/// body)` pairs; the declared `collection_digest` is the endpoint's
/// recipe over its verbatim entry set — computed here exactly as the
/// deployed endpoint computes it, so the driver's re-verification
/// accepts.
fn collected(collection_id: &str, items: &[(&str, &[u8], &str)]) -> Value {
    let mut entries = Vec::new();
    let mut wire_items = Vec::new();
    for (item_id, body, source) in items {
        let digest = item_content_digest(body);
        entries.push(CollectionEntry {
            item_id: item_id.to_string(),
            bytes: body.len() as u64,
            content_digest: digest.clone(),
            source: source.to_string(),
        });
        wire_items.push(json!({
            "item_id": item_id,
            "path": item_id,
            "bytes": body.len(),
            "content_digest": digest,
            "data_b64": b64(body),
            "source": source,
        }));
    }
    json!({
        "status": "collected",
        "collection_id": collection_id,
        "collection_digest": collection_digest(&entries).unwrap(),
        "items": wire_items,
    })
}

/// A `taisan.worker.report/2` review report bound to the exact
/// durable request: digest computed over the canonical body minus the
/// `report_digest` member, exactly as `classify_report` verifies.
fn review_report(
    request_id: &str,
    invocation_id: &str,
    request_digest: &str,
    status: &str,
    reason: &str,
    findings: Vec<Value>,
) -> Vec<u8> {
    let mut value = json!({
        "format_version": "taisan.worker.report/2",
        "request_id": request_id,
        "invocation_id": invocation_id,
        "request_digest": request_digest,
        "role": "review",
        "status": status,
        "reason": {"code": reason},
        "claimed_checks": [],
        "findings": findings,
        "invariant_items": [],
        "continuation": {"report_refs": []},
    });
    let digest = report_v2_digest(&report_canonical_body(&value));
    value["report_digest"] = json!(digest);
    serde_json::to_vec(&value).unwrap()
}

// ---------------------------------------------------------------------
// Durable-row seeding
// ---------------------------------------------------------------------

fn admit(store: &SqliteStore, key: &str) -> (WorkId, ExecutionId, String) {
    let d = handle_command(
        store,
        &config(),
        &CommandRequest {
            actor: Actor {
                kind: ActorKind::Human,
                external_id: "op".into(),
            },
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
        .transact(|tx| admit_queued(tx, &config(), &eid, NOW))
        .unwrap();
    assert!(admitted.is_some(), "execution admitted");
    let request_id = format!("{}:inv:0", eid.0);
    (work_id, eid, request_id)
}

/// Record the first request's Coding writer finished and its artifact
/// handoff acknowledged — the durable predecessor the review's base
/// and head bind (`produced` = review head, `base` = fork point).
fn done_writer_with_handoff(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    base: &str,
    produced: &str,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-prev".into()),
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
                    artifact_id: "inv-prev/artifact.json".into(),
                    invocation_id: InvocationId("inv-prev".into()),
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
            Ok(())
        })
        .unwrap();
}

/// Open the change and pin the accepted diff target: applied
/// `open_change_request` intent + receipt + `ChangeHead` +
/// target-branch `BranchState`.
fn open_change_target(
    store: &SqliteStore,
    work_id: &WorkId,
    change: &ChangeRequestRef,
    head: &CommitRevision,
    target_branch: &str,
    target_revision: &CommitRevision,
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
    observe_head(store, work_id, change, head);
    handle_observation(
        store,
        &cfg,
        &obs(ObservationFact::BranchState {
            repository: repo(),
            branch: target_branch.into(),
            state: BranchState::At {
                revision: target_revision.clone(),
            },
        }),
        NOW,
    )
    .unwrap();
}

/// Land a `ChangeHead` fact — a newer one is the moved-head staleness
/// the AC demands invalidates the collected review.
fn observe_head(
    store: &SqliteStore,
    work_id: &WorkId,
    change: &ChangeRequestRef,
    head: &CommitRevision,
) {
    handle_observation(
        store,
        &config(),
        &Observation {
            delivery: None,
            subject_work_id: Some(work_id.clone()),
            subject_execution_id: None,
            fact: ObservationFact::ChangeHead {
                change: change.clone(),
                head: head.clone(),
            },
            observed_unix_seconds: NOW,
        },
        NOW,
    )
    .unwrap();
}

/// The durable identities of one seeded remote Review request.
struct Seeded {
    request_id: String,
    work_id: WorkId,
    execution_id: ExecutionId,
    change: ChangeRequestRef,
}

/// Work + acknowledged predecessor handoff + accepted diff target +
/// a pending remote-bound Review request. The request body itself is
/// built by the normal driver's `dispatch_remote` — the test seeds
/// exactly what a production pass would have recorded.
fn seed_remote_review(rig: &Rig, tag: &str) -> Seeded {
    let (work_id, execution_id, coding_request_id) = admit(&rig.store, tag);
    done_writer_with_handoff(
        &rig.store,
        &work_id,
        &execution_id,
        &coding_request_id,
        &rig.base,
        &rig.head,
    );
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), rig.head.clone()).unwrap();
    let target_revision = CommitRevision::new(repo(), "0".repeat(40)).unwrap();
    open_change_target(
        &rig.store,
        &work_id,
        &change,
        &head,
        "main",
        &target_revision,
    );
    let request_id = format!("{}:inv:1", execution_id.0);
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::InsertRequest {
                request: InvocationRequest {
                    placement: Some(remote_placement()),
                    request_id: request_id.clone(),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    role: InvocationRole::Review,
                    spec_revision: 1,
                    payload: json!({}),
                    adapter_binding: None,
                },
            })
        })
        .unwrap();
    Seeded {
        request_id,
        work_id,
        execution_id,
        change,
    }
}

// ---------------------------------------------------------------------
// Store readers
// ---------------------------------------------------------------------

fn ops(store: &SqliteStore, request_id: &str) -> Vec<ExecutorOperation> {
    store
        .transact(|tx| tx.executor_operations_for_request(request_id))
        .unwrap()
}

fn op_kinds(store: &SqliteStore, request_id: &str) -> Vec<OperationKind> {
    ops(store, request_id)
        .iter()
        .map(|o| o.operation_kind)
        .collect()
}

fn invocation_for(store: &SqliteStore, request_id: &str) -> Option<Invocation> {
    store
        .transact(|tx| tx.invocation_for_request(request_id))
        .unwrap()
}

fn invocation_state(store: &SqliteStore, request_id: &str) -> Option<InvocationState> {
    invocation_for(store, request_id).map(|i| i.state)
}

fn wire_request(store: &SqliteStore, request_id: &str) -> WorkerRequestV2 {
    let body = store
        .transact(|tx| tx.worker_request_body(request_id))
        .unwrap()
        .expect("durable v2 request body");
    WorkerRequestV2::parse(&body.canonical_body).unwrap()
}

fn collection_state(store: &SqliteStore, request_id: &str) -> Option<ExecutorCollectionState> {
    store
        .transact(|tx| tx.executor_collection(request_id))
        .unwrap()
        .map(|c| c.state)
}

fn collection_record(
    store: &SqliteStore,
    request_id: &str,
) -> workloop_core::executor::ExecutorCollectionRecord {
    store
        .transact(|tx| tx.executor_collection(request_id))
        .unwrap()
        .expect("collection row")
        .record()
        .unwrap()
}

fn dispatch_refusals(store: &SqliteStore, work_id: &WorkId) -> Vec<String> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::DispatchRefused { code, .. } => Some(code.clone()),
            _ => None,
        })
        .collect()
}

fn report_classifications(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<String> {
    store
        .transact(|tx| tx.observations_for_execution(execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::WorkerReport { classification, .. } => {
                Some(format!("{classification:?}"))
            }
            _ => None,
        })
        .collect()
}

fn review_facts(store: &SqliteStore, work_id: &WorkId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .iter()
        .filter(|o| matches!(o.fact, ObservationFact::Review { .. }))
        .map(|o| o.fact.clone())
        .collect()
}

fn sealed_rounds(store: &SqliteStore, work_id: &WorkId) -> Vec<ReviewRound> {
    store.transact(|tx| tx.rounds_for_work(work_id)).unwrap()
}

fn attention_reasons(store: &SqliteStore, work_id: &WorkId) -> Vec<String> {
    match store
        .transact(|tx| workloop_core::projection::work_detail(tx, work_id, NOW))
        .unwrap()
    {
        workloop_core::projection::QueryResult::Found { value: view, .. } => {
            view.attention.iter().map(|a| a.reason.clone()).collect()
        }
        _ => vec![],
    }
}

/// The `bind_v2_assessments` step over the remote invocation: derive
/// the gate fact and report it through the same ingest the local
/// finish path feeds — the review rounds seal identically either way.
fn bind_and_report(store: &SqliteStore, rig: &Rig, request_id: &str) {
    let invocation = invocation_for(store, request_id).expect("remote invocation");
    if let Some((request, fact)) =
        workloop_exec::assessment_v2::bind(store, Some(&rig.bodies), &invocation).unwrap()
    {
        handle_observation(
            store,
            &config(),
            &Observation {
                delivery: None,
                subject_work_id: Some(request.work_id.clone()),
                subject_execution_id: Some(request.execution_id.clone()),
                fact,
                observed_unix_seconds: NOW,
            },
            NOW,
        )
        .unwrap();
    }
}

// =====================================================================
// Dispatch: the remote launch shape
// =====================================================================

/// The normal driver materializes the exact snapshot and launches the
/// remote Review read-only: one inline `prepare` carries the durable
/// request, the review-source input, and the object closure; `start`
/// proves the writer; the Invocation and consumed mark commit.
#[test]
fn remote_review_dispatch_prepares_and_starts_read_only() {
    let rig = rig("dispatch");
    let seeded = seed_remote_review(&rig, "remote-review-dispatch");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    let invocation = invocation_for(&rig.store, &seeded.request_id).expect("invocation");
    assert_eq!(invocation.state, InvocationState::Prepared);
    assert_eq!(invocation.role, InvocationRole::Review);
    assert_eq!(
        op_kinds(&rig.store, &seeded.request_id),
        vec![OperationKind::Prepare, OperationKind::Start]
    );

    // The wire saw exactly the recorded pair — the inline endpoint
    // wire shape, not the contract's chunked sequence.
    let sent = factory.sent();
    assert_eq!(sent.len(), 2);
    let prepare = &sent[0];
    assert_eq!(prepare.operation_kind, OperationKind::Prepare);
    let items = prepare.payload["items"].as_array().expect("inline items");
    let by_id: std::collections::BTreeMap<_, _> = items
        .iter()
        .map(|i| {
            (
                i["item_id"].as_str().unwrap().to_string(),
                (
                    i["dest"].as_str().unwrap().to_string(),
                    i["path"].as_str().unwrap().to_string(),
                ),
            )
        })
        .collect();
    // The request body, the review-source snapshot input, and the
    // object closure — nothing else leaves the coordinator.
    assert_eq!(
        by_id["request"],
        ("request".to_string(), "request.json".to_string())
    );
    assert_eq!(
        by_id["input-review-source.json"],
        ("input".to_string(), "review-source.json".to_string())
    );
    assert_eq!(
        by_id["source-bundle"],
        ("workspace".to_string(), "source.bundle".to_string())
    );
    assert_eq!(items.len(), 3, "prepare items: {by_id:?}");

    // The read-only review launch shape the endpoint verifies: the
    // workspace grant is read_only, the endpoint-vocabulary capability
    // it requires is declared, no runtime credential mounts.
    let config = &prepare.payload["launch_config"];
    assert_eq!(config["workspace_grant"], json!("read_only"));
    assert_eq!(config["workspace_git"], json!(true));
    assert_eq!(config["runtime_auth_mount"], json!(false));
    assert_eq!(
        config["required_capabilities"],
        json!(["workspace_read_only"])
    );
    assert_eq!(
        config["profile_id"],
        json!(workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID)
    );
    assert_eq!(
        prepare.payload["launch_config_digest"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    let start = &sent[1];
    assert_eq!(start.payload["prepared_id"], json!("prep-1"));

    // The snapshot the review runs against: the request body's target
    // binds the accepted change/head/base triple and the observed
    // target-branch revision — the exact supplied snapshot.
    let wire = wire_request(&rig.store, &seeded.request_id);
    let workloop_core::worker_v2::TaskBody::CodeReview { target, .. } = &wire.task else {
        panic!("expected code review task")
    };
    assert_eq!(target.change, "cr-1");
    assert_eq!(target.head, rig.head);
    assert_eq!(target.base, rig.base);
    assert_eq!(
        target.target_revision.as_deref(),
        Some("0".repeat(40).as_str())
    );
    assert!(wire.workspace.read_only, "review workspace is read-only");
}

/// A coordinator fault between `prepare` and `start`: the recorded
/// `prepare` replays its durable bytes and only `start` reaches the
/// wire on the resumed dispatch — never a second prepare.
#[test]
fn remote_dispatch_resumes_after_crash_between_prepare_and_start() {
    let rig = rig("resume");
    let seeded = seed_remote_review(&rig, "remote-review-resume");
    let (driver, factory) = ScriptedFactory::up(vec![prepared()]);
    let sup = remote_supervisor(&rig, driver.clone());

    // First pass: prepare commits + answers; the start issue faults —
    // dispatch fails, durable rows hold the recorded sequence.
    sup.consume_requests(&rig.store, NOW).unwrap_err();
    let recorded = ops(&rig.store, &seeded.request_id);
    assert_eq!(recorded.len(), 2);
    assert!(recorded[0].receipt_body.is_some(), "prepare answered");
    assert!(recorded[1].receipt_body.is_none(), "start never answered");
    assert!(invocation_for(&rig.store, &seeded.request_id).is_none());

    // The deadline's durable anchor: admission committed the
    // Execution's started timestamp at the first pass's own clock,
    // so any later pass re-derives the identical binding from the
    // recorded value — never from its own `now`.
    assert_eq!(
        rig.store
            .transact(|tx| tx.execution(&seeded.execution_id))
            .unwrap()
            .and_then(|e| e.started_unix_seconds),
        Some(NOW),
        "admission anchors the deadline the resume must re-derive"
    );

    // Second pass, a later wall clock: the recorded prepare receipt
    // is adopted; only the recorded start command reaches the wire —
    // verbatim. The binding's deadline anchored at the Execution's
    // recorded start, so the resumed pass re-derives the identical
    // binding instead of refusing a different launch identity.
    factory.feed(vec![started()]);
    sup.consume_requests(&rig.store, NOW + 300).unwrap();

    let sent = factory.sent();
    assert_eq!(sent.len(), 3, "prepare, failed start, replayed start");
    assert_eq!(
        sent[2].command_digest, recorded[1].command_digest,
        "the recorded start replayed verbatim, not re-minted"
    );
    assert_eq!(sent[2].operation_kind, OperationKind::Start);
    assert_eq!(ops(&rig.store, &seeded.request_id).len(), 2);
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
}

/// `refused` at `start` is the endpoint's terminal verdict for the
/// request — `placement_unavailable`, never a clean review and never
/// a Fault-retry that would re-spend the snapshot.
#[test]
fn remote_start_refusal_is_placement_unavailable() {
    let rig = rig("refused");
    let seeded = seed_remote_review(&rig, "remote-review-refused");
    let (driver, _factory) = ScriptedFactory::up(vec![
        prepared(),
        json!({"status": "refused", "reason": "unavailable"}),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    assert_eq!(
        dispatch_refusals(&rig.store, &seeded.work_id),
        vec!["request.placement_unavailable".to_string()]
    );
    assert!(invocation_for(&rig.store, &seeded.request_id).is_none());
}

/// A binding whose sealed body no longer matches its digest is the
/// `record_corrupt` fence `reconcile_once` emits — the production
/// sweep fences the cursor durably instead of dropping the fault
/// with the report the caller discards.
#[test]
fn corrupt_binding_in_the_sweep_fences_record_corrupt() {
    let rig = rig("corrupt-binding");
    let seeded = seed_remote_review(&rig, "remote-review-corrupt-binding");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    assert_eq!(factory.sent().len(), 2, "dispatch sent prepare+start");

    // Tamper with the durable binding body — the digest no longer
    // covers it, so `fields()` refuses the row on read.
    let Rig {
        store,
        bodies,
        source,
        handoff_repo,
        scratch,
        root,
        base,
        head,
    } = rig;
    drop(store);
    rusqlite::Connection::open(root.join("store.db"))
        .unwrap()
        .execute_batch("UPDATE executor_bindings SET binding_body=X'7b7d';")
        .unwrap();
    let rig = Rig {
        store: SqliteStore::open(&root.join("store.db"), 1).unwrap(),
        bodies,
        source,
        handoff_repo,
        scratch,
        root,
        base,
        head,
    };

    let report = drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        report.reconcile.fenced,
        vec![(seeded.request_id.clone(), RemoteFenceClass::RecordCorrupt)]
    );
    assert_eq!(
        factory.sent().len(),
        2,
        "a corrupt binding fences before any wire send"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(cursor.fenced_class.as_deref(), Some("record_corrupt"));
    // The durable `RemoteFence` fact lands beside the cursor — the
    // fenced cursor alone is never the whole signal.
    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(fence_facts, vec![RemoteFenceClass::RecordCorrupt]);
}

// =====================================================================
// The sweep: collect + acknowledge feeding the review rounds
// =====================================================================

/// One real remote finding: the collected report's bounded finding
/// seals a complete round on the exact diff target through the
/// existing review-round machinery — no remote refetch, no posting.
#[test]
fn a_remote_review_finding_seals_the_round() {
    let rig = rig("finding");
    let seeded = seed_remote_review(&rig, "remote-review-finding");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    // The reviewer's report: one bounded finding against the exact
    // request binding.
    let report = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("report.json", &report, "worker"),
                ("runtime.log", b"log tail", "worker"),
            ],
        ),
        acknowledged(),
    ]);

    // Pass 1 proves the writer gone; pass 2 collects + acknowledges.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Done),
        "the bound stop proof resolved the remote writer"
    );
    let report = drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(report.collected, vec![seeded.request_id.clone()]);

    assert_eq!(
        factory
            .sent()
            .iter()
            .map(|c| c.operation_kind)
            .collect::<Vec<_>>(),
        vec![
            OperationKind::Prepare,
            OperationKind::Start,
            OperationKind::Observe,
            OperationKind::Collect,
            OperationKind::Acknowledge,
        ],
        "the wire saw dispatch, the bound stop proof, then collect+ack"
    );
    let mut ledger: Vec<_> = op_kinds(&rig.store, &seeded.request_id)
        .into_iter()
        .map(|k| k.as_str())
        .collect();
    ledger.sort_unstable();
    let mut wire: Vec<_> = factory
        .sent()
        .iter()
        .map(|c| c.operation_kind.as_str())
        .collect();
    wire.sort_unstable();
    assert_eq!(
        ledger, wire,
        "the durable ledger records exactly the operations the wire saw"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    // The durable row binds the endpoint-declared collection identity —
    // the pair `acknowledge` named back.
    let record = collection_record(&rig.store, &seeded.request_id);
    assert_eq!(record.collection_id, "col-1");
    assert!(
        record.artifact_ids.is_empty(),
        "a review produces no artifacts"
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Negative".to_string()]
    );

    // The report feeds the existing review-round machinery: the bound
    // Review fact seals a complete round on the exact diff target with
    // the finding's occurrences.
    bind_and_report(&rig.store, &rig, &seeded.request_id);
    let reviews = review_facts(&rig.store, &seeded.work_id);
    assert_eq!(reviews.len(), 1);
    let ObservationFact::Review {
        completeness,
        occurrences,
        ..
    } = &reviews[0]
    else {
        unreachable!()
    };
    assert_eq!(*completeness, Completeness::Complete);
    assert_eq!(occurrences.len(), 1);
    assert_eq!(occurrences[0].source_key, "find-1");
    let rounds = sealed_rounds(&rig.store, &seeded.work_id);
    assert_eq!(rounds.len(), 1);
    let occurrences = rig
        .store
        .transact(|tx| tx.occurrences(&rounds[0].id))
        .unwrap();
    assert_eq!(occurrences.len(), 1);
    assert_eq!(occurrences[0].source_key, "find-1");
}

/// A finalized remote collection that omits the report member is the
/// durable `invalid` row plus the `absent` report classification —
/// never acknowledged, never wedged in the pending-report set, and a
/// later pass repairs the same verdict silently.
#[test]
fn an_incomplete_remote_collection_is_invalid_and_never_acknowledged() {
    let rig = rig("incomplete");
    let seeded = seed_remote_review(&rig, "remote-review-incomplete");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    factory.feed(vec![collected(
        "col-1",
        &[("runtime.log", b"log tail", "worker")],
    )]);

    // Pass 1 proves the writer gone; pass 2 collects.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Invalid)
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Absent".to_string()]
    );
    assert!(
        !op_kinds(&rig.store, &seeded.request_id).contains(&OperationKind::Acknowledge)
            && !factory
                .sent()
                .iter()
                .any(|c| c.operation_kind == OperationKind::Acknowledge),
        "an invalid collection is never acknowledged"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_report_invocations())
            .unwrap()
            .iter()
            .all(|i| i.request_id != seeded.request_id),
        "the report slot resolved; the invocation left the pending set"
    );

    // A later pass replays the terminal verdict silently — the same
    // derived classification, still no acknowledge, no second row.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Absent".to_string()]
    );
    assert!(
        !factory
            .sent()
            .iter()
            .any(|c| c.operation_kind == OperationKind::Acknowledge)
    );
}

/// A durable `invalid` collection whose sealed body fails
/// verification is the same corruption class a bad binding is: the
/// sweep fences `record_corrupt` durably and still resolves the
/// report slot — never a discarded fault retried every pass while
/// the invocation wedges in the pending set.
#[test]
fn a_corrupt_collection_fences_and_resolves_the_report_slot() {
    let rig = rig("corrupt-collection");
    let seeded = seed_remote_review(&rig, "remote-review-corrupt-collection");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    // Pass 1 proves the writer gone — the invocation is pending its
    // report slot.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();

    // A crash left a terminal `invalid` row whose sealed body no
    // longer verifies — the crash window INV-005's repair pass serves.
    rusqlite::Connection::open(rig.root.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO executor_collections \
             (request_id, invocation_id, collection_id, collection_digest, \
              collection_body, body_digest, state, invalid_reason, recorded_seq) \
             VALUES (?1, ?2, 'col-corrupt', 'deadbeef', \
              X'7b7d', 'corrupt', 'invalid', 'collection_incomplete', 1)",
            rusqlite::params![seeded.request_id, invocation.id.0],
        )
        .unwrap();

    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(
        cursor.fenced_class.as_deref(),
        Some("record_corrupt"),
        "a corrupt sealed row fences durably, not per-pass"
    );
    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(fence_facts, vec![RemoteFenceClass::RecordCorrupt]);
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Invalid { reasons: [\"collection_invalid\"] }".to_string()],
        "the report slot resolves invalid — never absent over a corrupt row"
    );
    assert!(
        !op_kinds(&rig.store, &seeded.request_id).contains(&OperationKind::Acknowledge)
            && !factory
                .sent()
                .iter()
                .any(|c| c.operation_kind == OperationKind::Acknowledge),
        "a fenced invalid collection is never acknowledged"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_report_invocations())
            .unwrap()
            .iter()
            .all(|i| i.request_id != seeded.request_id),
        "the report slot resolved; the invocation left the pending set"
    );

    // A later pass stays silent — the fence stands and the report
    // already resolved, so nothing re-derives or re-emits.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Invalid { reasons: [\"collection_invalid\"] }".to_string()]
    );
    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(fence_facts, vec![RemoteFenceClass::RecordCorrupt]);
}

/// A staging io fault while materializing receipt items is bounded
/// retryable infrastructure — it writes no durable `invalid` row,
/// and clearing the fault lets the recorded `collected` receipt land
/// its collection on a later pass.
#[test]
fn a_transient_staging_fault_retries_the_collection() {
    let rig = rig("staging-fault");
    let seeded = seed_remote_review(&rig, "remote-review-staging-fault");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "success",
        "completed",
        vec![],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report_body, "worker")]),
        collected("col-1", &[("report.json", &report_body, "worker")]),
        acknowledged(),
    ]);

    // Pass 1 proves the writer gone; the collection pass then wedges
    // on a staging path that cannot be created.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    std::fs::create_dir_all(&rig.scratch).unwrap();
    std::fs::write(rig.scratch.join("remote-collect"), b"blocked").unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "a transient fault persists no terminal row"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(cursor.consecutive_faults, 1);
    assert!(
        cursor.fenced_class.is_none(),
        "a transient fault never fences"
    );

    // Clearing the fault lets the same receipt land its collection —
    // the honest retry a terminal `invalid` row would have blocked.
    std::fs::remove_file(rig.scratch.join("remote-collect")).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// Zero findings pass only with complete valid coverage: a
/// `findings_reported` verdict carrying no members is contradictory
/// evidence — `partial`, never a sealed round.
#[test]
fn zero_findings_under_findings_reported_never_passes() {
    let rig = rig("zero");
    let seeded = seed_remote_review(&rig, "remote-review-zero");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    bind_and_report(&rig.store, &rig, &seeded.request_id);
    let reviews = review_facts(&rig.store, &seeded.work_id);
    assert_eq!(reviews.len(), 1);
    let ObservationFact::Review { completeness, .. } = &reviews[0] else {
        unreachable!()
    };
    assert_eq!(
        *completeness,
        Completeness::Partial {
            reason: "findings_reported_without_findings".into()
        }
    );
    assert!(
        sealed_rounds(&rig.store, &seeded.work_id).is_empty(),
        "a contradictory claim seals no round"
    );
}

/// A negative report that reports no findings at all is recorded
/// partial evidence — the review's own failure claim, never a clean
/// pass.
#[test]
fn a_negative_report_without_findings_is_partial() {
    let rig = rig("neg");
    let seeded = seed_remote_review(&rig, "remote-review-neg");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "checks_failed",
        vec![],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    bind_and_report(&rig.store, &rig, &seeded.request_id);
    let reviews = review_facts(&rig.store, &seeded.work_id);
    assert_eq!(reviews.len(), 1);
    let ObservationFact::Review { completeness, .. } = &reviews[0] else {
        unreachable!()
    };
    assert_eq!(
        *completeness,
        Completeness::Partial {
            reason: "checks_failed".into()
        }
    );
    assert!(sealed_rounds(&rig.store, &seeded.work_id).is_empty());
}

/// Stale snapshot: the accepted head moved between dispatch and the
/// report's binding — the collected review covers a superseded
/// target, binds nothing, and seals no round. The stale evidence is
/// retained but never masks the current target's evidence surface.
#[test]
fn a_moved_head_invalidates_the_collected_review() {
    let rig = rig("stale");
    let seeded = seed_remote_review(&rig, "remote-review-stale");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({"key": "find-1", "summary": "late finding"})],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );

    // The accepted head moved — the exact-snapshot review's target is
    // superseded; bind finds nothing and no round seals.
    std::fs::write(rig.source.join("seed.txt"), "newer").unwrap();
    git(&rig.source, &["add", "."]);
    git(&rig.source, &["commit", "-qm", "newer"]);
    let moved = git(&rig.source, &["rev-parse", "HEAD"]);
    observe_head(
        &rig.store,
        &seeded.work_id,
        &seeded.change,
        &CommitRevision::new(repo(), moved).unwrap(),
    );

    bind_and_report(&rig.store, &rig, &seeded.request_id);
    assert!(
        review_facts(&rig.store, &seeded.work_id).is_empty(),
        "a superseded-target review binds nothing"
    );
    assert!(sealed_rounds(&rig.store, &seeded.work_id).is_empty());
}

/// Attempted write on a read-only grant: the endpoint's collection
/// carries an `objects.bundle` the review worker should never have
/// produced. The non-producing collection never imports it — no
/// quarantine, no artifact refs, no handoff row; the read-only
/// workspace grant the launch bound is the containment, and the
/// durable collection record carries the item honestly.
#[test]
fn an_attempted_write_produces_no_artifacts() {
    let rig = rig("write");
    let seeded = seed_remote_review(&rig, "remote-review-write");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "success",
        "completed",
        vec![],
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("report.json", &report, "worker"),
                ("objects.bundle", b"PACKDATA", "worker"),
            ],
        ),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let record = collection_record(&rig.store, &seeded.request_id);
    assert!(
        record.artifact_ids.is_empty(),
        "a read-only collection establishes no artifact ids"
    );
    let handoffs = rig
        .store
        .transact(|tx| tx.artifact_handoff(&format!("{}/artifact.json", invocation.id.0)))
        .unwrap();
    assert!(handoffs.is_none(), "no handoff row for the review writer");
    // The quarantine import never ran: the artifact repository holds
    // only the predecessor's refs, nothing under the collection's
    // quarantine namespace.
    let refs = git(&rig.handoff_repo, &["for-each-ref", "--format=%(refname)"]);
    assert!(!refs.contains("quarantine"), "quarantine refs: {refs}");
}

// =====================================================================
// Outages: bounded faults, never a clean review
// =====================================================================

/// Dispatch-time outage: the session never opens — the bound verdict
/// is `placement_unavailable`, never a clean review and never a local
/// fallback under the same request identity.
#[test]
fn dispatch_outage_is_unavailable_never_clean() {
    let rig = rig("outage");
    let seeded = seed_remote_review(&rig, "remote-review-outage");
    let (driver, _factory) = ScriptedFactory::down();
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    assert_eq!(
        dispatch_refusals(&rig.store, &seeded.work_id),
        vec!["request.placement_unavailable".to_string()]
    );
    assert!(invocation_for(&rig.store, &seeded.request_id).is_none());
    assert!(ops(&rig.store, &seeded.request_id).is_empty());
    assert!(sealed_rounds(&rig.store, &seeded.work_id).is_empty());
}

/// Mid-flight outage: the writer is proven live and the endpoint
/// goes dark. Every sweep pass counts the bounded fault; at the
/// transport retry bound the named `remote_fence` stands — the
/// invocation stays an unresolved writer, never a clean review.
#[test]
fn collect_outage_bounds_retry_then_fences() {
    let rig = rig("midflight");
    let seeded = seed_remote_review(&rig, "remote-review-midflight");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );

    // The endpoint drops: `open` fails, so every binding reconciles
    // over the fault-only NullTransport.
    factory.go_down();
    for _ in 0..2 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
        assert!(
            attention_reasons(&rig.store, &seeded.work_id)
                .iter()
                .all(|r| r != "remote_fence"),
            "bounded retry still open — no fence yet"
        );
    }
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        attention_reasons(&rig.store, &seeded.work_id),
        vec!["remote_fence".to_string()],
        "the transport bound is exhausted — the named fence stands"
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Unknown),
        "an unreachable endpoint never resolves the writer — the fence \
         marks it `unknown`, never clean"
    );
    assert!(sealed_rounds(&rig.store, &seeded.work_id).is_empty());
}

/// The collection receipt's `incomplete` is a terminal, durable
/// verdict: an `absent` report fact lands — evidence of no findings,
/// never "zero findings" — and the next pass replays the row instead
/// of re-collecting.
#[test]
fn an_incomplete_collection_records_absent_evidence() {
    let rig = rig("incomplete");
    let seeded = seed_remote_review(&rig, "remote-review-incomplete");
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        json!({"status": "incomplete", "reason": "collection_incomplete"}),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Invalid)
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Absent".to_string()]
    );

    // The durable verdict replays: another pass collects nothing —
    // the wire saw exactly one collect.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let collects = factory
        .sent()
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .count();
    assert_eq!(collects, 1, "the terminal row replays, never re-collects");
    bind_and_report(&rig.store, &rig, &seeded.request_id);
    assert!(review_facts(&rig.store, &seeded.work_id).is_empty());
    assert!(sealed_rounds(&rig.store, &seeded.work_id).is_empty());
}

/// A faulted `acknowledge` is not discharged by the report fact
/// landing: the emitted `WorkerReport` removed the request from the
/// pending-report set, but the durable `Collected` row still owes the
/// endpoint its acknowledgement — the next sweep drives it even
/// though `pending` no longer contains the request, and the row
/// reaches `Acknowledged`.
#[test]
fn an_unacknowledged_collection_is_driven_after_the_report_lands() {
    let rig = rig("ack-owed");
    let seeded = seed_remote_review(&rig, "remote-review-ack-owed");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );

    // The collect lands and the report fact is emitted — then the
    // acknowledge issue faults (the exhausted script answers nothing):
    // the durable row stays `Collected` while the invocation leaves
    // the pending set.
    factory.feed(vec![collected(
        "col-1",
        &[("report.json", &report_body, "worker")],
    )]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Negative".to_string()]
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Collected),
        "the faulted acknowledge leaves the row collected"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_report_invocations())
            .unwrap()
            .iter()
            .all(|i| i.request_id != seeded.request_id),
        "the emitted report fact removed the request from the pending set"
    );

    // The report landed, yet the endpoint was never answered: the
    // next pass still drives the `Collected` row to its
    // acknowledgement — the emitted fact never discharged it.
    factory.feed(vec![acknowledged()]);
    let report = drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(report.collected, vec![seeded.request_id.clone()]);
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    assert!(
        factory
            .sent()
            .iter()
            .any(|c| c.operation_kind == OperationKind::Acknowledge),
        "the endpoint finally saw the acknowledgement"
    );
}

/// A `collect` issue that faults after its command committed leaves a
/// recorded-but-unreceipted operation — the pending attempt. The next
/// pass replays that recorded command verbatim — the same operation id
/// and the same canonical bytes — never a fresh ordinal that supersedes
/// it with a second operation row.
#[test]
fn a_faulted_collect_replays_the_recorded_operation_verbatim() {
    let rig = rig("collect-replay");
    let seeded = seed_remote_review(&rig, "remote-review-collect-replay");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();

    // The stop proof lands on the observe (pass 1); the newly-resolved
    // invocation enters the report-pending set, so pass 2 mints the
    // collect — into an exhausted script: recorded, never answered.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let collect_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect();
    assert_eq!(collect_ops.len(), 1, "the faulted collect is recorded once");
    let recorded = &collect_ops[0];
    assert!(
        recorded.receipt_body.is_none(),
        "the faulted collect is recorded unreceipted"
    );
    let recorded_id = recorded.operation_id.clone();
    let recorded_body = recorded.command_body.clone();

    // The next pass replays the recorded command verbatim: the wire sees
    // the same operation id and bytes, and no second collect op is
    // minted.
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report_body, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let collect_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect();
    assert_eq!(
        collect_ops.len(),
        1,
        "the pending attempt replayed — no second collect operation minted"
    );
    let sent = factory.sent();
    let wire_collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    let last = wire_collects.last().expect("a collect reached the wire");
    assert_eq!(
        last.operation_id, recorded_id,
        "the wire saw the recorded operation id, not a fresh ordinal"
    );
    assert_eq!(
        last.to_canonical_bytes().unwrap(),
        recorded_body,
        "the wire saw the recorded command bytes verbatim"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// A faulted `acknowledge` is likewise the pending attempt: recorded
/// unreceipted, replayed verbatim on the next pass — the wire sees the
/// recorded `acknowledge:1` bytes, not a superseding `acknowledge:2`,
/// and the durable row still reaches `Acknowledged`.
#[test]
fn a_faulted_acknowledge_replays_the_recorded_operation_verbatim() {
    let rig = rig("ack-replay");
    let seeded = seed_remote_review(&rig, "remote-review-ack-replay");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );

    // The collect lands and the report fact emits; the acknowledge
    // issues into an exhausted script — recorded unreceipted.
    factory.feed(vec![collected(
        "col-1",
        &[("report.json", &report_body, "worker")],
    )]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let ack_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Acknowledge)
        .collect();
    assert_eq!(ack_ops.len(), 1, "the faulted acknowledge is recorded once");
    let recorded = &ack_ops[0];
    assert!(
        recorded.receipt_body.is_none(),
        "the faulted acknowledge is recorded unreceipted"
    );
    let recorded_id = recorded.operation_id.clone();
    let recorded_body = recorded.command_body.clone();

    factory.feed(vec![acknowledged()]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let ack_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Acknowledge)
        .collect();
    assert_eq!(
        ack_ops.len(),
        1,
        "the pending attempt replayed — no second acknowledge operation minted"
    );
    let sent = factory.sent();
    let wire_acks: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Acknowledge)
        .collect();
    let last = wire_acks.last().expect("an acknowledge reached the wire");
    assert_eq!(
        last.operation_id, recorded_id,
        "the wire saw the recorded operation id, not a fresh ordinal"
    );
    assert_eq!(
        last.to_canonical_bytes().unwrap(),
        recorded_body,
        "the wire saw the recorded command bytes verbatim"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// An `unavailable` collect is a receipted answer, not a pending
/// attempt: the next pass admits a fresh operation — `collect:2`
/// minted over the receipted `collect:1`, no `conflicting_replay` —
/// while verbatim replay stays reserved for recorded-but-unreceipted
/// ops.
#[test]
fn an_unavailable_collect_receipt_mints_a_fresh_operation() {
    let rig = rig("unavailable-remint");
    let seeded = seed_remote_review(&rig, "remote-review-unavailable-remint");
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        json!({"status": "unavailable", "reason": "unavailable"}),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let collect_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect();
    assert_eq!(
        collect_ops.len(),
        1,
        "the unanswered collect is recorded once"
    );
    assert!(
        collect_ops[0].receipt_body.is_some(),
        "an unavailable answer is a receipt — the op is not a pending attempt"
    );
    let retried_id = collect_ops[0].operation_id.clone();
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "an unavailable collect seals no terminal row"
    );

    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report_body, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let collect_ops: Vec<ExecutorOperation> = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect();
    assert_eq!(
        collect_ops.len(),
        2,
        "the receipted retry answer admits a fresh attempt"
    );
    let sent = factory.sent();
    let wire_collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    let last = wire_collects
        .last()
        .expect("a fresh collect reached the wire");
    assert_ne!(
        last.operation_id, retried_id,
        "the fresh attempt mints a new operation id"
    );
    assert!(
        last.operation_id.ends_with(":collect:2"),
        "the ordinal counts the receipted retry: {retried_id} then {}",
        last.operation_id
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert!(
        cursor.fenced_class.is_none(),
        "a fresh mint never trips conflicting_replay"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// An `incomplete` collect whose endpoint reason is `limit_exceeded` —
/// produced bodies that fit the Invocation limits but not the inline
/// delivery bound — records the closed `limit_exceeded` reason and the
/// `Invalid` classification `collect_remote` would persist, never a
/// hardcoded `collection_incomplete`/`Absent` that seals a produced
/// report as absent.
#[test]
fn an_over_bound_collection_records_limit_exceeded() {
    let rig = rig("over-bound");
    let seeded = seed_remote_review(&rig, "remote-review-over-bound");
    let (driver, factory) = ScriptedFactory::up(vec![
        prepared(),
        started(),
        stopped(INCARNATION),
        json!({
            "status": "incomplete",
            "reason": "limit_exceeded",
            "diagnostic": "collection bodies exceed the inline delivery bound",
        }),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let collection = rig
        .store
        .transact(|tx| tx.executor_collection(&seeded.request_id))
        .unwrap()
        .expect("terminal collection row");
    assert_eq!(collection.state, ExecutorCollectionState::Invalid);
    assert_eq!(
        collection.invalid_reason.as_deref(),
        Some("limit_exceeded"),
        "the endpoint's closed reason is preserved, not overwritten"
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Invalid { reasons: [\"limit_exceeded\"] }".to_string()],
        "a produced-but-undeliverable report is Invalid evidence, never Absent"
    );

    // The durable verdict replays: another pass collects nothing.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let collects = factory
        .sent()
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .count();
    assert_eq!(collects, 1, "the terminal row replays, never re-collects");
}

/// The durable request's recorded stop proof — the receipt digest
/// every `collect` command's payload names.
fn stop_proof_receipt(rig: &Rig, seeded: &Seeded) -> ExecutorReceiptV1 {
    ops(&rig.store, &seeded.request_id)
        .iter()
        .filter(|o| o.operation_kind == OperationKind::Observe)
        .filter_map(|o| o.receipt_body.as_ref())
        .filter_map(|body| ExecutorReceiptV1::parse(body).ok())
        .next()
        .expect("recorded stop proof")
}

/// Record a `collect` command + its `collected` receipt — the durable
/// pair `record_and_issue` writes when the wire answer lands. Returns
/// the verbatim entry set the declared digest covers.
fn record_collect_op(
    rig: &Rig,
    seeded: &Seeded,
    collection_id: &str,
    items: &[(&str, &[u8], &str)],
    ordinal: u32,
) -> Vec<CollectionEntry> {
    let recorded = ops(&rig.store, &seeded.request_id);
    let prepare = ExecutorCommandV1::parse(&recorded[0].command_body).unwrap();
    let identity = command_identity(&prepare);
    let stop_receipt = stop_proof_receipt(rig, seeded);
    let collect_cmd = ExecutorCommandV1::new(
        identity.clone(),
        format!("{}:collect:{ordinal}", seeded.request_id),
        OperationKind::Collect,
        json!({"stop_proof_receipt": stop_receipt.receipt_digest}),
    )
    .unwrap();
    let collect_receipt = ExecutorReceiptV1::new(
        identity,
        INCARNATION,
        collect_cmd.operation_id.clone(),
        OperationKind::Collect,
        collect_cmd.payload_digest.clone(),
        collect_cmd.command_digest.clone(),
        collected(collection_id, items),
    )
    .unwrap();
    let op = ExecutorOperation::new(&collect_cmd).unwrap();
    let receipt_body = collect_receipt.to_canonical_bytes().unwrap();
    let entries: Vec<CollectionEntry> = items
        .iter()
        .map(|(item_id, body, source)| CollectionEntry {
            item_id: item_id.to_string(),
            bytes: body.len() as u64,
            content_digest: item_content_digest(body),
            source: source.to_string(),
        })
        .collect();
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::RecordExecutorCommand {
                operation: op.clone(),
            })?;
            tx.apply(&Effect::RecordExecutorReceipt {
                request_id: seeded.request_id.clone(),
                operation_id: op.operation_id.clone(),
                receipt_body: receipt_body.clone(),
            })
        })
        .unwrap();
    entries
}

/// Record an `acknowledge` command + its `acknowledged` receipt.
fn record_ack_op(rig: &Rig, seeded: &Seeded, collection_id: &str, collection_digest: &str) {
    let recorded = ops(&rig.store, &seeded.request_id);
    let prepare = ExecutorCommandV1::parse(&recorded[0].command_body).unwrap();
    let identity = command_identity(&prepare);
    let ack_cmd = ExecutorCommandV1::new(
        identity.clone(),
        format!("{}:acknowledge:1", seeded.request_id),
        OperationKind::Acknowledge,
        json!({
            "collection_id": collection_id,
            "collection_digest": collection_digest,
        }),
    )
    .unwrap();
    let ack_receipt = ExecutorReceiptV1::new(
        identity,
        INCARNATION,
        ack_cmd.operation_id.clone(),
        OperationKind::Acknowledge,
        ack_cmd.payload_digest.clone(),
        ack_cmd.command_digest.clone(),
        acknowledged(),
    )
    .unwrap();
    let op = ExecutorOperation::new(&ack_cmd).unwrap();
    let receipt_body = ack_receipt.to_canonical_bytes().unwrap();
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::RecordExecutorCommand {
                operation: op.clone(),
            })?;
            tx.apply(&Effect::RecordExecutorReceipt {
                request_id: seeded.request_id.clone(),
                operation_id: op.operation_id.clone(),
                receipt_body: receipt_body.clone(),
            })
        })
        .unwrap();
}

/// Commit the durable collection row `collect_remote` would have
/// written — in whatever state the crash window needs.
fn seed_collection_row(
    rig: &Rig,
    seeded: &Seeded,
    invocation: &Invocation,
    collection_id: &str,
    entries: &[CollectionEntry],
    state: ExecutorCollectionState,
) {
    let stop_receipt = stop_proof_receipt(rig, seeded);
    rig.store
        .transact(|tx| {
            let mut row = ExecutorCollection::new(
                ExecutorCollectionRecord {
                    request_id: seeded.request_id.clone(),
                    invocation_id: invocation.id.0.clone(),
                    collection_id: collection_id.into(),
                    collection_digest: collection_digest(entries).unwrap(),
                    stop_proof: stop_receipt.receipt_digest.clone(),
                    entries: entries.to_vec(),
                    artifact_ids: vec![],
                    report_truncated: false,
                    log_truncated: false,
                },
                state,
                None,
                0,
            )
            .unwrap();
            row.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertExecutorCollection {
                collection: row,
                expected_seq: 0,
            })
        })
        .unwrap();
}

/// Seed the crash window between the durable `Collected` commit and
/// the `WorkerReport` emit: a receipted `collect` operation plus the
/// collection row, with no report fact recorded.
fn seed_collected_without_report(
    rig: &Rig,
    seeded: &Seeded,
    invocation: &Invocation,
    report_body: &[u8],
) {
    let entries = record_collect_op(
        rig,
        seeded,
        "col-1",
        &[("report.json", report_body, "worker")],
        1,
    );
    seed_collection_row(
        rig,
        seeded,
        invocation,
        "col-1",
        &entries,
        ExecutorCollectionState::Collected,
    );
}

/// A crash between the durable `Collected` commit and the report emit
/// repairs on the next sweep: the recorded collect receipt replays the
/// materialize → classify → emit → acknowledge tail verbatim — the
/// `WorkerReport` lands and the row reaches `Acknowledged` without a
/// second collect over the wire.
#[test]
fn a_lost_report_emit_repairs_from_the_recorded_collect_receipt() {
    let rig = rig("repair-report");
    let seeded = seed_remote_review(&rig, "remote-review-repair-report");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );
    seed_collected_without_report(&rig, &seeded, &invocation, &report_body);
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Collected)
    );
    assert!(
        report_classifications(&rig.store, &seeded.execution_id).is_empty(),
        "the crash window left no report fact"
    );

    factory.feed(vec![acknowledged()]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Negative".to_string()],
        "the lost report emit repaired from the recorded receipt"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_report_invocations())
            .unwrap()
            .iter()
            .all(|i| i.request_id != seeded.request_id),
        "the invocation left the pending set"
    );
    assert_eq!(
        factory
            .sent()
            .iter()
            .map(|c| c.operation_kind)
            .collect::<Vec<_>>(),
        vec![
            OperationKind::Prepare,
            OperationKind::Start,
            OperationKind::Observe,
            OperationKind::Acknowledge,
        ],
        "the repair replayed the recorded collect receipt — never a \
         second collect over the wire"
    );
}

/// The endpoint's acknowledgement-conflict answer is a ledger
/// disagreement — `{"status":"conflict","reason":"acknowledgement_conflict"}`
/// — the `conflicting_replay` fence, never a retryable fault.
#[test]
fn a_conflicting_acknowledgement_fences_conflicting_replay() {
    let rig = rig("ack-conflict");
    let seeded = seed_remote_review(&rig, "remote-review-ack-conflict");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "success",
        "completed",
        vec![],
    );
    factory.feed(vec![
        collected("col-1", &[("report.json", &report_body, "worker")]),
        json!({"status": "conflict", "reason": "acknowledgement_conflict"}),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(
        cursor.fenced_class.as_deref(),
        Some("conflicting_replay"),
        "a conflicting acknowledgement is a ledger disagreement, not a fault"
    );
    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(fence_facts, vec![RemoteFenceClass::ConflictingReplay]);
    assert!(
        !op_kinds(&rig.store, &seeded.request_id).contains(&OperationKind::Acknowledge)
            || factory
                .sent()
                .iter()
                .filter(|c| c.operation_kind == OperationKind::Acknowledge)
                .count()
                == 1,
        "the conflict fenced on the first acknowledgement"
    );
}

/// The remote path classifies the verbatim endpoint-sent report body:
/// a report over `max_report_bytes` (small here so the wire item fits
/// inside the receipt's 1 MiB bound) is `invalid(report.oversize)` —
/// the retained CAS prefix is truncated, the classification is not.
#[test]
fn an_oversize_remote_report_is_report_oversize() {
    let rig = rig("oversize");
    let seeded = seed_remote_review(&rig, "remote-review-oversize");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor_bounded(
        &rig,
        driver.clone(),
        V2BudgetBounds {
            max_turns: 8,
            max_report_bytes: 4 * 1024,
            max_log_bytes: 1 << 25,
            max_verification_commands: 4,
            max_continuation_refs: 4,
        },
    );
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let max_report = wire_request(&rig.store, &seeded.request_id)
        .budget
        .max_report_bytes;
    assert_eq!(max_report, 4 * 1024);
    let oversized = vec![b' '; (max_report + 1) as usize];
    factory.feed(vec![
        collected("col-1", &[("report.json", &oversized, "worker")]),
        acknowledged(),
    ]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Invalid { reasons: [\"report.oversize\"] }".to_string()]
    );
    assert!(
        collection_record(&rig.store, &seeded.request_id).report_truncated,
        "the retained prefix is honestly marked truncated"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// A fence fact lost between the cursor commit and the fact write is
/// re-reported under the recorded delivery id — including for a
/// binding whose sealed body is corrupt, which never reaches the
/// reconcile pass's fenced gate.
#[test]
fn a_lost_fence_fact_is_re_reported() {
    let rig = rig("fence-repair");
    let seeded = seed_remote_review(&rig, "remote-review-fence-repair");
    let (driver, _factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();

    // The durable cursor is fenced (the fact write was lost), and the
    // binding's sealed body no longer verifies.
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::UpsertExecutorReconcile {
                cursor: ExecutorReconcile {
                    request_id: seeded.request_id.clone(),
                    consecutive_faults: 0,
                    fenced_class: Some("record_corrupt".into()),
                    next_attempt_unix_ms: 0,
                    updated_seq: 1,
                },
                expected_seq: 0,
            })
        })
        .unwrap();
    rusqlite::Connection::open(rig.root.join("store.db"))
        .unwrap()
        .execute_batch("UPDATE executor_bindings SET binding_body=X'7b7d';")
        .unwrap();
    let fence_facts_before: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert!(fence_facts_before.is_empty(), "the fact write was lost");

    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(
        fence_facts,
        vec![RemoteFenceClass::RecordCorrupt],
        "the lost fence fact re-reported under its recorded delivery id"
    );

    // A second pass dedupes silently — at-most-once over the wire.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let fence_facts: Vec<_> = rig
        .store
        .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
        .unwrap()
        .iter()
        .filter_map(|o| match &o.fact {
            ObservationFact::RemoteFence { class, .. } => Some(*class),
            _ => None,
        })
        .collect();
    assert_eq!(fence_facts, vec![RemoteFenceClass::RecordCorrupt]);
}

/// The repair replays the receipt that committed the durable row —
/// selected by the row's collection identity, never by position. A
/// later receipted `collect` naming a different declared collection is
/// not repair material: replaying it against this row is the
/// contract's `conflicting_replay`, not a repair.
#[test]
fn a_repair_uses_the_collect_receipt_matching_the_durable_row() {
    let rig = rig("repair-digest-match");
    let seeded = seed_remote_review(&rig, "remote-review-repair-digest-match");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let committed_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "negative",
        "findings_reported",
        vec![json!({
            "key": "find-1",
            "summary": "unchecked error path",
            "severity": "major",
            "position": "src/lib.rs:41",
        })],
    );
    let foreign_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "success",
        "completed",
        vec![],
    );

    // The row was committed by `col-a`'s collection; a later collect
    // receipt (recorded before its collect_remote pass ran) names a
    // different collection — positionally last, but not the row's.
    let committed_entries = record_collect_op(
        &rig,
        &seeded,
        "col-a",
        &[("report.json", &committed_body, "worker")],
        1,
    );
    let _foreign_entries = record_collect_op(
        &rig,
        &seeded,
        "col-b",
        &[("report.json", &foreign_body, "worker")],
        2,
    );
    seed_collection_row(
        &rig,
        &seeded,
        &invocation,
        "col-a",
        &committed_entries,
        ExecutorCollectionState::Collected,
    );

    factory.feed(vec![acknowledged()]);
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    // The committed collection's own receipt repaired the emit — the
    // negative verdict is what landed, and the foreign receipt's
    // success report never did.
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Negative".to_string()],
        "the repair replays the durable row's own collection"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    assert!(
        rig.store
            .transact(|tx| tx.observations_for_execution(&seeded.execution_id))
            .unwrap()
            .iter()
            .all(|o| !matches!(o.fact, ObservationFact::RemoteFence { .. })),
        "a positional receipt mismatch is not a ConflictingReplay"
    );
    assert!(
        factory
            .sent()
            .iter()
            .all(|c| c.operation_kind != OperationKind::Collect),
        "the repair never re-collected over the wire"
    );
}

/// An `Acknowledged` row whose `WorkerReport` emit was lost — the
/// durable state a pre-repair pass left behind — still resolves the
/// report slot: the recorded collect receipt emits the fact, and the
/// already-terminal row never sees a second acknowledge on the wire.
#[test]
fn an_acknowledged_row_without_a_report_repairs_without_double_ack() {
    let rig = rig("repair-acked");
    let seeded = seed_remote_review(&rig, "remote-review-repair-acked");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report_body = review_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "success",
        "completed",
        vec![],
    );

    // The pre-repair durable state: collection acknowledged, report
    // fact never emitted — the invocation still pending.
    let entries = record_collect_op(
        &rig,
        &seeded,
        "col-1",
        &[("report.json", &report_body, "worker")],
        1,
    );
    seed_collection_row(
        &rig,
        &seeded,
        &invocation,
        "col-1",
        &entries,
        ExecutorCollectionState::Acknowledged,
    );
    record_ack_op(
        &rig,
        &seeded,
        "col-1",
        &collection_digest(&entries).unwrap(),
    );
    let sent_before = factory.sent().len();

    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()],
        "the lost emit repaired for the already-acknowledged row"
    );
    assert!(
        rig.store
            .transact(|tx| tx.pending_report_invocations())
            .unwrap()
            .iter()
            .all(|i| i.request_id != seeded.request_id),
        "the invocation left the pending set"
    );
    assert_eq!(
        factory.sent().len(),
        sent_before,
        "the repair sent nothing over the wire — the acknowledge is \
         idempotent on a terminal row"
    );
    assert_eq!(
        ops(&rig.store, &seeded.request_id)
            .iter()
            .filter(|o| o.operation_kind == OperationKind::Acknowledge)
            .count(),
        1,
        "no second acknowledge op was minted"
    );
}

// =====================================================================
// §7 worker boundary: credential delivery + the declared launch surface
// =====================================================================

/// A §7 boundary configured for the installation — a `file:` secret
/// and a provider contract document under the fixture root.
fn boundary_config(dir: &Path) -> BoundaryConfig {
    let secret = dir.join("worker-token");
    std::fs::write(&secret, "dummy-worker-secret-9").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bindings = dir.join("worker-bindings.json");
    std::fs::write(
        &bindings,
        "{\"format_version\":\"taisan.worker.bindings/1\",\"model\":\"model-a\"}\n",
    )
    .unwrap();
    BoundaryConfig {
        credential_ref: Some(format!("file:{}", secret.display())),
        provider_config: Some(bindings),
        model_api_hosts: vec!["api.model.example".into()],
        runtime_dir: dir.join("runtime"),
        egress_dir: dir.join("egress"),
        relay_exe: PathBuf::from("/bin/sh"),
    }
}

/// A configured §7 boundary rides the remote dispatch: the launch
/// config declares the runtime-auth mount and the model-API host set
/// verbatim, the provider contract crosses as one digested
/// `provider`-destined item, and the resolved credential crosses as a
/// `credential/1` delivery after `prepare` and before `start` — the
/// secret *value* never appearing in a recorded command.
#[test]
fn a_remote_dispatch_delivers_the_declared_boundary() {
    let rig = rig("boundary");
    let seeded = seed_remote_review(&rig, "remote-review-boundary");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(boundary_config(&rig.root)));
    sup.consume_requests(&rig.store, NOW).unwrap();

    // The declared surface on the recorded prepare op.
    let sent = factory.sent();
    assert_eq!(sent.len(), 2, "dispatch sent prepare+start");
    let config = &sent[0].payload["launch_config"];
    assert_eq!(config["runtime_auth_mount"], json!(true));
    assert_eq!(config["model_api_hosts"], json!(["api.model.example"]));
    let required: Vec<&str> = config["required_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for cap in [
        "workspace_read_only",
        "runtime_auth_delivery",
        "worker_model_egress",
    ] {
        assert!(required.contains(&cap), "missing {cap} in {required:?}");
    }
    // The provider contract crosses as one digested item at the fixed
    // `provider` destination — the declared path is never the mount.
    let provider: Vec<_> = sent[0].payload["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["dest"] == "provider")
        .collect();
    assert_eq!(provider.len(), 1);
    assert_eq!(provider[0]["path"], "provider-config");

    // The boundary *declaration* is pinned into the launch identity:
    // the credential reference by its own tagged digest (never the
    // value), the provider document by the same content digest the
    // staged item carries — a config change between prepare and a
    // later replay mints a different identity and refuses rather than
    // launching a mixed boundary.
    let credential_ref = format!("file:{}", rig.root.join("worker-token").display());
    assert_eq!(
        config["credential_ref_digest"],
        json!(sha256_hex("credential-ref", credential_ref.as_bytes()))
    );
    assert_eq!(
        config["provider_config_digest"],
        json!(provider[0]["digest"]),
        "the pinned digest is the staged item's content digest"
    );

    // The credential crosses after `prepare` and before `start` —
    // never inside a recorded command.
    let credentials = factory.credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].request_id, seeded.request_id);
    assert_eq!(credentials[0].secret_len, "dummy-worker-secret-9".len());
    assert_eq!(
        credentials[0].ops_before,
        vec![OperationKind::Prepare],
        "delivery lands between prepare and start"
    );
    assert_eq!(
        sent.iter().map(|c| c.operation_kind).collect::<Vec<_>>(),
        vec![OperationKind::Prepare, OperationKind::Start]
    );
    let wire_bytes: Vec<u8> = sent
        .iter()
        .flat_map(|c| c.to_canonical_bytes().unwrap())
        .collect();
    assert!(
        !wire_bytes
            .windows("dummy-worker-secret-9".len())
            .any(|w| w == b"dummy-worker-secret-9"),
        "the secret value never reaches a recorded command"
    );
}

/// A boundary declaring only model-API hosts — no `credential_ref`,
/// no provider document — grants egress without a runtime-auth mount:
/// the launch config carries `model_api_hosts` and the
/// `worker_model_egress` capability but `runtime_auth_mount` stays
/// false, no `credential_ref_digest` or provider item is emitted, and
/// no `credential/1` delivery happens.
#[test]
fn a_dispatch_with_hosts_only_declares_egress_without_runtime_auth() {
    let rig = rig("hosts-only-boundary");
    let _seeded = seed_remote_review(&rig, "remote-review-hosts-only");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone()).with_runtime_boundary(RuntimeBoundary::new(
        BoundaryConfig {
            credential_ref: None,
            provider_config: None,
            model_api_hosts: vec!["api.model.example".into()],
            runtime_dir: rig.root.join("runtime"),
            egress_dir: rig.root.join("egress"),
            relay_exe: PathBuf::from("/bin/sh"),
        },
    ));
    sup.consume_requests(&rig.store, NOW).unwrap();

    let sent = factory.sent();
    let config = &sent[0].payload["launch_config"];
    assert_eq!(config["runtime_auth_mount"], json!(false));
    assert_eq!(config["model_api_hosts"], json!(["api.model.example"]));
    assert!(config.get("credential_ref_digest").is_none());
    assert!(config.get("provider_config_digest").is_none());
    let required: Vec<&str> = config["required_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"worker_model_egress"));
    assert!(
        !required.contains(&"runtime_auth_delivery"),
        "no runtime-auth capability without a credential ref"
    );
    assert!(
        sent[0].payload["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["dest"] != "provider"),
        "no provider item without a provider document"
    );
    assert!(
        factory.credentials().is_empty(),
        "no credential delivery without a credential ref"
    );
    assert_eq!(
        sent.iter().map(|c| c.operation_kind).collect::<Vec<_>>(),
        vec![OperationKind::Prepare, OperationKind::Start]
    );
}

/// A refused `credential/1` ack is a terminal placement refusal: the
/// `request.placement_unavailable` verdict lands durably, the start
/// op is never minted, and nothing claims the Invocation started.
#[test]
fn a_refused_credential_delivery_never_starts() {
    let rig = rig("refused-delivery");
    let seeded = seed_remote_review(&rig, "remote-review-refused-delivery");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    factory.shared.lock().unwrap().credential_refusal = Some("not_prepared".into());
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(boundary_config(&rig.root)));

    sup.consume_requests(&rig.store, NOW).unwrap();

    assert_eq!(
        dispatch_refusals(&rig.store, &seeded.work_id),
        vec!["request.placement_unavailable".to_string()]
    );
    assert!(
        factory
            .sent()
            .iter()
            .all(|c| c.operation_kind == OperationKind::Prepare),
        "no start op reached the wire"
    );
    assert!(
        ops(&rig.store, &seeded.request_id)
            .iter()
            .all(|o| o.operation_kind == OperationKind::Prepare),
        "no start op was recorded"
    );
    assert!(invocation_for(&rig.store, &seeded.request_id).is_none());
}

/// An unconfigured boundary reproduces the pre-#562 wire shape:
/// `runtime_auth_mount: false`, an empty host set, no provider item,
/// no credential delivery.
#[test]
fn a_dispatch_without_boundary_sends_no_credential() {
    let rig = rig("no-boundary");
    let _seeded = seed_remote_review(&rig, "remote-review-plain");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();

    let sent = factory.sent();
    let config = &sent[0].payload["launch_config"];
    assert_eq!(config["runtime_auth_mount"], json!(false));
    // An unconfigured boundary emits no §7 members at all — the
    // canonical bytes match the pre-#562 shape so an upgrade can
    // resume an in-flight binding under the recorded digest.
    for member in [
        "model_api_hosts",
        "credential_ref_digest",
        "provider_config_digest",
    ] {
        assert!(
            config.get(member).is_none(),
            "{member} must be absent without a boundary"
        );
    }
    assert!(
        sent[0].payload["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["dest"] != "provider"),
        "no provider item crosses without a boundary"
    );
    assert!(
        factory.credentials().is_empty(),
        "no credential delivery without a boundary"
    );
}

/// The production shape of "no boundary": the composition root
/// installs a `RuntimeBoundary` on every supervisor (its gate
/// identity feeds the local containment path), so an installation
/// that declares no §7 member arrives here as an installed but
/// all-empty `BoundaryConfig`. That must produce the same wire
/// surface as `None` — the canonical launch_config bytes stay
/// byte-identical to the pre-#562 shape an in-flight binding was
/// recorded under.
#[test]
fn an_installed_empty_boundary_declares_no_egress() {
    let rig = rig("empty-boundary");
    let _seeded = seed_remote_review(&rig, "remote-review-empty-boundary");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone()).with_runtime_boundary(RuntimeBoundary::new(
        BoundaryConfig {
            credential_ref: None,
            provider_config: None,
            model_api_hosts: vec![],
            runtime_dir: rig.root.join("runtime"),
            egress_dir: rig.root.join("egress"),
            relay_exe: PathBuf::from("/bin/sh"),
        },
    ));
    sup.consume_requests(&rig.store, NOW).unwrap();

    let sent = factory.sent();
    let config = &sent[0].payload["launch_config"];
    assert_eq!(config["runtime_auth_mount"], json!(false));
    // The member set is exactly the pre-#562 shape — canonical bytes
    // under an undeclared boundary are byte-identical to what a
    // boundary-less dispatch emits, so an upgrade can resume an
    // in-flight binding under the recorded launch_config digest.
    let mut members: Vec<String> = config.as_object().unwrap().keys().cloned().collect();
    members.sort();
    assert_eq!(
        members,
        [
            "deadline_unix_seconds",
            "limits",
            "profile_id",
            "required_capabilities",
            "runtime_auth_mount",
            "stop_grace_ms",
            "work_id",
            "worker_binding",
            "workspace_git",
            "workspace_grant",
        ],
        "the launch_config member set is exactly the pre-#562 shape"
    );
    assert!(
        sent[0].payload["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["dest"] != "provider"),
        "no provider item crosses under an undeclared boundary"
    );
    assert!(
        factory.credentials().is_empty(),
        "no credential delivery under an undeclared boundary"
    );
}

/// A recorded `start` replays from durable state alone: the resume
/// pass never re-reads the credential provider or the provider
/// document — the recorded binding already seals the launch identity —
/// so a provider outage or a rotated file between passes can never
/// gate the replay of a start the endpoint may already be executing.
#[test]
fn a_recorded_start_replays_without_the_local_boundary_inputs() {
    let rig = rig("replay-outage");
    let seeded = seed_remote_review(&rig, "remote-review-replay-outage");
    let (driver, factory) = ScriptedFactory::up(vec![prepared()]);
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(boundary_config(&rig.root)));

    // First pass: prepare commits, the credential crosses, the start
    // issue faults — the recorded sequence holds a pending start.
    sup.consume_requests(&rig.store, NOW).unwrap_err();
    let recorded = ops(&rig.store, &seeded.request_id);
    assert_eq!(recorded.len(), 2);
    assert!(recorded[1].receipt_body.is_none(), "start never answered");
    assert_eq!(
        factory.credentials().len(),
        1,
        "the credential crossed once, between prepare and start"
    );

    // The local boundary inputs go away between passes — the same
    // shape a provider restart or a rotated file produces.
    std::fs::remove_file(rig.root.join("worker-token")).unwrap();
    std::fs::remove_file(rig.root.join("worker-bindings.json")).unwrap();

    // Second pass, still declaring the boundary: the recorded start
    // replays verbatim — no resolution, no provider read, no second
    // delivery.
    let still_declared = BoundaryConfig {
        credential_ref: Some(format!("file:{}", rig.root.join("worker-token").display())),
        provider_config: Some(rig.root.join("worker-bindings.json")),
        model_api_hosts: vec!["api.model.example".into()],
        runtime_dir: rig.root.join("runtime"),
        egress_dir: rig.root.join("egress"),
        relay_exe: PathBuf::from("/bin/sh"),
    };
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(still_declared));
    factory.feed(vec![started()]);
    sup.consume_requests(&rig.store, NOW + 300).unwrap();

    let sent = factory.sent();
    assert_eq!(sent.len(), 3, "prepare, faulted start, replayed start");
    assert_eq!(
        sent[2].command_digest, recorded[1].command_digest,
        "the recorded start replayed verbatim, not re-minted"
    );
    assert_eq!(
        factory.credentials().len(),
        1,
        "a resume never re-delivers the credential"
    );
    assert!(
        dispatch_refusals(&rig.store, &seeded.work_id).is_empty(),
        "the outage never produced a placement refusal"
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
}

/// A changed §7 boundary between prepare and a later pass is a
/// refusal, never a mixed launch: the re-derived binding names a
/// different launch identity than the recorded one, so the dispatch
/// refuses placement instead of starting a worker under a boundary
/// the endpoint prepared for a different declaration.
#[test]
fn a_changed_runtime_boundary_refuses_the_resumed_dispatch() {
    let rig = rig("changed-boundary");
    let seeded = seed_remote_review(&rig, "remote-review-changed-boundary");
    let (driver, factory) = ScriptedFactory::up(vec![]);
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(boundary_config(&rig.root)));

    // First pass faults at the prepare issue: the binding and the
    // unreceipted prepare are recorded, no start exists yet.
    sup.consume_requests(&rig.store, NOW).unwrap_err();
    let recorded = ops(&rig.store, &seeded.request_id);
    assert_eq!(recorded.len(), 1, "only the prepare op is recorded");
    assert!(recorded[0].receipt_body.is_none());

    // The boundary changes between passes — a different credential
    // reference pins a different launch identity.
    let other_secret = rig.root.join("worker-token-rotated");
    std::fs::write(&other_secret, "dummy-worker-secret-10").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&other_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let changed = BoundaryConfig {
        credential_ref: Some(format!("file:{}", other_secret.display())),
        provider_config: Some(rig.root.join("worker-bindings.json")),
        model_api_hosts: vec!["api.model.example".into()],
        runtime_dir: rig.root.join("runtime"),
        egress_dir: rig.root.join("egress"),
        relay_exe: PathBuf::from("/bin/sh"),
    };
    let sup = remote_supervisor(&rig, driver.clone())
        .with_runtime_boundary(RuntimeBoundary::new(changed));
    factory.feed(vec![prepared(), started()]);
    sup.consume_requests(&rig.store, NOW + 300).unwrap();

    assert_eq!(
        dispatch_refusals(&rig.store, &seeded.work_id),
        vec!["request.placement_unavailable".to_string()],
        "a changed boundary is a terminal placement refusal"
    );
    assert_eq!(
        factory.sent().len(),
        1,
        "the resumed dispatch sent nothing — the recorded prepare was never replayed"
    );
    assert!(
        factory.credentials().is_empty(),
        "no credential crosses under a mismatched launch identity"
    );
    assert!(invocation_for(&rig.store, &seeded.request_id).is_none());
}
