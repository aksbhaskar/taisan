//! Remote producing-driver scenarios (#381, `docs/remote-executor.md`
//! §2.2): Coding, Fix, and InvariantCheck running on a bound remote
//! endpoint, proven end-to-end against a scripted
//! `RemoteSessionFactory` — the writable git launch shape
//! (`workspace_grant`, `workspace_git`, `runtime_auth_mount`), the
//! collected `handoff.json` + object bundle feeding the coordinator's
//! quarantine import, the `Artifact` / `ProcessState::Exited` /
//! `WorkerReport` facts a local finish records, the acknowledged
//! handoff the coordinator's verification drive then owns, and the
//! crash-safety cases: replayed collections re-deriving lost verdicts,
//! a `nothing_produced` claim, and an incomplete produced set.
//!
//! Fixtures prove contracts only: every endpoint is a scripted
//! `RemoteTransport` over durable rows — no live deploy, no
//! credentials, no GitHub, no spawned worker. The produced commits the
//! collection carries are real git objects built in a scratch
//! endpoint-side repo, because the coordinator's quarantine import
//! verifies the bundle, not a claim.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::executor::{
    CollectionEntry, EXECUTOR_PROTOCOL_V1, EnvelopeError, ExecutorChunkV1, ExecutorCollection,
    ExecutorCollectionRecord, ExecutorCollectionState, ExecutorCommandV1, ExecutorIdentity,
    ExecutorLimits, ExecutorOperation, ExecutorReceiptV1, ExecutorTransferV1, HandoffArtifact,
    HandoffRepository, OperationKind, REMOTE_HANDOFF_V1_FORMAT, RemoteHandoffV1, TransferItemV1,
    VerificationRunRecord, collection_digest, item_content_digest,
};
use workloop_core::identity::*;
use workloop_core::observation::{
    ArtifactFact, BranchState, HostActionStatus, NormalizedEffectFact, Observation,
    ObservationFact, ProcessStateFact,
};
use workloop_core::placement::{BoundEndpoint, PlacementBinding, PlacementTarget};
use workloop_core::store::{Effect, HostAction, HostActionIntent, Store, StoreError};
use workloop_core::work::{
    HostTemplate, WorkloopConfig, admit_queued, handle_command, handle_observation,
};
use workloop_core::worker_v2::{
    TaskBody, WorkerRequestV2, report_canonical_body, report_v2_digest,
};
use workloop_exec::bodies::{BodyStore, CAS_CATEGORY};
use workloop_exec::handoff::{self, HandoffLayout};
use workloop_exec::remote_dispatch::RemoteDispatchError;
use workloop_exec::remote_driver::{
    ProtocolDriver, RemoteSessionFactory, RemoteSweepEnv, drive_remote,
};
use workloop_exec::remote_reconcile::{CredentialDeliveryOutcome, RemoteTransport, TransportError};
use workloop_exec::request_v2::{InvariantSetConfig, V2BudgetBounds, V2Dispatch};
use workloop_exec::supervisor::{ExecError, PosixProcessControl, Supervisor};
use workloop_exec::workspace::RepositorySource;
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;
const INCARNATION: &str = "boot-1";

// ---------------------------------------------------------------------
// Rig: coordinator-side roots plus a git source mirror and an artifact
// store
// ---------------------------------------------------------------------

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-remote-produce-{tag}-{}-{}",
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

/// A source mirror with two commits: `base` (the fork point a
/// predecessor handoff records) and `head` (the source's current
/// revision — a Coding request's pinned base).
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
        policy: WorkPolicy {
            transport_max_retries: 3,
            transport_backoff_seconds: vec![0],
            ..WorkPolicy::default()
        },
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: 300,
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
        budget: V2BudgetBounds {
            max_turns: 8,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 25,
            max_verification_commands: 4,
            max_continuation_refs: 4,
        },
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
    /// The finalize leg answers `pending` — the endpoint journaled
    /// fewer bytes than the manifest declares.
    finalize_pending: bool,
    /// The next finalize legs answer `unknown` — a retryable
    /// `unavailable` fault at the endpoint's commit step.
    finalize_unknown: u32,
    /// The next chunk legs answer `pending` at offset zero — the
    /// endpoint's journaled position never covered the chunk's
    /// bytes (`OutOfOrder`/lost journal).
    chunk_underreport: u32,
    /// The endpoint already committed this request: every
    /// transfer leg answers `prepared`, the bound-request shortcut
    /// an `op_prepare` hits once the request record is `prepared`.
    endpoint_committed: bool,
    /// The retained output set a `chunked_collect` endpoint serves:
    /// `(item_id, body, source)` triples in the endpoint's own
    /// vocabulary, exactly as the durable collection record holds
    /// them — the pull fixture is the endpoint side of §6.
    collection: Option<ScriptedCollection>,
    /// The next chunk legs drop: a transport fault — the command was
    /// sent, no receipt ever existed.
    collect_chunk_faults: u32,
    /// The chunk legs serve normally until this many have been
    /// served; only then do `collect_chunk_faults` fire — a fault
    /// mid-pull, after the journal already holds accepted bytes.
    collect_chunk_fault_after: u32,
    /// The next chunk legs answer `unknown` — a retryable
    /// `unavailable` answer the endpoint records as a real receipt.
    collect_chunk_unknowns: u32,
    /// The next declare leg answers this verbatim — a refusal the
    /// staged collection would never give, e.g. `conflicting_replay`.
    collect_declare_answer: Option<Value>,
    /// The next chunk leg answers this verbatim — checked after the
    /// fault gates, so a leg faulted then resent can answer it.
    collect_chunk_answer: Option<Value>,
    /// Sessions opened while false drop `chunked_collect` from their
    /// advertised set — a mid-pull capability loss.
    collect_capable: bool,
}

/// The retained collection a `chunked_collect` fixture endpoint
/// serves — the durable record's own item vocabulary.
struct ScriptedCollection {
    collection_id: String,
    items: Vec<(String, Vec<u8>, String)>,
}

#[derive(Clone)]
struct ScriptedFactory {
    incarnation: String,
    capabilities: Vec<String>,
    shared: Arc<Mutex<Shared>>,
}

impl ScriptedFactory {
    fn up(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        Self::with_caps(script, vec!["workspace_read_only".to_string()])
    }

    /// An endpoint declaring the chunked-prepare mechanism — the
    /// capability the oversized dispatch gates on.
    fn up_chunked(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        Self::with_caps(
            script,
            vec![
                "workspace_read_only".to_string(),
                "chunked_prepare".to_string(),
            ],
        )
    }

    /// An endpoint declaring the chunked-collect mechanism (#650) —
    /// the capability the over-bound inline collect gates on.
    fn up_collect_chunked(script: Vec<Value>) -> (Arc<ProtocolDriver>, Self) {
        Self::with_caps(
            script,
            vec![
                "workspace_read_only".to_string(),
                "chunked_collect".to_string(),
            ],
        )
    }

    fn with_caps(script: Vec<Value>, capabilities: Vec<String>) -> (Arc<ProtocolDriver>, Self) {
        let factory = Self {
            incarnation: INCARNATION.into(),
            capabilities,
            shared: Arc::new(Mutex::new(Shared {
                script: script.into(),
                sent: Vec::new(),
                finalize_pending: false,
                finalize_unknown: 0,
                chunk_underreport: 0,
                endpoint_committed: false,
                collection: None,
                collect_chunk_faults: 0,
                collect_chunk_fault_after: 0,
                collect_chunk_unknowns: 0,
                collect_declare_answer: None,
                collect_chunk_answer: None,
                collect_capable: true,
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

    /// Every command the wire saw, in order.
    fn sent(&self) -> Vec<ExecutorCommandV1> {
        self.shared.lock().unwrap().sent.clone()
    }

    /// The finalize leg answers `pending` — the endpoint's honest
    /// "journaled bytes are missing" answer.
    fn finalize_pending(&self) {
        self.shared.lock().unwrap().finalize_pending = true;
    }

    /// The next finalize leg answers `unknown` — the endpoint's
    /// unproven answer when a retryable fault hits its commit step.
    fn finalize_unknown(&self) {
        self.shared.lock().unwrap().finalize_unknown += 1;
    }

    /// The next chunk leg answers `pending` reporting nothing
    /// staged — the journaled position never covered its bytes.
    fn chunk_underreport(&self) {
        self.shared.lock().unwrap().chunk_underreport += 1;
    }

    /// The endpoint committed this request: every transfer leg
    /// answers `prepared` from here on, the same bound-request
    /// shortcut a committed request record gives `op_prepare`.
    fn endpoint_committed(&self) {
        self.shared.lock().unwrap().endpoint_committed = true;
    }

    /// The durable collection the fixture's `chunked_collect` pull
    /// serves — `(item_id, body, source)` triples, exactly what the
    /// endpoint's durable record retains.
    fn stage_collection(&self, collection_id: &str, items: Vec<(&str, Vec<u8>, &str)>) {
        self.shared.lock().unwrap().collection = Some(ScriptedCollection {
            collection_id: collection_id.into(),
            items: items
                .into_iter()
                .map(|(id, body, source)| (id.into(), body, source.into()))
                .collect(),
        });
    }

    /// The next collect chunk leg faults on the wire — sent, never
    /// receipted.
    fn collect_chunk_fault(&self) {
        self.shared.lock().unwrap().collect_chunk_faults += 1;
    }

    /// The next `served` collect chunk legs serve normally; the leg
    /// after them faults on the wire — a mid-pull fault with the
    /// journal already holding accepted bytes.
    fn collect_chunk_fault_after(&self, served: u32) {
        let mut shared = self.shared.lock().unwrap();
        shared.collect_chunk_fault_after = served;
        shared.collect_chunk_faults += 1;
    }

    /// The next collect chunk leg answers `unknown` — an unproven
    /// answer that still records a receipt.
    fn collect_chunk_unknown(&self) {
        self.shared.lock().unwrap().collect_chunk_unknowns += 1;
    }

    /// The next collect declare leg answers `answer` verbatim instead
    /// of serving the manifest — a refusal leg the pull must map.
    fn collect_declare_answer(&self, answer: Value) {
        self.shared.lock().unwrap().collect_declare_answer = Some(answer);
    }

    /// The next collect chunk leg to reach the wire answers `answer`
    /// verbatim instead of serving its slice — the fault gates run
    /// first, so a leg faulted in one pass and resent in the next can
    /// answer this on the resend.
    fn collect_chunk_answer(&self, answer: Value) {
        self.shared.lock().unwrap().collect_chunk_answer = Some(answer);
    }

    /// Sessions opened from here on no longer advertise
    /// `chunked_collect` — a mid-pull capability loss.
    fn drop_collect_capability(&self) {
        self.shared.lock().unwrap().collect_capable = false;
    }
}

impl RemoteSessionFactory for ScriptedFactory {
    fn open(
        &self,
        _endpoint: &BoundEndpoint,
        _now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError> {
        let mut capabilities = self.capabilities.clone();
        if !self.shared.lock().unwrap().collect_capable {
            capabilities.retain(|c| c != "chunked_collect");
        }
        Ok(Box::new(ScriptedTransport {
            incarnation: self.incarnation.clone(),
            capabilities,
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

/// The fixture's `chunked_collect` chunk bound — the same 384 KiB
/// `COLLECT_CHUNK_BYTES` the real endpoint declares.
const SCRIPTED_COLLECT_CHUNK_BYTES: u64 = 384 * 1024;

/// The endpoint side of a `collect` transfer leg (#650): the staged
/// collection is the durable record — `declare` names its manifest
/// under the deterministic `tr-out-` id the real endpoint mints,
/// `chunk` serves the exact slice the pull names under a
/// contract-valid header, and `finalize` seals with the body-less
/// descriptors. `None` faults the leg on the wire.
fn collect_leg_answer(
    shared: &mut Shared,
    command: &ExecutorCommandV1,
    transfer: &Value,
) -> Option<Value> {
    let Some(collection) = shared.collection.as_ref() else {
        return shared.script.pop_front();
    };
    match transfer["phase"].as_str() {
        Some("declare") => {
            if let Some(answer) = shared.collect_declare_answer.take() {
                return Some(answer);
            }
            let items = collection
                .items
                .iter()
                .map(|(item_id, body, _)| TransferItemV1 {
                    item_id: item_id.clone(),
                    path: item_id.clone(),
                    bytes: body.len() as u64,
                    digest: item_content_digest(body),
                })
                .collect();
            let manifest = ExecutorTransferV1::declared(
                format!("tr-out-{}", command.request_id),
                &collection.collection_id,
                SCRIPTED_COLLECT_CHUNK_BYTES,
                items,
            )
            .expect("fixture manifest declares");
            Some(json!({
                "status": "pending",
                "transfer_id": manifest.transfer_id,
                "next_offset": 0,
                "manifest": serde_json::to_value(&manifest).unwrap(),
            }))
        }
        Some("chunk") => {
            if shared.collect_chunk_fault_after > 0 {
                shared.collect_chunk_fault_after -= 1;
            } else if shared.collect_chunk_faults > 0 {
                shared.collect_chunk_faults -= 1;
                return None;
            }
            if shared.collect_chunk_unknowns > 0 {
                shared.collect_chunk_unknowns -= 1;
                return Some(json!({"status": "unknown", "reason": "unavailable"}));
            }
            if let Some(answer) = shared.collect_chunk_answer.take() {
                return Some(answer);
            }
            let item_id = transfer["item_id"].as_str().expect("chunk item_id");
            let offset = transfer["offset"].as_u64().expect("chunk offset") as usize;
            let bytes = transfer["bytes"].as_u64().expect("chunk bytes") as usize;
            let body = &collection
                .items
                .iter()
                .find(|(id, _, _)| id == item_id)
                .unwrap_or_else(|| panic!("staged collection has no item {item_id:?}"))
                .1;
            let slice = &body[offset..offset + bytes];
            let chunk = ExecutorChunkV1::new(
                transfer["transfer_id"].as_str().unwrap(),
                transfer["collection_id"].as_str().unwrap(),
                item_id,
                offset as u64,
                slice,
            );
            Some(json!({
                "status": "pending",
                "transfer_id": chunk.transfer_id,
                "next_offset": offset as u64 + slice.len() as u64,
                "chunk": serde_json::to_value(&chunk).unwrap(),
                "data_b64": b64(slice),
            }))
        }
        Some("finalize") => {
            let mut entries = Vec::new();
            let mut wire_items = Vec::new();
            for (item_id, body, source) in &collection.items {
                let digest = item_content_digest(body);
                entries.push(CollectionEntry {
                    item_id: item_id.clone(),
                    bytes: body.len() as u64,
                    content_digest: digest.clone(),
                    source: source.clone(),
                });
                // The pull direction's seal carries descriptors only —
                // `data_b64` stays absent, exactly as the real
                // endpoint's finalize emits.
                wire_items.push(json!({
                    "item_id": item_id,
                    "bytes": body.len(),
                    "content_digest": digest,
                    "source": source,
                }));
            }
            Some(json!({
                "status": "collected",
                "collection_id": collection.collection_id,
                "collection_digest": collection_digest(&entries).unwrap(),
                "items": wire_items,
            }))
        }
        _ => shared.script.pop_front(),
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
        // A chunked prepare leg answers by phase — the fixture mirrors
        // the endpoint's pending/prepared vocabulary for any chunk
        // count, so the script only feeds the non-transfer ops.
        let transfer = &command.payload["transfer"];
        let answer = if shared.endpoint_committed && transfer.get("phase").is_some() {
            // The endpoint's bound-request shortcut: once the
            // request record is `prepared` every bound leg answers
            // `prepared` before the transfer phase even dispatches.
            Some(json!({
                "status": "prepared",
                "prepared_id": "prep-1",
            }))
        } else if command.operation_kind == OperationKind::Collect
            && transfer.get("phase").is_some()
        {
            // A collect-direction leg (#650): the staged collection is
            // the endpoint's durable record — declare names its
            // manifest, chunk serves the named slice, finalize seals.
            collect_leg_answer(&mut shared, command, transfer)
        } else {
            match transfer["phase"].as_str() {
                Some("declare") | Some("chunk") => Some(json!({
                    "status": "pending",
                    "transfer_id": transfer
                        .get("manifest")
                        .or_else(|| transfer.get("chunk"))
                        .and_then(|c| c.get("transfer_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default(),
                    // The honest per-item position an `Accepted` chunk
                    // reports — `next_offset` past the covered end.
                    "next_offset": if transfer["phase"].as_str() == Some("chunk")
                        && shared.chunk_underreport > 0
                    {
                        shared.chunk_underreport -= 1;
                        json!(0)
                    } else {
                        json!(transfer["chunk"]["offset"].as_u64().unwrap_or_default()
                            + transfer["chunk"]["bytes"].as_u64().unwrap_or_default())
                    },
                })),
                Some("finalize") if shared.finalize_unknown > 0 => {
                    shared.finalize_unknown -= 1;
                    Some(json!({
                        "status": "unknown",
                        "reason": "unavailable",
                    }))
                }
                Some("finalize") => Some(if shared.finalize_pending {
                    json!({
                        "status": "pending",
                        "transfer_id": transfer["manifest"]["transfer_id"]
                            .as_str()
                            .unwrap_or_default(),
                        "next_offset": 0,
                    })
                } else {
                    json!({
                        "status": "prepared",
                        "prepared_id": "prep-1",
                    })
                }),
                _ => shared.script.pop_front(),
            }
        };
        match answer {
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

/// The stop proof carrying the leader's proven exit status — the
/// `leader_exit_code` member the coordinator's `Exited` fact reads.
fn stopped_exited(incarnation: &str, exit_code: i64) -> Value {
    json!({
        "status": "stopped",
        "sequence": 1,
        "proof": {
            "incarnation_id": incarnation,
            "manner": "signal",
            "leader_exit_code": exit_code,
            "proof_digest": "p".repeat(64),
            "snapshot_digest": "s".repeat(64),
            "proven_at_unix_seconds": NOW,
        },
    })
}

/// A stop proof whose manner is not a normal exit — no recorded
/// leader status, so the `Exited` fact carries `None`, never a pass.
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
/// body, source)` triples in the deployed endpoint's own vocabulary —
/// `report.json`, `runtime.log`, `handoff.json`, `objects.bundle` —
/// exactly what `workloop-executor`'s `collect` emits; the driver
/// canonicalizes them onto the transfer manifest's ids.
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

/// A `taisan.worker.report/2` report bound to the exact durable
/// request: digest computed over the canonical body minus the
/// `report_digest` member, exactly as `classify_report` verifies.
fn worker_report(
    request_id: &str,
    invocation_id: &str,
    request_digest: &str,
    role: &str,
    status: &str,
    reason: &str,
    claimed_head: Option<&str>,
) -> Vec<u8> {
    membered_report(
        request_id,
        invocation_id,
        request_digest,
        role,
        status,
        reason,
        claimed_head,
        json!([]),
    )
}

/// An `invariant_check` report whose member claims exactly cover the
/// staged approved set (`["no-todo"]`) — the coverage the
/// coordinator's member-aware classifier requires of any judgment
/// status before it can classify `success` (#660).
fn invariant_worker_report(request_id: &str, invocation_id: &str, request_digest: &str) -> Vec<u8> {
    membered_report(
        request_id,
        invocation_id,
        request_digest,
        "invariant_check",
        "success",
        "completed",
        None,
        json!([{"id": "no-todo", "verdict": "conforms", "refs": []}]),
    )
}

#[allow(clippy::too_many_arguments)]
fn membered_report(
    request_id: &str,
    invocation_id: &str,
    request_digest: &str,
    role: &str,
    status: &str,
    reason: &str,
    claimed_head: Option<&str>,
    invariant_items: Value,
) -> Vec<u8> {
    let mut value = json!({
        "format_version": "taisan.worker.report/2",
        "request_id": request_id,
        "invocation_id": invocation_id,
        "request_digest": request_digest,
        "role": role,
        "status": status,
        "reason": {"code": reason},
        "claimed_head": claimed_head,
        "claimed_checks": [],
        "findings": [],
        "invariant_items": invariant_items,
        "continuation": {"report_refs": [], "workspace_commit": claimed_head},
    });
    let digest = report_v2_digest(&report_canonical_body(&value));
    value["report_digest"] = json!(digest);
    serde_json::to_vec(&value).unwrap()
}

// ---------------------------------------------------------------------
// The endpoint-side production: a real produced commit, its full-branch
// bundle, and the handoff manifest — the exact objects the
// coordinator's quarantine import verifies.
// ---------------------------------------------------------------------

struct EndpointProduct {
    produced: String,
    bundle: Vec<u8>,
    handoff: Vec<u8>,
}

/// The bound `taisan.worker.artifact/1` manifest bytes the worker
/// shim writes — the only `artifact.json` content the collection's
/// binding rule accepts as `Present`.
fn bound_manifest(wire: &WorkerRequestV2) -> Vec<u8> {
    serde_json::json!({
        "format_version": "taisan.worker.artifact/1",
        "worker": "fixture",
        "request_id": wire.request_id,
        "invocation_id": wire.invocation_id,
        "status": "success",
        "reason": {},
        "claimed_head": null,
        "claimed_checks": [],
    })
    .to_string()
    .into_bytes()
}

/// Build what a real remote run leaves behind: a workspace rebuilt at
/// the request's pinned head (objects fetched from the source mirror
/// and the artifact store, exactly as the endpoint's rebuild fetches
/// them from `source.bundle`), the produced commit carrying the
/// runtime's `work` files plus every declared `output` on the managed
/// `work/<work_id>` branch, the full-branch object bundle, and the
/// `RemoteHandoffV1` manifest the shim writes.
fn endpoint_produce(
    rig: &Rig,
    tag: &str,
    wire: &WorkerRequestV2,
    work: &[(&str, &[u8])],
    outputs: &[(&str, &[u8])],
) -> EndpointProduct {
    let ws = rig.root.join(format!("endpoint-ws-{tag}"));
    std::fs::create_dir_all(&ws).unwrap();
    git(&ws, &["init"]);
    git(&ws, &["config", "user.email", "worker@example"]);
    git(&ws, &["config", "user.name", "worker"]);
    // The rebuild's object source: the source mirror carries
    // base/review-head objects; predecessor produced commits live in
    // the artifact store under `refs/taisan/artifacts/*`.
    git(
        &ws,
        &[
            "fetch",
            "--no-tags",
            rig.source.to_str().unwrap(),
            "+refs/heads/*:refs/imported/source/*",
        ],
    );
    git(
        &ws,
        &[
            "fetch",
            "--no-tags",
            rig.handoff_repo.to_str().unwrap(),
            "+refs/taisan/artifacts/*:refs/imported/artifacts/*",
        ],
    );
    let head = workloop_exec::remote_prepare::expected_head(wire);
    let branch = format!("work/{}", wire.work_id);
    git(&ws, &["checkout", "-b", &branch, &head]);
    for (path, bytes) in work {
        let target = ws.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&target, bytes).unwrap();
    }
    let mut descriptors = Vec::with_capacity(outputs.len());
    for (path, bytes) in outputs {
        let target = ws.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&target, bytes).unwrap();
        descriptors.push(HandoffArtifact {
            path: (*path).into(),
            bytes: bytes.len() as u64,
            claimed_sha256: sha256_hex("artifact-v1", bytes),
        });
    }
    descriptors.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    git(&ws, &["add", "-A"]);
    git(&ws, &["commit", "-qm", "produced artifact manifest"]);
    let produced = git(&ws, &["rev-parse", "HEAD"]);

    // The full branch — never a thin `base..produced` bundle the
    // quarantine repo could not verify.
    let bundle_path = rig.root.join(format!("export-{tag}.bundle"));
    git(
        &ws,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("refs/heads/{branch}"),
        ],
    );
    let bundle = std::fs::read(&bundle_path).unwrap();

    let handoff = RemoteHandoffV1 {
        format_version: REMOTE_HANDOFF_V1_FORMAT.into(),
        request_id: wire.request_id.clone(),
        invocation_id: wire.invocation_id.clone(),
        repository: HandoffRepository {
            host: wire.repository.host.clone(),
            repository: wire.repository.repository.clone(),
        },
        base_commit: wire.base.object.clone(),
        produced_commit: produced.clone(),
        artifacts: descriptors,
    };
    EndpointProduct {
        produced,
        bundle,
        handoff: serde_json::to_vec(&handoff).unwrap(),
    }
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
/// handoff acknowledged — the durable predecessor a Fix or
/// InvariantCheck request binds. `produced` must name a real commit
/// the artifact store can resolve when the successor's export needs
/// its object closure.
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

/// Produce the predecessor's commit in the source mirror and claim
/// its artifact ref in the coordinator's store — the objects a Fix or
/// InvariantCheck request's `source.bundle` carries as the
/// `predecessor`/`artifact` head.
fn predecessor_produced(rig: &Rig, artifact_id: &str, request_id: &str) -> String {
    git(&rig.source, &["checkout", "-qb", "pred", "HEAD"]);
    // A real remote predecessor's produced commit carries its bound
    // manifest as tracked content — the shape the successor's
    // checkout actually receives, foreign to every later invocation.
    let manifest = serde_json::json!({
        "format_version": "taisan.worker.artifact/1",
        "worker": "fixture",
        "request_id": request_id,
        "invocation_id": "inv-prev",
        "status": "success",
        "reason": {},
        "claimed_head": null,
        "claimed_checks": [],
    })
    .to_string();
    std::fs::write(rig.source.join("artifact.json"), manifest).unwrap();
    git(&rig.source, &["add", "."]);
    git(&rig.source, &["commit", "-qm", "predecessor produced"]);
    let produced = git(&rig.source, &["rev-parse", "HEAD"]);
    git(
        &rig.source,
        &[
            "push",
            rig.handoff_repo.to_str().unwrap(),
            &format!("{produced}:{}", handoff::artifact_ref(artifact_id)),
        ],
    );
    git(&rig.source, &["checkout", "-q", "main"]);
    produced
}

/// The durable identities of one seeded remote request.
struct Seeded {
    request_id: String,
    work_id: WorkId,
    execution_id: ExecutionId,
}

/// Insert the pending remote-bound request the normal driver's
/// `dispatch_remote` picks up — the test seeds exactly what a
/// production admission records, and the request body is built by the
/// real dispatch path.
fn insert_remote_request(
    rig: &Rig,
    seeded: &Seeded,
    role: InvocationRole,
    payload: Value,
) -> String {
    // `rem:` stays off the admission counter's `inv:<n>` sequence so
    // a later work-level admission can never mint a colliding id.
    let request_id = format!("{}:rem:1", seeded.execution_id.0);
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::InsertRequest {
                request: InvocationRequest {
                    placement: Some(remote_placement()),
                    request_id: request_id.clone(),
                    work_id: seeded.work_id.clone(),
                    execution_id: seeded.execution_id.clone(),
                    role,
                    spec_revision: 1,
                    payload,
                    adapter_binding: None,
                },
            })
        })
        .unwrap();
    request_id
}

/// Work + a consumed first request + a pending remote-bound Coding
/// request.
fn seed_remote_coding(rig: &Rig, tag: &str) -> Seeded {
    let (work_id, execution_id, coding_request_id) = admit(&rig.store, tag);
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: coding_request_id,
            })
        })
        .unwrap();
    let seeded = Seeded {
        request_id: String::new(),
        work_id,
        execution_id,
    };
    let request_id = insert_remote_request(rig, &seeded, InvocationRole::Coding, json!({}));
    Seeded {
        request_id,
        ..seeded
    }
}

/// Work + an acknowledged predecessor handoff (real produced commit in
/// the artifact store) + a pending remote-bound Fix request repairing
/// a merge conflict against that produced head.
fn seed_remote_fix(rig: &Rig, tag: &str) -> (Seeded, String) {
    let (work_id, execution_id, coding_request_id) = admit(&rig.store, tag);
    let produced = predecessor_produced(rig, "inv-prev/artifact.json", &coding_request_id);
    done_writer_with_handoff(
        &rig.store,
        &work_id,
        &execution_id,
        &coding_request_id,
        &rig.head,
        &produced,
    );
    let seeded = Seeded {
        request_id: String::new(),
        work_id,
        execution_id,
    };
    let payload = json!({
        "kind": "conflict_repair",
        "change_request": "cr-1",
        "head": serde_json::to_value(CommitRevision::new(repo(), produced.clone()).unwrap())
            .unwrap(),
        "base": serde_json::to_value(CommitRevision::new(repo(), rig.base.clone()).unwrap())
            .unwrap(),
        "conflicting_paths": ["seed.txt"],
    });
    let request_id = insert_remote_request(rig, &seeded, InvocationRole::Fix, payload);
    (
        Seeded {
            request_id,
            ..seeded
        },
        produced,
    )
}

/// Work + an acknowledged predecessor handoff + a pending remote-bound
/// InvariantCheck request — read-only, declaring no required artifact.
fn seed_remote_invariant_check(rig: &Rig, tag: &str) -> Seeded {
    let (work_id, execution_id, coding_request_id) = admit(&rig.store, tag);
    let produced = predecessor_produced(rig, "inv-prev/artifact.json", &coding_request_id);
    done_writer_with_handoff(
        &rig.store,
        &work_id,
        &execution_id,
        &coding_request_id,
        &rig.head,
        &produced,
    );
    let seeded = Seeded {
        request_id: String::new(),
        work_id,
        execution_id,
    };
    let request_id = insert_remote_request(
        rig,
        &seeded,
        InvocationRole::InvariantCheck,
        json!({"required_artifacts": []}),
    );
    Seeded {
        request_id,
        ..seeded
    }
}

/// Open the change and pin the accepted diff target — publication-side
/// context the publishing gates read downstream of the producing run.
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

fn fenced_class(store: &SqliteStore, request_id: &str) -> Option<String> {
    store
        .transact(|tx| tx.executor_reconcile(request_id))
        .unwrap()
        .and_then(|c| c.fenced_class)
}

fn collection_row(
    store: &SqliteStore,
    request_id: &str,
) -> workloop_core::executor::ExecutorCollection {
    store
        .transact(|tx| tx.executor_collection(request_id))
        .unwrap()
        .expect("collection row")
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

fn execution_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_execution(execution_id))
        .unwrap()
        .iter()
        .map(|o| o.fact.clone())
        .collect()
}

fn artifact_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<ArtifactFact> {
    execution_facts(store, execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::Artifact { state, .. } => Some(state.clone()),
            _ => None,
        })
        .collect()
}

fn exit_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<Option<i32>> {
    execution_facts(store, execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::ProcessState {
                state: ProcessStateFact::Exited,
                exit_code,
                ..
            } => Some(*exit_code),
            _ => None,
        })
        .collect()
}

fn report_classifications(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<String> {
    execution_facts(store, execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::WorkerReport { classification, .. } => {
                Some(format!("{classification:?}"))
            }
            _ => None,
        })
        .collect()
}

fn claim_checks(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<bool> {
    execution_facts(store, execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::ClaimedHeadCheck { agrees, .. } => Some(*agrees),
            _ => None,
        })
        .collect()
}

// =====================================================================
// Dispatch: the remote producing launch shape
// =====================================================================

/// The normal driver materializes the exact snapshot and launches the
/// remote Coding writer with a writable git workspace: one inline
/// `prepare` carries the durable request, the goal input, and the
/// object closure; `start` proves the writer.
#[test]
fn remote_coding_dispatch_prepares_the_writable_git_workspace() {
    let rig = rig("coding-dispatch");
    let seeded = seed_remote_coding(&rig, "remote-coding-dispatch");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started()]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    let invocation = invocation_for(&rig.store, &seeded.request_id).expect("invocation");
    assert_eq!(invocation.state, InvocationState::Prepared);
    assert_eq!(invocation.role, InvocationRole::Coding);
    assert_eq!(
        invocation.required_artifacts,
        vec![RequiredArtifact {
            kind: "artifact.json".into(),
            path: "artifact.json".into(),
            expected_digest: None,
        }],
        "a producing request defaults to the artifact.json output"
    );
    assert_eq!(
        op_kinds(&rig.store, &seeded.request_id),
        vec![OperationKind::Prepare, OperationKind::Start]
    );

    let sent = factory.sent();
    assert_eq!(sent.len(), 2);
    let prepare = &sent[0];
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
    // The request body, the goal input, and the object closure the
    // endpoint's rebuild verifies — nothing else leaves the
    // coordinator.
    assert_eq!(
        by_id["request"],
        ("request".to_string(), "request.json".to_string())
    );
    assert_eq!(
        by_id["input-goal.md"],
        ("input".to_string(), "goal.md".to_string())
    );
    assert_eq!(
        by_id["source-bundle"],
        ("workspace".to_string(), "source.bundle".to_string())
    );
    assert_eq!(items.len(), 3, "prepare items: {by_id:?}");

    // The writable launch shape the producing roles require: the
    // workspace grant is writable and git-managed, the endpoint
    // rebuilds from the bundle, no runtime credential mounts.
    let config = &prepare.payload["launch_config"];
    assert_eq!(config["workspace_grant"], json!("writable"));
    assert_eq!(config["workspace_git"], json!(true));
    assert_eq!(config["runtime_auth_mount"], json!(false));

    // A Coding request pins the source head as its base — the
    // workspace rebuilds exactly there, never at a stale revision.
    let wire = wire_request(&rig.store, &seeded.request_id);
    assert_eq!(wire.base.object, rig.head);
    assert!(!wire.workspace.read_only, "a writer needs a writable mount");
}

// =====================================================================
// The sweep: collect + acknowledge emitting the producing facts
// =====================================================================

/// One real remote Coding run: the collected handoff manifest and
/// object bundle pass quarantine, the coordinator records the same
/// `Artifact`/`Exited`/`WorkerReport` evidence a local finish would,
/// and the acknowledged handoff then stands exactly like a local one.
#[test]
fn a_remote_coding_run_collects_artifacts_and_emits_the_local_facts() {
    let rig = rig("coding-collect");
    let seeded = seed_remote_coding(&rig, "remote-coding-collect");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    // The endpoint-side run: the runtime's own work plus the bound
    // artifact.json manifest committed inside the produced commit,
    // the full-branch bundle, and the shim's handoff manifest.
    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "c1",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("handoff.json", &product.handoff, "out/handoff.json"),
                ("objects.bundle", &product.bundle, "git:bundle"),
                ("report.json", &report, "out/report.json"),
                ("runtime.log", b"log tail\n", "out/runtime.log"),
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
    );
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
    );

    // The produced commit is claimed in the coordinator's artifact
    // store — under the same ref a local handoff claims — and the
    // durable row records it Acknowledged.
    let artifact_id = format!("{}/artifact.json", invocation.id.0);
    assert_eq!(
        git(
            &rig.handoff_repo,
            &["rev-parse", &handoff::artifact_ref(&artifact_id)]
        ),
        product.produced,
        "the artifact ref resolves to the produced commit"
    );
    let row = rig
        .store
        .transact(|tx| tx.artifact_handoff(&artifact_id))
        .unwrap()
        .expect("acknowledged handoff row");
    assert_eq!(row.state, HandoffState::Acknowledged);
    assert_eq!(row.produced.as_deref(), Some(product.produced.as_str()));
    assert_eq!(row.base, wire.base.object);

    // The local-finish fact set: the artifact verdict, the
    // exit-status-bearing terminal fact, and the classified report.
    assert_eq!(
        artifact_facts(&rig.store, &seeded.execution_id),
        vec![ArtifactFact::Present {
            digest: sha256_hex("artifact-v1", &manifest),
        }],
    );
    assert_eq!(
        exit_facts(&rig.store, &seeded.execution_id),
        vec![Some(0)],
        "the stopped proof's leader_exit_code lands on the Exited fact"
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()]
    );
    let record = collection_record(&rig.store, &seeded.request_id);
    assert_eq!(record.artifact_ids, vec![artifact_id.clone()]);

    // The acknowledged remote row then drives exactly like a local
    // one: `drive_handoffs` seeds it (no `.git` gate applies to
    // remote rows) and the claim check compares the retained
    // report's claim to the promoted commit.
    sup.drive_handoffs(&rig.store).unwrap();
    assert_eq!(
        claim_checks(&rig.store, &seeded.execution_id),
        vec![true],
        "the report's claimed_head agrees with the promoted produced"
    );
}

/// A remote Fix run: the workspace rebuilds at the predecessor's
/// produced commit, the repaired output collects the same way, and
/// the new artifact claims its own ref.
#[test]
fn a_remote_fix_run_collects_the_repaired_artifact() {
    let rig = rig("fix-collect");
    let (seeded, _predecessor) = seed_remote_fix(&rig, "remote-fix-collect");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let workloop_core::worker_v2::TaskBody::Fix { predecessor, .. } = &wire.task else {
        panic!("expected fix task")
    };

    // The endpoint rebuild pins at the predecessor's produced commit —
    // the repair basis, never the bare fork point.
    assert_eq!(
        workloop_exec::remote_prepare::expected_head(&wire),
        predecessor.produced,
    );

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "f1",
        &wire,
        &[("src/repair.txt", b"repaired\n")],
        &[("artifact.json", &manifest)],
    );
    assert_ne!(product.produced, predecessor.produced);
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "fix",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("handoff.json", &product.handoff, "out/handoff.json"),
                ("objects.bundle", &product.bundle, "git:bundle"),
                ("report.json", &report, "out/report.json"),
                ("runtime.log", b"log tail\n", "out/runtime.log"),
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

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    let artifact_id = format!("{}/artifact.json", invocation.id.0);
    assert_eq!(
        git(
            &rig.handoff_repo,
            &["rev-parse", &handoff::artifact_ref(&artifact_id)]
        ),
        product.produced,
    );
    // The fix's handoff rows on the predecessor's fork base but
    // promotes the repair commit.
    let row = rig
        .store
        .transact(|tx| tx.artifact_handoff(&artifact_id))
        .unwrap()
        .expect("acknowledged fix handoff");
    assert_eq!(row.produced.as_deref(), Some(product.produced.as_str()));
    assert_eq!(row.base, rig.head);
    assert_eq!(
        artifact_facts(&rig.store, &seeded.execution_id),
        vec![ArtifactFact::Present {
            digest: sha256_hex("artifact-v1", &manifest),
        }],
    );
}

/// A remote Fix whose produced commit carries only the manifest
/// supersede — the runtime repaired nothing — records the same
/// `nothing_produced` verdict the local `produced == branch_start`
/// check gives an empty run.
#[test]
fn a_remote_fix_producing_only_the_manifest_supersede_is_nothing_produced() {
    let rig = rig("fix-manifest-only");
    let (seeded, _predecessor) = seed_remote_fix(&rig, "remote-fix-manifest-only");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    // The endpoint produced only the shim's own manifest write over
    // the predecessor's tracked manifest — `M artifact.json`, no
    // runtime work.
    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(&rig, "fm1", &wire, &[], &[("artifact.json", &manifest)]);
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "fix",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.feed(vec![collected(
        "col-1",
        &[
            ("handoff.json", &product.handoff, "out/handoff.json"),
            ("objects.bundle", &product.bundle, "git:bundle"),
            ("report.json", &report, "out/report.json"),
        ],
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
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("nothing_produced"));
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Invalid)
    );
    assert!(artifact_facts(&rig.store, &seeded.execution_id).is_empty());
}

/// The manifest-only classification requires the produced blob to be
/// *this* invocation's bound manifest: a runtime that overwrote the
/// predecessor's tracked manifest with non-manifest bytes — and did
/// nothing else — is real work, so the delta falls through to the
/// per-artifact verdicts and the slot records the same
/// `Unfulfillable` the local tracked-collision rule reports.
#[test]
fn a_remote_fix_delta_of_only_a_non_manifest_slot_write_is_unfulfillable() {
    let rig = rig("fix-nonmanifest-slot");
    let (seeded, _predecessor) = seed_remote_fix(&rig, "remote-fix-nonmanifest");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let bogus = b"{\"format_version\":\"other/9\",\"staged\":true}";
    let product = endpoint_produce(&rig, "fn1", &wire, &[], &[("artifact.json", bogus)]);
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "fix",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("handoff.json", &product.handoff, "out/handoff.json"),
                ("objects.bundle", &product.bundle, "git:bundle"),
                ("report.json", &report, "out/report.json"),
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

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(
        row.invalid_reason.as_deref(),
        None,
        "a non-Bound produced slot is real work, never nothing_produced"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    assert!(
        matches!(
            artifact_facts(&rig.store, &seeded.execution_id).as_slice(),
            [ArtifactFact::Unfulfillable { .. }]
        ),
        "the slot records Unfulfillable: {:?}",
        artifact_facts(&rig.store, &seeded.execution_id)
    );
}

/// A remote InvariantCheck: read-only, declaring no required artifact
/// — the collection carries only the report and log, and the
/// endpoint's `leader_exit_code` lands on the `Exited` fact the
/// publish gate reads (`satisfied_invariant_check` counts only a
/// proven zero).
#[test]
fn a_remote_invariant_check_collects_report_only() {
    let rig = rig("ic-collect");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-collect");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    assert!(invocation.required_artifacts.is_empty());
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("report.json", &report, "out/report.json"),
                ("runtime.log", b"log tail\n", "out/runtime.log"),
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

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Done),
    );
    // The IC lane's positive process evidence: `Done` plus a proven
    // exit status of 0 — exactly `check_exited_zero`.
    assert_eq!(exit_facts(&rig.store, &seeded.execution_id), vec![Some(0)]);
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()]
    );
    // A report-only collection records no artifacts and no handoff.
    assert!(artifact_facts(&rig.store, &seeded.execution_id).is_empty());
    assert!(
        collection_record(&rig.store, &seeded.request_id)
            .artifact_ids
            .is_empty()
    );
}

/// The invariant-set body the request bound, as staged in the
/// coordinator's CAS — the path a fault test rewrites to exercise the
/// per-body fault arms of `classify_collected_report`.
fn remote_set_path(rig: &Rig, request_id: &str) -> PathBuf {
    let wire = wire_request(&rig.store, request_id);
    let TaskBody::InvariantCheck { invariant_set, .. } = &wire.task else {
        panic!("{request_id} is not an InvariantCheck request");
    };
    let path = rig
        .root
        .join("state")
        .join("bodies")
        .join("invariant-set")
        .join(&invariant_set.digest);
    assert!(
        path.is_file(),
        "the approved set body is staged in the CAS: {}",
        path.display()
    );
    path
}

/// Rewrite the retained set body so the CAS digest check reports
/// `Corrupt` — the hard per-body fault arm (#660 M07).
fn corrupt_remote_set(rig: &Rig, request_id: &str) {
    std::fs::write(remote_set_path(rig, request_id), b"corrupt-invariant-set").unwrap();
}

/// `report.unverifiable` naming the corrupt-set fault — the recorded
/// class every remote collection surface emits for a judgment report
/// whose approved set cannot resolve.
fn expect_unverifiable_corrupt_set(rig: &Rig, seeded: &Seeded) {
    let classes = report_classifications(&rig.store, &seeded.execution_id);
    assert_eq!(
        classes.len(),
        1,
        "exactly one WorkerReport fact — never a retry storm: {classes:?}"
    );
    assert!(
        classes[0].contains("Invalid")
            && classes[0].contains("report.unverifiable")
            && classes[0].contains("corrupt"),
        "the corrupt set records `report.unverifiable` naming the fault kind: {classes:?}"
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Done),
        "the recorded report resolves the invocation's report slot"
    );
}

/// M07 inline arm: an inline `collected` receipt over a corrupt
/// approved set classifies `report.unverifiable` as recorded evidence
/// — the pass completes, the collection seals `Acknowledged`, and the
/// next pass is quiet instead of re-faulting the same body.
#[test]
fn a_remote_inline_collect_records_unverifiable_on_a_corrupt_set() {
    let rig = rig("ic-corrupt-set-inline");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-corrupt-set-inline");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("report.json", &report, "out/report.json"),
                ("runtime.log", b"log tail\n", "out/runtime.log"),
            ],
        ),
        acknowledged(),
    ]);
    corrupt_remote_set(&rig, &seeded.request_id);

    for _ in 0..2 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .expect("a per-body CAS fault never aborts the remote sweep");
    }

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "the collection still seals — the fault records as evidence, never a wedge"
    );
    expect_unverifiable_corrupt_set(&rig, &seeded);
}

/// M07 chunked-pull arm: the same corrupt set behind a descriptor-only
/// receipt — the pulled member bytes still classify
/// `report.unverifiable`, the finalize seals, the acknowledge lands.
#[test]
fn a_remote_chunked_collect_records_unverifiable_on_a_corrupt_set() {
    let rig = rig("ic-corrupt-set-chunked");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-corrupt-set-chunked");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());
    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    // Past the 737,280-byte inline collect bound — the report rides
    // the chunked pull, not the inline items.
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);
    corrupt_remote_set(&rig, &seeded.request_id);

    for _ in 0..3 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .expect("a per-body CAS fault never aborts the remote sweep");
    }

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "the chunked pull still seals — the fault records as evidence, never a wedge"
    );
    let sent = factory.sent();
    assert!(
        sent.iter()
            .any(|c| c.operation_kind == OperationKind::Collect
                && c.payload["transfer"]["phase"] == "chunk"),
        "the chunked legs actually ran — this is the transfer path, not the inline arm"
    );
    expect_unverifiable_corrupt_set(&rig, &seeded);
}

/// M07 terminal arm: a durable `invalid` collection whose report
/// member re-derives its class on the repair pass — the corrupt set
/// still yields `report.unverifiable`, and the emit is idempotent on
/// the next pass.
#[test]
fn a_remote_terminal_collection_records_unverifiable_on_a_corrupt_set() {
    let rig = rig("ic-corrupt-set-terminal");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-corrupt-set-terminal");
    let (driver, _factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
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
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    seed_unrepaired_terminal_collection(
        &rig,
        &seeded,
        "col-1",
        &[
            ("report.json", report.as_slice(), "out/report.json"),
            ("runtime.log", b"log tail\n", "out/runtime.log"),
        ],
    );
    corrupt_remote_set(&rig, &seeded.request_id);

    for _ in 0..2 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW + 120,
        )
        .expect("the terminal repair derives a class, never a pass-aborting error");
    }

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("collection_incomplete"));
    expect_unverifiable_corrupt_set(&rig, &seeded);
}

/// M07 replay arm: an `Acknowledged` collection whose `WorkerReport`
/// emit was lost re-derives the class from the recorded collect
/// receipt on the repair pass — the corrupt set yields
/// `report.unverifiable`, and the acknowledge never resends.
#[test]
fn a_remote_acknowledged_replay_records_unverifiable_on_a_corrupt_set() {
    let rig = rig("ic-corrupt-set-replay");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-corrupt-set-replay");
    let (driver, _factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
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
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    seed_unrepaired_collection_row(
        &rig,
        &seeded,
        "col-1",
        &[
            ("report.json", report.as_slice(), "out/report.json"),
            ("runtime.log", b"log tail\n", "out/runtime.log"),
        ],
        ExecutorCollectionState::Acknowledged,
        None,
    );
    corrupt_remote_set(&rig, &seeded.request_id);

    for _ in 0..2 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW + 120,
        )
        .expect("the replay repair derives a class, never a pass-aborting error");
    }

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
    expect_unverifiable_corrupt_set(&rig, &seeded);
}

/// A stop proof that carries no leader exit status resolves the
/// writer but can never satisfy a status-zero gate — the `Exited`
/// fact records `None` honestly.
#[test]
fn a_stop_proof_without_exit_code_records_no_pass() {
    let rig = rig("no-exit-code");
    let seeded = seed_remote_invariant_check(&rig, "remote-ic-no-exit");
    let (driver, factory) = ScriptedFactory::up(vec![prepared(), started(), stopped(INCARNATION)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report =
        invariant_worker_report(&seeded.request_id, &invocation.id.0, &wire.request_digest);
    factory.feed(vec![
        collected("col-1", &[("report.json", &report, "out/report.json")]),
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
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Done),
        "the bound stop proof still resolves the writer"
    );
    assert_eq!(
        exit_facts(&rig.store, &seeded.execution_id),
        vec![None],
        "an unproven exit status is recorded, never a pass"
    );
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

/// A producing collection missing the handoff manifest is
/// `collection_incomplete` — durable, terminal-invalid, never
/// acknowledged, and no `Artifact` fact is emitted.
#[test]
fn a_producing_collection_without_handoff_is_incomplete() {
    let rig = rig("no-handoff");
    let seeded = seed_remote_coding(&rig, "remote-coding-no-handoff");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        None,
    );
    // The endpoint collects a report but no handoff or bundle — a
    // producing Invocation that proves neither output nor custody.
    factory.feed(vec![collected(
        "col-1",
        &[
            ("report.json", &report, "out/report.json"),
            ("runtime.log", b"log tail\n", "out/runtime.log"),
        ],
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
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("collection_incomplete"));
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Invalid)
    );
    assert!(
        artifact_facts(&rig.store, &seeded.execution_id).is_empty(),
        "incomplete never becomes Present evidence"
    );
    assert!(
        !factory
            .sent()
            .iter()
            .any(|c| c.operation_kind == OperationKind::Acknowledge),
        "an invalid collection is never acknowledged"
    );
}

/// Drive one remote Coding request to a `collection_incomplete`
/// terminal row whose receipt carried only `report.json` + log — the
/// wedge shape the issue's evidence runs left (#641). Returns the
/// seeded request so the caller asserts the `WorkerReport` fact the
/// sealed row's retained report body classifies to.
fn drive_incomplete_report_collection(rig: &Rig, tag: &str, status: &str, reason: &str) -> Seeded {
    let seeded = seed_remote_coding(rig, tag);
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        status,
        reason,
        None,
    );
    factory.feed(vec![collected(
        "col-1",
        &[
            ("report.json", &report, "out/report.json"),
            ("runtime.log", b"log tail\n", "out/runtime.log"),
        ],
    )]);
    for _ in 0..2 {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(rig),
            None,
            NOW,
        )
        .unwrap();
    }
    seeded
}

/// The report member an invalid collection carries is retained
/// evidence in its own right: a `failed` report the worker signed
/// under the request's binding classifies `failure(unsupported_role)`
/// — the row's `collection_incomplete` reason is the collection's own
/// verdict, never a lump the report's real class hides under (#641).
#[test]
fn a_terminal_report_on_an_incomplete_collection_records_its_own_class() {
    let rig = rig("terminal-report");
    let seeded = drive_incomplete_report_collection(
        &rig,
        "remote-coding-failed",
        "failed",
        "unsupported_role",
    );

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("collection_incomplete"));
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Failure { code: \"unsupported_role\" }".to_string()],
        "the worker's own terminal class survives the invalid collection"
    );
    // The report body's retained evidence — CAS-resolvable — rides the
    // fact, exactly like a `Collected` row's emit.
    let report_evidence = execution_facts(&rig.store, &seeded.execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::WorkerReport { report, .. } => Some(report.clone()),
            _ => None,
        })
        .next()
        .expect("one WorkerReport fact");
    let evidence = report_evidence.expect("the retained report body is referenced");
    let resolved = rig
        .bodies
        .resolve(rig.store.body_catalog(), &evidence.body_id)
        .unwrap()
        .expect("the retained body resolves");
    assert_eq!(resolved.bytes.len() as u64, evidence.bytes);
}

/// Seed the crash shape the `Invalid` collection arm exists to
/// repair: the committing pass died after the durable row, the
/// `collect` command, and its receipt landed but before the
/// `WorkerReport` emit — so the request is still in
/// `pending_report_invocations` and the next sweep must re-derive the
/// report's classification from the recorded receipt's verbatim
/// items, never recollect. `items` are `(endpoint_item_id, body,
/// source)` triples, the same vocabulary `collected` builds; the
/// bodies are CAS-retained exactly as the committing pass's
/// `collect_remote` retained them before the row commit.
fn seed_unrepaired_terminal_collection(
    rig: &Rig,
    seeded: &Seeded,
    collection_id: &str,
    items: &[(&str, &[u8], &str)],
) {
    seed_unrepaired_collection_row(
        rig,
        seeded,
        collection_id,
        items,
        ExecutorCollectionState::Invalid,
        Some("collection_incomplete"),
    );
}

/// The `seed_unrepaired_terminal_collection` crash shape generalized
/// to the row's terminal state: `Invalid` for the terminal-collection
/// arm, `Acknowledged` for the emit-lost replay arm (#660 M07).
fn seed_unrepaired_collection_row(
    rig: &Rig,
    seeded: &Seeded,
    collection_id: &str,
    items: &[(&str, &[u8], &str)],
    state: ExecutorCollectionState,
    invalid_reason: Option<&str>,
) {
    for (_, body, _) in items {
        rig.bodies
            .retain(rig.store.body_catalog(), CAS_CATEGORY, body, NOW, None)
            .unwrap();
    }
    rig.store
        .transact(|tx| {
            let fields = tx
                .executor_binding(&seeded.request_id)?
                .expect("executor binding recorded")
                .fields()
                .expect("binding verifies");
            let invocation = tx
                .invocation_for_request(&seeded.request_id)?
                .expect("invocation recorded");
            let ops = tx.executor_operations_for_request(&seeded.request_id)?;
            let stop_proof = ops
                .iter()
                .filter_map(|o| {
                    ExecutorReceiptV1::parse(o.receipt_body.as_ref()?)
                        .ok()
                        .filter(|receipt| {
                            receipt.result.get("status").and_then(|s| s.as_str()) == Some("stopped")
                        })
                        .and(o.receipt_digest.clone())
                })
                .next()
                .expect("a stopped receipt is on record");
            let fault = |e: EnvelopeError| StoreError::Internal {
                detail: e.to_string(),
            };
            let identity = ExecutorIdentity {
                installation_id: fields.installation_id,
                endpoint_id: fields.endpoint_id,
                endpoint_identity_digest: fields.endpoint_identity_digest,
                bound_incarnation_id: fields.bound_incarnation_id,
                request_id: seeded.request_id.clone(),
                invocation_id: invocation.id.0.clone(),
                request_digest: fields.request_digest,
            };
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
            let command = ExecutorCommandV1::new(
                identity.clone(),
                "op-collect-1",
                OperationKind::Collect,
                json!({"stop_proof": stop_proof}),
            )
            .map_err(fault)?;
            tx.apply(&Effect::RecordExecutorCommand {
                operation: ExecutorOperation::new(&command).map_err(fault)?,
            })?;
            let receipt = ExecutorReceiptV1::new(
                identity,
                INCARNATION,
                "op-collect-1",
                OperationKind::Collect,
                command.payload_digest.clone(),
                command.command_digest.clone(),
                json!({
                    "status": "collected",
                    "collection_id": collection_id,
                    "collection_digest": collection_digest(&entries).unwrap(),
                    "items": wire_items,
                }),
            )
            .map_err(fault)?;
            tx.apply(&Effect::RecordExecutorReceipt {
                request_id: seeded.request_id.clone(),
                operation_id: "op-collect-1".into(),
                receipt_body: receipt.to_canonical_bytes().map_err(fault)?,
            })?;
            let record = ExecutorCollectionRecord {
                request_id: seeded.request_id.clone(),
                invocation_id: invocation.id.0.clone(),
                collection_id: collection_id.into(),
                collection_digest: collection_digest(&entries).unwrap(),
                stop_proof,
                entries,
                artifact_ids: vec![],
                report_truncated: false,
                log_truncated: false,
            };
            let mut row =
                ExecutorCollection::new(record, state, invalid_reason.map(str::to_string), 0)
                    .map_err(fault)?;
            row.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertExecutorCollection {
                collection: row,
                expected_seq: 0,
            })
        })
        .unwrap();
}

/// The repair arm a pass that crashed between the row commit and the
/// report emit takes (#641): the durable `invalid` row is already on
/// record, the invocation is still `pending` for a report, and the
/// sweep must re-derive the classification from the recorded `collect`
/// receipt — the sealed row's declared digest re-verifying the
/// decoded member bytes — never recollect and never lump the row's
/// closed reason over the report's own class.
#[test]
fn a_crash_before_report_emit_repairs_from_the_recorded_receipt() {
    let rig = rig("terminal-report-repair");
    let seeded = seed_remote_coding(&rig, "remote-coding-failed");
    let (driver, _factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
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
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "failed",
        "unsupported_role",
        None,
    );
    seed_unrepaired_terminal_collection(
        &rig,
        &seeded,
        "col-1",
        &[
            ("report.json", report.as_slice(), "out/report.json"),
            ("runtime.log", b"log tail\n", "out/runtime.log"),
        ],
    );

    // Past the reconcile backoff the faulted collect attempt may have
    // recorded: the repair gate re-opens on the durable row.
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW + 120,
    )
    .unwrap();

    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Failure { code: \"unsupported_role\" }".to_string()],
        "the repair pass re-derives the report's own class from the receipt"
    );
    // The re-derived evidence references the body the committing pass
    // retained — resolvable, same CAS identity.
    let report_evidence = execution_facts(&rig.store, &seeded.execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::WorkerReport { report, .. } => Some(report.clone()),
            _ => None,
        })
        .next()
        .expect("one WorkerReport fact");
    let evidence = report_evidence.expect("the retained report body is referenced");
    let resolved = rig
        .bodies
        .resolve(rig.store.body_catalog(), &evidence.body_id)
        .unwrap()
        .expect("the retained body resolves");
    assert_eq!(resolved.bytes, report);
}

/// The `unavailable` class (e-27 evidence) routes the same way: a
/// `missing_required_input` report on the incomplete collection
/// records `unavailable`, never `invalid(collection_incomplete)`.
#[test]
fn an_unavailable_report_on_an_incomplete_collection_records_its_own_class() {
    let rig = rig("unavailable-report");
    let seeded = drive_incomplete_report_collection(
        &rig,
        "remote-coding-unavailable",
        "unavailable",
        "missing_required_input",
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Unavailable".to_string()],
        "the worker's unavailable class survives the invalid collection"
    );
}

/// A positive claim can never ride over the collection's sealed
/// verdict: `success`/`negative` reports on an invalid collection
/// record the row's closed `invalid` reason, never their own class —
/// only the terminal classes carry the produce lane's verdict (#641).
#[test]
fn a_positive_report_on_an_incomplete_collection_records_the_rows_reason() {
    for key in ["positive-success", "positive-negative"] {
        let rig = rig(key);
        let (status, reason) = if key == "positive-success" {
            ("success", "completed")
        } else {
            ("negative", "checks_failed")
        };
        let seeded = drive_incomplete_report_collection(&rig, key, status, reason);
        let row = collection_row(&rig.store, &seeded.request_id);
        assert_eq!(row.invalid_reason.as_deref(), Some("collection_incomplete"));
        assert_eq!(
            report_classifications(&rig.store, &seeded.execution_id),
            vec!["Invalid { reasons: [\"collection_incomplete\"] }".to_string()],
            "{key}: a {status} claim falls back to the sealed verdict"
        );
    }
}

/// A handoff that names the branch-start commit as `produced_commit`
/// — the writer committed nothing — records the same
/// `nothing_produced` verdict the local handoff records.
#[test]
fn a_remote_handoff_claiming_the_branch_start_is_nothing_produced() {
    let rig = rig("nothing-produced");
    let seeded = seed_remote_coding(&rig, "remote-coding-nothing");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    // The worker produced a bundle of the branch — but its declared
    // produced commit is the pinned head itself (an uncommitted
    // artifact.json in a dirty workspace is exactly this claim).
    let ws = rig.root.join("endpoint-ws-nothing");
    std::fs::create_dir_all(&ws).unwrap();
    git(&ws, &["init"]);
    git(
        &ws,
        &[
            "fetch",
            "--no-tags",
            rig.source.to_str().unwrap(),
            "+refs/heads/*:refs/imported/source/*",
        ],
    );
    git(
        &ws,
        &[
            "update-ref",
            &format!("refs/heads/work/{}", wire.work_id),
            &wire.base.object,
        ],
    );
    let bundle_path = rig.root.join("export-nothing.bundle");
    git(
        &ws,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("refs/heads/work/{}", wire.work_id),
        ],
    );
    let bundle = std::fs::read(&bundle_path).unwrap();
    let handoff = RemoteHandoffV1 {
        format_version: REMOTE_HANDOFF_V1_FORMAT.into(),
        request_id: wire.request_id.clone(),
        invocation_id: wire.invocation_id.clone(),
        repository: HandoffRepository {
            host: wire.repository.host.clone(),
            repository: wire.repository.repository.clone(),
        },
        base_commit: wire.base.object.clone(),
        produced_commit: wire.base.object.clone(),
        artifacts: vec![HandoffArtifact {
            path: "artifact.json".into(),
            bytes: 4,
            claimed_sha256: sha256_hex("artifact-v1", b"fake"),
        }],
    };
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        None,
    );
    factory.feed(vec![collected(
        "col-1",
        &[
            (
                "handoff.json",
                &serde_json::to_vec(&handoff).unwrap(),
                "out/handoff.json",
            ),
            ("objects.bundle", &bundle, "git:bundle"),
            ("report.json", &report, "out/report.json"),
        ],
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
    drive_remote(
        &rig.store,
        &config(),
        driver.as_ref(),
        &sweep_env(&rig),
        None,
        NOW,
    )
    .unwrap();

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("nothing_produced"));
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Invalid)
    );
    assert!(artifact_facts(&rig.store, &seeded.execution_id).is_empty());
}

/// A collection replayed after a crash between the durable row's
/// commit and the artifact-fact emission re-derives the identical
/// verdicts — the lost emission is repaired, and the durable row is
/// authoritative, never re-decided.
#[test]
fn a_replayed_collection_repairs_lost_artifact_facts() {
    let rig = rig("replay-repair");
    let seeded = seed_remote_coding(&rig, "remote-coding-replay");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "r1",
        &wire,
        &[("src/change.txt", b"body\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let collection = collected(
        "col-1",
        &[
            ("handoff.json", &product.handoff, "out/handoff.json"),
            ("objects.bundle", &product.bundle, "git:bundle"),
            ("report.json", &report, "out/report.json"),
        ],
    );
    // Collect answers; the acknowledge issue then faults on the
    // exhausted script — the pass dies after the durable row commits
    // but before custody is released.
    factory.feed(vec![collection.clone()]);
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
        Some(ExecutorCollectionState::Collected),
        "the row committed; only the ack was lost"
    );
    assert_eq!(artifact_facts(&rig.store, &seeded.execution_id).len(), 1);

    // Simulate the crash losing the fact emissions the row's commit
    // preceded: the artifact verdict and the report both go. The
    // `report_pending` gate keys on the report's absence — with it
    // gone the next pass replays the recorded collect receipt
    // verbatim (never a second collect over the wire), and the
    // replay re-derives and re-emits the identical verdicts.
    {
        let conn = rusqlite::Connection::open(rig.root.join("store.db")).unwrap();
        let deleted = conn
            .execute(
                "DELETE FROM observations WHERE \
                 (delivery_event_id LIKE 'rec:e-1:rem:1:artifact:%' \
                  OR delivery_event_id LIKE 'rec:e-1:rem:1:report:%')",
                [],
            )
            .unwrap();
        assert_eq!(deleted, 2);
    }
    assert!(artifact_facts(&rig.store, &seeded.execution_id).is_empty());
    assert!(report_classifications(&rig.store, &seeded.execution_id).is_empty());

    // The next pass replays the identical collection: verdicts are
    // re-derived from the durable row's bytes, the lost facts are
    // re-emitted (their delivery ids dedupe any still-present copy),
    // and the recorded acknowledge replays its bytes.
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
        artifact_facts(&rig.store, &seeded.execution_id),
        vec![ArtifactFact::Present {
            digest: sha256_hex("artifact-v1", &manifest),
        }],
        "the replayed collection re-emitted the lost verdict"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );
}

/// The full remote chain feeding the publish gate: Coding collects,
/// the handoff acknowledges, and `drive_handoffs` seeds the remote
/// row past the `.git` gate so the claim check and re-publish drive
/// exactly like a local finish.
#[test]
fn the_remote_handoff_drives_the_claim_check_and_republishes() {
    let rig = rig("claim-check");
    let seeded = seed_remote_coding(&rig, "remote-coding-claim");
    let change = ChangeRequestRef {
        repository: repo(),
        change_request: ChangeRequestId::trusted("cr-1"),
        display_number: Some(1),
    };
    let head = CommitRevision::new(repo(), rig.head.clone()).unwrap();
    let target_revision = CommitRevision::new(repo(), "0".repeat(40)).unwrap();
    open_change_target(
        &rig.store,
        &seeded.work_id,
        &change,
        &head,
        "main",
        &target_revision,
    );
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "cc1",
        &wire,
        &[("src/change.txt", b"payload\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.feed(vec![
        collected(
            "col-1",
            &[
                ("handoff.json", &product.handoff, "out/handoff.json"),
                ("objects.bundle", &product.bundle, "git:bundle"),
                ("report.json", &report, "out/report.json"),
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

    // The remote row has no local `.git` — before #381 the minting
    // gate skipped it and no claim check ever ran.
    assert!(
        !rig.root
            .join("ws")
            .join(format!("ws-{}", seeded.work_id.0))
            .exists()
    );
    sup.drive_handoffs(&rig.store).unwrap();

    assert_eq!(
        claim_checks(&rig.store, &seeded.execution_id),
        vec![true],
        "claimed_head == produced records the agreeing verdict"
    );
    // A repeated pass records the verdict once — the recorded
    // `ClaimedHeadCheck` is the durable fence against re-emission.
    sup.drive_handoffs(&rig.store).unwrap();
    assert_eq!(claim_checks(&rig.store, &seeded.execution_id).len(), 1);
}

// =====================================================================
// Dispatch past the inline bound: the §6 chunked prepare (#642)
// =====================================================================

/// Decode the URL-safe no-pad base64 `data_b64` members carry — the
/// same alphabet `b64` produces.
fn b64d(s: &str) -> Vec<u8> {
    fn val(b: u8) -> u32 {
        match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url: {b}"),
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 3);
    for chunk in bytes.chunks(4) {
        let n: u32 = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (val(*b) << (18 - 6 * i)));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

/// Commit a file large enough that the exported source bundle can
/// never fit one `prepare` command — the production-size shape the
/// inline bound refused (#642). The bytes must be incompressible: a
/// patterned blob deflates inside the bundle and the export would
/// still fit inline.
fn commit_oversized_source(rig: &mut Rig) {
    let mut state = 0x9E3779B97F4A7C15u64;
    let big: Vec<u8> = (0..1500 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect();
    std::fs::write(rig.source.join("big.bin"), &big).unwrap();
    git(&rig.source, &["add", "."]);
    git(&rig.source, &["commit", "-qm", "a production-size tree"]);
    rig.head = git(&rig.source, &["rev-parse", "HEAD"]);
}

/// A remote dispatch whose exported input exceeds the 1 MiB inline
/// bound rides the chunked sequence — `declare`, one `chunk` op per
/// journaled segment, `finalize` — every leg a recorded `prepare` of
/// the same request under deterministic ordinals, then `start`.
#[test]
fn a_remote_dispatch_past_the_inline_bound_prepares_chunked() {
    let mut rig = rig("coding-chunked");
    commit_oversized_source(&mut rig);
    let seeded = seed_remote_coding(&rig, "remote-coding-chunked");
    let (driver, factory) = ScriptedFactory::up_chunked(vec![started()]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    let sent = factory.sent();
    let (prepares, last) = sent.split_at(sent.len() - 1);
    assert_eq!(last[0].operation_kind, OperationKind::Start);
    // declare + request/goal/bundle segments + finalize — never the
    // one inline prepare an oversized export cannot mint.
    assert!(prepares.len() >= 5, "chunked legs: {} ops", prepares.len());
    let phases: Vec<&str> = prepares
        .iter()
        .map(|c| c.payload["transfer"]["phase"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(phases[0], "declare");
    assert_eq!(*phases.last().unwrap(), "finalize");
    assert!(
        phases[1..phases.len() - 1]
            .iter()
            .all(|phase| *phase == "chunk"),
        "phases: {phases:?}"
    );

    // The deterministic ordinals the resume re-mints — prepare:1..N
    // then start:1, all recorded before anything sent.
    for (i, command) in prepares.iter().enumerate() {
        assert_eq!(
            command.operation_id,
            format!("{}:prepare:{}", seeded.request_id, i + 1)
        );
    }
    assert_eq!(
        last[0].operation_id,
        format!("{}:start:1", seeded.request_id)
    );
    assert_eq!(op_kinds(&rig.store, &seeded.request_id).len(), sent.len());

    // Every leg is self-verifying and wire-legal: each op fits the
    // command bound, each chunk body digests to its header, and the
    // carried segments tile exactly the declared items.
    let mut declared: std::collections::BTreeMap<String, u64> = Default::default();
    let mut carried: std::collections::BTreeMap<String, u64> = Default::default();
    for command in prepares {
        assert!(
            command.to_canonical_bytes().unwrap().len()
                <= workloop_core::executor::MAX_COMMAND_BYTES as usize,
            "op {} exceeds the wire bound",
            command.operation_id
        );
        let transfer = &command.payload["transfer"];
        match transfer["phase"].as_str().unwrap() {
            "declare" | "finalize" => {
                assert_eq!(
                    transfer["manifest"]["collection_id"],
                    json!(seeded.request_id)
                );
                for item in transfer["manifest"]["items"].as_array().unwrap() {
                    declared.insert(
                        item["item_id"].as_str().unwrap().to_string(),
                        item["bytes"].as_u64().unwrap(),
                    );
                }
            }
            _ => {
                let chunk = &transfer["chunk"];
                let body = b64d(transfer["data_b64"].as_str().unwrap());
                assert_eq!(body.len() as u64, chunk["bytes"].as_u64().unwrap());
                assert_eq!(
                    workloop_core::executor::chunk_body_digest(&body),
                    chunk["chunk_digest"].as_str().unwrap()
                );
                *carried
                    .entry(chunk["item_id"].as_str().unwrap().to_string())
                    .or_default() += body.len() as u64;
            }
        }
    }
    assert_eq!(carried, declared, "chunks tile the declared manifest");

    // The request advanced under the chunked prepared id the same
    // way an inline prepare commits it.
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
    assert!(
        rig.store
            .transact(|tx| tx.executor_operations_for_request(&seeded.request_id))
            .unwrap()
            .iter()
            .all(|o| o.receipt_body.is_some()),
        "every minted op carries its durable receipt"
    );
}

/// An endpoint that never declared `chunked_prepare` refuses the
/// oversized dispatch before any operation is recorded — the same
/// terminal placement verdict the inline bound itself produced, so
/// an undeclared wire shape is never sent.
#[test]
fn a_remote_dispatch_past_the_inline_bound_refuses_without_the_capability() {
    let mut rig = rig("coding-chunked-nocap");
    commit_oversized_source(&mut rig);
    let seeded = seed_remote_coding(&rig, "remote-coding-chunked-nocap");
    let (driver, factory) = ScriptedFactory::up(vec![]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();

    assert!(
        factory.sent().is_empty(),
        "no command crosses before the capability check"
    );
    assert!(op_kinds(&rig.store, &seeded.request_id).is_empty());
    assert!(
        invocation_for(&rig.store, &seeded.request_id).is_none(),
        "a refused prepare commits no Invocation"
    );
    let refused = execution_facts(&rig.store, &seeded.execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::DispatchRefused { code, detail, .. } => {
                Some((code.clone(), detail.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(refused.len(), 1);
    assert!(
        refused[0].1.contains("chunked_prepare"),
        "the refusal names the missing mechanism: {}",
        refused[0].1
    );
}

/// A finalize answered `pending` — the endpoint journaled fewer bytes
/// than the manifest declares — is an unproven outcome, not a
/// terminal verdict: the dispatch faults into the bounded-retry class
/// rather than recording a refusal. A recorded `pending` is not
/// replay-complete either: every later pass re-mints every leg under
/// a fresh op id, so the endpoint's journaled position is re-proven
/// from the wire on each pass until the commit lands or the deadline
/// abandons the request.
#[test]
fn a_chunked_finalize_pending_re_drives_and_stays_unproven() {
    let mut rig = rig("coding-chunked-pending");
    commit_oversized_source(&mut rig);
    let _seeded = seed_remote_coding(&rig, "remote-coding-chunked-pending");
    let (driver, factory) = ScriptedFactory::up_chunked(vec![]);
    factory.finalize_pending();
    let sup = remote_supervisor(&rig, driver.clone());

    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "pending finalize is an unproven fault, never a verdict: {err:?}"
    );
    let legs = factory.sent().len();

    // The next pass re-drives every leg once — recorded `pending`
    // answers are unproven, never replay-complete — and the finalize
    // still answers unproven, so the dispatch faults again.
    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "the re-driven pending answer keeps the same class: {err:?}"
    );
    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        2 * legs,
        "each leg re-mints fresh once per pass — no verbatim pending replay"
    );
    assert!(
        sent[legs..]
            .iter()
            .all(|c| c.operation_kind == OperationKind::Prepare),
        "the re-drive is all prepare legs under fresh op ids"
    );
    assert!(
        sent[legs..]
            .iter()
            .zip(sent[..legs].iter())
            .all(|(retry, first)| retry.operation_id != first.operation_id),
        "every re-driven leg mints a fresh op id"
    );
}

/// A recorded `unknown` finalize is unproven, never replay-complete:
/// the next pass re-mints the leg under a fresh op id — the retry
/// series `finalize + k·legs` — and the fresh command re-runs the
/// endpoint's commit against the kept transfer. Without the retry
/// mint the recorded `unknown` replayed verbatim forever and the
/// kept bytes were never committed.
#[test]
fn a_chunked_finalize_unknown_retries_under_a_fresh_op_id() {
    let mut rig = rig("coding-chunked-unknown");
    commit_oversized_source(&mut rig);
    let seeded = seed_remote_coding(&rig, "remote-coding-chunked-unknown");
    let (driver, factory) = ScriptedFactory::up_chunked(vec![started()]);
    factory.finalize_unknown();
    let sup = remote_supervisor(&rig, driver.clone());

    // Pass 1: every leg lands, the fresh finalize answers `unknown` —
    // this pass's one wire attempt is spent and the dispatch faults
    // honestly rather than recording a verdict.
    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "a fresh unknown finalize is an unproven fault: {err:?}"
    );
    let legs = factory.sent().len();

    // Pass 2: every recorded `pending`/`unknown` is unproven, so all
    // legs re-mint fresh and re-send — the re-run finalize commits
    // `prepared` against the kept transfer, then start.
    sup.consume_requests(&rig.store, NOW).unwrap();
    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        2 * legs + 1,
        "every leg re-driven once plus the start — no verbatim replay"
    );
    let retry = &sent[2 * legs - 1];
    assert_eq!(retry.operation_kind, OperationKind::Prepare);
    assert_eq!(
        retry.payload["transfer"]["phase"].as_str(),
        Some("finalize")
    );
    assert_eq!(
        retry.operation_id,
        format!("{}:prepare:{}", seeded.request_id, 2 * legs),
        "the retry mints the next ordinal of the finalize leg's series"
    );
    assert_eq!(
        sent[2 * legs].operation_id,
        format!("{}:start:1", seeded.request_id)
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );

    // Both finalize attempts are durable: the recorded `unknown` and
    // the retry's `prepared` — the last prepare receipt is the commit.
    let ops = rig
        .store
        .transact(|tx| tx.executor_operations_for_request(&seeded.request_id))
        .unwrap();
    let prepare_receipts: Vec<String> = ops
        .iter()
        .filter(|o| o.operation_kind == OperationKind::Prepare)
        .map(|o| {
            ExecutorReceiptV1::parse(o.receipt_body.as_ref().unwrap())
                .unwrap()
                .result["status"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(
        prepare_receipts.last().map(String::as_str),
        Some("prepared"),
        "the last prepare receipt is the retried commit: {prepare_receipts:?}"
    );
    assert!(
        prepare_receipts.contains(&"unknown".to_string()),
        "the faulted attempt stays recorded: {prepare_receipts:?}"
    );
}

/// The single-leg path retries the same way: a recorded `unknown`
/// prepare is not replay-complete, so the next pass mints the next
/// ordinal (`prepare:2` — the same per-attempt fresh mint
/// `remote_verify`'s `op_counts` performs) and the fresh prepare
/// commits.
#[test]
fn an_inline_prepare_unknown_retries_under_a_fresh_op_id() {
    let rig = rig("coding-inline-unknown");
    let seeded = seed_remote_coding(&rig, "remote-coding-inline-unknown");
    let (driver, factory) = ScriptedFactory::up(vec![
        json!({"status": "unknown", "reason": "unavailable"}),
        prepared(),
        started(),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "a fresh unknown prepare is an unproven fault: {err:?}"
    );
    assert_eq!(factory.sent().len(), 1, "the single prepare leg");

    sup.consume_requests(&rig.store, NOW).unwrap();
    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        3,
        "the recorded leg replays untouched; the retry and the start cross the wire"
    );
    assert_eq!(
        sent[1].operation_id,
        format!("{}:prepare:2", seeded.request_id),
        "the retry mints the next prepare ordinal"
    );
    assert_eq!(
        sent[2].operation_id,
        format!("{}:start:1", seeded.request_id)
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
}

/// A chunk leg answered `pending` at a staged position short of the
/// bytes the leg covered — `OutOfOrder`/lost-journal truth on the
/// wire — is unproven, not progress: the pass faults, and the next
/// pass re-drives the legs under fresh op ids so the re-sent chunks
/// refill the journal. Before `pending` joined the unproven class,
/// the recorded receipt replayed verbatim and the transfer could
/// never resume mid-stream.
#[test]
fn a_chunked_gap_pending_re_drives_and_refills() {
    let mut rig = rig("coding-chunked-gap");
    commit_oversized_source(&mut rig);
    let seeded = seed_remote_coding(&rig, "remote-coding-chunked-gap");
    let (driver, factory) = ScriptedFactory::up_chunked(vec![started()]);
    factory.chunk_underreport();
    let sup = remote_supervisor(&rig, driver.clone());

    // Pass 1: the first chunk leg's `pending` reports 0 staged of
    // the covered end — a fresh underreport is this pass's spent
    // attempt, so the dispatch faults unproven.
    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "an underreported pending is unproven, not progress: {err:?}"
    );
    assert_eq!(
        factory.sent().len(),
        2,
        "declare plus the underreported chunk leg"
    );
    let sent_pass_one = 2;

    // Pass 2: recorded `pending` answers re-mint fresh, the
    // endpoint now accepts at the journaled offsets, and the
    // sequence runs to `prepared` + start.
    sup.consume_requests(&rig.store, NOW).unwrap();
    let sent = factory.sent();
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
    assert_eq!(
        sent.last().unwrap().operation_id,
        format!("{}:start:1", seeded.request_id)
    );
    // The tail is every leg re-driven once: a recorded leg's retry
    // mints the next ordinal of its series (`leg + legs`), a leg
    // first sent this pass keeps its static id.
    let n_legs = sent.len() - sent_pass_one - 1;
    for (j, c) in sent[sent_pass_one..sent.len() - 1].iter().enumerate() {
        assert_eq!(c.operation_kind, OperationKind::Prepare);
        let ordinal = if j < sent_pass_one {
            j + n_legs + 1
        } else {
            j + 1
        };
        assert_eq!(
            c.operation_id,
            format!("{}:prepare:{ordinal}", seeded.request_id)
        );
    }
}

/// The endpoint's bound-request shortcut answers `prepared` for
/// every leg once the request record is committed — a crash
/// between the endpoint's finalize commit and this pass's start
/// mint re-drives legs that all answer `prepared`. The first such
/// answer ends the prepare phase: the start mints under it, never
/// a re-drive of the remaining upload legs (which would fault on
/// `prepared` and wedge the request forever).
#[test]
fn a_committed_endpoint_answers_prepared_on_any_leg() {
    let mut rig = rig("coding-chunked-committed");
    commit_oversized_source(&mut rig);
    let seeded = seed_remote_coding(&rig, "remote-coding-chunked-committed");
    let (driver, factory) = ScriptedFactory::up_chunked(vec![started()]);
    factory.finalize_pending();
    let sup = remote_supervisor(&rig, driver.clone());

    // Pass 1: the legs land `pending`, the fresh finalize stays
    // unproven — the pass faults without a recorded verdict.
    let err = sup.consume_requests(&rig.store, NOW).unwrap_err();
    assert!(
        matches!(err, ExecError::Fault(_)),
        "a pending finalize is an unproven fault: {err:?}"
    );
    let legs = factory.sent().len();

    // The endpoint committed anyway — its finalize ran but the
    // receipt never reached this driver. Every bound leg now
    // answers `prepared` from the bound-request shortcut.
    factory.endpoint_committed();
    sup.consume_requests(&rig.store, NOW).unwrap();
    let sent = factory.sent();
    assert_eq!(
        sent.len(),
        legs + 2,
        "one fresh leg proves the commit, then the start mints — no upload re-drive"
    );
    assert_eq!(sent[legs].operation_kind, OperationKind::Prepare);
    assert_eq!(
        sent[legs].operation_id,
        format!("{}:prepare:{}", seeded.request_id, legs + 1),
        "the first unproven leg re-mints in its series"
    );
    assert_eq!(
        sent[legs + 1].operation_id,
        format!("{}:start:1", seeded.request_id)
    );
    assert_eq!(
        invocation_state(&rig.store, &seeded.request_id),
        Some(InvocationState::Prepared)
    );
}

// =====================================================================
// #650: the chunked collect pull
// =====================================================================

/// An over-bound produced collection — the inv-40 class — is
/// undeliverable as one receipt, but an endpoint declaring
/// `chunked_collect` serves it as a §6 pull: `declare` names the
/// manifest over the durable record, `chunk` legs fill the
/// coordinator's journaled transfer store, `finalize` seals it, and
/// the materialize → quarantine → acknowledge tail runs exactly like
/// the inline arm — same artifact claim, same `Exited`/`WorkerReport`
/// facts, same acknowledged row.
#[test]
fn an_over_bound_collection_delivers_by_chunked_pull() {
    let rig = rig("chunked-collect");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "cc",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    // Past the 737,280-byte inline collect budget — the durable
    // record itself is well inside the launch's 64 MiB output bound.
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);

    // Pass 1 proves the writer gone; pass 2 runs the inline collect
    // (incomplete) then the pull's declare/chunk/finalize legs and
    // the acknowledge — one sweep, as the recorded series mints them.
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
    let sent = factory.sent();
    let kinds: Vec<OperationKind> = sent.iter().map(|c| c.operation_kind).collect();
    assert_eq!(
        &kinds[..3],
        &[
            OperationKind::Prepare,
            OperationKind::Start,
            OperationKind::Observe
        ]
    );
    assert_eq!(kinds.last(), Some(&OperationKind::Acknowledge));
    let collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    assert!(
        collects[0].payload.get("transfer").is_none(),
        "the first collect op is the bare inline form"
    );
    assert_eq!(collects[1].payload["transfer"]["phase"], "declare");
    let chunk_legs = &collects[2..collects.len() - 1];
    assert!(
        chunk_legs.len() >= 3,
        "an 800 KiB member pulls in several bounded legs: {}",
        chunk_legs.len()
    );
    for leg in chunk_legs {
        let transfer = &leg.payload["transfer"];
        assert_eq!(transfer["phase"], "chunk");
        assert!(transfer["transfer_id"].is_string());
        assert!(transfer["collection_id"].is_string());
        assert!(transfer["item_id"].is_string());
        assert!(transfer["offset"].is_u64());
        assert!(transfer["bytes"].is_u64());
    }
    let finalize = collects.last().expect("finalize leg");
    assert_eq!(finalize.payload["transfer"]["phase"], "finalize");
    assert!(finalize.payload["transfer"]["manifest"].is_object());

    // The downstream tail is the inline arm verbatim: the produced
    // commit claims the artifact ref, the exit-code-bearing proof
    // lands, and the signed report classifies.
    let artifact_id = format!("{}/artifact.json", invocation.id.0);
    assert_eq!(
        git(
            &rig.handoff_repo,
            &["rev-parse", &handoff::artifact_ref(&artifact_id)]
        ),
        product.produced,
        "the artifact ref resolves to the pulled collection's produced commit"
    );
    assert_eq!(
        artifact_facts(&rig.store, &seeded.execution_id),
        vec![ArtifactFact::Present {
            digest: sha256_hex("artifact-v1", &manifest),
        }],
    );
    assert_eq!(exit_facts(&rig.store, &seeded.execution_id), vec![Some(0)]);
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()]
    );
}

/// A chunk leg faulted on the wire is a recorded-but-unreceipted op:
/// the next pass resends the identical recorded command — never a
/// re-mint — and the walk's journaled position decides what is still
/// owed, so the resume completes with the receipted legs replayed
/// verbatim.
#[test]
fn a_chunked_collect_resume_resends_the_recorded_leg() {
    let rig = rig("chunked-collect-resume");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect-resume");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "ccr",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);
    // The first chunk leg of the pull faults on the wire — sent,
    // never receipted.
    factory.collect_chunk_fault();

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

    // The inline collect, the declare, and the faulted chunk leg are
    // recorded — the last still unreceipted, no collection row yet.
    let recorded = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect::<Vec<_>>();
    assert_eq!(recorded.len(), 3, "inline + declare + the faulted leg");
    assert!(
        recorded[2].receipt_body.is_none(),
        "the faulted leg committed without a receipt"
    );
    assert_eq!(collection_state(&rig.store, &seeded.request_id), None);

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
    // The resent leg is the recorded command byte-for-byte — the
    // same operation id and command digest cross the wire twice.
    let sent = factory.sent();
    let collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    let mut seen = BTreeSet::new();
    let duplicated: Vec<&&ExecutorCommandV1> = collects
        .iter()
        .filter(|c| !seen.insert(c.operation_id.clone()))
        .collect();
    assert_eq!(duplicated.len(), 1, "exactly one leg re-sent");
    let resent: Vec<&&ExecutorCommandV1> = collects
        .iter()
        .filter(|c| c.operation_id == duplicated[0].operation_id)
        .collect();
    assert_eq!(resent.len(), 2);
    assert_eq!(resent[0].command_digest, resent[1].command_digest);
    assert_eq!(
        resent[0].payload["transfer"]["phase"].as_str(),
        Some("chunk"),
        "the faulted leg is the resent one"
    );
}

/// A chunk leg answered `unknown` is a receipted-but-unproven answer:
/// the pass ends on the bounded fault with every collect op
/// receipted, and the next pass must resume the recorded pull — the
/// skipped `unknown` leg's retry mints at the series end under the
/// same payload — never re-mint the bare inline form, whose
/// `incomplete` the walk would seal as a terminal `limit_exceeded`
/// over a deliverable collection.
#[test]
fn a_chunked_collect_resume_after_an_unproven_leg() {
    let rig = rig("chunked-collect-unknown-resume");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect-unknown-resume");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "ccu",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);
    // The first chunk leg answers `unknown` — a recorded receipt,
    // so the halted pass leaves every collect op receipted.
    factory.collect_chunk_unknown();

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

    // The halted walk minted the `unknown` leg but no collection row.
    let recorded = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect::<Vec<_>>();
    assert_eq!(recorded.len(), 3, "inline + declare + the unproven leg");
    assert!(
        recorded.iter().all(|o| o.receipt_body.is_some()),
        "every leg receipted — the resume is journaled state alone"
    );
    assert_eq!(collection_state(&rig.store, &seeded.request_id), None);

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
    // The resumed pass minted transfer legs only — never a second
    // bare collect whose `incomplete` would seal the pull.
    let sent = factory.sent();
    let collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    assert!(
        collects
            .iter()
            .skip(1)
            .all(|c| c.payload.get("transfer").is_some()),
        "every collect after the inline probe is a transfer leg"
    );
    let retried = collects
        .iter()
        .filter(|c| {
            c.payload["transfer"]["phase"].as_str() == Some("chunk")
                && c.payload["transfer"]["item_id"].as_str() == Some("handoff.json")
        })
        .count();
    assert_eq!(
        retried, 2,
        "the unproven first slice is re-pulled under a fresh op id"
    );
}

/// A fault mid-pull — after the journal already holds accepted
/// bytes — is the resume the journaled store exists for: the next
/// pass drains the recorded legs in position order, their durable
/// receipts re-verify against the staged ranges as `Replayed`, the
/// unreceipted faulted leg resends byte-identical, and only the
/// slices the journal still owes mint fresh legs.
#[test]
fn a_chunked_collect_resume_over_journaled_progress() {
    let rig = rig("chunked-collect-resume-progress");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect-resume-progress");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "ccp",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);
    // The first chunk leg stages; the second faults on the wire —
    // the journal holds accepted bytes when the pass halts.
    factory.collect_chunk_fault_after(1);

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

    // inline + declare + the staged leg + the faulted leg — the
    // fault committed its op without a receipt, no collection row.
    let recorded = ops(&rig.store, &seeded.request_id)
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect::<Vec<_>>();
    assert_eq!(recorded.len(), 4, "inline + declare + staged + faulted");
    assert!(
        recorded[3].receipt_body.is_none(),
        "the faulted leg committed without a receipt"
    );
    assert!(
        recorded[2].receipt_body.is_some(),
        "the staged leg's receipt is durable"
    );
    assert_eq!(collection_state(&rig.store, &seeded.request_id), None);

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
    let sent = factory.sent();
    let collects: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Collect)
        .collect();
    // The declare leg crossed the wire once — the resume replays its
    // recorded receipt rather than re-minting the walk.
    let declare_legs = collects
        .iter()
        .filter(|c| c.payload["transfer"]["phase"].as_str() == Some("declare"))
        .count();
    assert_eq!(
        declare_legs, 1,
        "the declare receipt replays, never re-sends"
    );
    // The journaled first slice never re-crosses the wire either —
    // its recorded receipt re-verifies against the staged range.
    let staged_legs = collects
        .iter()
        .filter(|c| {
            c.payload["transfer"]["phase"].as_str() == Some("chunk")
                && c.payload["transfer"]["item_id"].as_str() == Some("handoff.json")
        })
        .count();
    assert_eq!(staged_legs, 1, "the journaled slice is never re-served");
    // The faulted leg is the single re-send — byte-identical.
    let mut seen = BTreeSet::new();
    let duplicated: Vec<&&ExecutorCommandV1> = collects
        .iter()
        .filter(|c| !seen.insert(c.operation_id.clone()))
        .collect();
    assert_eq!(duplicated.len(), 1, "exactly one leg re-sent");
    let resent: Vec<&&ExecutorCommandV1> = collects
        .iter()
        .filter(|c| c.operation_id == duplicated[0].operation_id)
        .collect();
    assert_eq!(resent.len(), 2);
    assert_eq!(resent[0].command_digest, resent[1].command_digest);
    assert_eq!(
        resent[0].payload["transfer"]["phase"].as_str(),
        Some("chunk"),
        "the faulted leg is the resent one"
    );
}

/// A leg answered `invalid{conflicting_replay}` — the endpoint's
/// verdict for a foreign transfer/collection id — names durable
/// state divergence, not an undeliverable collection: the walk
/// fences `conflicting_replay` instead of sealing a terminal
/// `collection_invalid` row over a pull the endpoint never served.
#[test]
fn a_conflicting_collect_leg_fences_instead_of_sealing() {
    let rig = rig("chunked-collect-conflict");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect-conflict");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "ccc",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
    ]);
    // The declare leg answers the divergence verdict — a foreign
    // transfer/collection id or a manifest that does not re-derive.
    factory.collect_declare_answer(json!({
        "status": "invalid",
        "reason": "conflicting_replay",
    }));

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

    // The fence, not the seal: no terminal collection row, no
    // resolved report slot — the cursor freezes the request.
    assert_eq!(
        fenced_class(&rig.store, &seeded.request_id).as_deref(),
        Some("conflicting_replay"),
        "a conflicting_replay answer fences the request"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "no terminal row seals over an unserved pull"
    );
    assert!(
        report_classifications(&rig.store, &seeded.execution_id).is_empty(),
        "the report slot stays unresolved under the fence"
    );
    // A fenced request is frozen — the next pass mints and sends
    // nothing for it.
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
        factory.sent().len(),
        sent_before,
        "a fenced request sends nothing"
    );
}

/// The same `invalid{conflicting_replay}` verdict reaching the
/// coordinator on a *resent* leg — an op faulted on the wire in one
/// pass and replayed verbatim in the next — enters through
/// `drive_collection`'s own status match, not the walk's refusal
/// arm: the fence is the disposition on every path the verdict can
/// arrive by (#650).
#[test]
fn a_conflicting_replay_on_a_resent_leg_fences() {
    let rig = rig("chunked-collect-conflict-resend");
    let seeded = seed_remote_coding(&rig, "remote-chunked-collect-conflict-resend");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "ccx",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
    ]);
    // The first chunk leg faults on the wire — recorded without a
    // receipt — and its verbatim resend next pass answers the
    // divergence verdict.
    factory.collect_chunk_fault();
    factory.collect_chunk_answer(json!({
        "status": "invalid",
        "reason": "conflicting_replay",
    }));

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
    assert_eq!(collection_state(&rig.store, &seeded.request_id), None);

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
        fenced_class(&rig.store, &seeded.request_id).as_deref(),
        Some("conflicting_replay"),
        "a conflicting_replay answer on a resent leg fences the request"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "no terminal row seals over an unserved pull"
    );
    assert!(
        report_classifications(&rig.store, &seeded.execution_id).is_empty(),
        "the report slot stays unresolved under the fence"
    );
}

/// A `pending` collect answer is only a transfer leg's word — on an
/// endpoint that never declared `chunked_collect` it is out of
/// vocabulary: the pass counts a bounded fault and mints nothing
/// rather than sending `transfer` members the endpoint's declared
/// capabilities never licensed (#650, fail-closed both ways).
#[test]
fn a_pending_collect_on_a_non_capable_endpoint_mints_no_transfer_legs() {
    let rig = rig("collect-pending-no-cap");
    let seeded = seed_remote_coding(&rig, "remote-collect-pending-no-cap");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    // A wire-valid `pending` — the bare collect answering a transfer
    // leg's status on an endpoint that never declared the mechanism.
    factory.feed(vec![json!({
        "status": "pending",
        "transfer_id": "tr-x",
        "next_offset": 0,
    })]);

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

    assert_eq!(collection_state(&rig.store, &seeded.request_id), None);
    assert!(
        factory
            .sent()
            .iter()
            .all(|c| c.payload.get("transfer").is_none()),
        "no transfer member crosses to an endpoint without chunked_collect"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(
        cursor.consecutive_faults, 1,
        "the out-of-vocabulary answer counts a bounded fault"
    );
    assert_eq!(cursor.fenced_class, None);
}

/// An endpoint that does not declare `chunked_collect` never sees a
/// `transfer` member — the `limit_exceeded` collect stays on the
/// closed inline vocabulary, seals the terminal `invalid` row, and
/// the produced-but-undeliverable report pauses the Execution for
/// operator repair instead of parking `waiting|reconciliation` on a
/// capacity slot it could never fill (the inv-40 wedge, #650).
#[test]
fn a_limit_exceeded_collect_without_the_capability_pauses_for_repair() {
    let rig = rig("collect-no-cap");
    let seeded = seed_remote_coding(&rig, "remote-collect-no-cap");
    let (driver, factory) =
        ScriptedFactory::up(vec![prepared(), started(), stopped_exited(INCARNATION, 0)]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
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

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("limit_exceeded"));
    assert_eq!(row.state, ExecutorCollectionState::Invalid);
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Invalid { reasons: [\"limit_exceeded\"] }".to_string()],
        "the report slot resolves to the row's own class"
    );
    // No transfer member ever crosses the wire to an endpoint that
    // did not declare the capability — the extension fails closed.
    assert!(
        factory
            .sent()
            .iter()
            .all(|c| c.payload.get("transfer").is_none()),
        "an endpoint without chunked_collect sees no transfer member"
    );
    let execution = rig
        .store
        .transact(|tx| tx.execution(&seeded.execution_id))
        .unwrap()
        .expect("execution row");
    assert_eq!(
        execution.state,
        ExecutionState::Paused,
        "the Execution pauses for repair, never parks waiting|reconciliation"
    );
    assert_eq!(
        execution.repair_prerequisites,
        vec![RepairPrerequisite::OperatorDecision]
    );
    assert_eq!(
        execution.pause_reason.as_deref(),
        Some("produced collection exceeded the deliverable bound; operator repair required")
    );
}

/// The pull's scratch trees are live only while the request's collect
/// question is open: once the row is Acknowledged and the report slot
/// has landed, the next pass reclaims both `remote-collect` trees for
/// the request — and any tree no live request names.
#[test]
fn a_finished_collect_reclaims_its_scratch_trees() {
    let rig = rig("collect-sweep");
    let seeded = seed_remote_coding(&rig, "remote-collect-sweep");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "cs",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", vec![7u8; 900_000], "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);

    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged)
    );

    let key = workloop_exec::isolation::sanitize_key(&seeded.request_id);
    let collect_dir = rig.scratch.join("remote-collect").join(&key);
    let transfer_dir = rig.scratch.join("remote-collect-transfer").join(&key);
    assert!(
        transfer_dir.is_dir(),
        "the pass that closed the drive still sees the request's pending slot"
    );
    // A tree no live request names is foreign residue under a wholly
    // owned container — reclaimed alongside the finished request's.
    let stray = rig
        .scratch
        .join("remote-collect-transfer")
        .join("req-stray");
    std::fs::create_dir_all(&stray).unwrap();

    drive();

    assert!(
        !collect_dir.exists() && !transfer_dir.exists() && !stray.exists(),
        "the closed drive's trees are reclaimed on the next pass"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "reclaim never disturbs the durable row"
    );
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()]
    );
}

/// A remote-verification chunked pull journals into the same
/// `remote-collect-transfer` container the sweep owns, keyed by
/// verification id — the keep set covers every non-terminal run, so a
/// reconcile pass never reclaims an in-flight pull's staged prefix
/// mid-resume (#658). Verification only runs on *acknowledged*
/// handoffs, so the keep is derived from the live run set itself,
/// never from the incomplete-handoff scan.
#[test]
fn a_live_verify_pull_journal_survives_the_collect_sweep() {
    let rig = rig("verify-journal-sweep");
    let (driver, _factory) = ScriptedFactory::up_collect_chunked(vec![]);
    let artifact_id = "inv-verify/artifact.json".to_string();
    let verification_id = format!("verify/{artifact_id}");
    let verify_run = |phase: &str, seq: i64| VerificationRunRecord {
        verification_id: verification_id.clone(),
        artifact_id: artifact_id.clone(),
        endpoint_id: "exec-a".into(),
        bound_incarnation_id: INCARNATION.into(),
        endpoint_identity_digest: "e".repeat(64),
        protocol_version: EXECUTOR_PROTOCOL_V1.into(),
        capabilities_digest: "0".repeat(64),
        launch_config_digest: "0".repeat(64),
        request_digest: "0".repeat(64),
        deadline_unix_seconds: NOW + 3600,
        phase: phase.into(),
        stop_intent: true,
        collection_body: None,
        collection_digest: None,
        detail: Some(r#"{"collect_pull":true}"#.into()),
        updated_seq: seq,
    };
    let (work_id, execution_id, request_id) = admit(&rig.store, "verify-journal");
    let run_seq = rig
        .store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-verify".into()),
                    request_id: request_id.clone(),
                    execution_id: execution_id.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })?;
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: request_id.clone(),
            })?;
            let handoff_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: artifact_id.clone(),
                    invocation_id: InvocationId("inv-verify".into()),
                    request_id: request_id.clone(),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    base: "b".repeat(40),
                    produced: Some("p".repeat(40)),
                    manifest_digest: Some("ab".repeat(32)),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: handoff_seq,
                },
                expected_seq: 0,
            })?;
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertVerificationRun {
                run: verify_run("stopping", seq),
                expected_seq: 0,
            })?;
            Ok(seq)
        })
        .unwrap();
    // The staged prefix a faulted pass journaled — the resume depends
    // on it outliving any reconcile pass while the run stays open.
    let journal = rig
        .scratch
        .join("remote-collect-transfer")
        .join(workloop_exec::isolation::sanitize_key(&verification_id));
    std::fs::create_dir_all(journal.join("items")).unwrap();
    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();
    assert!(
        journal.is_dir(),
        "an in-flight verify pull's journal survives the reconcile sweep"
    );
    // The run's terminal row releases the staging — the next pass
    // reclaims it under the same lifecycle a finished request gets.
    rig.store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertVerificationRun {
                run: verify_run("acknowledged", seq),
                expected_seq: run_seq,
            })
        })
        .unwrap();
    drive();
    assert!(
        !journal.exists(),
        "a terminal run's journal is reclaimed on the next pass"
    );
}

/// A declared manifest whose serving granularity implies more legs
/// than the receiver's op bound is a deterministic `limit_exceeded`
/// — produced-but-undeliverable, pausing for repair — never a
/// million-leg wedge on the shared session.
#[test]
fn a_degenerate_chunk_size_seals_limit_exceeded() {
    let rig = rig("collect-degenerate-chunk");
    let seeded = seed_remote_coding(&rig, "remote-collect-degenerate");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest_req = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "dg",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest_req)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    let big_log: Vec<u8> = (0..900_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log.clone(), "out/runtime.log"),
        ],
    );
    // The endpoint declares a wire-valid but degenerate manifest:
    // chunk_size 1 implies ~1.2M recorded legs for this collection.
    let degenerate = ExecutorTransferV1::declared(
        format!("tr-out-{}", seeded.request_id),
        "col-1",
        1,
        vec![
            TransferItemV1 {
                item_id: "handoff.json".into(),
                path: "handoff.json".into(),
                bytes: product.handoff.len() as u64,
                digest: item_content_digest(&product.handoff),
            },
            TransferItemV1 {
                item_id: "runtime.log".into(),
                path: "runtime.log".into(),
                bytes: big_log.len() as u64,
                digest: item_content_digest(&big_log),
            },
        ],
    )
    .expect("degenerate manifest still parses");
    factory.collect_declare_answer(json!({
        "status": "pending",
        "transfer_id": degenerate.transfer_id,
        "next_offset": 0,
        "manifest": serde_json::to_value(&degenerate).unwrap(),
    }));
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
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

    let row = collection_row(&rig.store, &seeded.request_id);
    assert_eq!(row.invalid_reason.as_deref(), Some("limit_exceeded"));
    assert_eq!(row.state, ExecutorCollectionState::Invalid);
    // No chunk leg ever mints against the degenerate declaration.
    assert!(
        factory
            .sent()
            .iter()
            .all(|c| c.payload["transfer"]["phase"] != "chunk"),
        "a manifest over the leg bound mints no chunk ops"
    );
    let execution = rig
        .store
        .transact(|tx| tx.execution(&seeded.execution_id))
        .unwrap()
        .expect("execution row");
    assert_eq!(
        execution.state,
        ExecutionState::Paused,
        "the undeliverable collection pauses for repair"
    );
}

/// One pass issues at most MAX_COLLECT_OPS_PER_PASS legs for one
/// request — a collection whose pull needs more spans passes over
/// journaled progress instead of holding the shared session.
#[test]
fn a_large_pull_spreads_its_legs_across_passes() {
    let rig = rig("collect-leg-cap");
    let seeded = seed_remote_coding(&rig, "remote-collect-leg-cap");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);

    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "lc",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    // declare + 4 log chunks + 3 small items + finalize = 9 legs —
    // one over the per-pass bound.
    let big_log: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", big_log, "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
        acknowledged(),
    ]);

    let collect_legs = |factory: &ScriptedFactory| -> usize {
        factory
            .sent()
            .iter()
            .filter(|c| {
                c.operation_kind == OperationKind::Collect && c.payload.get("transfer").is_some()
            })
            .count()
    };
    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();

    assert_eq!(
        collect_legs(&factory),
        8,
        "the pull stops at the per-pass leg bound"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "the collection is still open mid-pull"
    );

    drive();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "the journaled resume finishes the pull on the next pass"
    );
    assert_eq!(collect_legs(&factory), 9);
    assert_eq!(
        report_classifications(&rig.store, &seeded.execution_id),
        vec!["Success".to_string()]
    );
}

/// Capability honesty is per session (#650): a pull in flight under
/// `chunked_collect` that loses the capability on the next session
/// never resends its recorded `transfer` legs — the reconcile replay
/// stage skips them and the collect drive counts a bounded fault, so
/// an unlicensed extension op never crosses the wire and the request
/// settles by the bounded-fault path, never an infinite wedge.
#[test]
fn a_dropped_collect_capability_never_sees_a_recorded_leg() {
    let rig = rig("collect-cap-drop");
    let seeded = seed_remote_coding(&rig, "remote-collect-cap-drop");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "cd",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", vec![9u8; 900_000], "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
    ]);
    // The first chunk leg serves; the second drops on the wire — a
    // recorded transfer leg stays unreceipted for the next pass.
    factory.collect_chunk_fault_after(1);

    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();
    let sent_before = factory.sent().len();
    let faults_before = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .map(|c| c.consecutive_faults)
        .unwrap_or(0);
    assert!(
        factory
            .sent()
            .iter()
            .any(|c| c.payload["transfer"]["phase"] == "chunk"),
        "the pull is in flight with a recorded leg"
    );

    // The next session no longer advertises chunked_collect.
    factory.drop_collect_capability();
    drive();

    let new_sends = &factory.sent()[sent_before..];
    assert!(
        new_sends
            .iter()
            .all(|c| c.payload.get("transfer").is_none()),
        "no transfer member crosses to a session that dropped the capability"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert!(
        cursor.consecutive_faults > faults_before,
        "the held-back resend counts a bounded fault"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "no terminal verdict lands on a withheld resend"
    );

    // Recovery contract: the capability returning resumes the pull
    // exactly where the journal left it.
    factory.shared.lock().unwrap().collect_capable = true;
    factory.feed(vec![acknowledged()]);
    drive();
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "the pull resumes and completes once the capability returns"
    );
}

/// The same held-back resend under a capability that never returns:
/// every gated pass counts one unproductive step and the durable
/// budget's bound emits the `unanswerable` fence — the request
/// settles as an operator attention instead of wedging the pending
/// set forever (#650).
#[test]
fn a_permanently_dropped_collect_capability_fences_unanswerable() {
    let rig = rig("collect-cap-drop-fence");
    let seeded = seed_remote_coding(&rig, "remote-collect-cap-drop-fence");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "cd",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", vec![9u8; 900_000], "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
    ]);
    factory.collect_chunk_fault_after(1);

    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();

    factory.drop_collect_capability();
    let sent_before = factory.sent().len();
    // One pass counts the gated resend; the bounded budget fences on
    // the next — the pull never reaches an unlicensed session and
    // never wedges the pending set.
    drive();
    drive();

    assert!(
        factory.sent()[sent_before..]
            .iter()
            .all(|c| c.payload.get("transfer").is_none()),
        "no transfer member crosses to a session that dropped the capability"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert_eq!(
        cursor.fenced_class.as_deref(),
        Some("unanswerable"),
        "the bounded budget fences the capability-gated pull"
    );
    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "a withheld resend seals no collection verdict"
    );
}

/// A served chunk that violates its own declared manifest — a body
/// whose length disagrees with the header — is the wire's unproven
/// outcome: a bounded fault, never the terminal `limit_exceeded`
/// verdict a legitimately over-bound collection seals (#650).
#[test]
fn a_manifest_violating_chunk_faults_instead_of_sealing() {
    let rig = rig("collect-bad-chunk");
    let seeded = seed_remote_coding(&rig, "remote-collect-bad-chunk");
    let (driver, factory) = ScriptedFactory::up_collect_chunked(vec![
        prepared(),
        started(),
        stopped_exited(INCARNATION, 0),
    ]);
    let sup = remote_supervisor(&rig, driver.clone());

    sup.consume_requests(&rig.store, NOW).unwrap();
    let invocation = invocation_for(&rig.store, &seeded.request_id).unwrap();
    let wire = wire_request(&rig.store, &seeded.request_id);
    let manifest = bound_manifest(&wire);
    let product = endpoint_produce(
        &rig,
        "bc",
        &wire,
        &[("src/change.txt", b"changed\n")],
        &[("artifact.json", &manifest)],
    );
    let report = worker_report(
        &seeded.request_id,
        &invocation.id.0,
        &wire.request_digest,
        "coding",
        "success",
        "completed",
        Some(&product.produced),
    );
    factory.stage_collection(
        "col-1",
        vec![
            ("handoff.json", product.handoff.clone(), "out/handoff.json"),
            ("objects.bundle", product.bundle.clone(), "git:bundle"),
            ("report.json", report.clone(), "out/report.json"),
            ("runtime.log", vec![9u8; 900_000], "out/runtime.log"),
        ],
    );
    factory.feed(vec![
        json!({"status": "incomplete", "reason": "limit_exceeded"}),
    ]);
    // The first chunk leg's answer is wire-valid but self-violating:
    // the header declares the requested slice while the body carries
    // one byte fewer — `accept_chunk`'s LimitExceeded is this case,
    // not an over-bound extent.
    let first = &product.handoff;
    let chunk = ExecutorChunkV1::new(
        format!("tr-out-{}", seeded.request_id),
        "col-1",
        "handoff.json",
        0,
        first,
    );
    factory.collect_chunk_answer(json!({
        "status": "pending",
        "transfer_id": chunk.transfer_id,
        "next_offset": first.len() as u64,
        "chunk": serde_json::to_value(&chunk).unwrap(),
        "data_b64": b64(&first[..first.len() - 1]),
    }));

    let drive = || {
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            NOW,
        )
        .unwrap();
    };
    drive();
    drive();

    assert_eq!(
        collection_state(&rig.store, &seeded.request_id),
        None,
        "a violating chunk records no terminal verdict"
    );
    let cursor = rig
        .store
        .transact(|tx| tx.executor_reconcile(&seeded.request_id))
        .unwrap()
        .expect("reconcile cursor");
    assert!(
        cursor.consecutive_faults >= 1,
        "the unproven answer counts a bounded fault"
    );
    let execution = rig
        .store
        .transact(|tx| tx.execution(&seeded.execution_id))
        .unwrap()
        .expect("execution row");
    assert_ne!(
        execution.state,
        ExecutionState::Paused,
        "no RepairPause: nothing terminal was recorded"
    );
}
