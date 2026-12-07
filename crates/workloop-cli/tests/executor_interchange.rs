//! Executor/Worker interchange conformance suite (#384,
//! `docs/executor-conformance-matrix.md`): one common scenario table
//! proves the executor/Worker boundary interchangeable across local
//! and remote placement and across two independent Worker
//! implementations — the public reference Worker
//! (`workloop-fixture-worker`) and the deterministic contract Worker
//! (`workloop-contract-worker`, a separate implementation of the same
//! request/report/handoff wire shapes).
//!
//! Every row runs the normal driver against real child processes:
//! local rows through the supervisor's posix port, remote rows through
//! `ProtocolDriver` → `RemoteSessionFactory` → `RemoteExecutor` →
//! `ExecutorService` over a unix-socket pair — the deployed SSH
//! forced-command's local twin, session-auth handshake and hello
//! included. No shared directory ever carries an artifact: the
//! coordinator and endpoint state roots are disjoint trees, and
//! produced output crosses only inside `collect` receipts (git object
//! bundles plus `out/` members). Worker identity lives exclusively in
//! `worker_argv` configuration on each side — seeded requests carry
//! no `adapter_binding`, and the scenario functions below carry no
//! adapter-name branch.
//!
//! Claim classes (`docs/executor-conformance-matrix.md`): remote
//! read-only rows are *live* claims — they run everywhere, and the
//! signature they record is the endpoint's honest `capability_missing`
//! `prepare` refusal under the sandbox-less fixture profile; every
//! other row is a *fixture* claim runnable anywhere git and a posix
//! spawn exist.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::executor::{
    EXECUTOR_PROTOCOL_V1, ExecutorCollectionState, ExecutorCommandV1, ExecutorLimits,
    ExecutorOperation, ExecutorReceiptV1, OperationKind, endpoint_identity_digest,
};
use workloop_core::identity::*;
use workloop_core::observation::{
    ArtifactFact, BranchState, HostActionStatus, NormalizedEffectFact, Observation,
    ObservationFact, ProcessStateFact,
};
use workloop_core::placement::{BoundEndpoint, PlacementBinding, PlacementTarget};
use workloop_core::store::{Effect, HostAction, HostActionIntent, Store};
use workloop_core::work::{
    HostTemplate, WorkloopConfig, admit_queued, handle_command, handle_observation,
};
use workloop_exec::bodies::BodyStore;
use workloop_exec::handoff::{self, HandoffLayout};
use workloop_exec::remote_dispatch::RemoteDispatchError;
use workloop_exec::remote_driver::{
    ProtocolDriver, RemoteSessionFactory, RemoteSweepEnv, drive_remote,
};
use workloop_exec::remote_reconcile::{CredentialDeliveryOutcome, RemoteTransport, TransportError};
use workloop_exec::remote_verify::RemoteVerifyDrive;
use workloop_exec::request_v2::{InvariantSetConfig, V2BudgetBounds, V2Dispatch};
use workloop_exec::supervisor::{PosixProcessControl, Supervisor};
use workloop_exec::workspace::RepositorySource;
use workloop_executor::adapter::RemoteExecutor;
use workloop_executor::config::{CoordinatorEndpoint, EndpointConfig, VerificationConfig};
use workloop_executor::service::ExecutorService;
use workloop_executor::state::EndpointState;
use workloop_store::sqlite::SqliteStore;

const INSTALLATION: &str = "inst-interchange";
const ENDPOINT_ID: &str = "executor-a";
const ENDPOINT_B_ID: &str = "executor-b";
const ENDPOINT_CRED: &[u8] = b"endpoint-credential-interchange";
const COORDINATOR_CRED: &[u8] = b"coordinator-credential-interchange";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------
// Rig: coordinator-side roots plus a git source mirror and an artifact
// store — the same durable shape the scripted remote suites seed.
// ---------------------------------------------------------------------

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "taisan-interchange-{tag}-{}-{}",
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

/// The verify-drive bounds: a larger item ceiling because the verify
/// bundle carries the produced closure plus the environment report.
fn verify_limits() -> ExecutorLimits {
    ExecutorLimits {
        max_input_bytes: 64 * 1024 * 1024,
        max_output_bytes: 64 * 1024 * 1024,
        max_item_count: 4096,
        operation_timeout_ms: 120_000,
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

// ---------------------------------------------------------------------
// Worker identity — every name below is configuration, never a suite
// branch: the static check `common_suite_source_has_no_adapter_name_
// branch` fails if any row body reaches for these values.
// ---------------------------------------------------------------------

// ---- adapter identity boundary
/// One bound Worker implementation: the adapter identity is a binary
/// path plus the unchanged `--wire v2` flag — the only data the suite
/// varies per implementation. A third implementation joins by appending
/// one line here; nothing else changes.
struct WorkerImpl {
    id: &'static str,
    bin: &'static str,
}

const WORKER_IMPLS: &[WorkerImpl] = &[
    WorkerImpl {
        id: "workloop-fixture-worker",
        bin: "../../target/debug/workloop-fixture-worker",
    },
    WorkerImpl {
        id: "workloop-contract-worker",
        bin: "../../target/debug/workloop-contract-worker",
    },
];

fn impl_bin(imp: &WorkerImpl) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(imp.bin)
        .to_string_lossy()
        .into_owned()
}

/// The supervisor's local `worker_argv` for one bound implementation:
/// `--git-commit` is the local produced-commit flag — read-only roles
/// skip it inside the worker, so one argv serves every local row.
fn local_worker_argv(imp: &WorkerImpl) -> Vec<String> {
    vec![
        impl_bin(imp),
        "clean-exit".into(),
        "--wire".into(),
        "v2".into(),
        "--git-commit".into(),
    ]
}

/// The endpoint's `worker_argv` for one bound implementation: the
/// endpoint appends `run --request --out` itself, so the configured
/// argv carries the binary, mode, and wire flag — the contract
/// worker's parser requires an explicit mode positional.
fn endpoint_worker_argv(imp: &WorkerImpl) -> Vec<String> {
    vec![
        impl_bin(imp),
        "clean-exit".into(),
        "--wire".into(),
        "v2".into(),
    ]
}

/// A resident-writer variant of the endpoint argv — the stop-proof
/// row's bound shape.
fn endpoint_hang_argv(imp: &WorkerImpl) -> Vec<String> {
    vec![impl_bin(imp), "hang".into(), "--wire".into(), "v2".into()]
}

/// A no-artifact variant of the endpoint argv — the partial-output
/// row's bound shape.
fn endpoint_no_artifact_argv(imp: &WorkerImpl) -> Vec<String> {
    vec![
        impl_bin(imp),
        "exit-no-artifact".into(),
        "--wire".into(),
        "v2".into(),
    ]
}
// ---- end adapter identity boundary

// ---------------------------------------------------------------------
// The real endpoint: `ExecutorService` over a unix socket, real
// process table, real state root on a disjoint filesystem tree.
// ---------------------------------------------------------------------

fn credential_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

struct Endpoint {
    state_root: PathBuf,
    socket: PathBuf,
    endpoint_cred: PathBuf,
    coordinator_cred: PathBuf,
    worker_argv: Vec<String>,
    profile_id: String,
    verification: Option<VerificationConfig>,
    worker_model_api_hosts: Vec<String>,
    stop: Arc<AtomicBool>,
    service: Arc<ExecutorService>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Endpoint {
    fn endpoint_config(&self) -> EndpointConfig {
        EndpointConfig {
            installation_id: INSTALLATION.into(),
            endpoint_id: self.endpoint_id().into(),
            state_root: self.state_root.clone(),
            socket_path: self.socket.clone(),
            endpoint_credential_file: self.endpoint_cred.clone(),
            coordinator_credential_file: self.coordinator_cred.clone(),
            worker_argv: self.worker_argv.clone(),
            isolation_profile_id: self.profile_id.clone(),
            supported_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
            max_clock_offset_ms: 0,
            max_one_way_delay_ms: 0,
            max_state_bytes: 256 * 1024 * 1024,
            verification: self.verification.clone(),
            worker_model_api_hosts: self.worker_model_api_hosts.clone(),
        }
    }

    fn endpoint_id(&self) -> &str {
        self.socket
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("socket names the endpoint")
    }

    /// The request-side endpoint descriptor: credential *references*
    /// only — the values resolve through the `file:` provider at
    /// session open, exactly as deployed configuration resolves them.
    fn bound(&self) -> BoundEndpoint {
        BoundEndpoint {
            installation_id: INSTALLATION.into(),
            endpoint_id: self.endpoint_id().into(),
            kind: "ssh".into(),
            host: "executor.internal".into(),
            port: 22,
            expected_identity_digest: endpoint_identity_digest(ENDPOINT_CRED),
            endpoint_credential_ref: format!("file:{}", self.endpoint_cred.display()),
            coordinator_credential_ref: format!("file:{}", self.coordinator_cred.display()),
            allowed_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
        }
    }

    fn state(&self) -> EndpointState {
        EndpointState::open(self.state_root.clone()).expect("endpoint state")
    }

    /// A fresh boot of the same configured endpoint: a new
    /// incarnation over the same state root — the endpoint-side
    /// restart case the fencing contract covers.
    fn reboot(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.stop = Arc::new(AtomicBool::new(false));
        self.service =
            Arc::new(ExecutorService::boot(self.endpoint_config()).expect("endpoint reboots"));
        let service = self.service.clone();
        let sock = self.socket.clone();
        let stop = self.stop.clone();
        self.thread = Some(std::thread::spawn(move || {
            let _ = service.serve_unix(&sock, stop);
        }));
        wait_for_socket(&self.socket);
    }

    /// A config-only re-bind: the endpoint keeps identity, state root,
    /// and credentials; only `worker_argv`/profile/verification change
    /// — the executor's Worker-swap knob the matrix exercises.
    fn rebind(&mut self, worker_argv: Vec<String>) {
        self.worker_argv = worker_argv;
        self.reboot();
    }

    /// The durable request dir after collection — absent bodies prove
    /// acknowledgement reclaim.
    fn request_dir(&self, request_id: &str) -> PathBuf {
        self.state().request_path(request_id)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(&self.socket);
        if let Some(dir) = self.socket.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Wait until the endpoint's listener actually accepts — a stale
/// socket file outlives its listener (the old thread drops it and the
/// file persists until the new `serve_unix` removes and re-binds), so
/// existence is not boundness. The probe connection is served on its
/// own thread and dropped on EOF, exactly like a coordinator
/// disconnect.
fn wait_for_socket(socket: &Path) {
    for _ in 0..100 {
        if UnixStream::connect(socket).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "endpoint socket {} never accepted a connection",
        socket.display()
    );
}

/// Boot a real endpoint on a unix socket under its own root — the
/// `endpoint_id` is the socket stem so two endpoints can differ by
/// configuration alone.
fn endpoint(root: &Path, endpoint_id: &str, worker_argv: Vec<String>) -> Endpoint {
    endpoint_full(
        root,
        endpoint_id,
        worker_argv,
        workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID,
        None,
    )
}

/// Unix socket paths cap at ~104 bytes — endpoint sockets live in a
/// short `/tmp` dir, one per Endpoint, while the (long) state root
/// stays under the test's temp root.
static SOCKET_DIRS: AtomicUsize = AtomicUsize::new(0);

fn short_socket_dir() -> PathBuf {
    let dir = PathBuf::from("/tmp").join(format!(
        "t384-{}-{}",
        std::process::id(),
        SOCKET_DIRS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn endpoint_full(
    root: &Path,
    endpoint_id: &str,
    worker_argv: Vec<String>,
    profile_id: &str,
    verification: Option<VerificationConfig>,
) -> Endpoint {
    let dir = root.join(format!("ep-{endpoint_id}"));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = short_socket_dir().join(format!("{endpoint_id}.sock"));
    let endpoint_cred = credential_file(&dir, "endpoint.cred", ENDPOINT_CRED);
    let coordinator_cred = credential_file(&dir, "coordinator.cred", COORDINATOR_CRED);
    let config = EndpointConfig {
        installation_id: INSTALLATION.into(),
        endpoint_id: endpoint_id.into(),
        state_root: dir.join("state"),
        socket_path: socket.clone(),
        endpoint_credential_file: dir.join("endpoint.cred"),
        coordinator_credential_file: dir.join("coordinator.cred"),
        worker_argv: worker_argv.clone(),
        isolation_profile_id: profile_id.into(),
        supported_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
        max_clock_offset_ms: 0,
        max_one_way_delay_ms: 0,
        max_state_bytes: 256 * 1024 * 1024,
        verification: verification.clone(),
        worker_model_api_hosts: Vec::new(),
    };
    let mut ep = Endpoint {
        state_root: dir.join("state"),
        socket,
        endpoint_cred,
        coordinator_cred,
        worker_argv,
        profile_id: profile_id.into(),
        verification,
        worker_model_api_hosts: Vec::new(),
        stop: Arc::new(AtomicBool::new(false)),
        service: Arc::new(ExecutorService::boot(config).expect("endpoint boots")),
        thread: None,
    };
    let service = ep.service.clone();
    let sock = ep.socket.clone();
    let stop = ep.stop.clone();
    ep.thread = Some(std::thread::spawn(move || {
        let _ = service.serve_unix(&sock, stop);
    }));
    wait_for_socket(&ep.socket);
    ep
}

// ---------------------------------------------------------------------
// The unix session factory: opens a real authenticated session per
// endpoint id and returns a fault-injecting transport around the real
// `RemoteExecutor` adapter. `Faults` is the only scripted surface —
// the wire, handshake, receipts, and ledger are all live.
// ---------------------------------------------------------------------

#[derive(Default)]
struct Faults {
    /// Session opens fail — a hard partition before any frame.
    refuse_open: bool,
    /// Every issued operation reports a transport error after the
    /// command was written — a post-session partition.
    severed: bool,
    /// The next N operations complete on the wire but their receipts
    /// are reported lost — the dropped-response case the durable
    /// replay fence exists for.
    drop_receipts: usize,
}

struct Shared {
    faults: Faults,
    sent: Vec<ExecutorCommandV1>,
}

struct UnixFactory {
    sockets: HashMap<String, PathBuf>,
    shared: Arc<Mutex<Shared>>,
}

impl UnixFactory {
    fn up(endpoints: &[&Endpoint]) -> (Arc<ProtocolDriver>, Self) {
        let sockets = endpoints
            .iter()
            .map(|ep| (ep.endpoint_id().to_string(), ep.socket.clone()))
            .collect();
        let factory = Self {
            sockets,
            shared: Arc::new(Mutex::new(Shared {
                faults: Faults::default(),
                sent: Vec::new(),
            })),
        };
        (
            Arc::new(ProtocolDriver::new(Arc::new(factory.clone()))),
            factory,
        )
    }

    fn set(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut self.shared.lock().unwrap().faults);
    }

    fn sent(&self) -> Vec<ExecutorCommandV1> {
        self.shared.lock().unwrap().sent.clone()
    }

    /// How many times one operation kind reached the wire for one
    /// request — the replay counter a lost-response row proves.
    fn kind_count(&self, request_id: &str, kind: OperationKind) -> usize {
        self.shared
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|c| c.request_id == request_id && c.operation_kind == kind)
            .count()
    }
}

impl Clone for UnixFactory {
    fn clone(&self) -> Self {
        Self {
            sockets: self.sockets.clone(),
            shared: self.shared.clone(),
        }
    }
}

impl RemoteSessionFactory for UnixFactory {
    fn open(
        &self,
        endpoint: &BoundEndpoint,
        now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError> {
        let unavailable = |detail: &str| RemoteDispatchError::Unavailable {
            detail: detail.into(),
        };
        if self.shared.lock().unwrap().faults.refuse_open {
            return Err(unavailable("partition: session open refused"));
        }
        let socket = self
            .sockets
            .get(&endpoint.endpoint_id)
            .cloned()
            .ok_or_else(|| unavailable("endpoint id unknown to this factory"))?;
        let binding = CoordinatorEndpoint::resolve(endpoint).map_err(|e| unavailable(&e))?;
        let stream =
            UnixStream::connect(&socket).map_err(|e| unavailable(&format!("connect: {e}")))?;
        stream
            .set_nonblocking(false)
            .map_err(|e| unavailable(&e.to_string()))?;
        let inner = RemoteExecutor::connect(stream, &binding, now_unix_ms)
            .map_err(|e| unavailable(&e.to_string()))?;
        Ok(Box::new(UnixTransport {
            inner,
            shared: self.shared.clone(),
        }))
    }
}

/// The real adapter plus the fault toggles: `issue_recorded` always
/// passes the command to the wire first (the endpoint's ledger is the
/// authority), then applies the fault on the way back — a dropped
/// receipt leaves the effect committed endpoint-side, which is the
/// precise gap reconcile is built to close.
struct UnixTransport {
    inner: RemoteExecutor<UnixStream>,
    shared: Arc<Mutex<Shared>>,
}

impl RemoteTransport for UnixTransport {
    fn session_incarnation(&self) -> &str {
        self.inner.session_incarnation()
    }

    fn protocol_version(&self) -> &str {
        self.inner.protocol_version()
    }

    fn capabilities(&self) -> &[String] {
        self.inner.capabilities()
    }

    fn issue_recorded(
        &mut self,
        command: &ExecutorCommandV1,
    ) -> Result<ExecutorReceiptV1, TransportError> {
        self.shared.lock().unwrap().sent.push(command.clone());
        {
            let shared = self.shared.lock().unwrap();
            if shared.faults.severed {
                return Err(TransportError {
                    detail: "partition: transport severed".into(),
                });
            }
        }
        let receipt = self
            .inner
            .issue_recorded(command)
            .map_err(|e| TransportError {
                detail: e.to_string(),
            })?;
        let mut shared = self.shared.lock().unwrap();
        if shared.faults.drop_receipts > 0 {
            shared.faults.drop_receipts -= 1;
            return Err(TransportError {
                detail: "response lost after the command landed".into(),
            });
        }
        Ok(receipt)
    }

    fn deliver_credential(
        &mut self,
        request_id: &str,
        invocation_id: &str,
        launch_config_digest: &str,
        secret: &[u8],
    ) -> Result<CredentialDeliveryOutcome, TransportError> {
        {
            let shared = self.shared.lock().unwrap();
            if shared.faults.severed {
                return Err(TransportError {
                    detail: "partition: transport severed".into(),
                });
            }
        }
        let ack = self
            .inner
            .deliver_credential(request_id, invocation_id, launch_config_digest, secret)
            .map_err(|e| TransportError {
                detail: e.to_string(),
            })?;
        Ok(if ack.status == "staged" {
            CredentialDeliveryOutcome::Staged
        } else {
            CredentialDeliveryOutcome::Refused {
                reason: ack.reason.unwrap_or_else(|| "refused".into()),
            }
        })
    }
}

// ---------------------------------------------------------------------
// Supervisors: the remote driver over the unix factory, and the local
// driver over the posix port. Configuration — never a code branch —
// is what differs between the Worker implementations.
// ---------------------------------------------------------------------

fn v2_dispatch(rig: &Rig) -> V2Dispatch {
    V2Dispatch {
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
    }
}

fn handoff_layout(rig: &Rig) -> HandoffLayout {
    HandoffLayout {
        repository: rig.handoff_repo.clone(),
        workspace_root: rig.root.join("ws"),
        out_root: rig.root.join("out"),
        state_root: None,
        verification: None,
        verification_placement: PlacementTarget::Local,
        remote_verification_executor: None,
        remote_verify: None,
    }
}

fn fixture_profile() -> workloop_core::worker::IsolationProfile {
    workloop_core::worker::isolation_profile(workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID)
        .unwrap()
}

/// A remote-bound supervisor: `ProtocolDriver` over the unix session
/// factory plus the fixture isolation profile both sides agree on.
fn remote_supervisor(
    rig: &Rig,
    driver: Arc<ProtocolDriver>,
    layout: HandoffLayout,
) -> Supervisor<PosixProcessControl> {
    std::fs::create_dir_all(rig.root.join("ws")).unwrap();
    Supervisor::new(
        PosixProcessControl,
        rig.root.join("ws"),
        vec!["unused".to_string()],
        config(),
    )
    .with_isolation_profile(fixture_profile())
    .with_handoff(layout)
    .with_v2_dispatch(v2_dispatch(rig))
    .with_remote_dispatch(driver)
    .with_remote_limits(limits())
}

/// A local supervisor bound to one Worker argv — the same dispatch
/// profile, the same durable shape, the posix port instead of the
/// remote one.
fn local_supervisor(rig: &Rig, argv: Vec<String>) -> Supervisor<PosixProcessControl> {
    let layout = handoff_layout(rig);
    std::fs::create_dir_all(&layout.workspace_root).unwrap();
    Supervisor::new(
        PosixProcessControl,
        layout.workspace_root.clone(),
        argv,
        config(),
    )
    .with_isolation_profile(fixture_profile())
    .with_handoff(layout)
    .with_v2_dispatch(v2_dispatch(rig))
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

fn sweep_env_remote_verify<'a>(rig: &'a Rig, endpoint_id: &str) -> RemoteSweepEnv<'a> {
    RemoteSweepEnv {
        bodies: Some(&rig.bodies),
        repository: &rig.handoff_repo,
        scratch_root: &rig.scratch,
        verification_placement: PlacementTarget::Remote,
        remote_verification_executor: Some(endpoint_id.into()),
    }
}

// ---------------------------------------------------------------------
// Seeding: the durable rows a production admission leaves behind —
// pending requests, predecessor handoffs, review context. Placement
// is a record field; the scenario bodies never branch on the bound
// Worker.
// ---------------------------------------------------------------------

fn admit(store: &SqliteStore, key: &str) -> (WorkId, ExecutionId, String) {
    admit_with_verification(store, key, vec![])
}

fn admit_with_verification(
    store: &SqliteStore,
    key: &str,
    verification_argv: Vec<Vec<String>>,
) -> (WorkId, ExecutionId, String) {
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
                verification_argv,
            },
        },
        now(),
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
        .transact(|tx| admit_queued(tx, &config(), &eid, now()))
        .unwrap();
    assert!(admitted.is_some(), "execution admitted");
    let request_id = format!("{}:inv:0", eid.0);
    (work_id, eid, request_id)
}

/// Record the first request's Coding writer finished and its artifact
/// handoff acknowledged — the durable predecessor a Fix or
/// InvariantCheck request binds. `produced` must name a real commit
/// the artifact store can resolve.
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
/// its artifact ref in the coordinator's store.
fn predecessor_produced(rig: &Rig, artifact_id: &str, request_id: &str) -> String {
    git(&rig.source, &["checkout", "-qb", "pred", "HEAD"]);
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

struct Seeded {
    request_id: String,
    work_id: WorkId,
    execution_id: ExecutionId,
}

/// Every seeded request gets a fresh id — a re-bound endpoint keeps
/// its durable request table across cells, and a reused id reads as
/// an identity conflict, not a new request.
static NEXT_REQUEST: AtomicUsize = AtomicUsize::new(1);

fn insert_request(
    rig: &Rig,
    seeded: &Seeded,
    role: InvocationRole,
    payload: Value,
    endpoint: Option<BoundEndpoint>,
) -> String {
    let request_id = format!(
        "{}:rem:{}",
        seeded.execution_id.0,
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    );
    let placement = endpoint.map(|e| PlacementBinding {
        executor: e.endpoint_id.clone(),
        target: PlacementTarget::Remote,
        endpoint: Some(e),
        schema_version: 1,
        config_digest: "p".repeat(64),
    });
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::InsertRequest {
                request: InvocationRequest {
                    placement,
                    request_id: request_id.clone(),
                    work_id: seeded.work_id.clone(),
                    execution_id: seeded.execution_id.clone(),
                    role: role.clone(),
                    spec_revision: 1,
                    payload,
                    adapter_binding: None,
                },
            })?;
            let exec = tx
                .execution(&seeded.execution_id)?
                .expect("execution exists");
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
    request_id
}

/// Work + a consumed first request + a pending Coding request bound
/// to `endpoint` (`None` is a local-bound request).
fn seed_coding(rig: &Rig, tag: &str, endpoint: Option<BoundEndpoint>) -> Seeded {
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
    let request_id = insert_request(rig, &seeded, InvocationRole::Coding, json!({}), endpoint);
    Seeded {
        request_id,
        ..seeded
    }
}

/// Work + an acknowledged predecessor handoff + a pending Fix request
/// repairing a merge conflict against the produced head.
fn seed_fix(rig: &Rig, tag: &str, endpoint: Option<BoundEndpoint>) -> (Seeded, String) {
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
    let request_id = insert_request(rig, &seeded, InvocationRole::Fix, payload, endpoint);
    (
        Seeded {
            request_id,
            ..seeded
        },
        produced,
    )
}

/// Work + an acknowledged predecessor + a pending InvariantCheck —
/// read-only, declaring no required artifact.
fn seed_invariant_check(rig: &Rig, tag: &str, endpoint: Option<BoundEndpoint>) -> Seeded {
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
    let request_id = insert_request(
        rig,
        &seeded,
        InvocationRole::InvariantCheck,
        json!({"required_artifacts": []}),
        endpoint,
    );
    Seeded {
        request_id,
        ..seeded
    }
}

/// Open the change and pin the accepted diff target — the
/// publication-side context a Review request reads.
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
        observed_unix_seconds: now(),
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
        now(),
    )
    .unwrap();
    // The change's current head — `current_target` joins the opened
    // change to this observation; without it no accepted diff target
    // exists and a Review dispatch refuses `request.head_stale`.
    handle_observation(
        store,
        &cfg,
        &obs(ObservationFact::ChangeHead {
            change: change.clone(),
            head: head.clone(),
        }),
        now(),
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
        now(),
    )
    .unwrap();
}

/// Work + an acknowledged predecessor + the accepted diff target + a
/// pending Review request — read-only by construction.
fn seed_review(rig: &Rig, tag: &str, endpoint: Option<BoundEndpoint>) -> Seeded {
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
    let head_rev = CommitRevision::new(repo(), rig.head.clone()).unwrap();
    let target_revision = CommitRevision::new(repo(), "0".repeat(40)).unwrap();
    open_change_target(
        &rig.store,
        &work_id,
        &change,
        &head_rev,
        "main",
        &target_revision,
    );
    let seeded = Seeded {
        request_id: String::new(),
        work_id,
        execution_id,
    };
    let request_id = insert_request(rig, &seeded, InvocationRole::Review, json!({}), endpoint);
    Seeded {
        request_id,
        ..seeded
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

/// The distinct operation-kind sequence a remote run recorded —
/// consecutive repeats collapsed so a slow run's extra `observe`
/// polls never differ from a fast one's.
fn op_shape(store: &SqliteStore, request_id: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for op in ops(store, request_id) {
        let kind = op.operation_kind.as_str().to_string();
        if out.last() != Some(&kind) {
            out.push(kind);
        }
    }
    out
}

fn invocation_for(store: &SqliteStore, request_id: &str) -> Option<Invocation> {
    store
        .transact(|tx| tx.invocation_for_request(request_id))
        .unwrap()
}

fn invocation_state(store: &SqliteStore, request_id: &str) -> Option<InvocationState> {
    invocation_for(store, request_id).map(|i| i.state)
}

fn collection_state(store: &SqliteStore, request_id: &str) -> Option<ExecutorCollectionState> {
    store
        .transact(|tx| tx.executor_collection(request_id))
        .unwrap()
        .map(|c| c.state)
}

fn execution_facts(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<ObservationFact> {
    store
        .transact(|tx| tx.observations_for_execution(execution_id))
        .unwrap()
        .iter()
        .map(|o| o.fact.clone())
        .collect()
}

fn artifact_states(store: &SqliteStore, execution_id: &ExecutionId) -> Vec<String> {
    execution_facts(store, execution_id)
        .iter()
        .filter_map(|f| match f {
            ObservationFact::Artifact { state, .. } => Some(match state {
                ArtifactFact::Present { .. } => "present".into(),
                ArtifactFact::Missing => "missing".into(),
                ArtifactFact::Corrupt { .. } => "corrupt".into(),
                ArtifactFact::Unfulfillable { .. } => "unfulfillable".into(),
            }),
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

fn review_fact_count(store: &SqliteStore, work_id: &WorkId) -> usize {
    store
        .transact(|tx| tx.observations_for_work(work_id))
        .unwrap()
        .iter()
        .filter(|o| matches!(o.fact, ObservationFact::Review { .. }))
        .count()
}

fn sealed_rounds(store: &SqliteStore, work_id: &WorkId) -> usize {
    store
        .transact(|tx| tx.rounds_for_work(work_id))
        .unwrap()
        .len()
}

fn handoff_state(store: &SqliteStore, invocation_id: &InvocationId) -> Option<HandoffState> {
    store
        .transact(|tx| tx.artifact_handoff(&format!("{}/artifact.json", invocation_id.0)))
        .unwrap()
        .map(|h| h.state)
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

/// The durable `remote_fence` class the bounded-fault budget emitted —
/// `None` while the request is still within its retry budget.
fn fence_class(store: &SqliteStore, request_id: &str) -> Option<String> {
    store
        .transact(|tx| tx.executor_reconcile(request_id))
        .unwrap()
        .and_then(|r| r.fenced_class)
}

fn pending_requests(store: &SqliteStore) -> Vec<String> {
    store
        .transact(|tx| tx.pending_requests())
        .unwrap()
        .into_iter()
        .map(|r| r.request_id)
        .collect()
}

// ---------------------------------------------------------------------
// Driving: the normal driver ticks until the durable terminal shape —
// remote runs through `drive_remote`, local through `poll_invocations`
// then `drive_handoffs`. Real child processes need wall-clock settle;
// the loop bounds keep a wedged run loud rather than hanging.
// ---------------------------------------------------------------------

/// Drive one remote-bound request to its durable terminal state:
/// collection `Acknowledged`, a terminal collection verdict
/// (`invalid`/`incomplete`), or the attempt bound running out —
/// whichever the run shape honestly reaches.
fn drive_remote_until(
    rig: &Rig,
    sup: &Supervisor<PosixProcessControl>,
    driver: &ProtocolDriver,
    env: &RemoteSweepEnv<'_>,
    seeded: &Seeded,
) {
    // A dispatch-level fault (a dropped answer, a severed session) is
    // a recoverable condition — the recorded command replays on the
    // next pass. The durable assertions decide truth.
    for _ in 0..600 {
        // Dispatch is re-attempted every pass: an aborted consume
        // leaves the request pending, and the retry replays the
        // recorded prepare byte-for-byte.
        let _ = sup.consume_requests(&rig.store, now());
        let _ = drive_remote(&rig.store, &config(), driver, env, None, now());
        match collection_state(&rig.store, &seeded.request_id) {
            Some(ExecutorCollectionState::Acknowledged)
            | Some(ExecutorCollectionState::Invalid) => return,
            _ => {}
        }
        if matches!(
            invocation_state(&rig.store, &seeded.request_id),
            Some(InvocationState::Abandoned)
        ) && !ops(&rig.store, &seeded.request_id)
            .iter()
            .any(|o| o.operation_kind == OperationKind::Collect)
        {
            // The run settled without a collection — a refused start
            // is terminal without one. `Done` is not an exit here:
            // collect is minted on the pass after the writer settles.
            return;
        }
        // A typed refusal — a `refused` receipt or a durable
        // `dispatch_refused` fact — is also terminal without a
        // collection (the capability-gap row's end state).
        let refused = ops(&rig.store, &seeded.request_id).iter().any(|o| {
            o.receipt_body
                .as_ref()
                .and_then(|b| ExecutorReceiptV1::parse(b).ok())
                .is_some_and(|r| r.result.get("status").and_then(|s| s.as_str()) == Some("refused"))
        });
        if refused || !dispatch_refusals(&rig.store, &seeded.work_id).is_empty() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "remote run {} never reached a terminal collection state; \
         invocation {:?}, ops {:?}",
        seeded.request_id,
        invocation_state(&rig.store, &seeded.request_id),
        op_shape(&rig.store, &seeded.request_id)
    );
}

/// Drive one local-bound request: consume, poll until the Invocation
/// is terminal, then handoff binding for producing roles.
fn drive_local_until(rig: &Rig, sup: &Supervisor<PosixProcessControl>, seeded: &Seeded) {
    let request_id = &seeded.request_id;
    sup.consume_requests(&rig.store, now()).unwrap();
    for _ in 0..400 {
        sup.poll_invocations(&rig.store, now()).unwrap();
        if matches!(
            invocation_state(&rig.store, request_id),
            Some(InvocationState::Done | InvocationState::Abandoned)
        ) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        matches!(
            invocation_state(&rig.store, request_id),
            Some(InvocationState::Done | InvocationState::Abandoned)
        ),
        "local run {request_id} never terminated: {:?}, observations {:?}",
        invocation_state(&rig.store, request_id),
        rig.store
            .transact(|tx| tx.observations_for_work(&seeded.work_id))
            .unwrap()
            .iter()
            .map(|o| format!("{:?}", o.fact))
            .collect::<Vec<_>>()
    );
    sup.drive_handoffs(&rig.store).unwrap();
}

// ---------------------------------------------------------------------
// The row signature: the durable shape one run leaves behind, spelled
// in contract terms. Two Workers are interchangeable exactly when
// every cell of the table binds the identical signature; two
// placements are interchangeable exactly when the postcondition
/// columns (`report`, `artifact`, `handoff`, `invocation`) agree.
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
struct Signature {
    /// The deduplicated executor-operation sequence — empty for a
    /// local run, `[prepare, start, observe, collect, acknowledge]`
    /// for a completed remote run.
    ops: Vec<String>,
    /// The refusal classes the recorded receipts carry (`status` ==
    /// `refused` → `reason`), in op order — a remote read-only cell's
    /// signature is its `capability_missing` refusal itself, so the
    /// class is part of what interchange must prove equal.
    refusals: Vec<String>,
    invocation: String,
    report: Vec<String>,
    artifact: Vec<String>,
    collection: Option<String>,
    handoff: Option<String>,
    exit_code: Option<i32>,
    review_facts: usize,
    sealed_rounds: usize,
    fence: Option<String>,
}

fn signature_of(rig: &Rig, seeded: &Seeded) -> Signature {
    let invocation = invocation_state(&rig.store, &seeded.request_id);
    let inv = invocation_for(&rig.store, &seeded.request_id);
    Signature {
        ops: op_shape(&rig.store, &seeded.request_id),
        refusals: ops(&rig.store, &seeded.request_id)
            .iter()
            .filter_map(|o| {
                let body = o.receipt_body.as_ref()?;
                // An unparseable or reason-less refused receipt still
                // belongs in the signature — a silent absence would
                // make two identically broken runs compare equal.
                let reason = match ExecutorReceiptV1::parse(body) {
                    Err(_) => "<unparseable>".to_string(),
                    Ok(receipt) => {
                        let result = &receipt.result;
                        if result.get("status").and_then(|s| s.as_str()) != Some("refused") {
                            return None;
                        }
                        result
                            .get("reason")
                            .and_then(|s| s.as_str())
                            .unwrap_or("<no-reason>")
                            .to_string()
                    }
                };
                Some(reason)
            })
            .collect(),
        invocation: format!("{invocation:?}"),
        report: report_classifications(&rig.store, &seeded.execution_id),
        artifact: artifact_states(&rig.store, &seeded.execution_id),
        collection: collection_state(&rig.store, &seeded.request_id).map(|c| format!("{c:?}")),
        handoff: inv
            .as_ref()
            .and_then(|i| handoff_state(&rig.store, &i.id))
            .map(|s| format!("{s:?}")),
        exit_code: exit_facts(&rig.store, &seeded.execution_id)
            .into_iter()
            .next()
            .flatten(),
        review_facts: review_fact_count(&rig.store, &seeded.work_id),
        sealed_rounds: sealed_rounds(&rig.store, &seeded.work_id),
        fence: fence_class(&rig.store, &seeded.request_id),
    }
}

// ---------------------------------------------------------------------
// Matrix records: every row's durable signature is retained to
// `target/executor-interchange.json` when the tree is clean, stamped
// with tested/base revisions — the criterion→test evidence the issue
// requires.
// ---------------------------------------------------------------------

/// A revision stamp is a full commit id or nothing — an empty or
/// abbreviated answer is never recorded as evidence.
fn revision_output(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())).then_some(s)
}

fn revision_stamp() -> Option<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .ok()?;
    if !status.status.success() || !String::from_utf8_lossy(&status.stdout).trim().is_empty() {
        return None;
    }
    let tested = revision_output(&["-C", root.to_str()?, "rev-parse", "HEAD"])?;
    let base = revision_output(&["-C", root.to_str()?, "merge-base", "HEAD", "origin/main"])
        .or_else(|| revision_output(&["-C", root.to_str()?, "rev-parse", "HEAD^"]))?;
    Some((tested, base))
}

#[derive(serde::Serialize)]
struct MatrixRow {
    row: &'static str,
    placement: &'static str,
    worker: &'static str,
    role: String,
    claim_class: &'static str,
    signature: Signature,
}

fn record_matrix(rows: &[MatrixRow]) {
    let Some((tested, base)) = revision_stamp() else {
        return;
    };
    let record = json!({
        "suite": "executor-interchange",
        "issue": 384,
        "tested_revision": tested,
        "base_revision": base,
        "rows": rows,
    });
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/executor-interchange.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
}

// =====================================================================
// The common role table: every role, both placements, both Workers —
// identical signatures per cell is the interchange claim.
// =====================================================================

/// One table cell: a seeded run bound to `endpoint` (remote) or `None`
/// (local), driven to its terminal durable shape, read back as a
/// signature. The scenario is the same for every bound Worker — the
/// argv builders inside the identity boundary are the only variation.
fn run_role_cell(
    tag: &str,
    role: InvocationRole,
    endpoint: Option<&mut Endpoint>,
    local_argv: Option<Vec<String>>,
    remote_verify: bool,
) -> (Rig, Seeded, Signature) {
    let rig = rig(tag);
    match endpoint {
        Some(ep) => {
            let bound = ep.bound();
            let seeded = match role {
                InvocationRole::Coding => seed_coding(&rig, tag, Some(bound)),
                InvocationRole::Fix => seed_fix(&rig, tag, Some(bound)).0,
                InvocationRole::InvariantCheck => seed_invariant_check(&rig, tag, Some(bound)),
                InvocationRole::Review => seed_review(&rig, tag, Some(bound)),
            };
            let mut layout = handoff_layout(&rig);
            let env = if remote_verify {
                layout.verification_placement = PlacementTarget::Remote;
                layout.remote_verification_executor = Some(ep.endpoint_id().to_string());
                sweep_env_remote_verify(&rig, ep.endpoint_id())
            } else {
                sweep_env(&rig)
            };
            let (driver, _factory) = UnixFactory::up(&[ep]);
            let sup = remote_supervisor(&rig, driver.clone(), layout);
            drive_remote_until(&rig, &sup, driver.as_ref(), &env, &seeded);
            if remote_verify {
                sup.drive_handoffs(&rig.store).unwrap();
            }
            if role == InvocationRole::Review {
                sup.bind_v2_assessments(&rig.store).unwrap();
            }
            let sig = signature_of(&rig, &seeded);
            assert_terminal_shape(&role, true, &sig, tag);
            (rig, seeded.clone_id(), sig)
        }
        None => {
            let argv = local_argv.expect("local rows carry the bound worker argv");
            let seeded = match role {
                InvocationRole::Coding => seed_coding(&rig, tag, None),
                InvocationRole::Fix => seed_fix(&rig, tag, None).0,
                InvocationRole::InvariantCheck => seed_invariant_check(&rig, tag, None),
                InvocationRole::Review => seed_review(&rig, tag, None),
            };
            let sup = local_supervisor(&rig, argv);
            drive_local_until(&rig, &sup, &seeded);
            if role == InvocationRole::Review {
                sup.bind_v2_assessments(&rig.store).unwrap();
            }
            let sig = signature_of(&rig, &seeded);
            assert_terminal_shape(&role, false, &sig, tag);
            (rig, seeded.clone_id(), sig)
        }
    }
}

// `run_role_cell` returns the rig (its store carries the signature's
// reads) plus a seeded id copy — `Seeded` stays move-only.
impl Seeded {
    fn clone_id(&self) -> Seeded {
        Seeded {
            request_id: self.request_id.clone(),
            work_id: self.work_id.clone(),
            execution_id: self.execution_id.clone(),
        }
    }
}

/// The expected terminal shape for one cell — equality between bound
/// Workers is the interchange claim, but equality of two identically
/// broken runs is not: each cell must also reach its documented
/// durable shape. Producing roles collect and hand off acknowledged;
/// remote read-only rows settle at the honest `capability_missing`
/// `prepare` refusal (their signature is the refusal itself).
fn assert_terminal_shape(role: &InvocationRole, remote: bool, sig: &Signature, tag: &str) {
    let producing = matches!(role, InvocationRole::Coding | InvocationRole::Fix);
    if remote && producing {
        // `ops` is the recorded op sequence in issue order — the
        // full five-phase vocabulary, served in the only order the
        // protocol admits.
        assert_eq!(
            sig.ops,
            ["prepare", "start", "observe", "collect", "acknowledge"],
            "{tag}: a producing remote run did not complete the op vocabulary: {sig:?}"
        );
        assert_eq!(sig.invocation, "Some(Done)", "{tag}: {sig:?}");
        assert_eq!(
            sig.collection.as_deref(),
            Some("Acknowledged"),
            "{tag}: {sig:?}"
        );
        assert_eq!(
            sig.handoff.as_deref(),
            Some("Acknowledged"),
            "{tag}: {sig:?}"
        );
    } else if remote {
        assert_eq!(
            sig.ops,
            ["prepare"],
            "{tag}: a remote read-only row must settle at the honest \
             capability refusal, nothing further: {sig:?}"
        );
        assert_eq!(sig.invocation, "None", "{tag}: {sig:?}");
        assert_eq!(
            sig.refusals,
            ["capability_missing"],
            "{tag}: a remote read-only row's refusal is not the honest \
             capability gap the row claims: {sig:?}"
        );
    } else {
        assert_eq!(
            sig.invocation, "Some(Done)",
            "{tag}: the local run did not terminate done: {sig:?}"
        );
        if producing {
            assert_eq!(
                sig.handoff.as_deref(),
                Some("Acknowledged"),
                "{tag}: the local producing run left no acknowledged handoff: {sig:?}"
            );
        }
    }
}

/// The full common table: four roles × local/remote × both bound
/// Workers — one assertion of identical signatures per cell, one
/// recorded row per run. Review rows additionally seal a review round
/// through `bind_v2_assessments`, the same ingest the CLI finish path
/// feeds.
#[test]
fn the_common_role_table_is_identical_across_workers() {
    let mut rows: Vec<MatrixRow> = Vec::new();
    for role in [
        InvocationRole::Coding,
        InvocationRole::Fix,
        InvocationRole::InvariantCheck,
        InvocationRole::Review,
    ] {
        // ---- local placement ----------------------------------------
        let mut local_sigs = Vec::new();
        for imp in WORKER_IMPLS {
            let id = imp.id;
            let (rig, _seeded, sig) = run_role_cell(
                &format!("local-{role:?}-{id}"),
                role.clone(),
                None,
                Some(local_worker_argv(imp)),
                false,
            );
            let _ = &rig;
            local_sigs.push(sig.clone());
            rows.push(MatrixRow {
                row: "role-table",
                placement: "local",
                worker: imp.id,
                role: format!("{role:?}"),
                claim_class: "fixture",
                signature: sig,
            });
        }
        assert_eq!(
            local_sigs[0], local_sigs[1],
            "local {role:?} signatures diverge between bound Workers"
        );

        // ---- remote placement ----------------------------------------
        let mut remote_sigs = Vec::new();
        for imp in WORKER_IMPLS {
            let id = imp.id;
            let root = tmp_root(&format!("ep-root-{role:?}-{id}"));
            let mut ep = endpoint(&root, ENDPOINT_ID, endpoint_worker_argv(imp));
            let (rig, _seeded, sig) = run_role_cell(
                &format!("remote-{role:?}-{id}"),
                role.clone(),
                Some(&mut ep),
                None,
                false,
            );
            let _ = &rig;
            remote_sigs.push(sig.clone());
            rows.push(MatrixRow {
                row: "role-table",
                placement: "remote",
                worker: imp.id,
                role: format!("{role:?}"),
                claim_class: if remote_read_only_needs_sandbox(&role) {
                    "live"
                } else {
                    "fixture"
                },
                signature: sig,
            });
        }
        assert_eq!(
            remote_sigs[0], remote_sigs[1],
            "remote {role:?} signatures diverge between bound Workers"
        );
    }
    record_matrix(&rows);
}

/// Remote read roles declare a `read_only` workspace grant, which the
/// endpoint enforces only under a real containment sandbox — on a
/// fixture profile the `prepare` answers `capability_missing`, an
/// honest identical refusal both bound Workers share.
fn remote_read_only_needs_sandbox(role: &InvocationRole) -> bool {
    matches!(
        role,
        InvocationRole::InvariantCheck | InvocationRole::Review
    )
}

// =====================================================================
// Config-only swaps: the executor and Worker columns are configuration
// fields, not code — the same run shape survives each swap.
// =====================================================================

/// Two sequential remote Coding runs over one endpoint, swapping only
/// `worker_argv` between them — the Worker column is a config field,
/// never a branch.
#[test]
fn a_worker_swap_is_a_config_field_not_a_branch() {
    let root = tmp_root("swap-worker-ep");
    let mut ep = endpoint(&root, ENDPOINT_ID, endpoint_worker_argv(&WORKER_IMPLS[0]));
    let mut sigs = Vec::new();
    for imp in WORKER_IMPLS {
        let id = imp.id;
        ep.rebind(endpoint_worker_argv(imp));
        let (_rig, _seeded, sig) = run_role_cell(
            &format!("swap-{id}"),
            InvocationRole::Coding,
            Some(&mut ep),
            None,
            false,
        );
        sigs.push(sig);
    }
    assert_eq!(
        sigs[0], sigs[1],
        "a config-only worker argv swap changed the run"
    );
}

/// The executor column is equally a config field: under each bound
/// Worker, two identically configured endpoints alternate as the
/// bound executor — the run shape is unchanged.
#[test]
fn an_executor_swap_is_a_config_field_not_a_branch() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let root = tmp_root(&format!("swap-executor-{id}"));
        let mut sigs = Vec::new();
        for ep_id in [ENDPOINT_ID, ENDPOINT_B_ID] {
            let mut ep = endpoint(&root, ep_id, endpoint_worker_argv(imp));
            let (_rig, _seeded, sig) = run_role_cell(
                &format!("swap-ep-{ep_id}-{id}"),
                InvocationRole::Coding,
                Some(&mut ep),
                None,
                false,
            );
            sigs.push(sig);
        }
        assert_eq!(
            sigs[0], sigs[1],
            "{id}: the bound executor is configuration — the run shape holds"
        );
    }
}

// =====================================================================
// Fault table: the transport/incarnation fault classes the contract
// names, exercised against the real wire and the real endpoint — the
// same durable fence/verdict shape for every bound Worker.
// =====================================================================

/// The shared remote Coding rig one fault row drives.
fn fault_rig(
    tag: &str,
    argv: Vec<String>,
) -> (Rig, Endpoint, Seeded, Arc<ProtocolDriver>, UnixFactory) {
    let rig = rig(tag);
    let root = tmp_root(&format!("{tag}-ep"));
    let ep = endpoint(&root, ENDPOINT_ID, argv);
    let seeded = seed_coding(&rig, tag, Some(ep.bound()));
    let (driver, factory) = UnixFactory::up(&[&ep]);
    (rig, ep, seeded, driver, factory)
}

/// A lost response: the command lands on the endpoint's ledger but
/// its receipt is dropped on the wire. The next pass replays the
/// recorded command byte-for-byte and the endpoint returns the stored
/// receipt — the run converges to the identical signature with one
/// extra `observe` on the wire.
#[test]
fn a_lost_response_replays_the_recorded_command() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, _ep, seeded, driver, factory) =
            fault_rig(&format!("lost-{id}"), endpoint_worker_argv(imp));
        factory.set(|f| f.drop_receipts = 1);
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        drive_remote_until(&rig, &sup, driver.as_ref(), &sweep_env(&rig), &seeded);
        assert_eq!(
            collection_state(&rig.store, &seeded.request_id),
            Some(ExecutorCollectionState::Acknowledged),
            "{id}: a dropped receipt never reached the durable replay"
        );
        // The dropped response hit the wire twice — once live, once as
        // the endpoint's replay of its own recorded op id — while the
        // coordinator's ledger still holds exactly one `prepare` row.
        assert_eq!(
            factory.kind_count(&seeded.request_id, OperationKind::Prepare),
            2,
            "{id}: the dropped response never replayed the recorded command"
        );
        assert_eq!(
            ops(&rig.store, &seeded.request_id)
                .iter()
                .filter(|o| o.operation_kind == OperationKind::Prepare)
                .count(),
            1,
            "{id}: a replayed command recorded a second op"
        );
        let sig = signature_of(&rig, &seeded);
        assert!(
            sig.ops.contains(&"collect".to_string()),
            "{id}: the converged run has the normal op shape: {:?}",
            sig.ops
        );
    }
}

/// Duplicate and conflicting delivery over the raw session: the same
/// operation id with identical bytes returns the stored receipt
/// byte-for-byte; the same id with different bytes is refused
/// `conflicting_replay`. This is the endpoint ledger's own rule —
/// exercised directly because no driver path ever mints a conflict —
/// and it holds under each bound Worker implementation.
#[test]
fn a_duplicate_delivery_replays_and_a_conflict_is_refused() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let root = tmp_root(&format!("dup-ep-{id}"));
        let ep = endpoint(&root, ENDPOINT_ID, endpoint_worker_argv(imp));
        let binding = CoordinatorEndpoint::resolve(&ep.bound()).unwrap();
        let mut session = {
            let stream = UnixStream::connect(&ep.socket).unwrap();
            match RemoteExecutor::connect(stream, &binding, now_ms()) {
                Ok(s) => s,
                Err(e) => panic!("{id}: socket connect failed: {e:?}"),
            }
        };

        let request_id = "e-dup:req:1";
        let invocation_id = "inv-dup";
        let digest = "ab".repeat(32);
        // A `prepare` on an unknown request is a recorded typed result —
        // the ledger semantics this row proves apply to every op kind;
        // `prepare` is the kind whose receipt vocabulary admits `refused`.
        let payload = json!({});
        let first = session
            .issue(
                "dup:op:1",
                OperationKind::Prepare,
                request_id,
                invocation_id,
                &digest,
                payload.clone(),
            )
            .unwrap();
        let replay = session
            .issue(
                "dup:op:1",
                OperationKind::Prepare,
                request_id,
                invocation_id,
                &digest,
                payload,
            )
            .unwrap();
        assert_eq!(
            first.receipt_digest, replay.receipt_digest,
            "{id}: a duplicate delivery returned a different receipt"
        );
        assert_eq!(first.result, replay.result);

        let conflict = session
            .issue(
                "dup:op:1",
                OperationKind::Prepare,
                request_id,
                invocation_id,
                &digest,
                json!({"launch_config_digest": "forged"}),
            )
            .unwrap();
        assert_eq!(
            conflict.result.get("status").and_then(|s| s.as_str()),
            Some("refused"),
            "{id}: a conflicting delivery was not refused: {:?}",
            conflict.result
        );
        assert_eq!(
            conflict.result.get("reason").and_then(|s| s.as_str()),
            Some("conflicting_replay")
        );
    }
}

/// A hard partition after start: every pass fails with a transport
/// error, the durable rows show a live writer waiting — no fence, no
/// verdict, no second start. Healing converges the same signature.
#[test]
fn a_partition_defers_progress_and_heals() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, _ep, seeded, driver, factory) =
            fault_rig(&format!("part-{id}"), endpoint_worker_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        sup.consume_requests(&rig.store, now()).unwrap();
        factory.set(|f| f.severed = true);
        // Two severed passes stay inside the `transport_max_retries: 3`
        // budget — no fence, no collection, the writer still bound.
        for _ in 0..2 {
            let _ = drive_remote(
                &rig.store,
                &config(),
                driver.as_ref(),
                &sweep_env(&rig),
                None,
                now(),
            );
        }
        assert!(
            collection_state(&rig.store, &seeded.request_id).is_none(),
            "{id}: a severed transport collected"
        );
        assert!(
            fence_class(&rig.store, &seeded.request_id).is_none(),
            "{id}: a partition within the retry bound fenced"
        );
        factory.set(|f| f.severed = false);
        drive_remote_until(&rig, &sup, driver.as_ref(), &sweep_env(&rig), &seeded);
        assert_eq!(
            collection_state(&rig.store, &seeded.request_id),
            Some(ExecutorCollectionState::Acknowledged),
            "{id}: the healed partition never converged"
        );
    }
}

/// A coordinator-side disconnect between passes: sessions are
/// disposable — a fresh session re-binds the same incarnation and the
/// reconcile continues where the ledger left off.
#[test]
fn a_coordinator_disconnect_resumes_on_a_fresh_session() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, _ep, seeded, driver, _factory) =
            fault_rig(&format!("disc-{id}"), endpoint_worker_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        sup.consume_requests(&rig.store, now()).unwrap();
        // Every sweep pass opens a fresh session already — the
        // disconnect is the norm, and the second pass binds the same
        // recorded incarnation.
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            now(),
        )
        .unwrap();
        drive_remote_until(&rig, &sup, driver.as_ref(), &sweep_env(&rig), &seeded);
        assert_eq!(
            collection_state(&rig.store, &seeded.request_id),
            Some(ExecutorCollectionState::Acknowledged),
            "{id}: a fresh session did not resume the bound request"
        );
    }
}

/// An endpoint reboot mid-run: the service's next boot mints a new
/// incarnation; the reconcile fences the possibly-live writer
/// `incarnation_changed` rather than releasing the reservation on an
/// unproven identity.
#[test]
fn an_endpoint_reboot_fences_the_bound_incarnation() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, mut ep, seeded, driver, _factory) =
            fault_rig(&format!("reboot-{id}"), endpoint_worker_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        sup.consume_requests(&rig.store, now()).unwrap();
        ep.reboot();
        // Reconcile passes see the new incarnation's answers against
        // the old binding: the fence is the contract's answer.
        for _ in 0..8 {
            drive_remote(
                &rig.store,
                &config(),
                driver.as_ref(),
                &sweep_env(&rig),
                None,
                now(),
            )
            .unwrap();
            if fence_class(&rig.store, &seeded.request_id).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            fence_class(&rig.store, &seeded.request_id).as_deref(),
            Some("incarnation_changed"),
            "{id}: no incarnation fence recorded"
        );
        assert!(
            !matches!(
                collection_state(&rig.store, &seeded.request_id),
                Some(ExecutorCollectionState::Acknowledged)
            ),
            "{id}: a fenced request was acknowledged"
        );
    }
}

/// A stale source pin: the request's bound `head` names an object the
/// mirror never held — the export cannot resolve it, so the request
/// stays pending (or records a typed dispatch refusal) with no
/// durable writer, never a guessed checkout.
#[test]
fn a_stale_head_is_a_named_refusal_never_a_guess() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let rig = rig(&format!("stale-{id}"));
        let root = tmp_root(&format!("stale-{id}-ep"));
        let ep = endpoint(&root, ENDPOINT_ID, endpoint_worker_argv(imp));
        let (work_id, execution_id, coding_request_id) = admit(&rig.store, "stale");
        let produced = predecessor_produced(&rig, "inv-prev/artifact.json", &coding_request_id);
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
            work_id: work_id.clone(),
            execution_id: execution_id.clone(),
        };
        // The `head` object is syntactically valid but absent from
        // every configured source — a stale pin the export refuses.
        let payload = json!({
            "kind": "conflict_repair",
            "change_request": "cr-1",
            "head": serde_json::to_value(
                CommitRevision::new(repo(), "f".repeat(40)).unwrap()
            )
            .unwrap(),
            "base": serde_json::to_value(CommitRevision::new(repo(), rig.base.clone()).unwrap())
                .unwrap(),
            "conflicting_paths": ["seed.txt"],
        });
        let request_id = insert_request(
            &rig,
            &seeded,
            InvocationRole::Fix,
            payload,
            Some(ep.bound()),
        );
        let (driver, _factory) = UnixFactory::up(&[&ep]);
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        let _ = sup.consume_requests(&rig.store, now());
        assert!(
            ops(&rig.store, &request_id)
                .iter()
                .all(|o| o.operation_kind != OperationKind::Start
                    || o.receipt_body.is_none()
                    || ExecutorReceiptV1::parse(o.receipt_body.as_ref().unwrap())
                        .map(|r| r.result.get("status").and_then(|s| s.as_str()) != Some("started"))
                        .unwrap_or(true)),
            "{id}: a stale head still launched a writer"
        );
        // The refusal names its class — `request.head_stale`, never a
        // silent stall or a generic rejection.
        assert!(
            dispatch_refusals(&rig.store, &work_id)
                .iter()
                .any(|c| c == "request.head_stale"),
            "{id}: the stale head produced no named `request.head_stale` \
             refusal — pending {:?} refusals {:?}",
            pending_requests(&rig.store),
            dispatch_refusals(&rig.store, &work_id)
        );
    }
}

/// A declared capability gap: a read-only role reaches an endpoint
/// whose fixture profile cannot enforce the grant — `prepare` is a
/// typed `capability_missing` refusal, identical for every bound
/// Worker, never a silent downgrade.
#[test]
fn a_capability_gap_is_a_typed_refusal() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let rig = rig(&format!("cap-{id}"));
        let root = tmp_root(&format!("cap-{id}-ep"));
        let ep = endpoint(&root, ENDPOINT_ID, endpoint_worker_argv(imp));
        let seeded = seed_review(&rig, &format!("cap-{id}"), Some(ep.bound()));
        let (driver, _factory) = UnixFactory::up(&[&ep]);
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        sup.consume_requests(&rig.store, now()).unwrap();
        drive_remote(
            &rig.store,
            &config(),
            driver.as_ref(),
            &sweep_env(&rig),
            None,
            now(),
        )
        .unwrap();
        // The refusal names its class — `capability_missing` on the
        // `prepare` receipt, identical for every bound Worker.
        let refused = ops(&rig.store, &seeded.request_id).iter().any(|o| {
            o.operation_kind == OperationKind::Prepare
                && o.receipt_body
                    .as_ref()
                    .and_then(|b| ExecutorReceiptV1::parse(b).ok())
                    .is_some_and(|r| {
                        r.result.get("status").and_then(|s| s.as_str()) == Some("refused")
                            && r.result.get("reason").and_then(|s| s.as_str())
                                == Some("capability_missing")
                    })
        });
        assert!(
            refused,
            "{id}: the read-only grant reached no `capability_missing` \
             refusal — ops {:?} refusals {:?}",
            op_shape(&rig.store, &seeded.request_id),
            dispatch_refusals(&rig.store, &seeded.work_id)
        );
    }
}

/// A stop request produces the bound stop proof: the execution enters
/// Stopping, the sweep mints `request_stop`, and the endpoint's
/// `stopped` proof carries the bound incarnation — the collection
/// verdict is honest (a resident writer produced no artifact) but the
/// proof itself is what the row claims.
#[test]
fn a_stop_request_produces_the_bound_proof() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, ep, seeded, driver, factory) =
            fault_rig(&format!("stop-{id}"), endpoint_hang_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        sup.consume_requests(&rig.store, now()).unwrap();
        // Let the writer come up, then move the execution to
        // Stopping — the reconcile owns the remote stop path.
        for _ in 0..40 {
            drive_remote(
                &rig.store,
                &config(),
                driver.as_ref(),
                &sweep_env(&rig),
                None,
                now(),
            )
            .unwrap();
            let started = ops(&rig.store, &seeded.request_id)
                .iter()
                .any(|o| o.operation_kind == OperationKind::Observe && o.receipt_body.is_some());
            if started {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        rig.store
            .transact(|tx| {
                let exec = tx
                    .execution(&seeded.execution_id)?
                    .expect("execution exists");
                let mut next = exec.clone();
                next.state = ExecutionState::Stopping;
                tx.apply(&Effect::UpdateExecution {
                    execution: next,
                    expected_state: exec.state.clone(),
                })?;
                Ok::<_, workloop_core::store::StoreError>(())
            })
            .unwrap();
        for _ in 0..120 {
            drive_remote(
                &rig.store,
                &config(),
                driver.as_ref(),
                &sweep_env(&rig),
                None,
                now(),
            )
            .unwrap();
            let stopped = ops(&rig.store, &seeded.request_id).iter().any(|o| {
                o.operation_kind == OperationKind::RequestStop && o.receipt_body.is_some()
            });
            let terminal = ops(&rig.store, &seeded.request_id).iter().any(|o| {
                o.receipt_body
                    .as_ref()
                    .and_then(|b| ExecutorReceiptV1::parse(b).ok())
                    .is_some_and(|r| {
                        r.result.get("status").and_then(|s| s.as_str()) == Some("stopped")
                    })
            });
            if stopped && terminal {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            factory
                .sent()
                .iter()
                .any(|c| c.request_id == seeded.request_id
                    && c.operation_kind == OperationKind::RequestStop),
            "{id}: no stop request reached the wire"
        );
        // The stopped receipt must carry the bound incarnation — any
        // `stopped` status on any receipt is not the proof the row
        // claims.
        let bound_incarnation = ep.service.incarnation().to_string();
        assert!(
            ops(&rig.store, &seeded.request_id).iter().any(|o| {
                o.receipt_body
                    .as_ref()
                    .and_then(|b| ExecutorReceiptV1::parse(b).ok())
                    .is_some_and(|r| {
                        r.result.get("status").and_then(|s| s.as_str()) == Some("stopped")
                            && r.result
                                .pointer("/proof/incarnation_id")
                                .and_then(|s| s.as_str())
                                == Some(bound_incarnation.as_str())
                    })
            }),
            "{id}: no bound stop proof recorded: {:?}",
            ops(&rig.store, &seeded.request_id)
                .iter()
                .map(|o| {
                    (
                        o.operation_kind,
                        o.receipt_body
                            .as_ref()
                            .and_then(|b| ExecutorReceiptV1::parse(b).ok())
                            .and_then(|r| {
                                r.result
                                    .get("status")
                                    .and_then(|s| s.as_str())
                                    .map(|s| s.to_string())
                            }),
                    )
                })
                .collect::<Vec<_>>()
        );
    }
}

/// A produced set that misses the declared artifact: the collection
/// is `invalid` — never acknowledged, never `Present` evidence — the
/// same verdict for every bound Worker.
#[test]
fn a_partial_output_is_never_acknowledged() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, _ep, seeded, driver, _factory) =
            fault_rig(&format!("partial-{id}"), endpoint_no_artifact_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        drive_remote_until(&rig, &sup, driver.as_ref(), &sweep_env(&rig), &seeded);
        let state = collection_state(&rig.store, &seeded.request_id);
        assert_eq!(
            state,
            Some(ExecutorCollectionState::Invalid),
            "{id}: a missing declared artifact acknowledged: {state:?}"
        );
        assert!(
            artifact_states(&rig.store, &seeded.execution_id)
                .iter()
                .all(|s| s != "present"),
            "{id}: missing output was recorded Present"
        );
    }
}

/// Acknowledgement is retention's boundary: after `acknowledged`, the
/// endpoint's request dir keeps its durable metadata (binding, ops,
/// ack tombstone) while every WIP body — `out/`, `prepared/`,
/// `workspace/` — is reclaimed.
#[test]
fn acknowledgement_reclaims_retained_output() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let (rig, ep, seeded, driver, _factory) =
            fault_rig(&format!("ack-{id}"), endpoint_worker_argv(imp));
        let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
        drive_remote_until(&rig, &sup, driver.as_ref(), &sweep_env(&rig), &seeded);
        assert_eq!(
            collection_state(&rig.store, &seeded.request_id),
            Some(ExecutorCollectionState::Acknowledged)
        );
        let dir = ep.request_dir(&seeded.request_id);
        assert!(dir.join("ack.json").is_file(), "{id}: no ack tombstone");
        assert!(
            dir.join("binding.json").is_file(),
            "{id}: binding record lost"
        );
        for gone in ["out", "prepared", "workspace", "staging", "scratch"] {
            assert!(
                !dir.join(gone).exists(),
                "{id}: retained body {gone} survived acknowledgement"
            );
        }
    }
}

// =====================================================================
// Independent verification: declared `verification_argv` runs on the
// bound endpoint's verifier, distinct from the Worker argv — the
// same pass/fail evidence for every bound Worker.
// =====================================================================

/// A Coding run whose Work declares verification: the produced
/// artifact's handoff pins remote verification; the endpoint's
/// `[verification]` capability runs the declared argv through the
/// verifier binary, and the pass lands as a durable
/// `VerificationResult` — identical across bound Workers.
#[test]
fn declared_verification_runs_on_the_endpoint() {
    for imp in WORKER_IMPLS {
        let id = imp.id;
        let rig = rig(&format!("verify-{id}"));
        let root = tmp_root(&format!("verify-{id}-ep"));
        let verifier = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug/taisan-verifier")
            .to_string_lossy()
            .into_owned();
        let ep = endpoint_full(
            &root,
            ENDPOINT_ID,
            endpoint_worker_argv(imp),
            workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID,
            Some(VerificationConfig {
                verifier_argv: vec![verifier],
                egress_allowlist: vec![],
                toolchain: None,
                caches: vec![],
            }),
        );
        let (work_id, execution_id, coding_request_id) = admit_with_verification(
            &rig.store,
            &format!("verify-{id}"),
            vec![vec!["/usr/bin/true".into()]],
        );
        rig.store
            .transact(|tx| {
                tx.apply(&Effect::MarkRequestConsumed {
                    request_id: coding_request_id,
                })
            })
            .unwrap();
        let mut seeded = Seeded {
            request_id: String::new(),
            work_id,
            execution_id,
        };
        seeded.request_id = insert_request(
            &rig,
            &seeded,
            InvocationRole::Coding,
            json!({}),
            Some(ep.bound()),
        );
        let request_id = seeded.request_id.clone();
        let (driver, _factory) = UnixFactory::up(&[&ep]);
        let mut layout = handoff_layout(&rig);
        layout.verification_placement = PlacementTarget::Remote;
        layout.remote_verification_executor = Some(ENDPOINT_ID.into());
        layout.remote_verify = Some(RemoteVerifyDrive {
            port: driver.clone() as Arc<dyn workloop_exec::remote_dispatch::RemoteDispatch>,
            endpoint: ep.bound(),
            limits: verify_limits(),
            scratch_root: rig.root.join("io"),
            profile_id: workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID.into(),
        });
        let sup = remote_supervisor(&rig, driver.clone(), layout);
        drive_remote_until(
            &rig,
            &sup,
            driver.as_ref(),
            &sweep_env_remote_verify(&rig, ENDPOINT_ID),
            &seeded,
        );
        assert_eq!(
            collection_state(&rig.store, &request_id),
            Some(ExecutorCollectionState::Acknowledged),
            "{id}: the producing run did not collect"
        );
        // The verification drive owns the acknowledged handoff's
        // declared argv set: each `drive_handoffs` pass advances the
        // run's persist-before-effect phases over the real endpoint.
        // The bound is wall-clock generous — a parallel workspace run
        // starves the endpoint's verifier process.
        let handoff = rig
            .store
            .transact(|tx| {
                let inv = tx
                    .invocation_for_request(&request_id)?
                    .expect("remote invocation");
                tx.handoff_for_invocation(&inv.id)
            })
            .unwrap()
            .expect("the producing run left a handoff");
        assert_eq!(handoff.state, HandoffState::Acknowledged);
        for _ in 0..900 {
            sup.drive_handoffs(&rig.store).unwrap();
            // The deferred remote-pending marker is itself a recorded
            // result — terminal evidence (Pass/Fail) is the exit, not
            // a non-empty table.
            let done = rig
                .store
                .transact(|tx| tx.verification_results(&handoff.artifact_id))
                .unwrap()
                .iter()
                .any(|r| {
                    matches!(
                        r.result,
                        VerificationOutcome::Pass | VerificationOutcome::Fail
                    )
                });
            if done {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let results = rig
            .store
            .transact(|tx| tx.verification_results(&handoff.artifact_id))
            .unwrap();
        let runs = rig
            .store
            .transact(|tx| tx.verification_runs_for_artifact(&handoff.artifact_id))
            .unwrap();
        // The pass must land on the exact produced commit the
        // acknowledged handoff names — a bare Pass outcome says nothing
        // about which revision it verified.
        let produced = handoff
            .produced
            .as_deref()
            .expect("an acknowledged handoff names its produced commit");
        assert!(
            results
                .iter()
                .any(|r| r.result == VerificationOutcome::Pass && r.produced == produced),
            "{id}: no pass evidence on the produced commit {produced}: \
             {results:?}, runs {runs:?}"
        );
    }
}

// =====================================================================
// Identity boundary: the static check that keeps adapter names out of
// the common suite. Worker identity enters this file only inside the
// marked boundary block above; no scenario may read it.
// =====================================================================

/// Every adapter-name literal appears exactly once — inside the
/// `WORKER_IMPLS` table — and no branch token may sit between the
/// table and a scenario. This mirrors the wire-contract suite's own
/// boundary check.
#[test]
fn common_suite_source_has_no_adapter_name_branch() {
    const BEGIN: &str = "// ---- adapter identity boundary";
    const END: &str = "// ---- end adapter identity boundary";
    const BRANCH_TOKENS: &[&str] = &[
        "if ",
        "if(",
        "match ",
        "matches!",
        "==",
        "!=",
        "=>",
        "assert",
        ".contains(",
        "starts_with(",
        "ends_with(",
    ];
    const IDENTITY_TOKENS: &[&str] = &[
        "fixture_bin",
        "contract_bin",
        "WORKER_IMPLS",
        "impl_bin",
        "imp.id",
        "imp.bin",
        "WORKER_IMPLS[",
        "endpoint_worker_argv",
        "local_worker_argv",
        "endpoint_hang_argv",
        "endpoint_no_artifact_argv",
    ];
    let lines: Vec<&str> = include_str!("executor_interchange.rs").lines().collect();
    let markers = |marker: &str| {
        lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.trim_start().starts_with(marker))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    let begins = markers(BEGIN);
    let ends = markers(END);
    assert_eq!(begins.len(), 1, "identity boundary begin must appear once");
    assert_eq!(ends.len(), 1, "identity boundary end must appear once");
    let (begin, end) = (begins[0], ends[0]);
    assert!(begin < end);
    // Outside the boundary an identity token may only be *consumed* —
    // iterated, passed to an argv builder, or copied into a label —
    // never branched on. A line that names an implementation and also
    // carries a conditional is an adapter-name branch.
    for (i, line) in lines.iter().enumerate() {
        if i > begin && i < end {
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if !IDENTITY_TOKENS.iter().any(|t| line.contains(t)) {
            continue;
        }
        for token in BRANCH_TOKENS {
            assert!(
                !line.contains(token),
                "line {} mixes identity and branching ({token:?}): {line}",
                i + 1
            );
        }
    }
    // Inside the boundary the argv builders may branch on nothing:
    // they are pure data + path joins.
    for (i, line) in lines.iter().enumerate().take(end).skip(begin + 1) {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for token in BRANCH_TOKENS {
            assert!(
                !line.contains(token),
                "line {} branches inside the identity boundary ({token:?}): {line}",
                i + 1
            );
        }
    }
}

// =====================================================================
// The oversized dispatch (#642): an exported input past the 1 MiB
// inline `prepare` bound rides the chunked declare/chunk/finalize
// legs — over the live endpoint, into the same durable shape.
// =====================================================================

/// A source tree the export cannot deflate below the inline bound:
/// xorshift bytes are incompressible, so the bundle stays >1 MiB.
fn commit_oversized_source(rig: &mut Rig) {
    let mut state = 0x9E3779B97F4A7C15u64;
    let big: Vec<u8> = (0..1536 * 1024)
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

/// The live-endpoint row: the oversized export crosses the wire as
/// recorded `prepare` legs, the endpoint's transfer store journals and
/// commits them, and the staged `prepared` tree holds byte-identical
/// bodies — the dispatch then starts the worker exactly as inline.
#[test]
fn a_remote_dispatch_past_the_inline_bound_prepares_chunked() {
    let mut rig = rig("remote-chunked");
    commit_oversized_source(&mut rig);
    let ep = endpoint(
        &rig.root,
        "ep-chunked",
        endpoint_worker_argv(&WORKER_IMPLS[0]),
    );
    let bound = ep.bound();
    let seeded = seed_coding(&rig, "remote-chunked", Some(bound));
    let (driver, factory) = UnixFactory::up(&[&ep]);
    // The first leg lands but its receipt is reported lost — the
    // sequence aborts at the dropped leg, so the next pass must
    // replay the recorded command byte-for-byte while the endpoint
    // resumes its journaled sequence.
    factory.set(|f| f.drop_receipts = 1);
    let sup = remote_supervisor(&rig, driver.clone(), handoff_layout(&rig));
    let _ = sup.consume_requests(&rig.store, now());
    sup.consume_requests(&rig.store, now()).unwrap();

    // The wire carried the chunked sequence — declare, the journaled
    // chunk legs, finalize — never one inline command. The dropped
    // receipt re-sent its recorded command under the same operation
    // id, byte-for-byte.
    let sent = factory.sent();
    let prepares: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Prepare)
        .collect();
    let mut sends_by_id: HashMap<&str, Vec<&ExecutorCommandV1>> = HashMap::new();
    for c in &prepares {
        sends_by_id
            .entry(c.operation_id.as_str())
            .or_default()
            .push(c);
    }
    for (id, sends) in &sends_by_id {
        assert!(
            sends
                .iter()
                .all(|s| s.command_digest == sends[0].command_digest),
            "{id}: a replayed chunked leg differs from its recorded command"
        );
    }
    assert_eq!(
        sends_by_id.values().filter(|v| v.len() == 2).count(),
        1,
        "the dropped leg must replay exactly once: {sends_by_id:?}"
    );
    assert!(
        sends_by_id.values().all(|v| v.len() <= 2),
        "no leg may send more than twice: {sends_by_id:?}"
    );
    let mut seen_ids = BTreeSet::new();
    let phases: Vec<&str> = prepares
        .iter()
        .filter(|c| seen_ids.insert(c.operation_id.as_str()))
        .filter_map(|c| c.payload["transfer"]["phase"].as_str())
        .collect();
    assert_eq!(phases.first(), Some(&"declare"), "{phases:?}");
    assert_eq!(phases.last(), Some(&"finalize"), "{phases:?}");
    assert!(phases.len() >= 4, "chunked legs: {phases:?}");
    assert!(
        phases[1..phases.len() - 1].iter().all(|p| *p == "chunk"),
        "chunked legs: {phases:?}"
    );

    // Endpoint-side the durable shape is the inline path's: a started
    // request record and a prepared tree holding the reassembled
    // bundle — byte-identical to the export the coordinator made.
    let record = ep
        .state()
        .request(&seeded.request_id)
        .unwrap()
        .expect("a prepared request record");
    assert_eq!(record.state, "started", "{record:?}");
    let staged = ep
        .request_dir(&seeded.request_id)
        .join("prepared/workspace-items/source.bundle");
    let staged_bytes = std::fs::metadata(&staged).unwrap().len();
    assert!(
        staged_bytes > workloop_core::executor::MAX_COMMAND_BYTES,
        "the staged bundle must itself exceed the inline bound: {staged_bytes}"
    );
    let refs = git(&rig.source, &["ls-remote", &staged.to_string_lossy()]);
    assert!(refs.contains(&rig.head), "staged bundle refs: {refs}");

    // The transfer spool is empty again — finalize committed the
    // manifest and dropped the staging entry.
    for dir in ["transfers/staging", "transfers/complete"] {
        let path = ep.state_root.join(dir);
        assert!(
            !path.exists() || path.read_dir().unwrap().next().is_none(),
            "{dir} still holds a transfer residue"
        );
    }
}

/// The verify side of the same class (#658): a produced commit whose
/// object closure is past the inline `prepare` bound verifies over the
/// §6 transfer legs — the `verify/...` request identity binds the
/// derived `col-` collection token — and the pass evidence lands
/// exactly as the inline path's.
#[test]
fn declared_verification_past_the_inline_bound_verifies_chunked() {
    let mut rig = rig("verify-chunked");
    commit_oversized_source(&mut rig);
    let root = tmp_root("verify-chunked-ep");
    let verifier = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/taisan-verifier")
        .to_string_lossy()
        .into_owned();
    let ep = endpoint_full(
        &root,
        "ep-verify-chunked",
        endpoint_worker_argv(&WORKER_IMPLS[0]),
        workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID,
        Some(VerificationConfig {
            verifier_argv: vec![verifier],
            egress_allowlist: vec![],
            toolchain: None,
            caches: vec![],
        }),
    );
    let (work_id, execution_id, coding_request_id) = admit_with_verification(
        &rig.store,
        "verify-chunked",
        vec![vec!["/usr/bin/true".into()]],
    );
    rig.store
        .transact(|tx| {
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: coding_request_id,
            })
        })
        .unwrap();
    let mut seeded = Seeded {
        request_id: String::new(),
        work_id,
        execution_id,
    };
    seeded.request_id = insert_request(
        &rig,
        &seeded,
        InvocationRole::Coding,
        json!({}),
        Some(ep.bound()),
    );
    let request_id = seeded.request_id.clone();
    let (driver, factory) = UnixFactory::up(&[&ep]);
    let mut layout = handoff_layout(&rig);
    layout.verification_placement = PlacementTarget::Remote;
    layout.remote_verification_executor = Some("ep-verify-chunked".into());
    layout.remote_verify = Some(RemoteVerifyDrive {
        port: driver.clone() as Arc<dyn workloop_exec::remote_dispatch::RemoteDispatch>,
        endpoint: ep.bound(),
        limits: verify_limits(),
        scratch_root: rig.root.join("io"),
        profile_id: workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID.into(),
    });
    let sup = remote_supervisor(&rig, driver.clone(), layout);
    drive_remote_until(
        &rig,
        &sup,
        driver.as_ref(),
        &sweep_env_remote_verify(&rig, "ep-verify-chunked"),
        &seeded,
    );
    assert_eq!(
        collection_state(&rig.store, &request_id),
        Some(ExecutorCollectionState::Acknowledged),
        "the producing run did not collect"
    );
    let handoff = rig
        .store
        .transact(|tx| {
            let inv = tx
                .invocation_for_request(&request_id)?
                .expect("remote invocation");
            tx.handoff_for_invocation(&inv.id)
        })
        .unwrap()
        .expect("the producing run left a handoff");
    for _ in 0..900 {
        sup.drive_handoffs(&rig.store).unwrap();
        let done = rig
            .store
            .transact(|tx| tx.verification_results(&handoff.artifact_id))
            .unwrap()
            .iter()
            .any(|r| {
                matches!(
                    r.result,
                    VerificationOutcome::Pass | VerificationOutcome::Fail
                )
            });
        if done {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // The verify request's prepare legs crossed the wire as the §6
    // sequence — declare, the journaled chunks, finalize — never one
    // inline command, since the produced closure is past the bound.
    let verify_id = format!("verify/{}", handoff.artifact_id);
    let sent = factory.sent();
    let prepares: Vec<&ExecutorCommandV1> = sent
        .iter()
        .filter(|c| c.operation_kind == OperationKind::Prepare && c.request_id == verify_id)
        .collect();
    let phases: Vec<&str> = prepares
        .iter()
        .filter_map(|c| c.payload["transfer"]["phase"].as_str())
        .collect();
    assert_eq!(phases.first(), Some(&"declare"), "{phases:?}");
    assert_eq!(phases.last(), Some(&"finalize"), "{phases:?}");
    assert!(
        phases[1..phases.len() - 1].iter().all(|p| *p == "chunk"),
        "chunked verify legs: {phases:?}"
    );
    assert!(
        phases.len() >= 4,
        "a >1 MiB bundle takes multiple chunk legs: {phases:?}"
    );
    // The declared collection is the derived token — `verify/...`
    // request ids can never seal inside the transfer-id grammar.
    let declare = prepares
        .iter()
        .find(|c| c.payload["transfer"]["phase"] == "declare")
        .unwrap();
    assert_eq!(
        declare.payload["transfer"]["manifest"]["collection_id"]
            .as_str()
            .unwrap(),
        workloop_core::executor::request_collection_id(&verify_id)
    );

    // The declared items carry past the inline bound — the staged
    // bodies themselves are already acknowledged-reclaimed by the
    // time the run settles, so the manifest's declared bytes are the
    // durable evidence the wire shape proves.
    let declared: u64 = declare.payload["transfer"]["manifest"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["bytes"].as_u64().unwrap())
        .sum();
    assert!(
        declared > workloop_core::executor::MAX_COMMAND_BYTES,
        "the verify material must itself exceed the inline bound: {declared}"
    );
    let produced = handoff
        .produced
        .as_deref()
        .expect("an acknowledged handoff names its produced commit");
    let results = rig
        .store
        .transact(|tx| tx.verification_results(&handoff.artifact_id))
        .unwrap();
    assert!(
        results
            .iter()
            .any(|r| r.result == VerificationOutcome::Pass && r.produced == produced),
        "no pass evidence on the produced commit {produced}: {results:?}"
    );
}
