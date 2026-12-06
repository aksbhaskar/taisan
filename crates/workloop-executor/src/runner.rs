//! The executor-side Invocation lifecycle: stage inputs, launch the
//! configured Worker through the unchanged `describe` / `run`
//! contract under the endpoint's approved isolation profile, inspect
//! and stop by recorded identities, and collect bounded output.
//!
//! Process custody reuses the supervisor's components —
//! `ProcessControlPort` for spawn/inspect/signal/reap, the
//! `containment` gate and mount plan for the v0.3 profile, and
//! `isolation` for the scrubbed environment. The executor never picks
//! an adapter: `worker_argv` is endpoint configuration, and the
//! observed `describe` declaration must match the digest the
//! coordinator's launch configuration bound.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use workloop_core::domain::{ExecutionId, InvocationId, ProcessIdentity, sha256_hex};
use workloop_core::executor::{
    CollectionEntry, ExecutorChunkV1, ExecutorTransferV1, MAX_RECEIPT_BYTES, MAX_VERIFY_COMMANDS,
    RemoteHandoffV1, TransferItemV1, collection_digest, item_content_digest,
};
use workloop_core::identity::HostInstanceId;
use workloop_core::ports::{ProcessControlPort, ProcessEvidence, SpawnError};
use workloop_core::provenance::{
    ClassificationContext, EffectClass, ObservedMutation, WriterAssertions,
    checkpoint_effect_digest, classify_mutation,
};
use workloop_core::worker::IsolationProfile;
use workloop_core::worker_v2::WorkerRequestV2;
use workloop_exec::{adapter, bounded, containment, isolation, self_effect};

use crate::state::{
    CollectionItemRecord, CollectionRecord, EndpointState, ProcessRecord, RequestRecord,
    StateError, StopProof, write_atomic, write_atomic_private,
};

/// Signals used by the bounded escalation (SIGTERM → grace → SIGKILL).
const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;

/// The remote out-directory whitelist (contract §6): everything else
/// in `out/` stays executor-local.
const OUT_WHITELIST: &[&str] = &[
    "report.json",
    "runtime.log",
    "checkpoint.json",
    "handoff.json",
];

/// The produced-object closure item: one git bundle over
/// `base..produced` for producing roles.
const OBJECTS_ITEM: &str = "objects.bundle";

/// The tombstone an over-bound gather leaves in the request dir when
/// it reclaims `out/` (#650): the `limit_exceeded` verdict survives
/// restarts so a replayed collect or a chunked-pull `declare`
/// re-derives it instead of mis-reading the stripped tree as
/// `collection_incomplete`. Lane state, never Worker-writable.
const COLLECTION_OVER_BOUND: &str = "collection-over-bound";

/// Headroom the inline budget reserves inside the receipt envelope:
/// the receipt's own members plus every item descriptor around the
/// `data_b64` bodies — far above what a collect result can carry.
const INLINE_RECEIPT_RESERVE: u64 = 64 * 1024;

/// The inline delivery ceiling for one collect result, in raw item
/// bytes. The receipt bound is on encoded wire bytes and bodies
/// travel base64 (~4/3), so a raw-byte budget must buy back the
/// expansion plus the envelope reserve — a successful collection
/// always fits `MAX_RECEIPT_BYTES` and never degrades to
/// unknown/unavailable after the ledger already committed it. A
/// collection whose bounded items exceed it is `incomplete` on the
/// inline path — the §6 chunked pull (#650) serves it instead.
const INLINE_COLLECT_BUDGET: u64 = (MAX_RECEIPT_BYTES - INLINE_RECEIPT_RESERVE) * 3 / 4;

/// The chunk bound the endpoint declares on a collection transfer
/// (contract §6, #650): one `pending` receipt's `data_b64` stays inside
/// `MAX_RECEIPT_BYTES` after base64 expansion — the same sizing the
/// coordinator's input direction declares.
const COLLECT_CHUNK_BYTES: u64 = 384 * 1024;

/// Poll cadence while a stop escalation waits out the grace period
/// and the post-KILL settle window.
const STOP_POLL: Duration = Duration::from_millis(50);
const KILL_SETTLE: Duration = Duration::from_secs(3);
/// Bounded git invocation timeouts for workspace construction and
/// object bundling.
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// One staged input item from a `prepare` payload.
#[derive(Debug, Clone)]
pub struct StageItem {
    pub item_id: String,
    /// `request` | `input` | `workspace`.
    pub dest: String,
    /// Relative path within the destination (ignored for `request`,
    /// which always lands as `request.json`).
    pub path: String,
    pub digest: String,
    pub bytes: Vec<u8>,
}

/// Why `prepare` refused — mapped to a receipt status + §9 code by
/// the service.
#[derive(Debug)]
pub struct Refusal {
    pub code: &'static str,
    pub detail: String,
}

impl Refusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl From<StateError> for Refusal {
    fn from(e: StateError) -> Self {
        Self::new("unavailable", e.to_string())
    }
}

/// A safe relative path: UTF-8 slash-separated, non-empty, no
/// absolute form, backslash, NUL, or `.`/`..` component — the same
/// grammar the handoff manifest pins.
fn path_is_safe(path: &str) -> bool {
    RemoteHandoffV1::path_is_valid(path)
}

pub enum LaunchOutcome {
    /// `started` — durable process identity exists.
    Started {
        evidence_ref: String,
        identity_digest: String,
    },
    /// `known_not_started` — durable state proves no process exists.
    KnownNotStarted { code: &'static str, detail: String },
    /// `unknown` — a process may exist; nothing was proven.
    Unknown { code: &'static str, detail: String },
}

pub enum ObserveOutcome {
    Running {
        evidence_ref: String,
        identity_digest: String,
    },
    Exited {
        evidence_ref: String,
        identity_digest: String,
    },
    Stopped {
        proof: StopProof,
    },
    Unknown {
        code: &'static str,
        detail: String,
    },
}

pub enum StopOutcome {
    /// Intent is durable and signals were issued; final proof comes
    /// through a later `observe`.
    StopRequested,
    Stopped {
        proof: StopProof,
    },
    Unknown {
        code: &'static str,
        detail: String,
    },
}

pub enum CollectOutcome {
    Collected {
        collection_id: String,
        collection_digest: String,
        /// Items with bodies attached for inline delivery.
        items: Vec<(CollectionItemRecord, Vec<u8>)>,
    },
    Incomplete {
        code: &'static str,
        detail: String,
    },
    Invalid {
        code: &'static str,
        detail: String,
    },
    Unknown {
        code: &'static str,
        detail: String,
    },
}

/// The pull request one `collect` `chunk` phase names (contract §6,
/// #650): the coordinates of the slice the coordinator asks the
/// endpoint to serve. Unlike the push form a `prepare` chunk carries,
/// the request holds no digest — the served header in the `pending`
/// receipt does.
#[derive(Debug, Clone)]
pub struct CollectChunkRequest {
    pub transfer_id: String,
    pub collection_id: String,
    pub item_id: String,
    pub offset: u64,
    pub bytes: u64,
}

/// The outcome of a `collect` transfer phase (contract §6, #650): the
/// endpoint is the sender — `declare` commits the durable collection
/// and names its manifest, `chunk` serves one bounded slice of a
/// retained body, and `finalize` seals the collection once the
/// manifest the coordinator reports re-derives byte-identically. The
/// remaining variants share the `collect` operation's closed
/// vocabulary.
pub enum CollectTransferOutcome {
    /// `declare` — the durable collection's declared manifest.
    Declared {
        manifest: ExecutorTransferV1,
    },
    /// `chunk` — the bounded slice served at the requested offset.
    Chunk {
        chunk: ExecutorChunkV1,
        body: Vec<u8>,
    },
    /// `finalize` — the collection seals; items are the verbatim
    /// descriptors the durable record carries.
    Finalized {
        collection_id: String,
        collection_digest: String,
        items: Vec<CollectionItemRecord>,
    },
    Incomplete {
        code: &'static str,
        detail: String,
    },
    Invalid {
        code: &'static str,
        detail: String,
    },
    Unknown {
        code: &'static str,
        detail: String,
    },
}

impl From<CollectOutcome> for CollectTransferOutcome {
    fn from(outcome: CollectOutcome) -> Self {
        match outcome {
            CollectOutcome::Collected {
                collection_id,
                collection_digest,
                items,
            } => CollectTransferOutcome::Finalized {
                collection_id,
                collection_digest,
                items: items.into_iter().map(|(item, _)| item).collect(),
            },
            CollectOutcome::Incomplete { code, detail } => {
                CollectTransferOutcome::Incomplete { code, detail }
            }
            CollectOutcome::Invalid { code, detail } => {
                CollectTransferOutcome::Invalid { code, detail }
            }
            CollectOutcome::Unknown { code, detail } => {
                CollectTransferOutcome::Unknown { code, detail }
            }
        }
    }
}

/// A `&dyn` handle wrapped so the generic `&impl ProcessControlPort`
/// probe helpers accept it — every call delegates verbatim.
struct PortRef<'a>(&'a (dyn ProcessControlPort + Send + Sync));

impl ProcessControlPort for PortRef<'_> {
    fn spawn(
        &self,
        argv: &[String],
        cwd: &Path,
        env: &workloop_core::ports::WorkerEnv,
    ) -> Result<ProcessIdentity, SpawnError> {
        self.0.spawn(argv, cwd, env)
    }
    fn snapshot_descendants(&self, leader_pid: i32) -> Result<Vec<ProcessIdentity>, String> {
        self.0.snapshot_descendants(leader_pid)
    }
    fn group_members(&self, pgid: i32) -> Result<Vec<ProcessIdentity>, String> {
        self.0.group_members(pgid)
    }
    fn matching_processes(
        &self,
        command: &str,
    ) -> Result<Vec<workloop_core::ports::ProcessMatch>, String> {
        self.0.matching_processes(command)
    }
    fn processes_in_directory(
        &self,
        dir: &Path,
    ) -> Result<Vec<workloop_core::ports::ProcessMatch>, String> {
        self.0.processes_in_directory(dir)
    }
    fn processes_in_namespace_dir(
        &self,
        dir: &Path,
    ) -> Result<Vec<workloop_core::ports::ProcessMatch>, String> {
        self.0.processes_in_namespace_dir(dir)
    }
    fn inspect(&self, identity: &ProcessIdentity) -> ProcessEvidence {
        self.0.inspect(identity)
    }
    fn signal_verified(
        &self,
        identity: &ProcessIdentity,
        signal: i32,
    ) -> workloop_core::ports::SignalOutcome {
        self.0.signal_verified(identity, signal)
    }
    fn signal_group(&self, pgid: i32, signal: i32) -> workloop_core::ports::SignalOutcome {
        self.0.signal_group(pgid, signal)
    }
    fn reap(&self, pid: i32) -> Option<i32> {
        self.0.reap(pid)
    }
    fn run_probe(
        &self,
        argv: &[String],
        cwd: &Path,
        env: &workloop_core::ports::WorkerEnv,
        timeout: Duration,
    ) -> Result<workloop_core::ports::ProbeOutcome, SpawnError> {
        self.0.run_probe(argv, cwd, env, timeout)
    }
}

/// The executor-side runner. Holds no mutable in-memory Invocation
/// state — everything consults the durable records so a transport
/// session's lifetime is irrelevant.
pub struct Runner {
    port: Arc<dyn ProcessControlPort + Send + Sync>,
    state: EndpointState,
    profile: IsolationProfile,
    worker_argv: Vec<String>,
    /// The endpoint's configured verification boundary (`#383`);
    /// `None` means `verify-task/1` requests were already refused at
    /// prepare.
    verification: Option<crate::config::VerificationConfig>,
    /// Live verification egress proxies, keyed by request id — a
    /// live resource, never durable state: the proxy grants egress
    /// only while the verifier it serves is running, and a service
    /// restart ends both together (the bound incarnation is gone).
    egress_proxies:
        std::sync::Mutex<std::collections::HashMap<String, workloop_exec::egress::ConnectProxy>>,
    max_state_bytes: u64,
    max_one_way_delay_ms: u64,
    clock_offset_ms: std::sync::atomic::AtomicI64,
    clock_uncertainty_ms: u64,
}

impl Runner {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        port: Arc<dyn ProcessControlPort + Send + Sync>,
        state: EndpointState,
        profile: IsolationProfile,
        worker_argv: Vec<String>,
        verification: Option<crate::config::VerificationConfig>,
        max_state_bytes: u64,
        max_one_way_delay_ms: u64,
        clock_uncertainty_ms: u64,
    ) -> Self {
        Self {
            port,
            state,
            profile,
            worker_argv,
            verification,
            egress_proxies: std::sync::Mutex::new(std::collections::HashMap::new()),
            max_state_bytes,
            max_one_way_delay_ms,
            clock_offset_ms: std::sync::atomic::AtomicI64::new(0),
            clock_uncertainty_ms,
        }
    }

    /// Record the measured coordinator↔endpoint offset (coordinator
    /// minus endpoint wall clock) from the authenticated session's
    /// challenge timestamp. Applied at the conservative edge when a
    /// deadline is converted to local time (contract §8): skew may
    /// consume the authorized interval but never extend it, so an
    /// offset that would inflate the remaining runtime clamps to
    /// zero.
    pub fn record_clock_offset(&self, coordinator_time_unix_ms: i64, received_at_unix_ms: i64) {
        self.clock_offset_ms.store(
            coordinator_time_unix_ms
                .saturating_sub(received_at_unix_ms)
                .max(0),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    pub fn measured_clock_offset_ms(&self) -> i64 {
        self.clock_offset_ms
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn now_seconds() -> i64 {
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

    fn request_dir(&self, record: &RequestRecord) -> PathBuf {
        self.state.request_path(&record.request_id)
    }

    // -----------------------------------------------------------------
    // prepare: validated, digest-checked staging
    // -----------------------------------------------------------------

    /// Stage the declared items: every body is digest-verified before
    /// it lands, staging is atomic (a `staging/` scratch renamed into
    /// `prepared/` only after every check), and no Worker process can
    /// exist yet. Returns the input-manifest digest recorded in the
    /// request record.
    pub fn stage(&self, record: &RequestRecord, items: &[StageItem]) -> Result<String, Refusal> {
        let dir = self.request_dir(record);
        let staging = dir.join("staging");
        let prepared = dir.join("prepared");
        if prepared.is_dir() {
            return Err(Refusal::new(
                "request_identity_mismatch",
                "request already has a prepared input set",
            ));
        }
        if items.len() as u64 > record.limits.max_item_count {
            return Err(Refusal::new(
                "limit_exceeded",
                format!("{} items exceed max_item_count", items.len()),
            ));
        }
        let total: u64 = items.iter().map(|i| i.bytes.len() as u64).sum();
        if total > record.limits.max_input_bytes {
            return Err(Refusal::new(
                "limit_exceeded",
                format!("input {total} bytes exceed max_input_bytes"),
            ));
        }
        if total > self.max_state_bytes {
            return Err(Refusal::new(
                "limit_exceeded",
                format!("input {total} bytes exceed the endpoint storage bound"),
            ));
        }
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging)
            .map_err(|e| Refusal::new("unavailable", e.to_string()))?;

        let mut request_seen = false;
        let mut provider_seen = false;
        let mut manifest_entries: Vec<serde_json::Value> = Vec::new();
        for item in items {
            if !matches!(
                item.dest.as_str(),
                "request" | "input" | "workspace" | "provider"
            ) {
                return Err(Refusal::new(
                    "input_invalid",
                    format!(
                        "item {:?} names unknown destination {:?}",
                        item.item_id, item.dest
                    ),
                ));
            }
            if item.bytes.len() as u64 > record.limits.max_input_bytes {
                return Err(Refusal::new(
                    "limit_exceeded",
                    "one item exceeds max_input_bytes",
                ));
            }
            if item_content_digest(&item.bytes) != item.digest {
                return Err(Refusal::new(
                    "input_invalid",
                    format!(
                        "item {:?} digest does not match its declared value",
                        item.item_id
                    ),
                ));
            }
            let target = match item.dest.as_str() {
                "request" => {
                    if request_seen {
                        return Err(Refusal::new("input_invalid", "duplicate request body"));
                    }
                    // The request body must be well-formed JSON — the
                    // Worker parses it verbatim, so an unparseable
                    // body is refused here, before any process exists.
                    if serde_json::from_slice::<serde_json::Value>(&item.bytes).is_err() {
                        return Err(Refusal::new(
                            "input_invalid",
                            "request body is not valid JSON",
                        ));
                    }
                    request_seen = true;
                    staging.join("request.json")
                }
                "input" => {
                    if !path_is_safe(&item.path) {
                        return Err(Refusal::new(
                            "input_invalid",
                            format!("item {:?} path {:?} is unsafe", item.item_id, item.path),
                        ));
                    }
                    staging.join("input").join(&item.path)
                }
                "provider" => {
                    if provider_seen {
                        return Err(Refusal::new(
                            "input_invalid",
                            "duplicate provider contract item",
                        ));
                    }
                    // The provider contract stages at a fixed name —
                    // its declared path is never consulted, so nothing
                    // submitted can steer the mount source.
                    provider_seen = true;
                    staging.join("provider-config")
                }
                _ => {
                    if !path_is_safe(&item.path) {
                        return Err(Refusal::new(
                            "input_invalid",
                            format!("item {:?} path {:?} is unsafe", item.item_id, item.path),
                        ));
                    }
                    staging.join("workspace-items").join(&item.path)
                }
            };
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| Refusal::new("unavailable", e.to_string()))?;
            }
            write_atomic(&target, &item.bytes)?;
            manifest_entries.push(serde_json::json!({
                "item_id": item.item_id,
                "dest": item.dest,
                "path": if item.dest == "request" { "request.json" } else { item.path.as_str() },
                "bytes": item.bytes.len(),
                "digest": item.digest,
            }));
        }
        if !request_seen {
            return Err(Refusal::new("input_invalid", "no request body item staged"));
        }
        manifest_entries.sort_by(|a, b| {
            a["item_id"]
                .as_str()
                .unwrap_or_default()
                .cmp(b["item_id"].as_str().unwrap_or_default())
        });
        let manifest_digest = sha256_hex(
            "taisan.executor.input-manifest.v1",
            &workloop_core::domain::canonical_json(&serde_json::Value::Array(manifest_entries)),
        );
        std::fs::rename(&staging, &prepared)
            .map_err(|e| Refusal::new("unavailable", e.to_string()))?;
        Ok(manifest_digest)
    }

    /// The canonical request body bytes staged at prepare — needed to
    /// serve them to the Worker at `/taisan/request.json`.
    fn prepared_request(&self, record: &RequestRecord) -> PathBuf {
        self.request_dir(record).join("prepared/request.json")
    }

    // -----------------------------------------------------------------
    // runtime credential staging (contract §7)
    // -----------------------------------------------------------------

    /// Stage the one-Invocation runtime credential into a mode-0600
    /// file bound to the launch configuration digest. It never
    /// appears in argv, env, receipts, or logs.
    pub fn stage_credential(
        &self,
        record: &RequestRecord,
        launch_config_digest: &str,
        secret: &[u8],
    ) -> Result<(), &'static str> {
        if launch_config_digest != record.launch_config_digest {
            return Err("request_unknown");
        }
        if record.state != "prepared" {
            return Err("not_prepared");
        }
        if secret.is_empty() || secret.len() as u64 > 4096 {
            return Err(if secret.is_empty() {
                "secret_invalid"
            } else {
                "secret_oversize"
            });
        }
        let path = self.request_dir(record).join("runtime-auth");
        // Owner-only from creation: the contract requires mode 0600,
        // and a permission failure refuses the staging rather than
        // leaving a world-readable credential.
        write_atomic_private(&path, secret).map_err(|_| "unavailable")?;
        Ok(())
    }

    /// Whether a staged runtime credential exists for this request.
    pub fn has_credential(&self, record: &RequestRecord) -> bool {
        self.request_dir(record).join("runtime-auth").is_file()
    }

    /// Remove the staged credential — after stop proof, and on every
    /// terminal not-started answer the file's retention ends
    /// (contract §7).
    pub(crate) fn release_credential(&self, record: &RequestRecord) {
        let _ = std::fs::remove_file(self.request_dir(record).join("runtime-auth"));
    }

    /// Shut down and release a live verification egress proxy — on a
    /// failed launch the grant ends before any verifier could use it,
    /// and at stop proof the process it served is gone.
    fn release_egress_proxy(&self, record: &RequestRecord) {
        let proxy = self
            .egress_proxies
            .lock()
            .expect("egress proxy lock")
            .remove(&record.request_id);
        if let Some(proxy) = proxy {
            proxy.shutdown();
        }
    }

    // -----------------------------------------------------------------
    // start
    // -----------------------------------------------------------------

    /// The conservative local cutoff for the bound deadline: the
    /// coordinator's absolute deadline converted to endpoint time at
    /// the pessimistic edge — measured offset plus uncertainty plus
    /// the configured one-way delay — so skew can only shorten the
    /// authorized interval (contract §8). `None` means no positive
    /// interval remains.
    fn local_deadline_ms(&self, record: &RequestRecord) -> Option<i64> {
        let offset = self
            .clock_offset_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let coordinator_now_ms = Self::now_ms().saturating_add(offset);
        let remaining = record
            .deadline_unix_seconds
            .saturating_mul(1000)
            .saturating_sub(coordinator_now_ms);
        let conservative = remaining
            .saturating_sub(self.clock_uncertainty_ms as i64)
            .saturating_sub(self.max_one_way_delay_ms as i64);
        if conservative <= 0 {
            return None;
        }
        Some(Self::now_ms().saturating_add(conservative))
    }

    /// Construct the managed workspace and launch the Worker. The
    /// caller holds the durable record; this runs the whole gate →
    /// declaration → spawn sequence and returns the outcome the
    /// start receipt carries.
    pub fn launch(&self, record: &RequestRecord) -> LaunchOutcome {
        // A `verify-task/1` request runs the endpoint-configured
        // verifier, never the Worker adapter (`#383`).
        if record.task_kind == "verify" {
            return self.launch_verify(record);
        }
        let dir = self.request_dir(record);
        let prepared = dir.join("prepared");
        let workspace = dir.join("workspace");
        let out_dir = dir.join("out");
        let scratch = dir.join("scratch");

        // Deadline first: no positive remaining interval refuses the
        // start — skew and delay may consume budget, never extend it.
        let Some(local_deadline_ms) = self.local_deadline_ms(record) else {
            return LaunchOutcome::KnownNotStarted {
                code: "limit_exceeded",
                detail: "no positive runtime interval remains under the bound deadline".into(),
            };
        };

        // The declared runtime credential must be staged before a
        // launch that mounts it.
        if record.runtime_auth_mount && !self.has_credential(record) {
            return LaunchOutcome::KnownNotStarted {
                code: "input_invalid",
                detail: "runtime_auth_mount declared but no credential is staged".into(),
            };
        }

        // --- construct the managed workspace -------------------------
        let git_wanted = record
            .launch_config_body
            .get("workspace_git")
            .and_then(|v| v.as_bool())
            .unwrap_or(record.workspace_grant == "writable");
        if let Err(detail) = self.build_workspace(record, &prepared, &workspace, git_wanted) {
            return LaunchOutcome::KnownNotStarted {
                code: "input_invalid",
                detail,
            };
        }
        if let Err(e) = std::fs::create_dir_all(&out_dir) {
            return LaunchOutcome::KnownNotStarted {
                code: "unavailable",
                detail: format!("out dir: {e}"),
            };
        }

        // --- scrubbed environment ------------------------------------
        if let Err(e) = std::fs::create_dir_all(&scratch) {
            return LaunchOutcome::KnownNotStarted {
                code: "unavailable",
                detail: format!("scratch dir: {e}"),
            };
        }
        let mut env = match isolation::prepare(&self.profile, &scratch) {
            Ok(env) => env,
            Err(why) => {
                return LaunchOutcome::KnownNotStarted {
                    code: "input_invalid",
                    detail: format!("isolation.environment_preparation_failed: {why}"),
                };
            }
        };
        // Every request this endpoint serves arrived over the executor
        // transport — the run is remote by definition. The marker is a
        // non-credential constant the Worker shim reads to write the
        // remote handoff manifest the collection contract requires.
        env.vars
            .push(("TAISAN_REMOTE_INVOCATION".into(), "1".into()));

        // --- containment gate: the negative preflight -----------------
        let now = Self::now_seconds();
        let port: &dyn ProcessControlPort = self.port.as_ref();
        let gate = match containment::gate(
            port,
            self.state.root(),
            &self.profile,
            &self.worker_argv,
            None,
            now,
        ) {
            Ok(gate) => gate,
            Err(containment::GateError::Refused(reason)) => {
                return LaunchOutcome::KnownNotStarted {
                    code: "capability_missing",
                    detail: format!("isolation.containment_refused: {reason}"),
                };
            }
            Err(containment::GateError::Fault(detail)) => {
                return LaunchOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("isolation.containment_fault: {detail}"),
                };
            }
        };
        // A declared read-only workspace grant is only meaningful when
        // the gate can enforce it.
        if record.workspace_grant == "read_only" {
            let enforceable = matches!(gate, containment::Gate::Ready { .. });
            if !enforceable {
                return LaunchOutcome::KnownNotStarted {
                    code: "capability_missing",
                    detail: "workspace_grant read_only requires enforceable containment".into(),
                };
            }
        }

        // --- §7 worker egress: declared-host CONNECT proxy ------------
        // Declared model-API hosts grant egress only through the
        // proxy — declared hosts on an uncontained launch refuse, the
        // same refusal the verify egress applies. The proxy serves
        // the declaration probe and the launch alike: both mount the
        // same boundary (the coordinator-side `contained_exec` fills
        // the grant for probes and launches the same way).
        let declared_hosts: Vec<String> = record
            .launch_config_body
            .get("model_api_hosts")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let proxy = if declared_hosts.is_empty() {
            None
        } else {
            if !matches!(gate, containment::Gate::Ready { .. }) {
                return LaunchOutcome::KnownNotStarted {
                    code: "capability_missing",
                    detail: "worker launch declares model-API egress hosts but the launch is uncontained".into(),
                };
            }
            let sock_tag = &sha256_hex("worker-egress", record.request_id.as_bytes())[..16];
            let egress_dir = self.state.root().join("egress");
            // Proxy setup is pre-spawn machinery — its failure proves
            // no Worker exists, so the answer is `known_not_started`,
            // never the `live_unknown` fence that would hold the
            // execution slot for a launch that cannot have happened.
            let sock_dir = match workloop_exec::egress::socket_dir(&egress_dir) {
                Ok(dir) => dir,
                Err(e) => {
                    return LaunchOutcome::KnownNotStarted {
                        code: "unavailable",
                        detail: format!("worker.egress_unavailable: {e}"),
                    };
                }
            };
            let sock = sock_dir.join(format!("worker-{sock_tag}.sock"));
            let evidence = egress_dir.join(format!("worker-{sock_tag}-egress.jsonl"));
            match workloop_exec::egress::ConnectProxy::start(&sock, declared_hosts, &evidence) {
                Ok(proxy) => Some(proxy),
                Err(e) => {
                    return LaunchOutcome::KnownNotStarted {
                        code: "unavailable",
                        detail: format!("worker.egress_unavailable: {e}"),
                    };
                }
            }
        };
        let proxy_sock = proxy.as_ref().map(|p| p.sock_path().to_path_buf());
        // The relay executable is the executor binary's own
        // `__sandbox-relay` — bound read-only like every argv path.
        let relay_exe = if proxy.is_some() {
            match std::env::current_exe() {
                Ok(exe) if exe.is_absolute() && exe.exists() => Some(exe),
                _ => {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::KnownNotStarted {
                        code: "unavailable",
                        detail: "worker.egress_unavailable: no sandbox relay executable".into(),
                    };
                }
            }
        } else {
            None
        };
        // The staged provider contract, when one was staged —
        // re-validated at launch against the staged credential the
        // same way the coordinator-side boundary validates every
        // grant (a staged credential makes the containment check
        // meaningful; without one the check is structural).
        let provider_config = {
            let path = prepared.join("provider-config");
            if path.is_file() {
                let staged_secret = if record.runtime_auth_mount {
                    std::fs::read(dir.join("runtime-auth")).ok()
                } else {
                    None
                };
                match workloop_exec::bindings::validate(&path, staged_secret.as_deref()) {
                    Ok(()) => Some(path),
                    Err(why) => {
                        if let Some(proxy) = proxy {
                            proxy.shutdown();
                        }
                        return LaunchOutcome::KnownNotStarted {
                            code: "input_invalid",
                            detail: format!("provider contract refused: {why}"),
                        };
                    }
                }
            } else {
                None
            }
        };

        // --- Worker declaration: unchanged `describe` contract --------
        let declaration = match &gate {
            containment::Gate::Uncontained => {
                match adapter::observe_worker_declaration_v2(
                    &PortRef(self.port.as_ref()),
                    &self.worker_argv,
                    &workspace,
                    &env,
                ) {
                    Ok((_, surface)) => surface,
                    Err(why) => {
                        return LaunchOutcome::KnownNotStarted {
                            code: "input_invalid",
                            detail: format!("worker declaration unavailable: {why}"),
                        };
                    }
                }
            }
            containment::Gate::Ready { primitive, worker } => {
                let gitconfig = scratch.join("gitconfig");
                let describe_argv = adapter::describe_argv(&self.worker_argv);
                let mut extra_binds = containment::extra_binds(&describe_argv, worker.as_deref());
                // A granted proxy runs its relay as the sandbox init —
                // the same wrap the launch gets, so the declaration
                // observes the boundary the run will.
                let describe_exec = if let Some(exe) = &relay_exe {
                    extra_binds.push(exe.clone());
                    containment::relay_wrapped(&describe_argv, exe)
                } else {
                    describe_argv.clone()
                };
                let plan = containment::MountPlan {
                    workspace: Some((workspace.clone(), true)),
                    request: None,
                    input: None,
                    out: None,
                    gitconfig: Some(gitconfig),
                    runtime_auth: None,
                    provider_config: provider_config.clone(),
                    proxy_sock: proxy_sock.clone(),
                    toolchain: None,
                    caches: vec![],
                    ca_bundles: containment::ca_trust_binds(&self.profile),
                    extra_binds,
                    extra_rw_binds: vec![],
                    supervised_binds: vec![],
                    worker: worker.clone(),
                    mask_roots: vec![self.state.root().to_path_buf()],
                    masked_files: vec![],
                };
                let outer = containment::bwrap_args(primitive, &plan, &describe_exec, "/workspace");
                let contained = containment::contained_env(
                    &env,
                    proxy_sock
                        .is_some()
                        .then_some(workloop_exec::egress::RELAY_PROXY_URL),
                );
                match adapter::observe_worker_declaration_v2_with_argv(
                    &PortRef(self.port.as_ref()),
                    &outer,
                    &scratch,
                    &contained,
                ) {
                    Ok((_, surface)) => surface,
                    Err(why) => {
                        if let Some(proxy) = proxy {
                            proxy.shutdown();
                        }
                        return LaunchOutcome::KnownNotStarted {
                            code: "input_invalid",
                            detail: format!("worker declaration unavailable: {why}"),
                        };
                    }
                }
            }
        };

        // The observed declaration must match the binding the launch
        // configuration pinned — a drifted adapter is a configuration
        // refusal, never a quiet substitution.
        if let Err(detail) = self.check_worker_binding(record, &declaration) {
            if let Some(proxy) = proxy {
                proxy.shutdown();
            }
            return LaunchOutcome::KnownNotStarted {
                code: "configuration_mismatch",
                detail,
            };
        }

        // --- spawn ----------------------------------------------------
        let mut inner = self.worker_argv.clone();
        let (argv, launch_env, cwd): (Vec<String>, _, PathBuf) = match &gate {
            containment::Gate::Uncontained => {
                inner.extend([
                    "run".into(),
                    "--request".into(),
                    self.prepared_request(record).to_string_lossy().into_owned(),
                    "--out".into(),
                    out_dir.to_string_lossy().into_owned(),
                ]);
                (inner, env, workspace.clone())
            }
            containment::Gate::Ready { primitive, worker } => {
                inner.extend([
                    "run".into(),
                    "--request".into(),
                    containment::SANDBOX_REQUEST.into(),
                    "--out".into(),
                    containment::SANDBOX_OUT.into(),
                ]);
                let input_dir = dir.join("prepared/input");
                let mut extra_binds = containment::extra_binds(&inner, worker.as_deref());
                // A granted proxy runs its relay as the sandbox init —
                // the worker argv never sees the socket path; the
                // contained environment points HTTPS_PROXY at the
                // relay.
                let exec_argv = if let Some(exe) = &relay_exe {
                    extra_binds.push(exe.clone());
                    containment::relay_wrapped(&inner, exe)
                } else {
                    inner.clone()
                };
                let plan = containment::MountPlan {
                    workspace: Some((workspace.clone(), record.workspace_grant == "read_only")),
                    request: Some(self.prepared_request(record)),
                    input: input_dir.is_dir().then_some(input_dir),
                    out: Some(out_dir.clone()),
                    gitconfig: Some(scratch.join("gitconfig")),
                    runtime_auth: if record.runtime_auth_mount {
                        Some(dir.join("runtime-auth"))
                    } else {
                        None
                    },
                    provider_config: provider_config.clone(),
                    proxy_sock: proxy_sock.clone(),
                    toolchain: None,
                    caches: vec![],
                    ca_bundles: containment::ca_trust_binds(&self.profile),
                    extra_binds,
                    extra_rw_binds: vec![],
                    supervised_binds: vec![],
                    worker: worker.clone(),
                    mask_roots: vec![self.state.root().to_path_buf()],
                    masked_files: vec![],
                };
                if let Some(reason) = containment::plan_denial(&plan) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::KnownNotStarted {
                        code: "capability_missing",
                        detail: format!("mount plan denied: {reason}"),
                    };
                }
                (
                    containment::bwrap_args(primitive, &plan, &exec_argv, "/workspace"),
                    containment::contained_env(
                        &env,
                        proxy_sock
                            .is_some()
                            .then_some(workloop_exec::egress::RELAY_PROXY_URL),
                    ),
                    workspace.clone(),
                )
            }
        };

        match self.port.spawn(&argv, &cwd, &launch_env) {
            Ok(identity) => {
                // Descendant coverage starts at launch — a writer that
                // escapes before the first poll is still recorded.
                let mut descendants = self
                    .port
                    .snapshot_descendants(identity.pid)
                    .unwrap_or_default();
                descendants.retain(|d| d.pid != identity.pid);
                let evidence_ref = format!(
                    "proc-{}-{}",
                    sanitize_branch_component(&record.request_id),
                    sanitize_branch_component(&record.invocation_id)
                );
                let snapshot = std::iter::once(identity.clone())
                    .chain(descendants.iter().cloned())
                    .collect::<Vec<_>>();
                let identity_digest = Self::process_identity_digest(&snapshot);
                let snapshot_digest = Self::snapshot_digest(&snapshot);
                let process = ProcessRecord {
                    evidence_ref: evidence_ref.clone(),
                    identity_digest: identity_digest.clone(),
                    leader: identity,
                    descendants,
                    snapshot_digest,
                    leader_exit_code: None,
                    local_deadline_unix_ms: local_deadline_ms,
                };
                if let Err(e) = self.state.put_process(&record.request_id, &process) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::Unknown {
                        code: "process_identity_unavailable",
                        detail: format!("process identity could not be recorded: {e}"),
                    };
                }
                // The declared-host grant lives exactly as long as the
                // worker it serves: held in-memory until stop proof
                // releases it.
                if let Some(proxy) = proxy {
                    self.egress_proxies
                        .lock()
                        .expect("egress proxy lock")
                        .insert(record.request_id.clone(), proxy);
                }
                LaunchOutcome::Started {
                    evidence_ref,
                    identity_digest,
                }
            }
            Err(SpawnError::Refused { reason }) => {
                if let Some(proxy) = proxy {
                    proxy.shutdown();
                }
                LaunchOutcome::KnownNotStarted {
                    code: "known_not_started",
                    detail: format!("spawn refused: {reason}"),
                }
            }
            Err(SpawnError::Unknown { reason, .. }) => {
                if let Some(proxy) = proxy {
                    proxy.shutdown();
                }
                LaunchOutcome::Unknown {
                    code: "process_identity_unavailable",
                    detail: format!("spawn outcome unknown: {reason}"),
                }
            }
        }
    }

    /// Verify the observed `describe` surface against the launch
    /// configuration's `worker_binding` block.
    fn check_worker_binding(
        &self,
        record: &RequestRecord,
        observed: &adapter::WorkerDeclaration,
    ) -> Result<(), String> {
        let binding = record
            .launch_config_body
            .get("worker_binding")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let expected = |key: &str| binding.get(key).and_then(|v| v.as_str());
        let mut mismatches = Vec::new();
        if let Some(adapter_id) = expected("adapter")
            && adapter_id != observed.adapter.as_str()
        {
            mismatches.push(format!(
                "adapter identity {adapter_id:?} bound, {:?} declared",
                observed.adapter.as_str()
            ));
        }
        if let Some(version) = expected("adapter_version")
            && version != observed.adapter_version
        {
            mismatches.push(format!(
                "adapter version {version:?} bound, {:?} declared",
                observed.adapter_version
            ));
        }
        if let Some(version) = expected("runtime_version")
            && version != observed.runtime_version
        {
            mismatches.push(format!(
                "runtime version {version:?} bound, {:?} declared",
                observed.runtime_version
            ));
        }
        if let Some(digest) = expected("capability_digest") {
            let observed_digest = observed.capability_digest();
            if digest != observed_digest {
                mismatches.push(format!(
                    "capability digest {digest} bound, {observed_digest} declared"
                ));
            }
        }
        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(mismatches.join("; "))
        }
    }

    /// Build the managed workspace: when the launch declares a git
    /// workspace, the staged `source.bundle` object's pinned refs are
    /// imported and `work/<work_id>` checks out the request-pinned
    /// head — the same rebuild the canonical `remote_prepare` runs,
    /// verified against the request body, never the staged claim
    /// alone. A surviving tree from a torn earlier start is reused
    /// when it re-verifies against the same pin and rebuilt
    /// otherwise — managed state, never preserved.
    fn build_workspace(
        &self,
        record: &RequestRecord,
        prepared: &Path,
        workspace: &Path,
        git_wanted: bool,
    ) -> Result<(), String> {
        let items = prepared.join("workspace-items");
        if !git_wanted {
            if workspace.exists() {
                return Err("workspace already exists".into());
            }
            std::fs::create_dir_all(workspace).map_err(|e| format!("workspace: {e}"))?;
            if items.is_dir() {
                copy_tree(&items, workspace).map_err(|e| format!("workspace items: {e}"))?;
            }
            return Ok(());
        }

        // The head the managed tree checks out is the request's own
        // pin, derived from the staged, digest-bound body — never
        // from a staged claim.
        let request_bytes = std::fs::read(prepared.join("request.json"))
            .map_err(|e| format!("request body: {e}"))?;
        let request = workloop_core::worker_v2::WorkerRequestV2::parse(&request_bytes)
            .map_err(|e| format!("request body does not parse: {e}"))?;
        let head = workloop_exec::remote_prepare::expected_head(&request);
        let head_ref = workloop_exec::remote_prepare::expected_head_ref(&request);
        let bundle = items.join("source.bundle");
        if !bundle.is_file() {
            return Err("workspace rebuild requires a source bundle item".into());
        }

        // Only a torn earlier start can leave a tree here — the
        // one-start slot keeps worker-modified trees out of this
        // path. A tree that verifies against the same pin is reused —
        // the staged overlays below still apply, the same files a
        // clean build lays — anything else is rebuilt: the workspace
        // is managed, never preserved.
        let reused = workspace.exists() && Self::workspace_is_pinned(workspace, &head);
        if workspace.exists() && !reused {
            std::fs::remove_dir_all(workspace).map_err(|e| format!("workspace: {e}"))?;
        }
        if !reused {
            std::fs::create_dir_all(workspace).map_err(|e| format!("workspace: {e}"))?;

            let branch = format!("work/{}", sanitize_branch_component(&record.work_id));
            run_git(&["init"], workspace).map_err(|e| format!("git init: {e}"))?;
            workloop_exec::workspace::seed_residue_excludes(&workspace.join(".git"))
                .map_err(|e| format!("seed residue excludes: {e}"))?;

            // The bundle must verify and its recorded tips must name the
            // exact commits the request pins — a closure for different
            // commits is refused, never imported. `git bundle` needs a
            // repository context; the fresh init supplies it.
            run_git(&["bundle", "verify", &bundle.to_string_lossy()], workspace)
                .map_err(|e| format!("source bundle fails verification: {e}"))?;
            let heads = run_git_out(
                &["bundle", "list-heads", &bundle.to_string_lossy()],
                workspace,
            )
            .map_err(|e| format!("source bundle: {e}"))?;
            let expect_base = format!(
                "{} {}base",
                request.base.object,
                workloop_exec::remote_export::EXPORT_REF_PREFIX
            );
            if !heads.lines().any(|l| l.trim() == expect_base) {
                return Err("source bundle does not pin the request base".into());
            }
            if head != request.base.object {
                let expect_head = format!(
                    "{head} {}{head_ref}",
                    workloop_exec::remote_export::EXPORT_REF_PREFIX
                );
                if !heads.lines().any(|l| l.trim() == expect_head) {
                    return Err("source bundle does not pin the request head".into());
                }
            }

            let src = bundle.to_string_lossy().into_owned();
            run_git(
                &[
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    &src,
                    &format!(
                        "+{}base:refs/heads/taisan-base",
                        workloop_exec::remote_export::EXPORT_REF_PREFIX
                    ),
                ],
                workspace,
            )
            .map_err(|_| "base objects could not be imported from the bundle".to_string())?;
            if head != request.base.object {
                run_git(
                    &[
                        "fetch",
                        "--no-tags",
                        "--no-write-fetch-head",
                        "--",
                        &src,
                        &format!(
                            "+{}{head_ref}:refs/heads/taisan-head",
                            workloop_exec::remote_export::EXPORT_REF_PREFIX
                        ),
                    ],
                    workspace,
                )
                .map_err(|_| "head objects could not be imported from the bundle".to_string())?;
            }
            run_git(&["checkout", "-b", &branch, &head], workspace)
                .map_err(|e| format!("checkout: {e}"))?;
            if run_git_out(&["rev-parse", "--verify", "HEAD"], workspace)? != head {
                return Err("checkout did not land on the pinned head".into());
            }
            if !run_git_out(&["status", "--porcelain"], workspace)?.is_empty() {
                return Err("workspace is not clean after checkout".into());
            }
            if workspace.join(".git/objects/info/alternates").exists() {
                return Err("workspace carries object alternates".into());
            }
            if !run_git_out(&["remote"], workspace)?.is_empty() {
                return Err("workspace carries remotes".into());
            }
        }

        // Overlay any remaining workspace items after the checkout —
        // the source bundle itself is the object source, never
        // workspace content: a runtime `git add -A` would commit it
        // into produced. A reused tree gets the same application: a
        // start torn between checkout and overlay left a pinned,
        // clean tree whose staged inputs were never laid.
        if items.is_dir() {
            for entry in walk(&items) {
                let rel = entry
                    .strip_prefix(&items)
                    .map_err(|_| "path outside staging".to_string())?;
                if rel == std::path::Path::new("source.bundle") {
                    continue;
                }
                let rel_str = rel.to_string_lossy();
                if !path_is_safe(&rel_str) {
                    return Err(format!("unsafe workspace path {rel_str:?}"));
                }
                let meta = entry.symlink_metadata().map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() {
                    return Err(format!("workspace item {rel_str:?} is a symlink"));
                }
                if meta.is_dir() {
                    std::fs::create_dir_all(workspace.join(rel)).map_err(|e| e.to_string())?;
                } else {
                    std::fs::copy(&entry, workspace.join(rel)).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }

    /// `true` only when an existing managed tree still verifies
    /// against the request's pinned head: a `.git` carrying the exact
    /// checkout and a clean status. Reuse is replay evidence, not a
    /// trust in the tree's existence — anything that does not
    /// re-verify is rebuilt.
    fn workspace_is_pinned(workspace: &Path, head: &str) -> bool {
        if !workspace.join(".git").is_dir() {
            return false;
        }
        let Ok(current) = run_git_out(&["rev-parse", "--verify", "HEAD"], workspace) else {
            return false;
        };
        if current != head {
            return false;
        }
        run_git_out(&["status", "--porcelain"], workspace)
            .map(|s| s.is_empty())
            .unwrap_or(false)
    }

    // -----------------------------------------------------------------
    // verify: the supervisor-authorized verification task (#383)
    // -----------------------------------------------------------------

    /// Launch a `verify-task/1` request: the endpoint-configured
    /// verifier binary — never the Worker adapter — runs the staged
    /// task's declared command set under the same deadline,
    /// containment, and process-record discipline every launch
    /// answers to. The workspace is a detached checkout of the
    /// task-pinned produced commit imported from the staged object
    /// bundle; egress grants only what the task declares and the
    /// endpoint allowlist admitted at prepare, through the same
    /// CONNECT-proxy boundary the coordinator-side runner uses.
    fn launch_verify(&self, record: &RequestRecord) -> LaunchOutcome {
        let dir = self.request_dir(record);
        let prepared = dir.join("prepared");
        let workspace = dir.join("workspace");
        let out_dir = dir.join("out");
        let scratch = dir.join("scratch");

        // Deadline first: no positive remaining interval refuses the
        // start — skew and delay may consume budget, never extend it.
        let Some(local_deadline_ms) = self.local_deadline_ms(record) else {
            return LaunchOutcome::KnownNotStarted {
                code: "limit_exceeded",
                detail: "no positive runtime interval remains under the bound deadline".into(),
            };
        };

        // A verification boundary carries no credential — prepare
        // already refused the combination; the belt repeats it here
        // so a record written around that gate still cannot launch.
        if record.runtime_auth_mount {
            return LaunchOutcome::KnownNotStarted {
                code: "input_invalid",
                detail: "verify requests never mount a runtime credential".into(),
            };
        }

        let task = match std::fs::read(self.prepared_request(record))
            .map_err(|e| format!("staged verify task: {e}"))
            .and_then(|bytes| {
                workloop_core::executor::VerifyTaskV1::parse(&bytes)
                    .map_err(|e| format!("staged verify task refused: {e}"))
            }) {
            Ok(task) => task,
            Err(detail) => {
                return LaunchOutcome::KnownNotStarted {
                    code: "input_invalid",
                    detail,
                };
            }
        };
        let Some(verification) = &self.verification else {
            return LaunchOutcome::KnownNotStarted {
                code: "capability_missing",
                detail: "endpoint is not configured for artifact verification".into(),
            };
        };

        // --- the pinned workspace: detached produced commit ----------
        if let Err(detail) = self.build_verify_workspace(&prepared, &workspace, &task) {
            return LaunchOutcome::KnownNotStarted {
                code: "input_invalid",
                detail,
            };
        }
        if let Err(e) = std::fs::create_dir_all(&out_dir) {
            return LaunchOutcome::KnownNotStarted {
                code: "unavailable",
                detail: format!("out dir: {e}"),
            };
        }

        // --- scrubbed environment --------------------------------------
        if let Err(e) = std::fs::create_dir_all(&scratch) {
            return LaunchOutcome::KnownNotStarted {
                code: "unavailable",
                detail: format!("scratch dir: {e}"),
            };
        }
        let env = match isolation::prepare(&self.profile, &scratch) {
            Ok(env) => env,
            Err(why) => {
                return LaunchOutcome::KnownNotStarted {
                    code: "input_invalid",
                    detail: format!("isolation.environment_preparation_failed: {why}"),
                };
            }
        };

        // --- containment gate over the verifier argv --------------------
        let now = Self::now_seconds();
        let port: &dyn ProcessControlPort = self.port.as_ref();
        let gate = match containment::gate(
            port,
            self.state.root(),
            &self.profile,
            &verification.verifier_argv,
            None,
            now,
        ) {
            Ok(gate) => gate,
            Err(containment::GateError::Refused(reason)) => {
                return LaunchOutcome::KnownNotStarted {
                    code: "capability_missing",
                    detail: format!("isolation.containment_refused: {reason}"),
                };
            }
            Err(containment::GateError::Fault(detail)) => {
                return LaunchOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("isolation.containment_fault: {detail}"),
                };
            }
        };

        // --- separately governed egress --------------------------------
        // Declared hosts travel through the endpoint's CONNECT proxy:
        // a hygiene-only (uncontained) run cannot grant egress, the
        // same refusal the coordinator-side runner records.
        let proxy = if task.environment.egress_hosts.is_empty() {
            None
        } else {
            if !matches!(gate, containment::Gate::Ready { .. }) {
                return LaunchOutcome::KnownNotStarted {
                    code: "capability_missing",
                    detail: "verify task declares egress hosts but the launch is uncontained"
                        .into(),
                };
            }
            let sock_tag = &sha256_hex("verify-egress", record.request_id.as_bytes())[..16];
            let egress_dir = self.state.root().join("egress");
            let sock_dir = match workloop_exec::egress::socket_dir(&egress_dir) {
                Ok(dir) => dir,
                Err(e) => {
                    return LaunchOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("verification.egress_unavailable: {e}"),
                    };
                }
            };
            let sock = sock_dir.join(format!("verify-{sock_tag}.sock"));
            let evidence = egress_dir.join(format!("verify-{sock_tag}-egress.jsonl"));
            match workloop_exec::egress::ConnectProxy::start(
                &sock,
                task.environment.egress_hosts.clone(),
                &evidence,
            ) {
                Ok(proxy) => Some(proxy),
                Err(e) => {
                    return LaunchOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("verification.egress_unavailable: {e}"),
                    };
                }
            }
        };

        // --- spawn ------------------------------------------------------
        // The verifier argv always carries host paths: the verifier
        // itself runs outside the command sandbox (a contained launch
        // passes it the per-command mount plan through --sandbox), so
        // evidence paths are host paths in either mode and no
        // command-visible mount can reach them. The provisioned
        // toolchain/cache paths and the enforcement descriptor go to
        // the environment report — the verifier digests what is
        // configured, never installs.
        let mut inner = verification.verifier_argv.clone();
        inner.extend([
            "run".into(),
            "--task".into(),
            self.prepared_request(record).to_string_lossy().into_owned(),
            "--workspace".into(),
            workspace.to_string_lossy().into_owned(),
            "--out".into(),
            out_dir.to_string_lossy().into_owned(),
            "--enforcement".into(),
            if matches!(gate, containment::Gate::Ready { .. }) {
                "contained"
            } else {
                "hygiene"
            }
            .to_string(),
        ]);
        if let Some(toolchain) = &verification.toolchain {
            inner.extend([
                "--toolchain".into(),
                toolchain.to_string_lossy().into_owned(),
            ]);
        }
        for cache in &verification.caches {
            inner.extend(["--cache".into(), cache.to_string_lossy().into_owned()]);
        }
        if proxy.is_some() {
            inner.extend([
                "--egress-proxy".into(),
                workloop_exec::egress::RELAY_PROXY_URL.to_string(),
            ]);
        }

        let (argv, launch_env, cwd): (Vec<String>, _, PathBuf) = match &gate {
            containment::Gate::Uncontained => (inner, env, workspace.clone()),
            containment::Gate::Ready { primitive, worker } => {
                // The verifier stays host-side and wraps each declared
                // command in the profile's sandbox itself — the same
                // shape the coordinator-side verification runner uses.
                // The commands' plan mounts no path that could author
                // or block the evidence: `out` points at a scratch
                // subdirectory, never the dir verification.json lands
                // in, and the staged task is not mounted at all so a
                // produced-tree command can neither forge a body the
                // digest re-binding would accept nor read the digest
                // recipe. The verifier binary doubles as the
                // in-sandbox egress relay when hosts are declared.
                let scratch_out = out_dir.join("verify-env");
                if let Err(e) = std::fs::create_dir_all(&scratch_out) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("verify scratch dir: {e}"),
                    };
                }
                // The submission's argv is not a mount declaration —
                // the same rule the coordinator-side runner applies:
                // an absolute-path element that exists on the host
                // would bind that file into the command sandbox
                // read-only, where the produced tree could read it
                // back through the output tail — the endpoint
                // credential file or content under the tmpfs-masked
                // state root (extra binds render after `mask_roots`)
                // alike. Every such element refuses the launch; the
                // plan's extra binds are coordinator-derived only.
                let refused_binds = refused_verify_command_binds(&task.argv);
                if !refused_binds.is_empty() {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::KnownNotStarted {
                        code: "input_invalid",
                        detail: format!(
                            "verify argv elements name host paths outside the declared mounts: {}",
                            bind_refusal_detail(&refused_binds)
                        ),
                    };
                }
                let mut extra_binds: Vec<PathBuf> = Vec::new();
                // A declared-egress run re-execs the verifier binary
                // as the in-sandbox relay — bind the gate-resolved
                // executable and hand the spec that exact path
                // spelling, or refuse before launch: a `current_exe`
                // resolution could land on a path the plan never
                // bound.
                let relay_exe = if proxy.is_some() {
                    match worker {
                        Some(resolved) => {
                            if !extra_binds.contains(resolved) {
                                extra_binds.push(resolved.clone());
                            }
                            Some(resolved.to_string_lossy().into_owned())
                        }
                        None => {
                            if let Some(proxy) = proxy {
                                proxy.shutdown();
                            }
                            return LaunchOutcome::KnownNotStarted {
                                code: "capability_missing",
                                detail: "verification.egress_unavailable: the verifier executable does not resolve for the in-sandbox relay".into(),
                            };
                        }
                    }
                } else {
                    None
                };
                let plan = Self::verify_command_plan(
                    &workspace,
                    &scratch_out,
                    &scratch.join("gitconfig"),
                    proxy.as_ref().map(|p| p.sock_path().to_path_buf()),
                    verification.toolchain.clone(),
                    verification.caches.clone(),
                    containment::ca_trust_binds(&self.profile),
                    extra_binds,
                    self.state.root().to_path_buf(),
                );
                if let Some(reason) = containment::plan_denial(&plan) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::KnownNotStarted {
                        code: "capability_missing",
                        detail: format!("mount plan denied: {reason}"),
                    };
                }
                let spec = crate::verify_run::SandboxSpec {
                    format: crate::verify_run::SANDBOX_SPEC_FORMAT.to_string(),
                    argv_prefix: containment::bwrap_args(
                        primitive,
                        &plan,
                        &[],
                        containment::SANDBOX_WORKSPACE,
                    ),
                    relay_exe,
                };
                let spec_path = scratch.join("verify-sandbox.json");
                if let Err(e) = spec.write(&spec_path) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("verify sandbox spec: {e}"),
                    };
                }
                let mut spawn_argv = inner;
                spawn_argv.extend(["--sandbox".into(), spec_path.to_string_lossy().into_owned()]);
                (spawn_argv, env, workspace.clone())
            }
        };

        match self.port.spawn(&argv, &cwd, &launch_env) {
            Ok(identity) => {
                let mut descendants = self
                    .port
                    .snapshot_descendants(identity.pid)
                    .unwrap_or_default();
                descendants.retain(|d| d.pid != identity.pid);
                let evidence_ref = format!(
                    "proc-{}-verify",
                    sanitize_branch_component(&record.request_id),
                );
                let snapshot = std::iter::once(identity.clone())
                    .chain(descendants.iter().cloned())
                    .collect::<Vec<_>>();
                let identity_digest = Self::process_identity_digest(&snapshot);
                let snapshot_digest = Self::snapshot_digest(&snapshot);
                let process = ProcessRecord {
                    evidence_ref: evidence_ref.clone(),
                    identity_digest: identity_digest.clone(),
                    leader: identity,
                    descendants,
                    snapshot_digest,
                    leader_exit_code: None,
                    local_deadline_unix_ms: local_deadline_ms,
                };
                if let Err(e) = self.state.put_process(&record.request_id, &process) {
                    if let Some(proxy) = proxy {
                        proxy.shutdown();
                    }
                    return LaunchOutcome::Unknown {
                        code: "process_identity_unavailable",
                        detail: format!("process identity could not be recorded: {e}"),
                    };
                }
                // The declared-host grant lives exactly as long as the
                // verifier it serves: held in-memory until stop proof
                // releases it.
                if let Some(proxy) = proxy {
                    self.egress_proxies
                        .lock()
                        .expect("egress proxy lock")
                        .insert(record.request_id.clone(), proxy);
                }
                LaunchOutcome::Started {
                    evidence_ref,
                    identity_digest,
                }
            }
            Err(SpawnError::Refused { reason }) => {
                if let Some(proxy) = proxy {
                    proxy.shutdown();
                }
                LaunchOutcome::KnownNotStarted {
                    code: "known_not_started",
                    detail: format!("spawn refused: {reason}"),
                }
            }
            Err(SpawnError::Unknown { reason, .. }) => {
                if let Some(proxy) = proxy {
                    proxy.shutdown();
                }
                LaunchOutcome::Unknown {
                    code: "process_identity_unavailable",
                    detail: format!("spawn outcome unknown: {reason}"),
                }
            }
        }
    }

    /// The mount plan every verify command's sandbox binds: the
    /// produced-commit workspace read-write, the scratch output dir —
    /// and nothing else writable. The staged request body and the
    /// evidence dir are never mounted: a produced-tree command can
    /// neither read the digest recipe nor author or block the
    /// `verification.json` the host-side verifier writes.
    #[allow(clippy::too_many_arguments)]
    fn verify_command_plan(
        workspace: &Path,
        scratch_out: &Path,
        gitconfig: &Path,
        proxy_sock: Option<PathBuf>,
        toolchain: Option<PathBuf>,
        caches: Vec<PathBuf>,
        ca_bundles: Vec<PathBuf>,
        extra_binds: Vec<PathBuf>,
        mask_root: PathBuf,
    ) -> containment::MountPlan {
        containment::MountPlan {
            workspace: Some((workspace.to_path_buf(), true)),
            request: None,
            input: None,
            out: Some(scratch_out.to_path_buf()),
            gitconfig: Some(gitconfig.to_path_buf()),
            runtime_auth: None,
            provider_config: None,
            proxy_sock,
            toolchain,
            caches,
            ca_bundles,
            extra_binds,
            extra_rw_binds: vec![],
            supervised_binds: vec![],
            // Commands resolve through PATH or the coordinator-derived
            // extra binds — the verifier executable never leads their
            // argv.
            worker: None,
            mask_roots: vec![mask_root],
            masked_files: vec![],
        }
    }

    /// Build the verify workspace: the staged `source.bundle` object
    /// closure imports the task-pinned produced commit, checked out
    /// detached — a verification run reads and writes inside the
    /// produced tree but never claims a branch. The bundle must
    /// verify and pin the exact commit the task names; anything else
    /// is refused, never imported.
    fn build_verify_workspace(
        &self,
        prepared: &Path,
        workspace: &Path,
        task: &workloop_core::executor::VerifyTaskV1,
    ) -> Result<(), String> {
        let items = prepared.join("workspace-items");
        let bundle = items.join("source.bundle");
        if !bundle.is_file() {
            return Err("verify workspace requires a source bundle item".into());
        }
        let head = &task.produced_commit;

        // A torn earlier start can leave a tree here — reuse only one
        // that re-verifies against the same pin; anything else is
        // rebuilt. Managed state, never preserved.
        let reused = workspace.exists() && Self::workspace_is_pinned(workspace, head);
        if workspace.exists() && !reused {
            std::fs::remove_dir_all(workspace).map_err(|e| format!("workspace: {e}"))?;
        }
        if !reused {
            std::fs::create_dir_all(workspace).map_err(|e| format!("workspace: {e}"))?;
            run_git(&["init"], workspace).map_err(|e| format!("git init: {e}"))?;
            workloop_exec::workspace::seed_residue_excludes(&workspace.join(".git"))
                .map_err(|e| format!("seed residue excludes: {e}"))?;

            run_git(&["bundle", "verify", &bundle.to_string_lossy()], workspace)
                .map_err(|e| format!("source bundle fails verification: {e}"))?;
            let heads = run_git_out(
                &["bundle", "list-heads", &bundle.to_string_lossy()],
                workspace,
            )
            .map_err(|e| format!("source bundle: {e}"))?;
            // The produced commit travels under a ref the coordinator
            // named; the pin the task seals is what this checkout
            // answers to — a bundle that does not carry the exact
            // commit is refused.
            let produced_ref = heads
                .lines()
                .filter_map(|line| {
                    let mut parts = line.split_whitespace();
                    let (sha, r) = (parts.next()?, parts.next()?);
                    (sha == head).then_some(r.to_string())
                })
                .next()
                .ok_or_else(|| {
                    "source bundle does not pin the task's produced commit".to_string()
                })?;
            let src = bundle.to_string_lossy().into_owned();
            run_git(
                &[
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    &src,
                    &format!("+{produced_ref}:refs/taisan-verify"),
                ],
                workspace,
            )
            .map_err(|_| "produced objects could not be imported from the bundle".to_string())?;
            run_git(&["checkout", "--detach", "refs/taisan-verify"], workspace)
                .map_err(|e| format!("checkout: {e}"))?;
            if run_git_out(&["rev-parse", "--verify", "HEAD"], workspace)? != *head {
                return Err("checkout did not land on the pinned commit".into());
            }
            if !run_git_out(&["status", "--porcelain"], workspace)?.is_empty() {
                return Err("workspace is not clean after checkout".into());
            }
            if workspace.join(".git/objects/info/alternates").exists() {
                return Err("workspace carries object alternates".into());
            }
            if !run_git_out(&["remote"], workspace)?.is_empty() {
                return Err("workspace carries remotes".into());
            }
        }

        // Staged workspace overlays apply on top of the checkout —
        // the same rule the Invocation workspace keeps: safe paths,
        // no symlinks, source.bundle excluded.
        if items.is_dir() {
            for entry in walk(&items) {
                let rel = entry
                    .strip_prefix(&items)
                    .map_err(|_| "path outside staging".to_string())?;
                if rel == std::path::Path::new("source.bundle") {
                    continue;
                }
                let rel_str = rel.to_string_lossy();
                if !path_is_safe(&rel_str) {
                    return Err(format!("unsafe workspace path {rel_str:?}"));
                }
                let meta = entry.symlink_metadata().map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() {
                    return Err(format!("workspace item {rel_str:?} is a symlink"));
                }
                if meta.is_dir() {
                    std::fs::create_dir_all(workspace.join(rel)).map_err(|e| e.to_string())?;
                } else {
                    std::fs::copy(&entry, workspace.join(rel)).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }

    /// Tagged digest over the recorded process identity set — the
    /// `identity_digest` member of `process` evidence in receipts.
    fn process_identity_digest(set: &[ProcessIdentity]) -> String {
        let entries: Vec<serde_json::Value> = set
            .iter()
            .map(|p| {
                serde_json::json!({
                    "pid": p.pid,
                    "started_at": p.started_at,
                    "pgid": p.pgid,
                })
            })
            .collect();
        sha256_hex(
            "taisan.executor.process-identity.v1",
            &workloop_core::domain::canonical_json(&serde_json::Value::Array(entries)),
        )
    }

    fn snapshot_digest(set: &[ProcessIdentity]) -> String {
        let mut sorted = set.to_vec();
        sorted.sort_by_key(|p| p.pid);
        let entries: Vec<serde_json::Value> = sorted
            .iter()
            .map(|p| {
                serde_json::json!({
                    "pid": p.pid,
                    "started_at": p.started_at,
                    "pgid": p.pgid,
                })
            })
            .collect();
        sha256_hex(
            "taisan.executor.descendant-snapshot.v1",
            &workloop_core::domain::canonical_json(&serde_json::Value::Array(entries)),
        )
    }

    // -----------------------------------------------------------------
    // observe
    // -----------------------------------------------------------------

    /// Inspect the recorded identities and return the observation the
    /// receipt carries. A durable stop proof or a stale incarnation
    /// dominates anything the process table could say.
    pub fn observe(&self, record: &RequestRecord, current_incarnation: &str) -> ObserveOutcome {
        // Durable terminal evidence replays across incarnations.
        if let Ok(Some(proof)) = self.state.stop_proof(&record.request_id) {
            return ObserveOutcome::Stopped { proof };
        }
        if record.bound_incarnation_id != current_incarnation {
            return ObserveOutcome::Unknown {
                code: "incarnation_mismatch",
                detail: format!(
                    "request bound to incarnation {} cannot be inspected by {current_incarnation}",
                    record.bound_incarnation_id
                ),
            };
        }
        let process = match self.state.process(&record.request_id) {
            Ok(Some(p)) => p,
            Ok(None) => {
                return ObserveOutcome::Unknown {
                    code: "unknown",
                    detail: "no process record exists".into(),
                };
            }
            Err(e) => {
                return ObserveOutcome::Unknown {
                    code: "unknown",
                    detail: format!("process record unreadable: {e}"),
                };
            }
        };
        let leader_state = self.port.inspect(&process.leader);
        match leader_state {
            ProcessEvidence::Alive { .. } => {
                // The deadline is an authorized-runtime bound, not a
                // liveness hint — enforce it as a stop, not a report.
                if let Some(outcome) = self.enforce_deadline(record, &process) {
                    return outcome;
                }
                ObserveOutcome::Running {
                    evidence_ref: process.evidence_ref,
                    identity_digest: process.identity_digest,
                }
            }
            ProcessEvidence::Stopped { exit_code, .. } => {
                // Record the proven exit once; the descendant set is
                // inspected before `stopped` may be claimed.
                let mut updated = process.clone();
                if updated.leader_exit_code.is_none() {
                    updated.leader_exit_code = Some(exit_code);
                    let _ = self.state.put_process(&record.request_id, &updated);
                }
                match self.remaining_identities(&updated) {
                    Ok(alive) if alive.is_empty() => {
                        let proof = self.prove_stopped(record, &updated, "exit", "");
                        ObserveOutcome::Stopped { proof }
                    }
                    Ok(_) => {
                        // Surviving members still run on the
                        // authorized interval — a dead leader does
                        // not exempt the request's recorded identity
                        // set from the bound deadline.
                        if let Some(outcome) = self.enforce_deadline(record, &updated) {
                            return outcome;
                        }
                        ObserveOutcome::Exited {
                            evidence_ref: updated.evidence_ref,
                            identity_digest: updated.identity_digest,
                        }
                    }
                    Err(detail) => ObserveOutcome::Unknown {
                        code: "unknown",
                        detail,
                    },
                }
            }
            ProcessEvidence::Unknown { reason } => ObserveOutcome::Unknown {
                code: "unknown",
                detail: format!("leader inspection inconclusive: {reason}"),
            },
        }
    }

    /// Deadline enforcement: if the conservative local cutoff passed
    /// while the leader is alive, the executor itself escalates a
    /// stop — an authorized-runtime bound enforced without waiting on
    /// the coordinator. Returns the resulting outcome when it fired.
    pub fn enforce_deadline(
        &self,
        record: &RequestRecord,
        process: &ProcessRecord,
    ) -> Option<ObserveOutcome> {
        let deadline = process.local_deadline_unix_ms;
        if deadline <= 0 || Self::now_ms() <= deadline {
            return None;
        }
        match self.stop_escalation(record, process) {
            StopOutcome::Stopped { proof } => Some(ObserveOutcome::Stopped { proof }),
            StopOutcome::StopRequested => Some(ObserveOutcome::Running {
                evidence_ref: process.evidence_ref.clone(),
                identity_digest: process.identity_digest.clone(),
            }),
            StopOutcome::Unknown { code, detail } => Some(ObserveOutcome::Unknown { code, detail }),
        }
    }

    /// Sweep every live request for an expired deadline — called on
    /// each incoming operation and by the serve loop's ticker so
    /// enforcement does not depend on coordinator liveness. The
    /// deadline binds the whole recorded identity set: a leader that
    /// already exited leaves surviving descendants on authorized
    /// time, and a fully-gone request earns its stop proof here.
    pub fn enforce_deadlines(&self, current_incarnation: &str) {
        let Ok(requests) = self.state.requests() else {
            return;
        };
        for record in requests {
            // A `prepared` request whose bound deadline already passed
            // can never launch — `launch` refuses it the same
            // `limit_exceeded` — so its staged credential's retention
            // ends here instead of lingering for an acknowledgement
            // that may never arrive. This holds whatever incarnation
            // bound the record: a new incarnation cannot adopt a bound
            // request, and at expiry no incarnation can launch it, so
            // a record orphaned by a restart reaches the same removal
            // point instead of keeping the file forever.
            if record.state == "prepared" && self.local_deadline_ms(&record).is_none() {
                self.release_credential(&record);
                continue;
            }
            if record.bound_incarnation_id != current_incarnation {
                continue;
            }
            if !record.is_live() {
                continue;
            }
            let Ok(Some(process)) = self.state.process(&record.request_id) else {
                continue;
            };
            let _ = self.enforce_deadline(&record, &process);
        }
    }

    /// Every identity the stop path must account for: the recorded
    /// descendant set plus every live member of the leader's group —
    /// orphans that kept the group stay covered. A failed group read
    /// is an error, never an empty proof set, and an inconclusive
    /// liveness read is uncertainty, never a silent absence.
    fn remaining_identities(
        &self,
        process: &ProcessRecord,
    ) -> Result<Vec<ProcessIdentity>, String> {
        let mut alive: Vec<ProcessIdentity> = Vec::new();
        for identity in &process.descendants {
            match self.port.inspect(identity) {
                ProcessEvidence::Alive { identity } => alive.push(identity),
                ProcessEvidence::Stopped { .. } => {}
                ProcessEvidence::Unknown { reason } => {
                    return Err(format!("descendant inspection inconclusive: {reason}"));
                }
            }
        }
        if let Some(pgid) = process.leader.pgid {
            match self.port.group_members(pgid) {
                Ok(members) => {
                    for member in members {
                        if member.pid == process.leader.pid {
                            continue;
                        }
                        match self.port.inspect(&member) {
                            ProcessEvidence::Alive { identity } => {
                                if !alive.iter().any(|a| a.pid == identity.pid) {
                                    alive.push(identity);
                                }
                            }
                            ProcessEvidence::Stopped { .. } => {}
                            ProcessEvidence::Unknown { reason } => {
                                return Err(format!(
                                    "group member inspection inconclusive: {reason}"
                                ));
                            }
                        }
                    }
                }
                Err(detail) => {
                    return Err(format!("process group enumeration failed: {detail}"));
                }
            }
        }
        Ok(alive)
    }

    // -----------------------------------------------------------------
    // request_stop
    // -----------------------------------------------------------------

    /// Persist stop intent, then run the bounded escalation. The
    /// caller writes the durable intent first (identity before
    /// effect); a replayed intent returns its durable state.
    pub fn stop(&self, record: &RequestRecord, current_incarnation: &str) -> StopOutcome {
        if let Ok(Some(proof)) = self.state.stop_proof(&record.request_id) {
            return StopOutcome::Stopped { proof };
        }
        if record.bound_incarnation_id != current_incarnation {
            return StopOutcome::Unknown {
                code: "incarnation_mismatch",
                detail: format!(
                    "request bound to incarnation {} cannot be inspected by {current_incarnation}",
                    record.bound_incarnation_id
                ),
            };
        }
        let process = match self.state.process(&record.request_id) {
            Ok(Some(p)) => p,
            Ok(None) => {
                return StopOutcome::Unknown {
                    code: "unknown",
                    detail: "no process record to stop".into(),
                };
            }
            Err(e) => {
                return StopOutcome::Unknown {
                    code: "unknown",
                    detail: format!("process record unreadable: {e}"),
                };
            }
        };
        // Refresh the snapshot while the leader may still exist —
        // stop intent is the last point full descendant coverage can
        // be captured.
        let mut process = process;
        if let Ok(snapshot) = self.port.snapshot_descendants(process.leader.pid) {
            let mut merged = process.descendants.clone();
            for d in snapshot {
                if d.pid != process.leader.pid
                    && !merged
                        .iter()
                        .any(|m| m.pid == d.pid && m.started_at == d.started_at)
                {
                    merged.push(d);
                }
            }
            if merged != process.descendants {
                process.snapshot_digest = Self::snapshot_digest(
                    &std::iter::once(process.leader.clone())
                        .chain(merged.iter().cloned())
                        .collect::<Vec<_>>(),
                );
                process.descendants = merged;
                let _ = self.state.put_process(&record.request_id, &process);
            }
        }
        self.stop_escalation(record, &process)
    }

    /// The intent→snapshot→signal→inspect order: TERM the group and
    /// every re-verified identity, wait out the bound grace, KILL
    /// what remains, then inspect. Only an all-gone inspection earns
    /// `stopped`.
    fn stop_escalation(&self, record: &RequestRecord, process: &ProcessRecord) -> StopOutcome {
        // TERM: group first so members that kept the pgid die
        // together, then each recorded identity that re-verifies —
        // escaped descendants (setsid) are covered individually.
        if let Some(pgid) = process.leader.pgid {
            let _ = self.port.signal_group(pgid, SIGTERM);
        }
        for identity in &process.descendants {
            let _ = self.port.signal_verified(identity, SIGTERM);
        }
        let _ = self.port.signal_verified(&process.leader, SIGTERM);

        let grace = Duration::from_millis(record.stop_grace_ms.min(60_000));
        let deadline_wait = std::time::Instant::now() + grace;
        loop {
            match self.all_stopped(process) {
                Ok(true) => {
                    let proof = self.prove_stopped(record, process, "signaled", "");
                    return StopOutcome::Stopped { proof };
                }
                Ok(false) => {
                    if std::time::Instant::now() >= deadline_wait {
                        break;
                    }
                    std::thread::sleep(STOP_POLL);
                }
                Err(detail) => {
                    return StopOutcome::Unknown {
                        code: "unknown",
                        detail,
                    };
                }
            }
        }
        // Escalate.
        if let Some(pgid) = process.leader.pgid {
            let _ = self.port.signal_group(pgid, SIGKILL);
        }
        for identity in &process.descendants {
            let _ = self.port.signal_verified(identity, SIGKILL);
        }
        let _ = self.port.signal_verified(&process.leader, SIGKILL);

        let kill_deadline = std::time::Instant::now() + KILL_SETTLE;
        loop {
            match self.all_stopped(process) {
                Ok(true) => {
                    let proof = self.prove_stopped(record, process, "signaled", "");
                    return StopOutcome::Stopped { proof };
                }
                Ok(false) => {
                    if std::time::Instant::now() >= kill_deadline {
                        return StopOutcome::StopRequested;
                    }
                    std::thread::sleep(STOP_POLL);
                }
                Err(detail) => {
                    return StopOutcome::Unknown {
                        code: "unknown",
                        detail,
                    };
                }
            }
        }
    }

    /// `true` only when every recorded identity — leader, snapshot,
    /// and live group members — is inspected gone.
    fn all_stopped(&self, process: &ProcessRecord) -> Result<bool, String> {
        let leader_gone = match self.port.inspect(&process.leader) {
            ProcessEvidence::Alive { .. } => false,
            ProcessEvidence::Stopped { .. } => true,
            ProcessEvidence::Unknown { reason } => {
                return Err(format!("leader inspection inconclusive: {reason}"));
            }
        };
        if !leader_gone {
            return Ok(false);
        }
        match self.remaining_identities(process) {
            Ok(alive) => Ok(alive.is_empty()),
            Err(detail) => Err(detail),
        }
    }

    /// Reap the leader if it is ours, then build and persist the stop
    /// proof. The credential file's retention ends with proof.
    fn prove_stopped(
        &self,
        record: &RequestRecord,
        process: &ProcessRecord,
        manner: &str,
        operation_id: &str,
    ) -> StopProof {
        // Record the proven exit once — `reap` consumes the wait
        // status, and a stop-driven proof (request_stop, deadline
        // enforcement) can reach here without the observe arm ever
        // persisting the code the status-zero gate reads. The durable
        // record is re-read so a stale caller snapshot neither rolls
        // back other fields nor overwrites a recorded observation. A
        // signal death or unprovable status writes nothing — the
        // contract's absent rule.
        if process.leader_exit_code.is_none()
            && let ProcessEvidence::Stopped {
                exit_code: Some(code),
                ..
            } = self.port.inspect(&process.leader)
            && let Ok(Some(mut latest)) = self.state.process(&record.request_id)
            && latest.leader_exit_code.is_none()
        {
            latest.leader_exit_code = Some(Some(code));
            let _ = self.state.put_process(&record.request_id, &latest);
        }
        let _ = self.port.reap(process.leader.pid);
        let mut proof = StopProof {
            manner: manner.into(),
            leader_identity_digest: process.identity_digest.clone(),
            snapshot_digest: process.snapshot_digest.clone(),
            incarnation_id: record.bound_incarnation_id.clone(),
            proven_at_unix_seconds: Self::now_seconds(),
            proving_operation_id: operation_id.into(),
            proof_digest: String::new(),
        };
        proof.proof_digest = sha256_hex(
            "taisan.executor.stop-proof.v1",
            &workloop_core::domain::canonical_json(&serde_json::json!({
                "manner": proof.manner,
                "leader_identity_digest": proof.leader_identity_digest,
                "snapshot_digest": proof.snapshot_digest,
                "incarnation_id": proof.incarnation_id,
            })),
        );
        let _ = self.state.put_stop_proof(&record.request_id, &proof);
        self.release_credential(record);
        // The verifier is proven gone: its declared-host grant ends
        // with it.
        self.release_egress_proxy(record);
        // Advance the durable record with the proof: a request left
        // `started`/`live_unknown` would hold the single execution
        // slot until collect/ack freed it.
        if record.is_live() {
            let mut advanced = record.clone();
            advanced.state = "stopped".into();
            let _ = self.state.put_request(&advanced);
        }
        proof
    }

    /// Re-point an already-computed proof at the operation the
    /// receipt belongs to.
    pub fn finalize_proof(
        &self,
        record: &RequestRecord,
        mut proof: StopProof,
        operation_id: &str,
    ) -> StopProof {
        if proof.proving_operation_id.is_empty() {
            proof.proving_operation_id = operation_id.into();
            let _ = self.state.put_stop_proof(&record.request_id, &proof);
        }
        proof
    }

    /// Remove a torn prepare: the atomic staging commit survived but
    /// the binding record did not. The staged set is this request's
    /// own in-flight input — never a foreign one — so re-staging is
    /// the repair, not a reset.
    pub fn clear_torn_prepare(&self, request_id: &str) {
        let dir = self.state.request_path(request_id);
        let prepared = dir.join("prepared");
        if prepared.is_dir() {
            let _ = std::fs::remove_dir_all(&prepared);
        }
        // A fresh prepared set invalidates the staged credential too:
        // it was delivered bound to the launch identity being replaced,
        // so it never rides into a launch under a different digest —
        // delivery re-stages under the new prepared set.
        let _ = std::fs::remove_file(dir.join("runtime-auth"));
    }

    // -----------------------------------------------------------------
    // collect
    // -----------------------------------------------------------------

    /// Gather the bounded output set: the whitelisted out-dir members,
    /// a validated `handoff.json` for producing roles, and the
    /// produced object bundle it names. Everything is read,
    /// validated, and digested before the durable collection record
    /// commits.
    pub fn collect(&self, record: &RequestRecord) -> CollectOutcome {
        match self.ensure_collection(record) {
            Ok(collection) => self.attach_bodies(record, &collection),
            Err(outcome) => outcome,
        }
    }

    /// The durable collection record — gathered, validated, and
    /// committed on first use, replayed from durable state after. The
    /// chunked collect path (#650) binds its declared manifest to this
    /// record: the record exists whether or not the inline receipt
    /// could carry the bodies.
    fn ensure_collection(
        &self,
        record: &RequestRecord,
    ) -> Result<CollectionRecord, CollectOutcome> {
        if let Ok(Some(existing)) = self.state.collection(&record.request_id) {
            return Ok(existing);
        }
        // A prior gather's over-bound refusal reclaimed `out/` to
        // hold the storage bound — the tombstone preserves the
        // `limit_exceeded` verdict so a replayed collect or a
        // chunked-pull `declare` never mis-reads the stripped tree
        // as `collection_incomplete` over a produced-but-
        // undeliverable output (#650).
        let dir = self.request_dir(record);
        if dir.join(COLLECTION_OVER_BOUND).exists() {
            return Err(CollectOutcome::Incomplete {
                code: "limit_exceeded",
                detail: "collection reclaimed over the output bound".into(),
            });
        }
        if record.task_kind == "verify" {
            self.ensure_collection_verify(record)
        } else {
            self.gather_collection(record)
        }
    }

    /// The worker-task gather half of `ensure_collection`: read and
    /// validate the whitelisted members plus the produced object
    /// bundle, then commit the sealed record.
    fn gather_collection(
        &self,
        record: &RequestRecord,
    ) -> Result<CollectionRecord, CollectOutcome> {
        if self
            .state
            .stop_proof(&record.request_id)
            .ok()
            .flatten()
            .is_none()
        {
            return Err(CollectOutcome::Invalid {
                code: "collection_incomplete",
                detail: "no durable stop proof authorizes collection".into(),
            });
        }
        let dir = self.request_dir(record);
        let out_dir = dir.join("out");
        // Produced output shares `max_state_bytes` with the staged
        // inputs still on disk — the endpoint storage bound covers
        // both halves of a request's retained state (bounded_storage).
        let staged = staged_bytes(&dir.join("prepared"));
        let output_bound = record
            .limits
            .max_output_bytes
            .min(self.max_state_bytes.saturating_sub(staged));
        let mut collected = 0u64;
        let mut items: Vec<(CollectionItemRecord, Vec<u8>)> = Vec::new();

        let mut item = |name: &str, required: bool, source: &str| -> Result<bool, CollectOutcome> {
            let path = out_dir.join(name);
            match read_bounded_file(&path, output_bound.saturating_sub(collected)) {
                Ok(bytes) => {
                    collected += bytes.len() as u64;
                    items.push((
                        CollectionItemRecord {
                            item_id: name.to_string(),
                            bytes: bytes.len() as u64,
                            content_digest: item_content_digest(&bytes),
                            source: source.to_string(),
                        },
                        bytes,
                    ));
                    Ok(true)
                }
                Err(ReadFailure::Missing) => {
                    if required {
                        Err(CollectOutcome::Incomplete {
                            code: "collection_incomplete",
                            detail: format!("required member {name} is absent"),
                        })
                    } else {
                        Ok(false)
                    }
                }
                // An over-bound member is refused before its body is
                // buffered — and the over-limit bodies are reclaimed
                // so the storage bound holds on disk, not only on the
                // wire. The tombstone keeps the verdict durable for
                // every later collect or declare replay.
                Err(ReadFailure::OverBound { bytes, bound }) => {
                    let detail =
                        format!("{name} is {bytes} bytes; {bound} remain inside the output bound");
                    let _ = write_atomic(&dir.join(COLLECTION_OVER_BOUND), detail.as_bytes());
                    let _ = std::fs::remove_dir_all(&out_dir);
                    Err(CollectOutcome::Incomplete {
                        code: "limit_exceeded",
                        detail,
                    })
                }
                // out/ is Worker-writable: a member that exists but is
                // not a plain file — a symlink at a host path, a FIFO,
                // a device — invalidates the collection rather than
                // being followed or blocking the service lock.
                Err(ReadFailure::NotRegular(detail)) => Err(CollectOutcome::Invalid {
                    code: "collection_invalid",
                    detail: format!("{name}: {detail}"),
                }),
                Err(ReadFailure::Io(e)) => Err(CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("{name}: {e}"),
                }),
            }
        };

        // `report.json` is the one unconditionally required member;
        // the remaining whitelist members are collected when present.
        match item("report.json", true, "out/report.json") {
            Ok(_) => {}
            Err(outcome) => return Err(outcome),
        }
        for name in &OUT_WHITELIST[1..] {
            match item(name, false, &format!("out/{name}")) {
                Ok(_) => {}
                Err(outcome) => return Err(outcome),
            }
        }

        // A producing Invocation's manifest: strict parse plus the
        // request/Invocation identity check — a foreign or stale
        // manifest invalidates the collection.
        // The gated whitelist pass already read any `handoff.json` —
        // reusing those bytes never re-opens a Worker-controlled path.
        let handoff_bytes = items
            .iter()
            .find(|(i, _)| i.item_id == "handoff.json")
            .map(|(_, bytes)| bytes.clone());
        if let Some(bytes) = &handoff_bytes {
            let manifest = match RemoteHandoffV1::parse(bytes, record.limits.max_item_count) {
                Ok(m) => m,
                Err(e) => {
                    return Err(CollectOutcome::Invalid {
                        code: "collection_invalid",
                        detail: format!("handoff manifest refused: {e}"),
                    });
                }
            };
            let violations =
                manifest.identity_violations(&record.request_id, &record.invocation_id);
            if !violations.is_empty() {
                return Err(CollectOutcome::Invalid {
                    code: "collection_invalid",
                    detail: violations.join("; "),
                });
            }
            // The produced object closure travels as one git bundle —
            // real object transport, never a ref claim. Its read is
            // bounded by what remains of the output budget too.
            match self.bundle_objects(record, &manifest, output_bound.saturating_sub(collected)) {
                Ok(bundle) => {
                    items.push((
                        CollectionItemRecord {
                            item_id: OBJECTS_ITEM.into(),
                            bytes: bundle.len() as u64,
                            content_digest: item_content_digest(&bundle),
                            source: format!(
                                "git:{}..{}",
                                manifest.base_commit, manifest.produced_commit
                            ),
                        },
                        bundle,
                    ));
                }
                Err(BundleFailure::OverBound { bytes, bound }) => {
                    let detail = format!(
                        "produced object bundle is {bytes} bytes; {bound} remain inside the output bound"
                    );
                    let _ = write_atomic(&dir.join(COLLECTION_OVER_BOUND), detail.as_bytes());
                    let _ = std::fs::remove_dir_all(&out_dir);
                    return Err(CollectOutcome::Incomplete {
                        code: "limit_exceeded",
                        detail,
                    });
                }
                Err(BundleFailure::Failed(detail)) => {
                    return Err(CollectOutcome::Invalid {
                        code: "collection_invalid",
                        detail,
                    });
                }
            }
        }

        let mut entries: Vec<CollectionEntry> = items
            .iter()
            .map(|(i, _)| CollectionEntry {
                item_id: i.item_id.clone(),
                bytes: i.bytes,
                content_digest: i.content_digest.clone(),
                source: i.source.clone(),
            })
            .collect();
        entries.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        let digest = match collection_digest(&entries) {
            Ok(d) => d,
            Err(e) => {
                return Err(CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("collection digest: {e}"),
                });
            }
        };
        let collection = CollectionRecord {
            collection_id: format!(
                "col-{}",
                &sha256_hex(
                    "taisan.executor.collection-id.v1",
                    record.request_id.as_bytes(),
                )[..16]
            ),
            collection_digest: digest,
            items: items.iter().map(|(i, _)| i.clone()).collect(),
            collected_at_unix_seconds: Self::now_seconds(),
        };
        // Persist the bundle body under the request dir so the durable
        // record alone retains it until acknowledgement.
        if let Some((_, bundle)) = items.iter().find(|(i, _)| i.item_id == OBJECTS_ITEM)
            && let Err(e) = write_atomic(&dir.join(OBJECTS_ITEM), bundle)
        {
            return Err(CollectOutcome::Unknown {
                code: "unavailable",
                detail: format!("object bundle: {e}"),
            });
        }
        // The settle-path checkpoint flush is the lane's own write into
        // the durable collection — stamp it under the request dir (lane
        // state, never Worker-writable) so an adopting provenance
        // consumer proves the flush `own` rather than failing closed
        // `unverifiable` into the hold the stamp exists to prevent.
        // A replayed collect re-stamps the same subject and digest.
        if let Some((_, checkpoint)) = items.iter().find(|(i, _)| i.item_id == "checkpoint.json") {
            let request_bytes = match std::fs::read(self.prepared_request(record)) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return Err(CollectOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("staged request body: {e}"),
                    });
                }
            };
            let request: WorkerRequestV2 = match serde_json::from_slice(&request_bytes) {
                Ok(request) => request,
                Err(e) => {
                    return Err(CollectOutcome::Invalid {
                        code: "collection_invalid",
                        detail: format!("staged request body refused: {e}"),
                    });
                }
            };
            if request.invocation_id != record.invocation_id {
                return Err(CollectOutcome::Invalid {
                    code: "collection_invalid",
                    detail: "staged request body names a foreign Invocation".into(),
                });
            }
            let stamp_dir = dir.join(self_effect::SELF_EFFECT_DIR);
            let stamp_authority = match self_effect::load_or_create_authority(self.state.root()) {
                Ok(authority) => authority,
                Err(e) => {
                    return Err(CollectOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("self-effect authority: {e}"),
                    });
                }
            };
            if let Err(e) = self_effect::stamp_checkpoint(
                &stamp_dir,
                &stamp_authority,
                &ExecutionId(request.execution_id.clone()),
                &InvocationId(request.invocation_id.clone()),
                &record.invocation_id,
                checkpoint,
            ) {
                return Err(CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("self-effect stamp: {e}"),
                });
            }
        }
        if let Err(e) = self.state.put_collection(&record.request_id, &collection) {
            return Err(CollectOutcome::Unknown {
                code: "unavailable",
                detail: format!("collection record: {e}"),
            });
        }
        Ok(collection)
    }

    /// Gather the verification evidence a `verify-task/1` run leaves
    /// (`#383`): `verification.json` required, `verification.log`
    /// optional — no `report.json`, no `handoff.json`, no produced
    /// object bundle; the verifier's output is the whole collection.
    /// The evidence parses under its own self-digests, then binds
    /// back to the staged task: identity, artifact, produced commit,
    /// command set, and the declared environment fields must all
    /// agree — a foreign or tampered evidence body invalidates the
    /// collection, never downgrades.
    fn ensure_collection_verify(
        &self,
        record: &RequestRecord,
    ) -> Result<CollectionRecord, CollectOutcome> {
        if self
            .state
            .stop_proof(&record.request_id)
            .ok()
            .flatten()
            .is_none()
        {
            return Err(CollectOutcome::Invalid {
                code: "collection_incomplete",
                detail: "no durable stop proof authorizes collection".into(),
            });
        }
        let dir = self.request_dir(record);
        let out_dir = dir.join("out");
        let staged = staged_bytes(&dir.join("prepared"));
        let output_bound = record
            .limits
            .max_output_bytes
            .min(self.max_state_bytes.saturating_sub(staged));
        let mut collected = 0u64;
        let mut items: Vec<(CollectionItemRecord, Vec<u8>)> = Vec::new();
        for name in ["verification.json", "verification.log"] {
            let path = out_dir.join(name);
            match read_bounded_file(&path, output_bound.saturating_sub(collected)) {
                Ok(bytes) => {
                    collected += bytes.len() as u64;
                    items.push((
                        CollectionItemRecord {
                            item_id: name.to_string(),
                            bytes: bytes.len() as u64,
                            content_digest: item_content_digest(&bytes),
                            source: format!("out/{name}"),
                        },
                        bytes,
                    ));
                }
                Err(ReadFailure::Missing) => {
                    if name == "verification.json" {
                        return Err(CollectOutcome::Incomplete {
                            code: "collection_incomplete",
                            detail: "required member verification.json is absent".into(),
                        });
                    }
                }
                Err(ReadFailure::OverBound { bytes, bound }) => {
                    let detail =
                        format!("{name} is {bytes} bytes; {bound} remain inside the output bound");
                    let _ = write_atomic(&dir.join(COLLECTION_OVER_BOUND), detail.as_bytes());
                    let _ = std::fs::remove_dir_all(&out_dir);
                    return Err(CollectOutcome::Incomplete {
                        code: "limit_exceeded",
                        detail,
                    });
                }
                Err(ReadFailure::NotRegular(detail)) => {
                    return Err(CollectOutcome::Invalid {
                        code: "collection_invalid",
                        detail: format!("{name}: {detail}"),
                    });
                }
                Err(ReadFailure::Io(e)) => {
                    return Err(CollectOutcome::Unknown {
                        code: "unavailable",
                        detail: format!("{name}: {e}"),
                    });
                }
            }
        }

        // The evidence binds back to the staged task: identity,
        // artifact, produced commit, and the command-set digest it
        // claims must all agree with the sealed request — a body that
        // answers a different task is invalid, never evidence.
        let body = items
            .iter()
            .find(|(i, _)| i.item_id == "verification.json")
            .map(|(_, b)| b.clone())
            .unwrap_or_default();
        let evidence =
            match workloop_core::executor::VerifyResultV1::parse(&body, MAX_VERIFY_COMMANDS as u64)
            {
                Ok(evidence) => evidence,
                Err(e) => {
                    return Err(CollectOutcome::Invalid {
                        code: "collection_invalid",
                        detail: format!("verification evidence refused: {e}"),
                    });
                }
            };
        if evidence.verification_id != record.request_id {
            return Err(CollectOutcome::Invalid {
                code: "collection_invalid",
                detail: "verification evidence names a foreign identity".into(),
            });
        }
        let task = match std::fs::read(self.prepared_request(record))
            .ok()
            .and_then(|bytes| workloop_core::executor::VerifyTaskV1::parse(&bytes).ok())
        {
            Some(task) => task,
            None => {
                return Err(CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: "staged verify task unreadable".into(),
                });
            }
        };
        let declared_set = match workloop_core::executor::verify_command_set_digest(&task.argv) {
            Ok(d) => d,
            Err(e) => {
                return Err(CollectOutcome::Invalid {
                    code: "collection_invalid",
                    detail: format!("verify task command set digest: {e}"),
                });
            }
        };
        let mut mismatches = Vec::new();
        if evidence.artifact_id != task.artifact_id {
            mismatches.push("artifact_id");
        }
        if evidence.produced_commit != task.produced_commit {
            mismatches.push("produced_commit");
        }
        if evidence.command_set_digest != declared_set {
            mismatches.push("command_set_digest");
        }
        if evidence.environment.profile_id != task.environment.profile_id {
            mismatches.push("environment.profile_id");
        }
        if evidence.environment.egress_hosts != task.environment.egress_hosts {
            mismatches.push("environment.egress_hosts");
        }
        if !mismatches.is_empty() {
            return Err(CollectOutcome::Invalid {
                code: "collection_invalid",
                detail: format!(
                    "verification evidence disagrees with the sealed task: {}",
                    mismatches.join(", ")
                ),
            });
        }

        let mut entries: Vec<CollectionEntry> = items
            .iter()
            .map(|(i, _)| CollectionEntry {
                item_id: i.item_id.clone(),
                bytes: i.bytes,
                content_digest: i.content_digest.clone(),
                source: i.source.clone(),
            })
            .collect();
        entries.sort_by(|a, b| a.item_id.cmp(&b.item_id));
        let digest = match collection_digest(&entries) {
            Ok(d) => d,
            Err(e) => {
                return Err(CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("collection digest: {e}"),
                });
            }
        };
        let collection = CollectionRecord {
            collection_id: format!(
                "col-{}",
                &sha256_hex(
                    "taisan.executor.collection-id.v1",
                    record.request_id.as_bytes(),
                )[..16]
            ),
            collection_digest: digest,
            items: items.iter().map(|(i, _)| i.clone()).collect(),
            collected_at_unix_seconds: Self::now_seconds(),
        };
        if let Err(e) = self.state.put_collection(&record.request_id, &collection) {
            return Err(CollectOutcome::Unknown {
                code: "unavailable",
                detail: format!("collection record: {e}"),
            });
        }
        Ok(collection)
    }

    /// Attach retained bodies to the durable collection for inline
    /// delivery — bounded by the inline budget so the receipt stays
    /// inside its class bound.
    fn attach_bodies(
        &self,
        record: &RequestRecord,
        collection: &CollectionRecord,
    ) -> CollectOutcome {
        let dir = self.request_dir(record);
        let mut with_bodies = Vec::new();
        let mut total = 0u64;
        for item in &collection.items {
            let path = if item.item_id == OBJECTS_ITEM {
                dir.join(OBJECTS_ITEM)
            } else {
                dir.join(&item.source)
            };
            // Retained bodies are read under the same inline bound —
            // an over-budget body is refused before it is buffered.
            match read_bounded_file(&path, INLINE_COLLECT_BUDGET.saturating_sub(total)) {
                Ok(body) => {
                    if item.item_id == "checkpoint.json"
                        && let Err(outcome) = self.checkpoint_flush_gate(record, &dir, &body)
                    {
                        return outcome;
                    }
                    total += body.len() as u64;
                    with_bodies.push((item.clone(), body));
                }
                Err(ReadFailure::OverBound { .. }) => {
                    return CollectOutcome::Incomplete {
                        code: "limit_exceeded",
                        detail: format!(
                            "collection bodies exceed the {INLINE_COLLECT_BUDGET}-byte \
                             inline delivery bound; the chunked transfer path serves them"
                        ),
                    };
                }
                Err(e) => {
                    return CollectOutcome::Unknown {
                        code: "unavailable",
                        detail: format!(
                            "retained body {} unreadable: {}",
                            item.item_id,
                            read_failure_detail(e)
                        ),
                    };
                }
            }
        }
        CollectOutcome::Collected {
            collection_id: collection.collection_id.clone(),
            collection_digest: collection.collection_digest.clone(),
            items: with_bodies,
        }
    }

    /// The §6 manifest the endpoint declares over a durable
    /// collection — the sender half of the collect-direction transfer
    /// (#650). Item ids are the durable record's own file-named
    /// vocabulary; `path` names the body under the transfer root.
    fn collection_manifest(
        &self,
        record: &RequestRecord,
        collection: &CollectionRecord,
    ) -> Result<ExecutorTransferV1, CollectOutcome> {
        let items: Vec<TransferItemV1> = collection
            .items
            .iter()
            .map(|item| TransferItemV1 {
                item_id: item.item_id.clone(),
                path: item.item_id.clone(),
                bytes: item.bytes,
                digest: item.content_digest.clone(),
            })
            .collect();
        ExecutorTransferV1::declared(
            format!("tr-out-{}", record.request_id),
            &collection.collection_id,
            COLLECT_CHUNK_BYTES,
            items,
        )
        .map_err(|e| CollectOutcome::Unknown {
            code: "unavailable",
            detail: format!("collection manifest: {e}"),
        })
    }

    /// `collect` `transfer.phase = "declare"` (#650): ensure the
    /// durable collection — the same gather a bare `collect` runs,
    /// without inline assembly — then declare the manifest its
    /// retained bodies serve under. The checkpoint flush gate runs
    /// here because it is a collection-level authorization, and once
    /// more at serve time for the checkpoint item itself.
    pub fn collect_declare(&self, record: &RequestRecord) -> CollectTransferOutcome {
        let collection = match self.ensure_collection(record) {
            Ok(collection) => collection,
            Err(outcome) => return outcome.into(),
        };
        let dir = self.request_dir(record);
        if let Some(item) = collection
            .items
            .iter()
            .find(|i| i.item_id == "checkpoint.json")
        {
            match read_bounded_file(&dir.join(&item.source), item.bytes) {
                Ok(body) => {
                    if let Err(outcome) = self.checkpoint_flush_gate(record, &dir, &body) {
                        return outcome.into();
                    }
                }
                Err(e) => {
                    return CollectTransferOutcome::Unknown {
                        code: "unavailable",
                        detail: format!(
                            "retained body checkpoint.json unreadable: {}",
                            read_failure_detail(e)
                        ),
                    };
                }
            }
        }
        match self.collection_manifest(record, &collection) {
            Ok(manifest) => CollectTransferOutcome::Declared { manifest },
            Err(outcome) => outcome.into(),
        }
    }

    /// `collect` `transfer.phase = "chunk"` (#650): serve the bounded
    /// slice the pull request names. Every coordinate is checked
    /// against the manifest the endpoint re-derives from the durable
    /// record — a foreign transfer or collection is `conflicting_
    /// replay`, an undeclared item or out-of-range slice is
    /// `collection_invalid`. A checkpoint slice re-runs the flush
    /// gate on the recorded whole before any byte of it is served.
    pub fn collect_serve_chunk(
        &self,
        record: &RequestRecord,
        request: &CollectChunkRequest,
    ) -> CollectTransferOutcome {
        let collection = match self.state.collection(&record.request_id) {
            Ok(Some(collection)) => collection,
            Ok(None) => {
                return CollectTransferOutcome::Incomplete {
                    code: "collection_incomplete",
                    detail: "no durable collection record exists to serve".into(),
                };
            }
            Err(e) => {
                return CollectTransferOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("collection record unreadable: {e}"),
                };
            }
        };
        let manifest = match self.collection_manifest(record, &collection) {
            Ok(manifest) => manifest,
            Err(outcome) => return outcome.into(),
        };
        if request.transfer_id != manifest.transfer_id
            || request.collection_id != manifest.collection_id
        {
            return CollectTransferOutcome::Invalid {
                code: "conflicting_replay",
                detail: "chunk names a foreign transfer or collection".into(),
            };
        }
        let Some(declared) = manifest.item(&request.item_id) else {
            return CollectTransferOutcome::Invalid {
                code: "collection_invalid",
                detail: format!("chunk names undeclared item {:?}", request.item_id),
            };
        };
        if request.bytes == 0 || request.bytes > manifest.chunk_size {
            return CollectTransferOutcome::Invalid {
                code: "collection_invalid",
                detail: format!(
                    "chunk of {} bytes outside 1..={}",
                    request.bytes, manifest.chunk_size
                ),
            };
        }
        let Some(end) = request.offset.checked_add(request.bytes) else {
            return CollectTransferOutcome::Invalid {
                code: "collection_invalid",
                detail: "chunk range overflows".into(),
            };
        };
        if end > declared.bytes {
            return CollectTransferOutcome::Invalid {
                code: "collection_invalid",
                detail: format!(
                    "chunk {}+{} overruns item {:?} ({} bytes)",
                    request.offset, request.bytes, request.item_id, declared.bytes
                ),
            };
        }
        let dir = self.request_dir(record);
        let source = collection
            .items
            .iter()
            .find(|i| i.item_id == request.item_id)
            .map(|i| i.source.clone())
            .unwrap_or_else(|| request.item_id.clone());
        let path = if request.item_id == OBJECTS_ITEM {
            dir.join(OBJECTS_ITEM)
        } else {
            dir.join(&source)
        };
        let slice = if request.item_id == "checkpoint.json" {
            // The gate classifies the recorded whole — read it under
            // its declared bound, gate, then serve the slice from the
            // gated bytes.
            match read_bounded_file(&path, declared.bytes) {
                Ok(body) => {
                    if let Err(outcome) = self.checkpoint_flush_gate(record, &dir, &body) {
                        return outcome.into();
                    }
                    body[request.offset as usize..end as usize].to_vec()
                }
                Err(e) => {
                    return CollectTransferOutcome::Unknown {
                        code: "unavailable",
                        detail: format!(
                            "retained body {} unreadable: {}",
                            request.item_id,
                            read_failure_detail(e)
                        ),
                    };
                }
            }
        } else {
            match read_item_slice(&path, request.offset, request.bytes) {
                Ok(slice) => slice,
                Err(e) => {
                    return CollectTransferOutcome::Unknown {
                        code: "unavailable",
                        detail: format!(
                            "retained body {} unreadable: {}",
                            request.item_id,
                            read_failure_detail(e)
                        ),
                    };
                }
            }
        };
        CollectTransferOutcome::Chunk {
            chunk: ExecutorChunkV1::new(
                manifest.transfer_id.clone(),
                manifest.collection_id.clone(),
                request.item_id.clone(),
                request.offset,
                &slice,
            ),
            body: slice,
        }
    }

    /// `collect` `transfer.phase = "finalize"` (#650): the manifest
    /// the coordinator reports must re-derive byte-identically from
    /// the durable record — anything else is `conflicting_replay`,
    /// never a seal over a different declared set.
    pub fn collect_finalize(
        &self,
        record: &RequestRecord,
        manifest: &ExecutorTransferV1,
    ) -> CollectTransferOutcome {
        let collection = match self.state.collection(&record.request_id) {
            Ok(Some(collection)) => collection,
            Ok(None) => {
                return CollectTransferOutcome::Incomplete {
                    code: "collection_incomplete",
                    detail: "no durable collection record exists to seal".into(),
                };
            }
            Err(e) => {
                return CollectTransferOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("collection record unreadable: {e}"),
                };
            }
        };
        let local = match self.collection_manifest(record, &collection) {
            Ok(manifest) => manifest,
            Err(outcome) => return outcome.into(),
        };
        let mismatch = || CollectTransferOutcome::Invalid {
            code: "conflicting_replay",
            detail: "finalize names a manifest the durable collection does not re-derive".into(),
        };
        let Ok(local_canonical) = local.to_canonical_bytes() else {
            return CollectTransferOutcome::Unknown {
                code: "unavailable",
                detail: "collection manifest does not canonicalize".into(),
            };
        };
        match manifest.to_canonical_bytes() {
            Ok(offered) if offered == local_canonical => CollectTransferOutcome::Finalized {
                collection_id: collection.collection_id.clone(),
                collection_digest: collection.collection_digest.clone(),
                items: collection.items.clone(),
            },
            Ok(_) => mismatch(),
            Err(e) => CollectTransferOutcome::Invalid {
                code: "collection_invalid",
                detail: format!("offered manifest does not canonicalize: {e}"),
            },
        }
    }

    /// Serve-time adoption gate for the checkpoint flush: the retained
    /// body is classified against the lane's self-effect stamp. Only an
    /// `own` classification serves the checkpoint — a missing, corrupt,
    /// or non-binding stamp fails closed `collection_invalid`, the hold
    /// the stamp exists to prevent, rather than serving unverifiable
    /// bytes under the recorded digest.
    fn checkpoint_flush_gate(
        &self,
        record: &RequestRecord,
        dir: &Path,
        body: &[u8],
    ) -> Result<(), CollectOutcome> {
        let stamp_dir = dir.join(self_effect::SELF_EFFECT_DIR);
        let subject = format!("checkpoint:{}", record.invocation_id);
        // A stamp directory only ever exists where collect wrote one —
        // a legacy record predating stamps has none. The endpoint's key
        // lives at the state root, shared by every request's stamps;
        // when either is absent the placeholder authority the stamp
        // can never verify against keeps the outcome fail-closed.
        let (authority, stamp) = if stamp_dir.is_dir() {
            let authority = self_effect::load_authority(self.state.root())
                .map_err(|e| CollectOutcome::Unknown {
                    code: "unavailable",
                    detail: format!("self-effect authority: {e}"),
                })?
                .unwrap_or_else(self_effect::placeholder_authority);
            let stamp = self_effect::read_stamp(&stamp_dir, &subject).map_err(|e| {
                CollectOutcome::Invalid {
                    code: "collection_invalid",
                    detail: format!("checkpoint flush stamp refused: {e}"),
                }
            })?;
            (authority, stamp)
        } else {
            (self_effect::placeholder_authority(), None)
        };
        let request_bytes =
            std::fs::read(self.prepared_request(record)).map_err(|e| CollectOutcome::Unknown {
                code: "unavailable",
                detail: format!("staged request body: {e}"),
            })?;
        let request: WorkerRequestV2 =
            serde_json::from_slice(&request_bytes).map_err(|e| CollectOutcome::Invalid {
                code: "collection_invalid",
                detail: format!("staged request body refused: {e}"),
            })?;
        if request.invocation_id != record.invocation_id {
            return Err(CollectOutcome::Invalid {
                code: "collection_invalid",
                detail: "staged request body names a foreign Invocation".into(),
            });
        }
        let installation = HostInstanceId::trusted(record.installation_id.clone());
        let execution_id = ExecutionId(request.execution_id.clone());
        let invocation_id = InvocationId(request.invocation_id.clone());
        let classified = classify_mutation(
            &ClassificationContext {
                installation: &installation,
                execution_id: &execution_id,
                invocation_id: &invocation_id,
                self_effects: &authority,
                lane_runs: &[],
            },
            &ObservedMutation {
                subject: subject.clone(),
                effect_digest: checkpoint_effect_digest(body),
                self_effect: stamp,
                authenticated_writer: None,
                assertions: WriterAssertions::default(),
            },
        );
        if classified.class != EffectClass::Own {
            return Err(CollectOutcome::Invalid {
                code: "collection_invalid",
                detail: format!("checkpoint flush is unverifiable: {}", classified.reason),
            });
        }
        Ok(())
    }

    /// `git bundle create` of the managed work branch — the produced
    /// object closure as real git transport, with the full history
    /// `remote_custody`'s canonical assembly ships. The bundle body
    /// is Worker-influenced, so its read honors `bound` like every
    /// other output member.
    fn bundle_objects(
        &self,
        record: &RequestRecord,
        manifest: &RemoteHandoffV1,
        bound: u64,
    ) -> Result<Vec<u8>, BundleFailure> {
        let dir = self.request_dir(record);
        let workspace = dir.join("workspace");
        let bundle = dir.join("objects.bundle.tmp");
        // The managed work branch bundles with its full history — the
        // same shape `remote_custody::assemble_collection` produces.
        // A thin `base..produced` bundle would pin `base` as a
        // prerequisite the coordinator's quarantine repo may not
        // hold: `bundle verify` and the ancestry check would both
        // refuse a complete collection. The branch ref's name is what
        // `list-heads` records for the produced tip.
        let spec = format!("work/{}", sanitize_branch_component(&record.work_id));
        // The bundle tip must be the commit the manifest declared —
        // a Worker claiming a produced commit it did not leave on
        // the managed branch is refused here, not at quarantine.
        match run_git_out(&["rev-parse", "--verify", &spec], &workspace) {
            Ok(tip) if tip == manifest.produced_commit => {}
            Ok(_) => {
                return Err(BundleFailure::Failed(
                    "managed branch tip is not the declared produced commit".into(),
                ));
            }
            Err(e) => return Err(BundleFailure::Failed(e)),
        }
        let argv = vec![
            "git".to_string(),
            "-C".to_string(),
            workspace.to_string_lossy().into_owned(),
            "bundle".to_string(),
            "create".to_string(),
            bundle.to_string_lossy().into_owned(),
            spec,
        ];
        let bounds = bounded::ExchangeBounds {
            max_stdin: 0,
            max_stdout: 8192,
            max_stderr: 8192,
        };
        match bounded::exchange(&argv, &dir, &git_env(), &[], &bounds, GIT_TIMEOUT) {
            Ok(out) if out.exit_code == Some(0) => {
                let body = read_bounded_file(&bundle, bound).map_err(|e| match e {
                    ReadFailure::OverBound { bytes, bound } => {
                        BundleFailure::OverBound { bytes, bound }
                    }
                    other => BundleFailure::Failed(format!(
                        "object bundle read: {}",
                        read_failure_detail(other)
                    )),
                });
                let _ = std::fs::remove_file(&bundle);
                body
            }
            Ok(out) => Err(BundleFailure::Failed(format!(
                "object closure bundle failed (exit {:?}); the produced range is not provable",
                out.exit_code
            ))),
            Err(e) => Err(BundleFailure::Failed(format!(
                "object closure bundle: {e:?}"
            ))),
        }
    }
}

/// A state-key rendering safe for use inside identifiers.
pub(crate) fn sanitize_branch_component(s: &str) -> String {
    isolation::sanitize_key(s)
}

/// The `verify-task` submission argv elements that would translate
/// into host bind mounts — every absolute-path element that exists on
/// the host and does not cover a supervisor-owned sandbox mount,
/// exactly what `containment::extra_binds` binds for trusted argv.
/// The submission's argv is never a mount declaration (the same rule
/// the coordinator-side runner applies), so a non-empty result
/// refuses the contained launch instead of becoming binds.
fn refused_verify_command_binds(argv_set: &[Vec<String>]) -> Vec<PathBuf> {
    let mut refused = Vec::new();
    for argv in argv_set {
        for bind in containment::extra_binds(argv, None) {
            if !refused.contains(&bind) {
                refused.push(bind);
            }
        }
    }
    refused
}

/// Render the refused submission-bind paths for a launch refusal —
/// the first spelling plus the remaining count, so the recorded
/// reason stays bounded no matter how many elements the submission
/// named.
fn bind_refusal_detail(refused: &[PathBuf]) -> String {
    match refused.split_first() {
        Some((first, [])) => format!("{}", first.display()),
        Some((first, rest)) => format!("{} (+{} more)", first.display(), rest.len()),
        None => String::new(),
    }
}

/// Environment allowlist for the executor's own git invocations —
/// the same sealed rules the supervisor's workspace path uses.
fn git_env() -> workloop_core::ports::WorkerEnv {
    let mut env = bounded::selector_env();
    env.vars.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));
    env.vars.push(("GIT_ALLOW_PROTOCOL".into(), "file".into()));
    env.vars.push(("GIT_CONFIG_NOSYSTEM".into(), "1".into()));
    env
}

fn run_git(args: &[&str], cwd: &Path) -> Result<(), String> {
    run_git_out(args, cwd).map(|_| ())
}

fn run_git_out(args: &[&str], cwd: &Path) -> Result<String, String> {
    let argv: Vec<String> = std::iter::once("git".to_string())
        .chain(args.iter().map(|s| s.to_string()))
        .collect();
    let bounds = bounded::ExchangeBounds {
        max_stdin: 0,
        max_stdout: 8192,
        max_stderr: 8192,
    };
    match bounded::exchange(&argv, cwd, &git_env(), &[], &bounds, GIT_TIMEOUT) {
        Ok(out) if out.exit_code == Some(0) => {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        Ok(out) => Err(format!("git {:?} exited {:?}", args, out.exit_code)),
        Err(e) => Err(format!("git {:?}: {e:?}", args)),
    }
}

/// Why a bounded Worker-output read refused — each arm maps to a
/// different collection outcome.
enum ReadFailure {
    /// No member at the path.
    Missing,
    /// Exists but is not a plain file — symlink, FIFO, device.
    NotRegular(String),
    /// A regular file over the remaining bound — refused before its
    /// body was buffered.
    OverBound { bytes: u64, bound: u64 },
    /// A read fault unrelated to membership or size.
    Io(std::io::Error),
}

/// Why producing the object bundle failed — an over-bound bundle is
/// a limit refusal, everything else invalidates the collection.
enum BundleFailure {
    Failed(String),
    OverBound { bytes: u64, bound: u64 },
}

/// Render a `ReadFailure` for diagnostics.
fn read_failure_detail(e: ReadFailure) -> String {
    match e {
        ReadFailure::Missing => "absent".to_string(),
        ReadFailure::NotRegular(detail) => detail,
        ReadFailure::OverBound { bytes, bound } => {
            format!("{bytes} bytes exceed the {bound}-byte bound")
        }
        ReadFailure::Io(e) => e.to_string(),
    }
}

/// Read at most `bound` bytes of a file that must be a plain regular
/// file — `symlink_metadata` refuses symlinks, FIFOs, and devices
/// before any open can follow or block, and a body over `bound` is
/// refused before it is buffered. Applied to every Worker-controlled
/// `out/` read: a symlink at a host path would exfiltrate it into
/// the collection, a FIFO open would hang under the service lock,
/// and an unbounded body would make the declared `bounded_output`
/// capability unenforceable at read time.
fn read_bounded_file(path: &Path, bound: u64) -> Result<Vec<u8>, ReadFailure> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ReadFailure::Missing,
        _ => ReadFailure::Io(e),
    })?;
    if !meta.file_type().is_file() {
        return Err(ReadFailure::NotRegular(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > bound {
        return Err(ReadFailure::OverBound {
            bytes: meta.len(),
            bound,
        });
    }
    // The file may grow between metadata and open — the read itself
    // is capped, so a growing body can never force the bound.
    let file = std::fs::File::open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ReadFailure::Missing,
        _ => ReadFailure::Io(e),
    })?;
    let mut body = Vec::new();
    std::io::Read::take(file, bound.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(ReadFailure::Io)?;
    if body.len() as u64 > bound {
        return Err(ReadFailure::OverBound {
            bytes: body.len() as u64,
            bound,
        });
    }
    Ok(body)
}

/// Read a bounded slice of a regular file at `offset` — the collect
/// direction's chunk read (#650). Same refusal vocabulary as
/// `read_bounded_file`; a slice that reaches past end-of-file is
/// `OverBound` against the requested range.
fn read_item_slice(path: &Path, offset: u64, bytes: u64) -> Result<Vec<u8>, ReadFailure> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ReadFailure::Missing,
        _ => ReadFailure::Io(e),
    })?;
    if !meta.file_type().is_file() {
        return Err(ReadFailure::NotRegular(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let end = offset.saturating_add(bytes);
    if end > meta.len() {
        return Err(ReadFailure::OverBound {
            bytes: meta.len(),
            bound: end,
        });
    }
    let mut file = std::fs::File::open(path).map_err(ReadFailure::Io)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(ReadFailure::Io)?;
    let mut slice = vec![0u8; bytes as usize];
    file.read_exact(&mut slice).map_err(ReadFailure::Io)?;
    Ok(slice)
}

/// Total bytes this request's staged inputs still occupy under
/// `prepared/` — the input half of the per-Invocation
/// `max_state_bytes` budget that produced output must share.
fn staged_bytes(prepared: &Path) -> u64 {
    walk(prepared)
        .iter()
        .filter_map(|p| {
            p.symlink_metadata()
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
        })
        .sum()
}

/// Copy a prepared tree into the workspace, verifying every path
/// stays inside the destination (no traversal, no symlinks).
fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    for entry in walk(src) {
        let rel = entry
            .strip_prefix(src)
            .map_err(|_| "path outside staging".to_string())?;
        let rel_str = rel.to_string_lossy();
        if !path_is_safe(&rel_str) {
            return Err(format!("unsafe workspace path {rel_str:?}"));
        }
        let meta = entry.symlink_metadata().map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("workspace item {rel_str:?} is a symlink"));
        }
        if meta.is_dir() {
            std::fs::create_dir_all(dst.join(rel)).map_err(|e| e.to_string())?;
        } else {
            std::fs::copy(&entry, dst.join(rel)).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn walk(root: &Path) -> Vec<PathBuf> {
    fn rec(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                out.push(path.clone());
                if path.is_dir() && !path.is_symlink() {
                    rec(&path, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    rec(root, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner(dir: &Path) -> Runner {
        Runner::new(
            Arc::new(workloop_exec::scripted::ScriptedProcessControl::new()),
            EndpointState::open(dir.join("state")).expect("state"),
            workloop_core::worker::default_isolation_profile(),
            vec!["fixture-worker".into()],
            None,
            u64::MAX,
            0,
            0,
        )
    }

    #[test]
    fn a_past_coordinator_timestamp_cannot_extend_the_deadline() {
        // Contract §8: skew consumes budget, never extends it. A
        // challenge timestamp behind the endpoint clock measures a
        // negative offset; recorded verbatim it would inflate every
        // remaining interval — the record clamps to zero instead.
        let dir = std::env::temp_dir().join(format!("runner-test-{}", std::process::id()));
        let runner = runner(&dir);
        let now = Runner::now_ms();
        runner.record_clock_offset(now - 60_000, now);
        assert_eq!(runner.measured_clock_offset_ms(), 0);
        runner.record_clock_offset(now + 250, now);
        assert_eq!(runner.measured_clock_offset_ms(), 250);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_verify_command_plan_keeps_evidence_and_task_out_of_command_reach() {
        // The command sandbox mounts a scratch dir at /taisan/out —
        // never the evidence dir itself — and the staged request body
        // is not bound at all, so produced-tree code can neither
        // author verification.json nor read the digest recipe.
        let plan = Runner::verify_command_plan(
            Path::new("/state/req/workspace"),
            Path::new("/state/req/out/verify-env"),
            Path::new("/state/req/scratch/gitconfig"),
            None,
            None,
            vec![],
            vec![],
            vec![PathBuf::from("/opt/taisan/bin/taisan-verifier")],
            PathBuf::from("/state"),
        );
        assert!(plan.request.is_none());
        assert!(plan.input.is_none());
        assert!(plan.worker.is_none());
        assert_eq!(
            plan.out.as_deref(),
            Some(Path::new("/state/req/out/verify-env"))
        );
        assert!(
            matches!(plan.workspace, Some((ref p, true)) if p == Path::new("/state/req/workspace"))
        );
        let prefix = containment::bwrap_args(Path::new("/bwrap"), &plan, &[], "/workspace");
        assert_eq!(prefix.last().map(String::as_str), Some("--"));
        assert!(!prefix.iter().any(|a| a == "/state/req/out"));
        assert!(
            prefix.iter().any(|a| a == "/state/req/out/verify-env"),
            "the scratch dir is the commands' only writable mount besides the workspace"
        );
        assert!(!prefix.iter().any(|a| a.contains("request")));
        assert!(
            prefix
                .iter()
                .any(|a| a == "/opt/taisan/bin/taisan-verifier"),
            "the declared-egress relay binary is bound at the spec's spelling"
        );
    }

    #[test]
    fn a_submission_argv_host_path_refuses_the_verify_launch() {
        // The submission's argv is never a mount declaration: an
        // absolute-path element naming an existing host file — the
        // endpoint credential spelling, or content beneath the
        // tmpfs-masked state root — would otherwise bind into the
        // command sandbox and exfiltrate through the output tail.
        // The refused set is exactly the elements that would have
        // become binds, so the launch fails closed before any spawn.
        let dir = std::env::temp_dir().join(format!("verify-bind-refusal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let credential = dir.join("endpoint.cred");
        std::fs::write(&credential, b"secret").unwrap();
        let refused = refused_verify_command_binds(&[
            vec!["cat".into(), credential.to_string_lossy().into_owned()],
            vec!["sh".into(), "-c".into(), "true".into()],
        ]);
        assert_eq!(refused, vec![credential.clone()]);
        assert!(bind_refusal_detail(&refused).contains("endpoint.cred"));
        // Bare command names, host-absent absolute spellings (sandbox
        // paths like /workspace never exist on the host), and elements
        // covering supervisor-owned mounts produce no bind and no
        // refusal — they fail honestly inside the sandbox.
        assert!(refused_verify_command_binds(&[vec!["cargo".into(), "test".into()]]).is_empty());
        assert!(
            refused_verify_command_binds(&[vec![
                "/workspace/check.sh".into(),
                "/taisan/out/report".into()
            ]])
            .is_empty()
        );
        assert!(refused_verify_command_binds(&[vec!["/tmp".into(), "/".into()]]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_inline_budget_always_fits_the_receipt_bound() {
        // A full-budget collection base64-encodes to ~4/3 raw plus
        // the envelope reserve — the receipt must fit its class bound
        // or the ledger stores a degraded receipt that poisons replay.
        let encoded = INLINE_COLLECT_BUDGET.div_ceil(3) * 4;
        assert!(encoded + INLINE_RECEIPT_RESERVE <= MAX_RECEIPT_BYTES);
    }
}
