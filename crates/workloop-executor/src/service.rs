//! The fixed-operation executor service: durable receipt store,
//! replay fences, the one-start slot, incarnation fencing, and the
//! session loop. It answers exactly the six contract operations plus
//! the handshake and the credential delivery — there is no
//! shell-string RPC surface anywhere in the dispatch path.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::json;
use workloop_core::executor::{
    ClockMeasurement, EnvelopeError, ExecutorChunkV1, ExecutorCommandV1, ExecutorHelloReplyV1,
    ExecutorHelloV1, ExecutorReceiptV1, ExecutorTransferV1, OperationKind,
    endpoint_identity_digest, launch_config_digest,
};
use workloop_core::ports::ProcessControlPort;
use workloop_exec::remote_transfer::{ChunkOutcome, TransferBound, TransferError, TransferStore};

use crate::auth::{CredentialAck, CredentialDelivery};
use crate::channel::{self, FrameClass, SessionError};
use crate::config::EndpointConfig;
use crate::runner::{
    CollectChunkRequest, CollectOutcome, CollectTransferOutcome, LaunchOutcome, ObserveOutcome,
    Runner, StageItem, StopOutcome,
};
use crate::state::{AckTombstone, EndpointState, OpRecord, RequestRecord, StopIntent, StopProof};

/// Capabilities the endpoint always declares — each one is enforced
/// by code in this crate, never merely claimed. `chunked_prepare` is
/// the contract §6 input transfer inside `prepare` operations and
/// `chunked_collect` its collect-direction counterpart (#650): the
/// retained collection bodies that serve chunks live under the
/// request record that already exists, so both capabilities are
/// honest on every profile.
const BASE_CAPABILITIES: &[&str] = &[
    "bounded_transfer",
    "process_control",
    "runtime_deadline",
    "bounded_output",
    "bounded_storage",
    "chunked_prepare",
    "chunked_collect",
];

/// Capabilities declared only when the configured profile carries a
/// sandbox primitive — the honest report the AC requires: an
/// uncontained profile never claims namespace or read-only
/// enforcement, and it cannot mount a staged runtime credential
/// either (the mount is a containment mechanism), so
/// `runtime_auth_delivery` lives here as well.
const CONTAINED_CAPABILITIES: &[&str] = &[
    "containment_namespaces",
    "workspace_read_only",
    "runtime_auth_delivery",
];

/// The verification capability, declared only when the endpoint is
/// configured with a verifier (`#383`): an endpoint without
/// `[verification]` never claims it, and a `verify-task/1` request it
/// receives refuses `capability_missing` — the same honesty rule the
/// contained set follows.
const VERIFICATION_CAPABILITIES: &[&str] = &["artifact_verification"];

/// Worker model-API egress (contract §7), declared only when the
/// endpoint is configured with a worker egress allowlist AND the
/// profile carries a sandbox primitive — the proxy socket mount and
/// the relay wrap are containment mechanisms, so an uncontained
/// endpoint never claims egress it cannot grant, and a launch
/// declaring hosts it does not allow refuses `capability_missing`
/// at prepare.
const WORKER_EGRESS_CAPABILITIES: &[&str] = &["worker_model_egress"];

/// The launch-configuration gate's extracted fields — everything a
/// `prepare` record or a chunked op needs after `checked_launch`
/// passes, kept so the chunked path does not re-derive it.
#[derive(Clone)]
struct LaunchGate {
    launch_config: serde_json::Value,
    computed_digest: String,
    workspace_grant: String,
    required: Vec<String>,
    deadline_unix_seconds: i64,
    stop_grace_ms: u64,
    limits: workloop_core::executor::ExecutorLimits,
    work_id: String,
    runtime_auth_mount: bool,
}

/// The executor service: one configured endpoint identity, one
/// incarnation, one execution slot, a durable receipt store.
pub struct ExecutorService {
    config: EndpointConfig,
    state: EndpointState,
    runner: Runner,
    /// The §6 chunked-input receiving store — declare/chunk/finalize
    /// `prepare` ops stage bodies here until finalize commits them
    /// through the same `runner.stage` an inline prepare uses.
    transfers: TransferStore,
    endpoint_credential: Vec<u8>,
    coordinator_credential: Vec<u8>,
    endpoint_identity_digest: String,
    incarnation: String,
    /// Serializes durable-state access — the single execution slot is
    /// a fact about this lock, not about the session count.
    lock: Mutex<()>,
}

impl ExecutorService {
    /// Boot the service over a state root: mint a fresh incarnation
    /// (restart evidence), then answer sessions. The previous boot's
    /// bound requests keep their recorded incarnation — reconciliation
    /// reads them lazily through the typed refusals.
    pub fn boot(config: EndpointConfig) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        let profile = config
            .profile()
            .ok_or_else(|| "no approved isolation profile configured".to_string())?;
        let state = EndpointState::open(config.state_root.clone()).map_err(|e| e.to_string())?;
        let endpoint_credential = config.endpoint_credential().map_err(|e| e.to_string())?;
        let coordinator_credential = config.coordinator_credential().map_err(|e| e.to_string())?;
        let service_record = state
            .boot_incarnation(Self::now_seconds())
            .map_err(|e| e.to_string())?;
        let runner = Runner::new(
            Arc::new(workloop_exec::supervisor::PosixProcessControl),
            state.clone(),
            profile,
            config.worker_argv.clone(),
            config.verification.clone(),
            config.max_state_bytes,
            config.max_one_way_delay_ms,
            config.max_clock_offset_ms,
        );
        let transfers = TransferStore::new(config.state_root.join("transfers"));
        Ok(Self {
            endpoint_identity_digest: endpoint_identity_digest(&endpoint_credential),
            endpoint_credential,
            coordinator_credential,
            incarnation: service_record.incarnation_id,
            config,
            state,
            runner,
            transfers,
            lock: Mutex::new(()),
        })
    }

    /// Boot over an injected process-control port — the seam the
    /// contract fixtures use to prove lifecycle claims without a live
    /// process table.
    pub fn boot_with_port(
        config: EndpointConfig,
        port: std::sync::Arc<dyn ProcessControlPort + Send + Sync>,
    ) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        let profile = config.profile().expect("profile resolves");
        let state = EndpointState::open(config.state_root.clone()).map_err(|e| e.to_string())?;
        let endpoint_credential = config.endpoint_credential().map_err(|e| e.to_string())?;
        let coordinator_credential = config.coordinator_credential().map_err(|e| e.to_string())?;
        let service_record = state
            .boot_incarnation(Self::now_seconds())
            .map_err(|e| e.to_string())?;
        let runner = Runner::new(
            port,
            state.clone(),
            profile,
            config.worker_argv.clone(),
            config.verification.clone(),
            config.max_state_bytes,
            config.max_one_way_delay_ms,
            config.max_clock_offset_ms,
        );
        let transfers = TransferStore::new(config.state_root.join("transfers"));
        Ok(Self {
            endpoint_identity_digest: endpoint_identity_digest(&endpoint_credential),
            endpoint_credential,
            coordinator_credential,
            incarnation: service_record.incarnation_id,
            config,
            state,
            runner,
            transfers,
            lock: Mutex::new(()),
        })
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

    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    pub fn endpoint_identity_digest(&self) -> &str {
        &self.endpoint_identity_digest
    }

    /// Whether the configured profile carries a sandbox primitive —
    /// the one fact the contained-capability set and the §7 boundary
    /// gates share.
    fn contained(&self) -> bool {
        self.config
            .profile()
            .map(|p| p.sandbox_primitive.is_some())
            .unwrap_or(false)
    }

    /// The capabilities this endpoint honestly declares: the base
    /// enforced set plus the contained set only when the configured
    /// profile carries a sandbox primitive.
    pub fn declared_capabilities(&self) -> Vec<String> {
        let mut caps: Vec<String> = BASE_CAPABILITIES.iter().map(|s| s.to_string()).collect();
        let contained = self.contained();
        if contained {
            caps.extend(CONTAINED_CAPABILITIES.iter().map(|s| s.to_string()));
        }
        if self.config.verification.is_some() {
            caps.extend(VERIFICATION_CAPABILITIES.iter().map(|s| s.to_string()));
        }
        if contained && !self.config.worker_model_api_hosts.is_empty() {
            caps.extend(WORKER_EGRESS_CAPABILITIES.iter().map(|s| s.to_string()));
        }
        caps
    }

    // -----------------------------------------------------------------
    // Handshake
    // -----------------------------------------------------------------

    /// Answer `taisan.executor.hello/1` with the endpoint's
    /// incarnation, protocols, honest capability set, and the clock
    /// measurement the coordinator's deadline accounting needs.
    pub fn hello_reply(
        &self,
        hello: &ExecutorHelloV1,
    ) -> Result<ExecutorHelloReplyV1, EnvelopeError> {
        if hello.installation_id != self.config.installation_id
            || hello.endpoint_id != self.config.endpoint_id
        {
            return Err(EnvelopeError::Invalid {
                reason: "endpoint_identity_mismatch",
                detail: "hello names a different installation or endpoint".into(),
            });
        }
        let capabilities = self.declared_capabilities();
        Ok(ExecutorHelloReplyV1 {
            format_version: workloop_core::executor::EXECUTOR_HELLO_REPLY_V1_FORMAT.into(),
            installation_id: self.config.installation_id.clone(),
            endpoint_id: self.config.endpoint_id.clone(),
            coordinator_nonce: hello.coordinator_nonce.clone(),
            endpoint_identity_digest: self.endpoint_identity_digest.clone(),
            responder_incarnation_id: self.incarnation.clone(),
            supported_protocols: self.config.supported_protocols.clone(),
            capabilities_digest: ExecutorHelloReplyV1::capabilities_digest_of(&capabilities)?,
            capabilities,
            clock: ClockMeasurement {
                offset_ms: self.runner.measured_clock_offset_ms(),
                uncertainty_ms: self.config.max_clock_offset_ms,
                round_trip_ms: 0,
                measured_at_unix_ms: Self::now_ms(),
            },
        })
    }

    // -----------------------------------------------------------------
    // Command dispatch
    // -----------------------------------------------------------------

    /// Handle one parsed command: replay fence, binding checks, the
    /// durable operation ledger, then the operation's effect. Returns
    /// the canonical receipt bytes — stored-receipt replays come back
    /// byte-for-byte.
    pub fn handle(&self, command: &ExecutorCommandV1) -> Result<Vec<u8>, EnvelopeError> {
        let _serial = self.lock.lock().expect("service lock");
        self.runner.enforce_deadlines(&self.incarnation);

        let refused = |code: &'static str, detail: &str| {
            self.receipt(
                command,
                json!({
                    "status": "refused",
                    "reason": code,
                    "diagnostic": detail,
                }),
            )
        };

        // --- endpoint identity ----------------------------------------
        if command.endpoint_identity_digest != self.endpoint_identity_digest {
            return refused(
                "endpoint_identity_mismatch",
                "command names a different endpoint identity",
            );
        }
        if command.installation_id != self.config.installation_id
            || command.endpoint_id != self.config.endpoint_id
        {
            return refused(
                "request_identity_mismatch",
                "command names a different installation or endpoint",
            );
        }

        // --- replay fence ----------------------------------------------
        match self
            .state
            .operation(&command.request_id, &command.operation_id)
        {
            Ok(Some(op)) => {
                if op.command_digest == command.command_digest {
                    if let Some(body) = &op.receipt_body_b64 {
                        let bytes = crate::auth::base64_nopad_decode(body).map_err(|_| {
                            EnvelopeError::Invalid {
                                reason: "receipt.corrupt",
                                detail: "stored receipt body does not decode".into(),
                            }
                        })?;
                        return Ok(bytes);
                    }
                    // Recorded but unanswered: resume from durable
                    // state — never re-run an effect blindly.
                    let result = self.resume(command)?;
                    return self.finish(command, result);
                }
                return refused(
                    "conflicting_replay",
                    "operation id was reused with different command bytes",
                );
            }
            Ok(None) => {}
            Err(e) => {
                return refused("unavailable", &format!("operation ledger unreadable: {e}"));
            }
        }

        // --- commit the command before the effect -----------------------
        let op = OpRecord {
            operation_id: command.operation_id.clone(),
            operation_kind: command.operation_kind.as_str().into(),
            command_body_b64: crate::auth::base64_nopad_encode(
                &command
                    .to_canonical_bytes()
                    .map_err(|e| EnvelopeError::Malformed {
                        detail: format!("command does not serialize: {e}"),
                    })?,
            ),
            command_digest: command.command_digest.clone(),
            receipt_body_b64: None,
            receipt_digest: None,
        };
        if let Err(e) = self.state.put_operation(&command.request_id, &op) {
            return refused("unavailable", &format!("operation ledger: {e}"));
        }

        let result = self.dispatch(command);
        self.finish(command, result)
    }

    /// Run the effect and record the receipt against the operation.
    fn finish(
        &self,
        command: &ExecutorCommandV1,
        result: serde_json::Value,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let bytes = self.receipt(command, result)?;
        // The operation ledger records the answer; a lost write is a
        // durable gap the coordinator reconciles by replay.
        if let Ok(Some(mut op)) = self
            .state
            .operation(&command.request_id, &command.operation_id)
        {
            let receipt_digest = ExecutorReceiptV1::parse(&bytes)
                .map(|r| r.receipt_digest)
                .unwrap_or_default();
            op.receipt_body_b64 = Some(crate::auth::base64_nopad_encode(&bytes));
            op.receipt_digest = Some(receipt_digest);
            let _ = self.state.put_operation(&command.request_id, &op);
        }
        Ok(bytes)
    }

    /// Build the canonical receipt bytes for a result value. The
    /// result is sanitized to the contract vocabulary first — a
    /// diagnostic over the character bound is truncated, and a result
    /// that fails the closed-vocabulary check degrades to `unknown`/
    /// `unavailable` rather than emitting a receipt the coordinator
    /// must reject as malformed.
    fn receipt(
        &self,
        command: &ExecutorCommandV1,
        mut result: serde_json::Value,
    ) -> Result<Vec<u8>, EnvelopeError> {
        if let Some(diagnostic) = result
            .get("diagnostic")
            .and_then(|d| d.as_str())
            .map(str::to_string)
            && diagnostic.chars().count() > workloop_core::executor::MAX_DIAGNOSTIC_CHARS
        {
            let truncated: String = diagnostic
                .chars()
                .take(workloop_core::executor::MAX_DIAGNOSTIC_CHARS)
                .collect();
            result["diagnostic"] = json!(truncated);
        }
        let build = |result: serde_json::Value| -> Result<Vec<u8>, EnvelopeError> {
            ExecutorReceiptV1::new(
                command_identity(command),
                self.incarnation.clone(),
                command.operation_id.clone(),
                command.operation_kind,
                command.payload_digest.clone(),
                command.command_digest.clone(),
                result,
            )?
            .to_canonical_bytes()
        };
        let bytes = build(result)?;
        if ExecutorReceiptV1::parse(&bytes).is_err() {
            return build(json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": "operation result failed the contract vocabulary check",
            }));
        }
        Ok(bytes)
    }

    /// Resume an effect whose command committed before its receipt:
    /// consult durable state, never re-run a non-idempotent effect.
    fn resume(&self, command: &ExecutorCommandV1) -> Result<serde_json::Value, EnvelopeError> {
        let record = self.state.request(&command.request_id).ok().flatten();
        Ok(match command.operation_kind {
            OperationKind::Prepare => match record {
                Some(r) if r.state != "prepared" => json!({
                    "status": "refused",
                    "reason": "request_identity_mismatch",
                    "diagnostic": "request exists in a post-prepare state",
                }),
                Some(r) => json!({"status": "prepared", "prepared_id": r.prepared_id}),
                None => self.dispatch(command),
            },
            OperationKind::Start => match record {
                Some(r) => match self.state.process(&r.request_id).ok().flatten() {
                    Some(p) => json!({
                        "status": "started",
                        "process": {"evidence_ref": p.evidence_ref, "identity_digest": p.identity_digest},
                    }),
                    None => json!({
                        "status": "unknown",
                        "reason": "process_identity_unavailable",
                        "diagnostic": "start may have spawned before its receipt was lost",
                    }),
                },
                None => json!({
                    "status": "refused",
                    "reason": "request_identity_mismatch",
                    "diagnostic": "no prepared request",
                }),
            },
            OperationKind::RequestStop => {
                match self.state.stop_proof(&command.request_id).ok().flatten() {
                    Some(proof) => {
                        let sequence = self.next_sequence(&command.request_id);
                        self.stopped_result_with_seq(&command.request_id, &proof, sequence)
                    }
                    None => self.dispatch(command),
                }
            }
            OperationKind::Collect => self.dispatch(command),
            OperationKind::Acknowledge => {
                match self
                    .state
                    .acknowledgement(&command.request_id)
                    .ok()
                    .flatten()
                {
                    Some(_) => json!({"status": "acknowledged"}),
                    None => self.dispatch(command),
                }
            }
            OperationKind::Observe => self.dispatch(command),
        })
    }

    /// The operation dispatch: every branch maps the runner's outcome
    /// to the closed result vocabulary.
    fn dispatch(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        match command.operation_kind {
            OperationKind::Prepare => self.op_prepare(command),
            OperationKind::Start => self.op_start(command),
            OperationKind::Observe => self.op_observe(command),
            OperationKind::RequestStop => self.op_request_stop(command),
            OperationKind::Collect => self.op_collect(command),
            OperationKind::Acknowledge => self.op_acknowledge(command),
        }
    }

    /// Load the request record and check the command's request
    /// identity against it. `Err` is the typed refusal result value —
    /// `refused` where the operation's vocabulary admits it, `unknown`
    /// with `request_identity_mismatch` where it does not
    /// (observe/request_stop/collect have no `refused` status).
    fn bound_request(
        &self,
        command: &ExecutorCommandV1,
    ) -> Result<RequestRecord, serde_json::Value> {
        let admits_refusal = matches!(
            command.operation_kind,
            OperationKind::Prepare | OperationKind::Start | OperationKind::Acknowledge
        );
        let mismatch = |detail: &str| {
            if admits_refusal {
                json!({
                    "status": "refused",
                    "reason": "request_identity_mismatch",
                    "diagnostic": detail,
                })
            } else {
                json!({
                    "status": "unknown",
                    "reason": "request_identity_mismatch",
                    "diagnostic": detail,
                })
            }
        };
        let record = match self.state.request(&command.request_id) {
            Ok(Some(record)) => record,
            Ok(None) => return Err(mismatch("no prepared request for this identity")),
            Err(e) => {
                return Err(json!({
                    "status": "unknown",
                    "reason": "unavailable",
                    "diagnostic": format!("request record unreadable: {e}"),
                }));
            }
        };
        if record.invocation_id != command.invocation_id
            || record.request_digest != command.request_digest
            || record.installation_id != command.installation_id
            || record.bound_incarnation_id != command.bound_incarnation_id
        {
            return Err(mismatch(
                "command identity disagrees with the bound request",
            ));
        }
        Ok(record)
    }

    // -----------------------------------------------------------------
    // prepare
    // -----------------------------------------------------------------

    fn op_prepare(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        // A new binding may only be made to the live incarnation.
        if command.bound_incarnation_id != self.incarnation {
            return json!({
                "status": "refused",
                "reason": "incarnation_mismatch",
                "diagnostic": "command names an incarnation this service does not run",
            });
        }
        // A bound request is immutable: identical content replays the
        // prepared answer, different content is a conflict.
        if let Ok(Some(existing)) = self.state.request(&command.request_id) {
            let same = existing.request_digest == command.request_digest
                && existing.invocation_id == command.invocation_id
                && existing.launch_config_digest
                    == command
                        .payload
                        .get("launch_config_digest")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
            if same {
                return json!({"status": "prepared", "prepared_id": existing.prepared_id});
            }
            return json!({
                "status": "refused",
                "reason": "request_identity_mismatch",
                "diagnostic": "request is already bound to different content",
            });
        }

        let gate = match self.checked_launch(&command.payload) {
            Ok(gate) => gate,
            Err(result) => return result,
        };

        // A `transfer` member runs the §6 chunked-input path: declare
        // binds the manifest, chunks land bounded bodies, finalize
        // materializes them into the same stage the inline `items`
        // member produces.
        if let Some(transfer) = command.payload.get("transfer") {
            return self.op_prepare_transfer(command, &gate, transfer);
        }

        // --- staged items ----------------------------------------------
        let items_value = match command.payload.get("items").and_then(|v| v.as_array()) {
            Some(a) => a.clone(),
            None => {
                return json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "payload lacks an items array",
                });
            }
        };
        let mut items = Vec::new();
        for value in &items_value {
            let get = |k: &str| value.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            let bytes = match crate::auth::base64_nopad_decode(get("data_b64")) {
                Ok(b) => b,
                Err(_) => {
                    return json!({
                        "status": "refused",
                        "reason": "input_invalid",
                        "diagnostic": "item body does not decode",
                    });
                }
            };
            let declared_bytes = value
                .get("bytes")
                .and_then(|v| v.as_u64())
                .unwrap_or_default();
            if declared_bytes != bytes.len() as u64 {
                return json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "item byte count disagrees with its body",
                });
            }
            items.push(StageItem {
                item_id: get("item_id").to_string(),
                dest: get("dest").to_string(),
                path: get("path").to_string(),
                digest: get("digest").to_string(),
                bytes,
            });
        }
        self.stage_and_commit(command, gate, items)
    }

    /// The launch-configuration gate every `prepare` operation passes,
    /// chunked or inline: canonical digest coverage, the endpoint's own
    /// profile, grant vocabulary, declared capabilities, finite limits,
    /// and work identity. A chunked op sequence repeats it on every
    /// operation — each command binds independently.
    fn checked_launch(&self, payload: &serde_json::Value) -> Result<LaunchGate, serde_json::Value> {
        let launch_config = match payload.get("launch_config").cloned() {
            Some(v) if v.is_object() => v,
            _ => {
                return Err(json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "payload lacks a launch_config object",
                }));
            }
        };
        let canonical = match workloop_core::executor::executor_canonical_json(&launch_config) {
            Ok(bytes) => bytes,
            Err(e) => {
                return Err(json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": format!("launch_config is not canonical JSON: {e}"),
                }));
            }
        };
        let computed_digest = launch_config_digest(&canonical);
        let declared_digest = payload
            .get("launch_config_digest")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if declared_digest != computed_digest {
            return Err(json!({
                "status": "refused",
                "reason": "configuration_mismatch",
                "diagnostic": "launch_config_digest does not cover the launch_config",
            }));
        }
        let field = |name: &str| launch_config.get(name);
        let str_field = |name: &str| field(name).and_then(|v| v.as_str()).unwrap_or_default();

        // The endpoint runs exactly its configured profile — a config
        // naming another profile is a configuration refusal.
        if str_field("profile_id") != self.config.isolation_profile_id {
            return Err(json!({
                "status": "refused",
                "reason": "configuration_mismatch",
                "diagnostic": "launch profile differs from the endpoint's configured profile",
            }));
        }
        let workspace_grant = str_field("workspace_grant").to_string();
        if !matches!(workspace_grant.as_str(), "writable" | "read_only") {
            return Err(json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "workspace_grant is not writable|read_only",
            }));
        }
        let required: Vec<String> = field("required_capabilities")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let declared = self.declared_capabilities();
        let missing: Vec<&String> = required.iter().filter(|c| !declared.contains(c)).collect();
        if !missing.is_empty() {
            return Err(json!({
                "status": "refused",
                "reason": "capability_missing",
                "diagnostic": format!("required capabilities are not declared: {missing:?}"),
            }));
        }
        if workspace_grant == "read_only" && !declared.iter().any(|c| c == "workspace_read_only") {
            return Err(json!({
                "status": "refused",
                "reason": "capability_missing",
                "diagnostic": "read_only workspace grant requires enforceable containment",
            }));
        }
        let deadline_unix_seconds = field("deadline_unix_seconds")
            .and_then(|v| v.as_i64())
            .unwrap_or_default();
        let stop_grace_ms = field("stop_grace_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(5_000);
        let limits = field("limits").and_then(|v| {
            serde_json::from_value::<workloop_core::executor::ExecutorLimits>(v.clone()).ok()
        });
        let Some(limits) = limits else {
            return Err(json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "launch_config.limits is absent or malformed",
            }));
        };
        if limits.max_input_bytes == 0
            || limits.max_output_bytes == 0
            || limits.max_item_count == 0
            || limits.operation_timeout_ms == 0
        {
            return Err(json!({
                "status": "refused",
                "reason": "limit_exceeded",
                "diagnostic": "launch limits must all be finite and nonzero",
            }));
        }
        let work_id = str_field("work_id").to_string();
        if work_id.is_empty() || work_id.len() > 256 {
            return Err(json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "work_id is absent or overlong",
            }));
        }
        let runtime_auth_mount = launch_config
            .get("runtime_auth_mount")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(LaunchGate {
            launch_config,
            computed_digest,
            workspace_grant,
            required,
            deadline_unix_seconds,
            stop_grace_ms,
            limits,
            work_id,
            runtime_auth_mount,
        })
    }

    /// The §7 worker egress declaration and the runtime-auth mount
    /// gate: a worker launch's declared model-API hosts must live
    /// inside the endpoint's configured allowlist — an unlisted host
    /// refuses the whole request, never degrades to a no-egress launch
    /// silently. Verify tasks declare their own separately governed
    /// egress_hosts and never carry these members.
    fn checked_worker_boundary(&self, gate: &LaunchGate) -> Result<(), serde_json::Value> {
        // The runtime-auth mount is a containment mechanism — a
        // mount declaration on an uncontained profile is a launch
        // the endpoint can never honor, so it refuses at prepare
        // with the same `capability_missing` the required-capability
        // check uses, never at start after the inputs are staged.
        if gate.runtime_auth_mount && !self.contained() {
            return Err(json!({
                "status": "refused",
                "reason": "capability_missing",
                "diagnostic": "runtime_auth_mount requires a contained profile",
            }));
        }
        let declared_hosts: Vec<String> = match gate.launch_config.get("model_api_hosts") {
            None => Vec::new(),
            Some(serde_json::Value::Array(a)) => {
                // A non-string element is a malformed declaration —
                // refuse it rather than silently narrowing the set
                // the endpoint enforces.
                let mut hosts = Vec::with_capacity(a.len());
                for v in a {
                    match v.as_str() {
                        Some(host) => hosts.push(host.to_string()),
                        None => {
                            return Err(json!({
                                "status": "refused",
                                "reason": "input_invalid",
                                "diagnostic": "launch_config.model_api_hosts carries a non-string element",
                            }));
                        }
                    }
                }
                hosts
            }
            Some(_) => {
                return Err(json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "launch_config.model_api_hosts is not a string array",
                }));
            }
        };
        let unlisted: Vec<&String> = declared_hosts
            .iter()
            .filter(|h| !self.config.worker_model_api_hosts.contains(h))
            .collect();
        if !unlisted.is_empty() {
            return Err(json!({
                "status": "refused",
                "reason": "capability_missing",
                "diagnostic": format!(
                    "worker launch declares model-API hosts outside the endpoint allowlist: {unlisted:?}"
                ),
            }));
        }
        // Declared hosts grant egress only through the proxy —
        // a containment mechanism — so a host declaration on an
        // uncontained profile refuses at prepare, the same class
        // the unlisted-host gate uses, never a launch that would
        // fail at start.
        if !declared_hosts.is_empty() && !self.contained() {
            return Err(json!({
                "status": "refused",
                "reason": "capability_missing",
                "diagnostic": "worker launch declares model-API egress hosts but the launch is uncontained",
            }));
        }
        Ok(())
    }

    /// The terminal half of a `prepare`, shared by the inline path and
    /// a chunked finalize: the staged request body discriminates the
    /// task kind, the launch's durable record commits, and the bodies
    /// stage under the same digest-binding rules either way.
    fn stage_and_commit(
        &self,
        command: &ExecutorCommandV1,
        gate: LaunchGate,
        items: Vec<StageItem>,
    ) -> serde_json::Value {
        // --- task kind: the staged request body discriminates ----------
        // A `verify-task/1` request is a supervisor-authorized
        // verification operation, not an Invocation (#383): it parses
        // and validates here so a malformed or unprovisioned task
        // refuses before anything is staged durably.
        let mut task_kind = "worker".to_string();
        if let Some(request_item) = items.iter().find(|i| i.dest == "request") {
            let declared = serde_json::from_slice::<serde_json::Value>(&request_item.bytes)
                .ok()
                .and_then(|v| {
                    v.get("format_version")
                        .and_then(|f| f.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            if declared == workloop_core::executor::VERIFY_TASK_V1_FORMAT {
                let task = match workloop_core::executor::VerifyTaskV1::parse(&request_item.bytes) {
                    Ok(task) => task,
                    Err(e) => {
                        return json!({
                            "status": "refused",
                            "reason": "input_invalid",
                            "diagnostic": format!("verify task refused: {e}"),
                        });
                    }
                };
                let Some(verification) = &self.config.verification else {
                    return json!({
                        "status": "refused",
                        "reason": "capability_missing",
                        "diagnostic": "endpoint is not configured for artifact verification",
                    });
                };
                if task.verification_id != command.request_id {
                    return json!({
                        "status": "refused",
                        "reason": "request_identity_mismatch",
                        "diagnostic": "verify task names a different verification identity",
                    });
                }
                if task.environment.profile_id != self.config.isolation_profile_id {
                    return json!({
                        "status": "refused",
                        "reason": "configuration_mismatch",
                        "diagnostic": "verify task names a profile this endpoint does not run",
                    });
                }
                // The separately governed verification egress: the
                // task's declared set must live inside the endpoint's
                // configured allowlist — an unlisted host refuses the
                // whole task, never degrades silently.
                let unlisted: Vec<&String> = task
                    .environment
                    .egress_hosts
                    .iter()
                    .filter(|h| !verification.egress_allowlist.contains(h))
                    .collect();
                if !unlisted.is_empty() {
                    return json!({
                        "status": "refused",
                        "reason": "capability_missing",
                        "diagnostic": format!(
                            "verify task declares egress hosts outside the endpoint allowlist: {unlisted:?}"
                        ),
                    });
                }
                // A verification run never mounts a runtime credential
                // — the verifier's boundary carries none by design.
                if gate.runtime_auth_mount {
                    return json!({
                        "status": "refused",
                        "reason": "input_invalid",
                        "diagnostic": "verify requests never mount a runtime credential",
                    });
                }
                task_kind = "verify".to_string();
            }
        }

        if task_kind == "worker"
            && let Err(result) = self.checked_worker_boundary(&gate)
        {
            return result;
        }

        let record = RequestRecord {
            installation_id: command.installation_id.clone(),
            endpoint_id: command.endpoint_id.clone(),
            endpoint_identity_digest: command.endpoint_identity_digest.clone(),
            bound_incarnation_id: command.bound_incarnation_id.clone(),
            request_id: command.request_id.clone(),
            invocation_id: command.invocation_id.clone(),
            request_digest: command.request_digest.clone(),
            prepared_id: format!("prep-{}", &command.request_digest[..16]),
            launch_config_body: gate.launch_config,
            launch_config_digest: gate.computed_digest,
            input_manifest_digest: String::new(),
            workspace_grant: gate.workspace_grant,
            work_id: gate.work_id,
            deadline_unix_seconds: gate.deadline_unix_seconds,
            limits: gate.limits,
            stop_grace_ms: gate.stop_grace_ms,
            required_capabilities: gate.required,
            runtime_auth_mount: gate.runtime_auth_mount,
            task_kind,
            state: "prepared".into(),
        };
        // A torn prepare leaves `prepared/` without a binding; repair
        // it by clearing and re-staging under this command.
        self.runner.clear_torn_prepare(&record.request_id);
        let manifest_digest = match self.runner.stage(&record, &items) {
            Ok(digest) => digest,
            // `unavailable` is a retryable fault, not a verdict: the
            // staged tree may be torn — the retry above clears and
            // re-stages it — and a recorded `refused` would tombstone
            // a request a transient IO error only delayed. Terminal
            // refusals keep their typed reasons.
            Err(refusal) if refusal.code == "unavailable" => {
                return json!({
                    "status": "unknown",
                    "reason": refusal.code,
                    "diagnostic": refusal.detail,
                });
            }
            Err(refusal) => {
                return json!({
                    "status": "refused",
                    "reason": refusal.code,
                    "diagnostic": refusal.detail,
                });
            }
        };
        let mut record = record;
        record.input_manifest_digest = manifest_digest;
        // Identity before answer: the binding commits before the
        // `prepared` receipt exists.
        if let Err(e) = self.state.put_request(&record) {
            return json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": format!("request record could not be committed: {e}"),
            });
        }
        json!({"status": "prepared", "prepared_id": record.prepared_id})
    }

    // -----------------------------------------------------------------
    // chunked input transfer (contract §6)
    // -----------------------------------------------------------------

    /// One leg of a chunked-input `prepare` sequence. `declare` binds
    /// the manifest to this request and the bound limits; `chunk` lands
    /// one journaled, digest-verified body segment; `finalize` verifies
    /// the whole transfer and runs the same stage-and-commit an inline
    /// `prepare` runs. Declare and chunk answer `pending` — the only
    /// operation that can mint a request record is finalize.
    fn op_prepare_transfer(
        &self,
        command: &ExecutorCommandV1,
        gate: &LaunchGate,
        transfer: &serde_json::Value,
    ) -> serde_json::Value {
        // The worker-egress and runtime-auth declarations bind before
        // the request body exists — a chunked op's task kind is only
        // knowable at finalize, and a verify task can never
        // legitimately carry either declaration, so the gate runs
        // unconditionally here.
        if let Err(result) = self.checked_worker_boundary(gate) {
            return result;
        }
        let phase = transfer
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        match phase {
            "declare" => {
                let manifest = match Self::transfer_manifest(transfer) {
                    Ok(manifest) => manifest,
                    Err(result) => return result,
                };
                if let Err(result) = Self::transfer_binds_request(command, &manifest) {
                    return result;
                }
                match self
                    .transfers
                    .declare(&manifest, &TransferBound::input(&gate.limits))
                {
                    Ok(progress) => {
                        let next_offset = progress.iter().map(|(_, offset)| offset).sum();
                        Self::transfer_pending(&manifest.transfer_id, next_offset)
                    }
                    Err(e) => self.transfer_result(&manifest, e),
                }
            }
            "chunk" => {
                let chunk = match Self::transfer_chunk(transfer) {
                    Ok(chunk) => chunk,
                    Err(result) => return result,
                };
                let body = match transfer
                    .get("data_b64")
                    .and_then(|v| v.as_str())
                    .map(crate::auth::base64_nopad_decode)
                {
                    Some(Ok(body)) => body,
                    Some(Err(_)) => {
                        return json!({
                            "status": "refused",
                            "reason": "input_invalid",
                            "diagnostic": "chunk body does not decode",
                        });
                    }
                    None => {
                        return json!({
                            "status": "refused",
                            "reason": "input_invalid",
                            "diagnostic": "chunk operation lacks a data_b64 member",
                        });
                    }
                };
                let manifest = match self.transfers.manifest(&chunk.transfer_id) {
                    Ok(manifest) => manifest,
                    Err(e) => {
                        let detail = e.to_string();
                        return match e {
                            TransferError::Corrupt { .. } | TransferError::Fault { .. } => {
                                json!({
                                    "status": "unknown",
                                    "reason": "unavailable",
                                    "diagnostic": detail,
                                })
                            }
                            _ => json!({
                                "status": "refused",
                                "reason": "input_invalid",
                                "diagnostic": detail,
                            }),
                        };
                    }
                };
                if let Err(result) = Self::transfer_binds_request(command, &manifest) {
                    return result;
                }
                match self.transfers.accept_chunk(
                    &manifest,
                    &TransferBound::input(&gate.limits),
                    &chunk,
                    &body,
                ) {
                    Ok(ChunkOutcome::Accepted { next_offset })
                    | Ok(ChunkOutcome::Replayed { next_offset }) => {
                        Self::transfer_pending(&chunk.transfer_id, next_offset)
                    }
                    Err(e) => {
                        let result = self.transfer_result(&manifest, e);
                        self.retire_on_refusal(&manifest.transfer_id, &result);
                        result
                    }
                }
            }
            "finalize" => {
                let manifest = match Self::transfer_manifest(transfer) {
                    Ok(manifest) => manifest,
                    Err(result) => return result,
                };
                if let Err(result) = Self::transfer_binds_request(command, &manifest) {
                    return result;
                }
                match self.transfers.finalize(&manifest) {
                    Ok(dir) => match self.staged_items(&dir, &manifest) {
                        Ok(items) => {
                            let result = self.stage_and_commit(command, gate.clone(), items);
                            // `prepared` or `refused` — the transfer is
                            // terminal either way: the request owns the
                            // staged bodies, or a refused finalize can
                            // never resume into a different outcome.
                            // `unknown` keeps the finalized directory:
                            // a recorded `unknown` receipt is unproven,
                            // so the coordinator retries the leg under
                            // a fresh op id, and the kept directory
                            // lets that re-run commit the finalize
                            // under the same manifest.
                            if result.get("status").and_then(|v| v.as_str()) != Some("unknown") {
                                self.drop_transfer(&manifest.transfer_id);
                            }
                            result
                        }
                        Err(result) => {
                            // `staged_items` only yields `unknown`
                            // — the same keep-the-directory rule as
                            // the commit arm: a re-issued finalize
                            // retries the materialization against
                            // the kept bytes.
                            result
                        }
                    },
                    Err(e) => {
                        let result = self.transfer_result(&manifest, e);
                        self.retire_on_refusal(&manifest.transfer_id, &result);
                        result
                    }
                }
            }
            _ => json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "transfer.phase is not declare|chunk|finalize",
            }),
        }
    }

    /// The declared transfer manifest inside a `declare`/`finalize`
    /// payload — parsed and validated under the same bound the wire
    /// envelope gives it.
    fn transfer_manifest(
        transfer: &serde_json::Value,
    ) -> Result<ExecutorTransferV1, serde_json::Value> {
        let Some(member) = transfer.get("manifest") else {
            return Err(json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "transfer operation lacks a manifest member",
            }));
        };
        let raw = match serde_json::to_vec(member) {
            Ok(raw) => raw,
            Err(_) => {
                return Err(json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "transfer manifest is not representable",
                }));
            }
        };
        ExecutorTransferV1::parse(&raw).map_err(|e| {
            json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": format!("transfer manifest refused: {e}"),
            })
        })
    }

    /// The chunk header inside a `chunk` payload — the body itself
    /// rides the same payload as `data_b64`.
    fn transfer_chunk(transfer: &serde_json::Value) -> Result<ExecutorChunkV1, serde_json::Value> {
        let Some(member) = transfer.get("chunk") else {
            return Err(json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": "chunk operation lacks a chunk member",
            }));
        };
        let raw = match serde_json::to_vec(member) {
            Ok(raw) => raw,
            Err(_) => {
                return Err(json!({
                    "status": "refused",
                    "reason": "input_invalid",
                    "diagnostic": "chunk header is not representable",
                }));
            }
        };
        ExecutorChunkV1::parse(&raw).map_err(|e| {
            json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": format!("chunk refused: {e}"),
            })
        })
    }

    /// The transfer's collection names this request — a chunk or
    /// manifest claiming a foreign collection is the same refusal a
    /// mismatched request binding is. A request id outside the
    /// transfer-id grammar (`verify/...` carries `/`) binds through
    /// the deterministic derived token both peers compute.
    fn transfer_binds_request(
        command: &ExecutorCommandV1,
        manifest: &ExecutorTransferV1,
    ) -> Result<(), serde_json::Value> {
        if manifest.collection_id
            == workloop_core::executor::request_collection_id(&command.request_id)
        {
            Ok(())
        } else {
            Err(json!({
                "status": "refused",
                "reason": "request_identity_mismatch",
                "diagnostic": "transfer collection does not name this request",
            }))
        }
    }

    /// The in-progress answer a declare/chunk/finalize-not-yet op
    /// returns: the durable receipt the coordinator's resume replays,
    /// carrying where the sender continues.
    fn transfer_pending(transfer_id: &str, next_offset: u64) -> serde_json::Value {
        json!({
            "status": "pending",
            "transfer_id": transfer_id,
            "next_offset": next_offset,
        })
    }

    /// A transfer-layer failure mapped into the operation's result:
    /// a recoverable position is `pending`, a terminal condition is
    /// the typed `refused` the contract's refusal vocabulary names,
    /// and a store fault is `unavailable`.
    fn transfer_result(
        &self,
        manifest: &ExecutorTransferV1,
        e: TransferError,
    ) -> serde_json::Value {
        let detail = e.to_string();
        match e {
            TransferError::OutOfOrder { next_offset, .. } => {
                Self::transfer_pending(&manifest.transfer_id, next_offset)
            }
            TransferError::Incomplete { .. } => {
                let next_offset = self
                    .transfers
                    .progress(manifest)
                    .map(|p| p.iter().map(|(_, offset)| offset).sum())
                    .unwrap_or(0);
                Self::transfer_pending(&manifest.transfer_id, next_offset)
            }
            TransferError::ConflictingReplay { .. } => json!({
                "status": "refused",
                "reason": "conflicting_replay",
                "diagnostic": detail,
            }),
            TransferError::LimitExceeded { .. } => json!({
                "status": "refused",
                "reason": "limit_exceeded",
                "diagnostic": detail,
            }),
            TransferError::Corrupt { .. } | TransferError::Fault { .. } => json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": detail,
            }),
            TransferError::Foreign { .. }
            | TransferError::UnknownItem { .. }
            | TransferError::DigestMismatch { .. } => json!({
                "status": "refused",
                "reason": "input_invalid",
                "diagnostic": detail,
            }),
        }
    }

    /// Materialize a finalized transfer's item bodies into the
    /// `StageItem` shape the inline path produces — the same dest
    /// grammar the coordinator's export item ids encode.
    fn staged_items(
        &self,
        dir: &std::path::Path,
        manifest: &ExecutorTransferV1,
    ) -> Result<Vec<StageItem>, serde_json::Value> {
        let unavailable = |detail: String| {
            json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": detail,
            })
        };
        let mut items = Vec::with_capacity(manifest.items.len());
        for item in &manifest.items {
            let body_path = workloop_exec::remote_transfer::item_path(dir, &item.item_id);
            let file = std::fs::File::open(&body_path).map_err(|e| {
                unavailable(format!(
                    "finalized item {} is not readable: {e}",
                    item.item_id
                ))
            })?;
            let mut bytes = Vec::new();
            std::io::Read::take(file, item.bytes + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    unavailable(format!(
                        "finalized item {} could not be read: {e}",
                        item.item_id
                    ))
                })?;
            if bytes.len() as u64 != item.bytes {
                return Err(unavailable(format!(
                    "finalized item {} changed after digest verification",
                    item.item_id
                )));
            }
            let (dest, path) = if item.item_id == workloop_exec::remote_export::REQUEST_ITEM {
                ("request".to_string(), "request.json".to_string())
            } else if item.item_id == workloop_exec::remote_export::PROVIDER_ITEM {
                ("provider".to_string(), item.path.clone())
            } else if let Some(name) = item.item_id.strip_prefix("input-") {
                ("input".to_string(), name.to_string())
            } else {
                ("workspace".to_string(), item.path.clone())
            };
            items.push(StageItem {
                item_id: item.item_id.clone(),
                dest,
                path,
                digest: item.digest.clone(),
                bytes,
            });
        }
        Ok(items)
    }

    /// Reclaim a transfer's durable footprint — a committed or
    /// terminally refused prepare leaves nothing to resume under the
    /// same manifest.
    fn drop_transfer(&self, transfer_id: &str) {
        let _ = std::fs::remove_dir_all(self.transfers.staging_dir(transfer_id));
        let _ = std::fs::remove_dir_all(self.transfers.complete_dir(transfer_id));
    }

    /// A `refused` transfer verdict retires the staged bytes: the
    /// refusal is the recorded terminal answer for the sender's
    /// sequence, so the journaled staging can no longer be resumed by
    /// it. `pending` names a resumable position and `unknown` keeps
    /// the bytes — a re-issued op retries against them. Only the
    /// staging dir goes: the completed set belongs to the manifest
    /// that finalized it and may still back a kept `unknown` retry.
    fn retire_on_refusal(&self, transfer_id: &str, result: &serde_json::Value) {
        if result.get("status").and_then(|v| v.as_str()) == Some("refused") {
            let _ = std::fs::remove_dir_all(self.transfers.staging_dir(transfer_id));
        }
    }

    // -----------------------------------------------------------------
    // start
    // -----------------------------------------------------------------

    fn op_start(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        let record = match self.bound_request(command) {
            Ok(r) => r,
            Err(result) => return result,
        };
        let payload = &command.payload;
        let payload_str = |k: &str| payload.get(k).and_then(|v| v.as_str()).unwrap_or_default();
        // A terminal start answer releases the staged runtime
        // credential: the durable refusal or the proven-absent launch
        // means this request can never consume the staged secret
        // (re-delivery re-stages idempotently while `prepared`), so
        // the file's retention ends with the answer — never waiting
        // on a stop proof that requires a process record. The
        // `incarnation_mismatch` refusal is the exception: the bound
        // incarnation may still arrive and legitimately mount it.
        let release_staged = |record: &RequestRecord| self.runner.release_credential(record);
        if payload_str("prepared_id") != record.prepared_id
            || payload_str("launch_config_digest") != record.launch_config_digest
        {
            release_staged(&record);
            return json!({
                "status": "refused",
                "reason": "request_identity_mismatch",
                "diagnostic": "start names a different prepared set or launch configuration",
            });
        }
        // Durable stop intent fences any delayed start — checked
        // before the recorded process answer so an Invocation whose
        // stop already committed never reports live again (contract
        // §4: once stop intent is durable, a delayed start is
        // refused).
        if self
            .state
            .stop_intent(&record.request_id)
            .ok()
            .flatten()
            .is_some()
        {
            release_staged(&record);
            return json!({
                "status": "refused",
                "reason": "request_identity_mismatch",
                "diagnostic": "durable stop intent fences this Invocation from starting",
            });
        }
        // One start slot: a second start returns the recorded state,
        // never another process tree.
        if let Ok(Some(process)) = self.state.process(&record.request_id) {
            return json!({
                "status": "started",
                "process": {"evidence_ref": process.evidence_ref, "identity_digest": process.identity_digest},
            });
        }
        // A request past `prepared` without a process record holds an
        // unproven start outcome (`live_unknown`) or a torn record —
        // durable state cannot prove no process exists, so a second
        // start never re-dispatches and never answers
        // `known_not_started` (contract §4, §5). It replays the
        // recorded `unknown` state.
        if record.state != "prepared" {
            return json!({
                "status": "unknown",
                "reason": "process_identity_unavailable",
                "diagnostic": "a prior start's outcome is unproven; the executor cannot prove no process exists",
            });
        }
        // Only the bound incarnation may launch it.
        if record.bound_incarnation_id != self.incarnation {
            return json!({
                "status": "refused",
                "reason": "incarnation_mismatch",
                "diagnostic": "a new incarnation cannot adopt a bound request",
            });
        }
        // One execution slot: another live Invocation refuses a start.
        // The check fails closed — an enumeration error (one corrupt
        // binding record aborts the scan) cannot skip the guard and
        // admit a second live Invocation.
        match self.state.requests() {
            Ok(requests)
                if requests
                    .iter()
                    .any(|r| r.request_id != record.request_id && r.is_live()) =>
            {
                release_staged(&record);
                return json!({
                    "status": "refused",
                    "reason": "limit_exceeded",
                    "diagnostic": "the endpoint's single execution slot is occupied",
                });
            }
            Ok(_) => {}
            Err(e) => {
                release_staged(&record);
                return json!({
                    "status": "refused",
                    "reason": "unavailable",
                    "diagnostic": format!("request enumeration failed: {e}"),
                });
            }
        }
        let mut record = record;
        // Start intent before spawn — durable, so a lost receipt or a
        // failed post-spawn write can never leave the record `prepared`
        // while a process may exist: `live_unknown` already holds the
        // execution slot and fences every later start for this request
        // (contract §4: persist start intent before returning started).
        record.state = "live_unknown".into();
        if let Err(e) = self.state.put_request(&record) {
            return json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": format!("start intent could not be committed: {e}"),
            });
        }
        match self.runner.launch(&record) {
            LaunchOutcome::Started {
                evidence_ref,
                identity_digest,
            } => {
                record.state = "started".into();
                // Best effort — a lost write leaves `live_unknown`,
                // which still holds the slot and fences a second
                // start, while the durable process record replays
                // this spawn's identity.
                let _ = self.state.put_request(&record);
                json!({
                    "status": "started",
                    "process": {"evidence_ref": evidence_ref, "identity_digest": identity_digest},
                })
            }
            LaunchOutcome::KnownNotStarted { code, detail } => {
                // Durable proof no process exists — the request stays
                // prepared-but-fenced; the coordinator decides the next
                // step with typed evidence. The start intent releases
                // with the same durability the answer claims, and the
                // staged credential's retention ends with it: no
                // process can ever consume the mount now.
                release_staged(&record);
                record.state = "prepared".into();
                if let Err(e) = self.state.put_request(&record) {
                    return json!({
                        "status": "unknown",
                        "reason": "unavailable",
                        "diagnostic": format!("start intent could not be released: {e}"),
                    });
                }
                json!({
                    "status": "known_not_started",
                    "reason": code,
                    "diagnostic": detail,
                })
            }
            LaunchOutcome::Unknown { code, detail } => {
                // The committed `live_unknown` already records the
                // unproven outcome — a second start can never spawn a
                // replacement writer.
                json!({
                    "status": "unknown",
                    "reason": code,
                    "diagnostic": detail,
                })
            }
        }
    }

    // -----------------------------------------------------------------
    // observe
    // -----------------------------------------------------------------

    /// The durable observation sequence for one request: every
    /// `observe` and every proven `stopped` answer advances it, so a
    /// reconnected coordinator can order what it missed.
    fn next_sequence(&self, request_id: &str) -> u64 {
        let mut observation = self
            .state
            .observation(request_id)
            .unwrap_or(crate::state::ObservationRecord { sequence: 0 });
        observation.sequence += 1;
        let _ = self.state.put_observation(request_id, &observation);
        observation.sequence
    }

    fn op_observe(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        let record = match self.bound_request(command) {
            Ok(r) => r,
            Err(result) => return result,
        };
        let outcome = self.runner.observe(&record, &self.incarnation);
        let sequence = self.next_sequence(&record.request_id);
        let receipts = self
            .state
            .operations_for(&record.request_id)
            .map(|ops| {
                ops.iter()
                    .filter_map(|o| o.receipt_digest.clone())
                    .rev()
                    .take(8)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut result = match outcome {
            ObserveOutcome::Running {
                evidence_ref,
                identity_digest,
            } => json!({
                "status": "running",
                "process": {"evidence_ref": evidence_ref, "identity_digest": identity_digest},
                "sequence": sequence,
            }),
            ObserveOutcome::Exited {
                evidence_ref,
                identity_digest,
            } => json!({
                "status": "exited",
                "process": {"evidence_ref": evidence_ref, "identity_digest": identity_digest},
                "sequence": sequence,
            }),
            ObserveOutcome::Stopped { proof } => {
                let proof = self
                    .runner
                    .finalize_proof(&record, proof, &command.operation_id);
                // A durable proof frees the execution slot — advance
                // the record even when this proof replays a write an
                // earlier observation lost.
                if record.is_live() {
                    let mut record = record;
                    record.state = "stopped".into();
                    let _ = self.state.put_request(&record);
                }
                self.stopped_result_with_seq(&command.request_id, &proof, sequence)
            }
            ObserveOutcome::Unknown { code, detail } => json!({
                "status": "unknown",
                "reason": code,
                "diagnostic": detail,
                "sequence": sequence,
            }),
        };
        result["operation_receipts"] = json!(receipts);
        result
    }

    fn stopped_result_with_seq(
        &self,
        request_id: &str,
        proof: &StopProof,
        sequence: u64,
    ) -> serde_json::Value {
        // The proven leader exit travels beside the stop proof: the
        // durable process record holds it once inspect proved the
        // exit, and the coordinator's `Exited` fact cannot satisfy a
        // status-zero gate without it. Absent stays absent — the
        // manner already says whether an exit was proven at all.
        let leader_exit_code = self
            .state
            .process(request_id)
            .ok()
            .flatten()
            .and_then(|p| p.leader_exit_code);
        json!({
            "status": "stopped",
            "sequence": sequence,
            "proof": {
                "proof_digest": proof.proof_digest,
                "snapshot_digest": proof.snapshot_digest,
                "incarnation_id": proof.incarnation_id,
                "manner": proof.manner,
                "proven_at_unix_seconds": proof.proven_at_unix_seconds,
                "leader_exit_code": leader_exit_code,
            },
        })
    }

    // -----------------------------------------------------------------
    // request_stop
    // -----------------------------------------------------------------

    fn op_request_stop(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        let record = match self.bound_request(command) {
            Ok(r) => r,
            Err(result) => return result,
        };
        // Intent before signal — durable, so a replay or restart never
        // loses the stop's authority.
        let intent = StopIntent {
            operation_id: command.operation_id.clone(),
            recorded_at_unix_seconds: Self::now_seconds(),
            state: "requested".into(),
        };
        if let Err(e) = self.state.put_stop_intent(&record.request_id, &intent) {
            return json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": format!("stop intent could not be persisted: {e}"),
            });
        }
        match self.runner.stop(&record, &self.incarnation) {
            StopOutcome::Stopped { proof } => {
                let proof = self
                    .runner
                    .finalize_proof(&record, proof, &command.operation_id);
                let mut done = intent;
                done.state = "proven".into();
                let _ = self.state.put_stop_intent(&record.request_id, &done);
                let mut record = record;
                record.state = "stopped".into();
                let _ = self.state.put_request(&record);
                let sequence = self.next_sequence(&record.request_id);
                self.stopped_result_with_seq(&record.request_id, &proof, sequence)
            }
            StopOutcome::StopRequested => json!({"status": "stop_requested"}),
            StopOutcome::Unknown { code, detail } => json!({
                "status": "unknown",
                "reason": code,
                "diagnostic": detail,
            }),
        }
    }

    // -----------------------------------------------------------------
    // collect
    // -----------------------------------------------------------------

    fn op_collect(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        let record = match self.bound_request(command) {
            Ok(r) => r,
            Err(result) => return result,
        };
        // The collection is authorized by the stop-proof receipt the
        // payload names — compare it to the proving operation's
        // recorded receipt digest.
        let named = command
            .payload
            .get("stop_proof_receipt")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let authorized = match self.state.stop_proof(&record.request_id) {
            Ok(Some(proof)) => self
                .state
                .operation(&record.request_id, &proof.proving_operation_id)
                .ok()
                .flatten()
                .and_then(|op| op.receipt_digest)
                .map(|digest| digest == named)
                .unwrap_or(false),
            _ => false,
        };
        if !authorized {
            return json!({
                "status": "invalid",
                "reason": "collection_invalid",
                "diagnostic": "the named stop-proof receipt does not match the recorded proof",
            });
        }
        // A `transfer` member runs the §6 chunked-output path (#650):
        // declare commits the durable collection and names its
        // manifest, chunk legs serve bounded slices, finalize seals.
        if let Some(transfer) = command.payload.get("transfer") {
            return self.op_collect_transfer(&record, transfer);
        }
        match self.runner.collect(&record) {
            CollectOutcome::Collected {
                collection_id,
                collection_digest,
                items,
            } => {
                let mut record = record;
                record.state = "collected".into();
                let _ = self.state.put_request(&record);
                let items_json: Vec<serde_json::Value> = items
                    .iter()
                    .map(|(item, body)| {
                        json!({
                            "item_id": item.item_id,
                            "bytes": item.bytes,
                            "content_digest": item.content_digest,
                            "source": item.source,
                            "data_b64": crate::auth::base64_nopad_encode(body),
                        })
                    })
                    .collect();
                json!({
                    "status": "collected",
                    "collection_id": collection_id,
                    "collection_digest": collection_digest,
                    "items": items_json,
                })
            }
            CollectOutcome::Incomplete { code, detail } => json!({
                "status": "incomplete",
                "reason": code,
                "diagnostic": detail,
            }),
            CollectOutcome::Invalid { code, detail } => json!({
                "status": "invalid",
                "reason": code,
                "diagnostic": detail,
            }),
            CollectOutcome::Unknown { code, detail } => json!({
                "status": "unknown",
                "reason": code,
                "diagnostic": detail,
            }),
        }
    }

    /// One leg of a chunked-output `collect` sequence (contract §6,
    /// #650): `declare` commits the durable collection and names the
    /// manifest its retained bodies serve under, `chunk` serves one
    /// bounded slice, and `finalize` seals the collection once the
    /// manifest the coordinator reports re-derives byte-identically.
    /// Every leg runs under the stop-proof authorization `op_collect`
    /// already established.
    fn op_collect_transfer(
        &self,
        record: &RequestRecord,
        transfer: &serde_json::Value,
    ) -> serde_json::Value {
        let phase = transfer
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        match phase {
            "declare" => self.collect_transfer_result(record, self.runner.collect_declare(record)),
            "chunk" => {
                let request = match Self::collect_chunk_request(transfer) {
                    Ok(request) => request,
                    Err(result) => return result,
                };
                self.collect_transfer_result(
                    record,
                    self.runner.collect_serve_chunk(record, &request),
                )
            }
            "finalize" => {
                let manifest = match Self::transfer_manifest(transfer) {
                    Ok(manifest) => manifest,
                    Err(result) => return Self::collect_input_invalid(result),
                };
                self.collect_transfer_result(
                    record,
                    self.runner.collect_finalize(record, &manifest),
                )
            }
            _ => json!({
                "status": "invalid",
                "reason": "input_invalid",
                "diagnostic": "transfer.phase is not declare|chunk|finalize",
            }),
        }
    }

    /// `collect`'s closed result vocabulary has no `refused` (contract
    /// §5): a malformed transfer member maps to `invalid` — the same
    /// class a collect op missing its `stop_proof_receipt` answers.
    fn collect_input_invalid(result: serde_json::Value) -> serde_json::Value {
        if result.get("status").and_then(|s| s.as_str()) == Some("refused") {
            json!({
                "status": "invalid",
                "reason": result.get("reason").cloned().unwrap_or(json!("input_invalid")),
                "diagnostic": result.get("diagnostic").cloned().unwrap_or(json!("malformed transfer member")),
            })
        } else {
            result
        }
    }

    /// The pull coordinates a `collect` `chunk` payload names —
    /// `transfer_id`, `collection_id`, `item_id`, `offset`, `bytes`.
    /// No digest rides the request: the endpoint is authoritative,
    /// and the served header in the `pending` receipt carries it.
    fn collect_chunk_request(
        transfer: &serde_json::Value,
    ) -> Result<CollectChunkRequest, serde_json::Value> {
        let string = |key: &str| {
            transfer
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let number = |key: &str| transfer.get(key).and_then(|v| v.as_u64());
        let (Some(transfer_id), Some(collection_id), Some(item_id), Some(offset), Some(bytes)) = (
            string("transfer_id"),
            string("collection_id"),
            string("item_id"),
            number("offset"),
            number("bytes"),
        ) else {
            return Err(json!({
                "status": "invalid",
                "reason": "input_invalid",
                "diagnostic": "chunk operation lacks \
                     transfer_id|collection_id|item_id|offset|bytes",
            }));
        };
        Ok(CollectChunkRequest {
            transfer_id,
            collection_id,
            item_id,
            offset,
            bytes,
        })
    }

    /// Map a collect-transfer outcome into the operation's result:
    /// `declare` and `chunk` legs answer `pending` — `declare`
    /// carries the declared manifest, `chunk` the served header plus
    /// its body — and `finalize` answers the `collected` seal whose
    /// item descriptors carry no bodies (the coordinator already
    /// holds them under its own transfer store).
    fn collect_transfer_result(
        &self,
        record: &RequestRecord,
        outcome: CollectTransferOutcome,
    ) -> serde_json::Value {
        match outcome {
            CollectTransferOutcome::Declared { manifest } => json!({
                "status": "pending",
                "transfer_id": manifest.transfer_id,
                // Nothing served yet — the pending result's required
                // resume-position member is the served end, zeroed at
                // declare.
                "next_offset": 0,
                "manifest": manifest,
            }),
            CollectTransferOutcome::Chunk { chunk, body } => json!({
                "status": "pending",
                "transfer_id": chunk.transfer_id,
                // The served slice's end — the endpoint's honest
                // position for the pull direction's resume member.
                "next_offset": chunk.offset + chunk.bytes,
                "chunk": chunk,
                "data_b64": crate::auth::base64_nopad_encode(&body),
            }),
            CollectTransferOutcome::Finalized {
                collection_id,
                collection_digest,
                items,
            } => {
                let mut record = record.clone();
                record.state = "collected".into();
                let _ = self.state.put_request(&record);
                let items_json: Vec<serde_json::Value> = items
                    .iter()
                    .map(|item| {
                        json!({
                            "item_id": item.item_id,
                            "bytes": item.bytes,
                            "content_digest": item.content_digest,
                            "source": item.source,
                        })
                    })
                    .collect();
                json!({
                    "status": "collected",
                    "collection_id": collection_id,
                    "collection_digest": collection_digest,
                    "items": items_json,
                })
            }
            CollectTransferOutcome::Incomplete { code, detail } => json!({
                "status": "incomplete",
                "reason": code,
                "diagnostic": detail,
            }),
            CollectTransferOutcome::Invalid { code, detail } => json!({
                "status": "invalid",
                "reason": code,
                "diagnostic": detail,
            }),
            CollectTransferOutcome::Unknown { code, detail } => json!({
                "status": "unknown",
                "reason": code,
                "diagnostic": detail,
            }),
        }
    }

    // -----------------------------------------------------------------
    // acknowledge
    // -----------------------------------------------------------------

    fn op_acknowledge(&self, command: &ExecutorCommandV1) -> serde_json::Value {
        let record = match self.bound_request(command) {
            Ok(r) => r,
            Err(result) => return result,
        };
        let collection = match self.state.collection(&record.request_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return json!({
                    "status": "refused",
                    "reason": "collection_incomplete",
                    "diagnostic": "no completed collection exists to acknowledge",
                });
            }
            Err(e) => {
                return json!({
                    "status": "unknown",
                    "reason": "unavailable",
                    "diagnostic": format!("collection record unreadable: {e}"),
                });
            }
        };
        let named_id = command
            .payload
            .get("collection_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let named_digest = command
            .payload
            .get("collection_digest")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if named_id != collection.collection_id || named_digest != collection.collection_digest {
            return json!({
                "status": "conflict",
                "reason": "acknowledgement_conflict",
                "diagnostic": "acknowledgement does not match the durable collection identity",
            });
        }
        // Tombstone before any body removal — the durable record that
        // lets a lost acknowledgement replay without recollection.
        let tombstone = AckTombstone {
            collection_id: collection.collection_id.clone(),
            collection_digest: collection.collection_digest.clone(),
            acknowledged_at_unix_seconds: Self::now_seconds(),
            bodies: "present".into(),
        };
        if let Err(e) = self
            .state
            .put_acknowledgement(&record.request_id, &tombstone)
        {
            return json!({
                "status": "unknown",
                "reason": "unavailable",
                "diagnostic": format!("acknowledgement tombstone could not be committed: {e}"),
            });
        }
        let mut record = record;
        record.state = "acknowledged".into();
        let _ = self.state.put_request(&record);
        // Remote retention releases under the tombstone: bodies are
        // reclaimed, metadata stays.
        if self.state.reclaim_bodies(&record.request_id).is_ok() {
            let mut tombstone = tombstone;
            tombstone.bodies = "reclaimed".into();
            let _ = self
                .state
                .put_acknowledgement(&record.request_id, &tombstone);
        }
        json!({"status": "acknowledged"})
    }

    // -----------------------------------------------------------------
    // Credential delivery (contract §7) — session message, not an
    // executor operation.
    // -----------------------------------------------------------------

    /// Answer a credential delivery: stage it under the bound launch
    /// configuration, never into a durable operation record.
    pub fn handle_credential(&self, delivery: &CredentialDelivery) -> CredentialAck {
        let _serial = self.lock.lock().expect("service lock");
        let record = match self.state.request(&delivery.request_id) {
            Ok(Some(r)) => r,
            _ => return CredentialAck::refused("request_unknown"),
        };
        if record.invocation_id != delivery.invocation_id {
            return CredentialAck::refused("request_unknown");
        }
        match self.runner.stage_credential(
            &record,
            &delivery.launch_config_digest,
            &delivery.secret().unwrap_or_default(),
        ) {
            Ok(()) => CredentialAck::staged(),
            Err(reason) => CredentialAck::refused(reason),
        }
    }

    // -----------------------------------------------------------------
    // Serving
    // -----------------------------------------------------------------

    /// Serve one authenticated session over a connected stream: the
    /// endpoint-side handshake, then frames until close or protocol
    /// fault. Invocation state never depends on this session's life.
    pub fn serve_stream(&self, channel: &mut (impl Read + Write)) -> Result<(), SessionError> {
        let received_at = Self::now_ms();
        let challenge = channel::endpoint_handshake(
            channel,
            &self.config.installation_id,
            &self.config.endpoint_id,
            &self.endpoint_credential,
            &self.endpoint_identity_digest,
            &self.coordinator_credential,
        )?;
        self.runner
            .record_clock_offset(challenge.coordinator_time_unix_ms, received_at);
        loop {
            let raw = match channel::read_frame(channel, FrameClass::Command) {
                Ok(raw) => raw,
                Err(SessionError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let format = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.get("format_version")
                        .and_then(|f| f.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            match format.as_str() {
                workloop_core::executor::EXECUTOR_HELLO_V1_FORMAT => {
                    let hello = ExecutorHelloV1::parse(&raw)?;
                    let reply = self.hello_reply(&hello)?;
                    channel::write_frame(
                        channel,
                        &reply.to_canonical_bytes(),
                        FrameClass::Handshake,
                    )?;
                }
                workloop_core::executor::EXECUTOR_COMMAND_V1_FORMAT => {
                    let command = ExecutorCommandV1::parse(&raw)?;
                    let receipt = self.handle(&command)?;
                    channel::write_frame(channel, &receipt, FrameClass::Receipt)?;
                }
                crate::auth::CREDENTIAL_FORMAT => {
                    let delivery = CredentialDelivery::parse(&raw)?;
                    let ack = self.handle_credential(&delivery);
                    channel::write_frame(
                        channel,
                        &ack.to_canonical_bytes()?,
                        FrameClass::Handshake,
                    )?;
                }
                _ => {
                    return Err(SessionError::Protocol(format!(
                        "unrecognized frame format {format:?}"
                    )));
                }
            }
        }
    }

    /// Accept sessions on the configured unix socket until `stop`
    /// flips. Each connection is a disposable transport session; the
    /// Invocation custody lives in the state root and process table.
    /// `serve` also ticks the deadline sweep so authorized runtime is
    /// enforced without coordinator liveness.
    pub fn serve_unix(
        self: &Arc<Self>,
        socket_path: &PathBuf,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), String> {
        let _ = std::fs::remove_file(socket_path);
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let listener = UnixListener::bind(socket_path).map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;

        // Deadline sweep: the executor enforces authorized runtime on
        // its own clock, independent of session traffic. The sweep
        // serializes with command handling on the same service lock —
        // an unsynchronized sweep could run stop escalation
        // concurrently with a session's `request_stop` and
        // double-signal the group or tear a shared record write.
        let ticker = {
            let service = Arc::clone(self);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    {
                        let _serial = service.lock.lock().expect("service lock");
                        service.runner.enforce_deadlines(&service.incarnation);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            })
        };

        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // BSD-derived platforms inherit the listener's
                    // O_NONBLOCK on the accepted socket — session I/O
                    // needs a blocking stream.
                    let _ = stream.set_nonblocking(false);
                    let service = Arc::clone(self);
                    std::thread::spawn(move || {
                        let _ = service.serve_stream(&mut stream);
                        let _ = stream.shutdown(Shutdown::Both);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        let _ = ticker.join();
        Ok(())
    }
}

/// Rebuild the `ExecutorIdentity` a receipt needs from the answering
/// command.
fn command_identity(command: &ExecutorCommandV1) -> workloop_core::executor::ExecutorIdentity {
    workloop_core::executor::ExecutorIdentity {
        installation_id: command.installation_id.clone(),
        endpoint_id: command.endpoint_id.clone(),
        endpoint_identity_digest: command.endpoint_identity_digest.clone(),
        bound_incarnation_id: command.bound_incarnation_id.clone(),
        request_id: command.request_id.clone(),
        invocation_id: command.invocation_id.clone(),
        request_digest: command.request_digest.clone(),
    }
}
