//! The coordinator-side remote driver (`docs/remote-executor.md`
//! §2.2, #380): the `RemoteDispatch` port implementation that runs a
//! remote-bound request's launch across the executor wire protocol,
//! plus the per-tick sweep that reconciles live writers, collects
//! terminal collections, and acknowledges them.
//!
//! Two halves share one session factory:
//!
//! - **Dispatch** (`ProtocolDriver`): open the authenticated session,
//!   commit the durable `ExecutorBinding`, export the immutable input
//!   transfer, mint the `prepare`/`start` operation sequence —
//!   persist-before-send, deterministic operation ids, receipts
//!   replayed verbatim — then commit the `Invocation` and consumed
//!   mark on a proven `started`.
//! - **Sweep** (`drive_remote`): open one session per bound endpoint
//!   and drive `reconcile_request` for each binding, then issue the
//!   `collect`/`acknowledge` sequence for writers whose terminal
//!   stop proof is on record. A `collected` receipt's inline items
//!   are materialized into the canonical transfer layout
//!   `remote_collect::collect_remote` verifies; the report evidence
//!   feeds the same `WorkerReport` fact pipeline a local finish
//!   delivers.
//!
//! The minted command shape follows the exported input's size: an
//! export that fits one `prepare` command crosses inline (the
//! deployed service's wire form, `docs/remote-executor-endpoint.md`
//! §4 — every staged item's body in the command payload, bounded by
//! `MAX_COMMAND_BYTES`); past that bound the same input crosses as
//! the contract §6 chunked sequence — a `declare` op binding the
//! manifest, one `chunk` op per journaled segment, a `finalize` op
//! that materializes the same prepared layout. Every leg is a
//! recorded `prepare` of this request, so the receipt layer's
//! persist-before-send resume is the transfer's resume.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use workloop_core::domain::sha256_hex;
use workloop_core::domain::{
    Invocation, InvocationId, InvocationRequest, InvocationRole, InvocationState, WorkId,
};
use workloop_core::executor::{
    ExecutorBinding, ExecutorBindingFields, ExecutorChunkV1, ExecutorCollection,
    ExecutorCollectionRecord, ExecutorCollectionState, ExecutorCommandV1, ExecutorHelloReplyV1,
    ExecutorOperation, ExecutorReceiptV1, ExecutorReconcile, ExecutorTransferV1, OperationKind,
    TransferItemV1, collection_digest, executor_canonical_json, item_content_digest,
    launch_config_digest,
};
use workloop_core::observation::{ObservationFact, RemoteFenceClass, WorkerReportEvidence};
use workloop_core::placement::{BoundEndpoint, PlacementTarget};
use workloop_core::store::{Effect, Store, StoreError, TxView};
use workloop_core::work::WorkloopConfig;
use workloop_core::worker_v2::{
    ReportBinding, ReportClassification, TaskBody, WorkerRequestV2, classify_report,
};

use crate::remote_dispatch::{
    RemoteDispatch, RemoteDispatchError, RemoteDispatchOutcome, RemoteLaunch, RemoteStore,
    remote_read,
};
use crate::remote_reconcile::{
    Answer, CHUNKED_COLLECT_CAPABILITY, CHUNKED_PREPARE_CAPABILITY, CredentialDeliveryOutcome,
    ReconcileReport, RemoteTransport, TransportError, count_fault, count_kind, deadline_payload,
    emit_fence, issue_or_replay, mint_command, receipt_reason, reconcile_request, record_and_issue,
    remote_identity, report_fact, required_transfer_capability, terminal_receipt, unreceipted_op,
};
use crate::supervisor::ExecError;

/// The chunk size the transfer manifests declare — also the body
/// bound one `chunk` op carries inline: 384 KiB keeps every chunked
/// op inside `MAX_COMMAND_BYTES` after base64 expansion.
pub(crate) const PREPARE_CHUNK_BYTES: u64 = 384 * 1024;
/// The most collect legs one pass issues for one request — the pull
/// drains and mints inside a single shared session, so a large
/// collection spans passes instead of starving the endpoint's other
/// bound requests; journaled progress carries what is still owed.
const MAX_COLLECT_OPS_PER_PASS: usize = 8;
/// The deterministic transfer id the endpoint declares for a
/// request's output collection — the same name
/// `runner::collection_manifest` mints; the shared derivation keeps
/// the token inside the transfer-id grammar for `/`-bearing request
/// identities.
fn output_transfer_id(request_id: &str) -> String {
    workloop_core::executor::output_transfer_id(request_id)
}
/// The stop grace the minted launch config grants — the bounded
/// escalation window a `request_stop` runs before SIGKILL.
const STOP_GRACE_MS: u64 = 5_000;
/// The staged-runtime-secret bound the endpoint enforces (contract §7)
/// — pre-checked coordinator-side so a hopeless dispatch refuses
/// before any operation is recorded.
const MAX_RUNTIME_SECRET_BYTES: u64 = 4096;
/// The deterministic transfer id for a request's input closure.
fn input_transfer_id(request_id: &str) -> String {
    workloop_core::executor::input_transfer_id(request_id)
}

/// A session factory: the transport half of the remote port. The
/// coordinator-side channel construction — SSH forced-command stdio
/// in the reference deployment, an in-memory pipe in fixtures —
/// lives behind this seam so the driver never constructs a
/// transport itself.
pub trait RemoteSessionFactory: Send + Sync {
    /// Open one authenticated session to the bound endpoint: channel,
    /// session-auth handshake, `hello`. `Unavailable` names a session
    /// that could not be established or authenticated — the
    /// terminal bound verdict at dispatch; `Fault` names
    /// coordinator-side infrastructure.
    fn open(
        &self,
        endpoint: &BoundEndpoint,
        now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError>;
}

/// The `RemoteDispatch` port's protocol implementation. Every
/// operation this driver sends was first committed to
/// `executor_operations`; a replayed dispatch of the same request
/// re-derives the identical commands — the endpoint's replay fence
/// returns the durable receipts, never a second writer.
pub struct ProtocolDriver {
    sessions: Arc<dyn RemoteSessionFactory>,
}

impl ProtocolDriver {
    pub fn new(sessions: Arc<dyn RemoteSessionFactory>) -> Self {
        Self { sessions }
    }
}

/// One store write through the erased port surface.
fn rs_write(
    store: &dyn RemoteStore,
    mut effect: impl FnMut(&mut dyn TxView) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    store.transact(&mut effect)
}

/// The launch-config JSON the endpoint's `prepare` verifies — the
/// immutable run shape the `launch_config_digest` seals. Field
/// selection mirrors what the endpoint's `runner.launch` reads:
/// profile, workspace grant/git, work identity, deadline, grace,
/// limits, required capabilities, the runtime-auth mount marker, and
/// the expected worker declaration.
///
/// `required_capabilities` speaks the *endpoint's* vocabulary (the
/// hello-declared set), not the Worker-declaration vocabulary
/// `dispatch.capabilities` carries — a read-only grant is the only
/// honest requirement a remote launch adds, and it is required
/// exactly when the launch config declares the grant.
fn launch_config_for(
    request: &InvocationRequest,
    wire: &WorkerRequestV2,
    launch: &RemoteLaunch<'_>,
    invocation_id: &InvocationId,
    provider_config_digest: Option<&str>,
) -> Value {
    let producing = matches!(request.role, InvocationRole::Coding | InvocationRole::Fix);
    let mut worker_binding = serde_json::Map::new();
    if let Some(b) = &request.adapter_binding {
        worker_binding.insert("adapter".into(), json!(b.adapter.0));
        worker_binding.insert("adapter_version".into(), json!(b.adapter_version));
        worker_binding.insert("runtime_version".into(), json!(b.runtime_version));
        worker_binding.insert("capability_digest".into(), json!(b.capability_digest));
    }
    let _ = invocation_id;
    // The §7 boundary declaration, verbatim from the installation's
    // worker egress configuration: a configured credential reference
    // declares the runtime-auth mount, the declared host set crosses,
    // and each declaration names the endpoint capability that must
    // honor it — an endpoint that cannot refuses at prepare rather
    // than launching without the boundary.
    let (runtime_auth_mount, model_api_hosts): (bool, Vec<String>) = match launch.worker_egress {
        Some(egress) => (
            egress.credential_ref.is_some(),
            egress.model_api_hosts.clone(),
        ),
        None => (false, vec![]),
    };
    let mut required_capabilities: Vec<String> = Vec::new();
    if !producing {
        required_capabilities.push("workspace_read_only".to_string());
    }
    if runtime_auth_mount {
        required_capabilities.push("runtime_auth_delivery".to_string());
    }
    if !model_api_hosts.is_empty() {
        required_capabilities.push("worker_model_egress".to_string());
    }
    let mut config = json!({
        "profile_id": launch.profile_id,
        "workspace_grant": if producing { "writable" } else { "read_only" },
        "workspace_git": true,
        "work_id": wire.work_id,
        "deadline_unix_seconds": launch.deadline_unix_ms / 1000,
        "stop_grace_ms": STOP_GRACE_MS,
        "limits": {
            "max_input_bytes": launch.limits.max_input_bytes,
            "max_output_bytes": launch.limits.max_output_bytes,
            "max_item_count": launch.limits.max_item_count,
            "operation_timeout_ms": launch.limits.operation_timeout_ms,
        },
        "required_capabilities": required_capabilities,
        "runtime_auth_mount": runtime_auth_mount,
        "worker_binding": worker_binding,
    });
    // §7 members exist only under a configured boundary: an
    // unconfigured installation must produce the pre-#562 canonical
    // bytes byte-for-byte so an upgrade can resume an in-flight
    // binding. Under a boundary the credential *reference* identity
    // and the provider document *content* are pinned through the
    // digest — a config change between prepare and a later replay
    // names a different launch identity and refuses, never launches a
    // mixed boundary.
    if let Some(egress) = launch.worker_egress {
        config["model_api_hosts"] = json!(model_api_hosts);
        if let Some(reference) = &egress.credential_ref {
            config["credential_ref_digest"] =
                json!(sha256_hex("credential-ref", reference.as_bytes()));
        }
        if let Some(digest) = provider_config_digest {
            config["provider_config_digest"] = json!(digest);
        }
    }
    config
}

/// The endpoint `prepare` op's single payload: the launch
/// configuration plus every exported item carried *inline* — the
/// deployed service's wire shape (`item_id`, `dest`, `path`,
/// `digest`, `bytes`, `data_b64` inside the command payload, bounded
/// by `MAX_COMMAND_BYTES`), not the contract's chunked
/// declare/finalize sequence. Deterministic for one binding: a
/// replayed dispatch re-derives the identical command.
///
/// Dest mapping: the request body stages at `request.json`; each
/// `input-<name>` lands under `prepared/input/<name>` — the same
/// input surface the local materialization produces; the source
/// bundle stages as a `workspace` item (`prepared/workspace-items/
/// source.bundle` → `workspace/source.bundle`) — the exact object
/// snapshot the review reads beside the fresh `work/<id>` repo.
fn prepare_payload(
    fields: &ExecutorBindingFields,
    launch_config: &Value,
    launch_config_digest: &str,
    exported: &crate::remote_export::ExportedTransfer,
    now_unix_seconds: i64,
) -> Result<Value, ExecError> {
    let mut payload = deadline_payload(fields, now_unix_seconds);
    payload["launch_config"] = launch_config.clone();
    payload["launch_config_digest"] = json!(launch_config_digest);
    let mut items = Vec::with_capacity(exported.items.len());
    for item in &exported.items {
        let (dest, path) = if item.item_id == crate::remote_export::REQUEST_ITEM {
            ("request", crate::remote_export::REQUEST_PATH.to_string())
        } else if let Some(name) = item.item_id.strip_prefix("input-") {
            ("input", name.to_string())
        } else {
            // The object closure — the only other exported id is
            // `source-bundle`; an unknown id stages nowhere else.
            ("workspace", item.path.clone())
        };
        items.push(json!({
            "item_id": item.item_id,
            "dest": dest,
            "path": path,
            "digest": item_content_digest(&item.body),
            "bytes": item.body.len(),
            "data_b64": base64_encode(&item.body),
        }));
    }
    payload["items"] = Value::Array(items);
    Ok(payload)
}

/// What issuing one leg produced — the prepare sequence must tell a
/// durable replay apart from a wire answer because a *recorded*
/// `unknown` is retryable under a fresh op id while a fresh wire
/// `unknown` is this pass's one attempt.
enum LegReply {
    /// A durable receipt replayed verbatim — the wire was not touched.
    Replayed(ExecutorReceiptV1),
    /// The command crossed the wire this pass (first issue or an
    /// unreceipted record replayed over the wire); `None` on a
    /// transport fault.
    Issued(Option<ExecutorReceiptV1>),
}

/// Issue one deterministic prepare leg — and its retry series. A
/// recorded `unknown` or `pending` receipt is an unproven answer,
/// never replay-complete — only `prepared`/`refused` are terminal
/// enough to replay verbatim. The leg re-mints at the next ordinal
/// of its own series (`leg_ordinal + k·leg_count` — disjoint per
/// leg, so one leg's retries can never replay another leg's
/// recorded retry) and the fresh command re-runs the endpoint step
/// against the kept state — for a journaled chunk that re-send is
/// the resume: `accept_chunk` re-verifies the range (`Replayed`),
/// accepts it at the staged offset (`Accepted`), or reports the
/// journaled position (`OutOfOrder`), so re-driving the legs in
/// order repairs any mid-stream gap. This is the same
/// mint-fresh-per-attempt rule `remote_verify`'s persisted
/// `op_counts` gives the single-leg path; here the durable op
/// ledger is the attempt counter, so a crash replays the recorded
/// series back to exactly this point. A fresh send that still
/// answers unproven ends the pass — the next pass walks the
/// recorded series past it and tries once more, bounding wire
/// attempts to one per leg per pass.
fn issue_prepare_leg<F>(
    fields: &ExecutorBindingFields,
    leg_ordinal: usize,
    leg_count: usize,
    payload: Value,
    issue: &mut F,
) -> Result<ExecutorReceiptV1, RemoteDispatchError>
where
    F: FnMut(ExecutorOperation) -> Result<LegReply, RemoteDispatchError>,
{
    let fault = |detail: String| RemoteDispatchError::Fault(detail);
    let mut mint_ordinal = leg_ordinal;
    loop {
        let command = mint_command(
            fields,
            OperationKind::Prepare,
            mint_ordinal,
            payload.clone(),
        )
        .map_err(|e| fault(e.to_string()))?;
        // A transfer op must still fit the command bound — the
        // manifest's chunk size guarantees it, so an oversize here is
        // a minting defect, never a verdict to relay.
        if command
            .to_canonical_bytes()
            .map_err(|e| fault(format!("prepare command: {e}")))?
            .len() as u64
            > workloop_core::executor::MAX_COMMAND_BYTES
        {
            return Err(fault(format!(
                "prepare op {} exceeds the {}-byte command bound",
                mint_ordinal + 1,
                workloop_core::executor::MAX_COMMAND_BYTES
            )));
        }
        let op = ExecutorOperation::new(&command)
            .map_err(|e| fault(format!("prepare command cannot seal: {e}")))?;
        let (receipt, replayed) = match issue(op)? {
            LegReply::Replayed(r) => (r, true),
            LegReply::Issued(Some(r)) => (r, false),
            LegReply::Issued(None) => {
                return Err(fault("prepare answer could not be delivered".into()));
            }
        };
        let status = receipt
            .result
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown");
        // A recorded `pending` is no more replay-complete than a
        // recorded `unknown`: the wire answer was true when it
        // recorded, but replaying it verbatim can never resume a
        // mid-stream gap or commit a kept transfer — the leg
        // re-mints fresh and the endpoint's journaled position
        // decides the honest answer again.
        if matches!(status, "unknown" | "pending") && replayed {
            mint_ordinal += leg_count;
            continue;
        }
        return Ok(receipt);
    }
}

/// Drive the §6 chunked-input sequence for an export that cannot fit
/// the inline `prepare` command: a `declare` op binds the manifest
/// (the provider contract folded in as one digested item), one
/// `chunk` op per manifest segment lands a journaled body, and
/// `finalize` materializes the staged transfer into the same prepared
/// layout the inline op mints. Every leg is a recorded `prepare` of
/// this request — deterministic ordinals, replayed receipts — so a
/// later dispatch pass resumes the transfer at the first unreceipted
/// op without new machinery. Returns the prepared id the start mints
/// under.
#[allow(clippy::too_many_arguments)]
fn chunked_prepare<F>(
    fields: &ExecutorBindingFields,
    launch_config: &Value,
    lc_digest: &str,
    exported: &crate::remote_export::ExportedTransfer,
    provider_item: Option<&[u8]>,
    launch: &RemoteLaunch<'_>,
    mut issue: F,
) -> Result<String, RemoteDispatchError>
where
    F: FnMut(ExecutorOperation) -> Result<LegReply, RemoteDispatchError>,
{
    let unavailable = |detail: String| RemoteDispatchError::Unavailable { detail };
    let fault = |detail: String| RemoteDispatchError::Fault(detail);

    // The provider contract folds into the transfer as one item —
    // the manifest's own bytes/digest cover it, and the endpoint maps
    // it to the same `provider` destination an inline item names.
    let mut items = exported.items.clone();
    let mut manifest_items = exported.manifest.items.clone();
    if let Some(bytes) = provider_item {
        items.push(crate::remote_export::ExportedItem {
            item_id: crate::remote_export::PROVIDER_ITEM.into(),
            path: crate::remote_export::PROVIDER_ITEM.into(),
            body: bytes.to_vec(),
        });
        manifest_items.push(TransferItemV1 {
            item_id: crate::remote_export::PROVIDER_ITEM.into(),
            path: crate::remote_export::PROVIDER_ITEM.into(),
            bytes: bytes.len() as u64,
            digest: item_content_digest(bytes),
        });
    }
    let manifest = ExecutorTransferV1::declared(
        exported.manifest.transfer_id.clone(),
        exported.manifest.collection_id.clone(),
        exported.manifest.chunk_size,
        manifest_items,
    )
    .map_err(|e| {
        fault(format!(
            "provider item cannot join the transfer manifest: {e}"
        ))
    })?;
    let manifest_json = serde_json::to_value(&manifest)
        .map_err(|e| fault(format!("transfer manifest cannot serialize: {e}")))?;

    let base_payload = || {
        let mut payload = deadline_payload(fields, launch.now_unix_seconds);
        payload["launch_config"] = launch_config.clone();
        payload["launch_config_digest"] = json!(lc_digest);
        payload
    };

    // declare → one chunk op per journaled segment → finalize. The
    // minted sequence is deterministic for one binding: a replayed
    // dispatch re-derives the identical op identities.
    let mut payloads: Vec<Value> = Vec::new();
    let mut declare = base_payload();
    declare["transfer"] = json!({
        "phase": "declare",
        "manifest": manifest_json,
    });
    payloads.push(declare);
    for item in &items {
        for (chunk, body) in
            crate::remote_transfer::item_chunks(&manifest, &item.item_id, &item.body)
        {
            let mut payload = base_payload();
            payload["transfer"] = json!({
                "phase": "chunk",
                "chunk": serde_json::to_value(&chunk).map_err(|e| {
                    fault(format!("chunk header cannot serialize: {e}"))
                })?,
                "data_b64": base64_encode(body),
            });
            payloads.push(payload);
        }
    }
    let finalize_ordinal = payloads.len();
    let mut finalize = base_payload();
    finalize["transfer"] = json!({
        "phase": "finalize",
        "manifest": manifest_json,
    });
    payloads.push(finalize);

    let leg_count = payloads.len();
    for (leg_index, payload) in payloads.into_iter().enumerate() {
        // The end of this leg's covered range — the `pending`
        // receipt's `next_offset` is the item's journaled position,
        // so anything short of the end is the endpoint asking for
        // bytes this leg was supposed to land.
        let chunk_end = payload["transfer"]["chunk"]
            .get("offset")
            .and_then(|v| v.as_u64())
            .zip(
                payload["transfer"]["chunk"]
                    .get("bytes")
                    .and_then(|v| v.as_u64()),
            )
            .map(|(offset, bytes)| offset + bytes);
        let receipt = issue_prepare_leg(fields, leg_index, leg_count, payload, &mut issue)?;
        let status = receipt
            .result
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown");
        match (status, leg_index == finalize_ordinal) {
            ("pending", false) => {
                if receipt.result.get("transfer_id").and_then(|v| v.as_str())
                    != Some(manifest.transfer_id.as_str())
                {
                    return Err(fault(
                        "pending receipt names a foreign transfer — outcome unproven".into(),
                    ));
                }
                if let Some(end) = chunk_end {
                    let reported = receipt
                        .result
                        .get("next_offset")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if reported < end {
                        return Err(fault(format!(
                            "pending receipt reports {reported} staged of {end} covered — outcome unproven"
                        )));
                    }
                }
            }
            ("prepared", _) => {
                // Any leg may answer `prepared`: once the endpoint
                // has committed this request, its bound-request
                // shortcut answers `prepared` for every op bound to
                // the identical digest/invocation/launch-config —
                // e.g. a re-driven declare after a crash between the
                // endpoint's finalize commit and the start mint.
                // That verdict is bound to this request's content, so
                // it ends the prepare phase — no later leg needs
                // re-driving.
                return receipt
                    .result
                    .get("prepared_id")
                    .and_then(|p| p.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| fault("prepared receipt carries no prepared_id".into()));
            }
            ("refused", _) => {
                return Err(unavailable(format!(
                    "remote prepare refused: {}",
                    receipt_reason(Some(&receipt))
                )));
            }
            (other, _) => {
                return Err(fault(format!(
                    "prepare answered {other} — outcome unproven"
                )));
            }
        }
    }
    Err(fault(
        "chunked prepare ended without a prepared answer".into(),
    ))
}

impl RemoteDispatch for ProtocolDriver {
    fn dispatch(
        &self,
        store: &dyn RemoteStore,
        request: &InvocationRequest,
        invocation_id: &InvocationId,
        body: &workloop_core::worker_v2::WorkerRequestBody,
        launch: &RemoteLaunch<'_>,
    ) -> Result<RemoteDispatchOutcome, RemoteDispatchError> {
        let unavailable = |detail: String| RemoteDispatchError::Unavailable { detail };
        let fault = |detail: String| RemoteDispatchError::Fault(detail);
        let endpoint = request
            .placement
            .as_ref()
            .and_then(|p| p.endpoint.as_ref())
            .ok_or_else(|| {
                unavailable("remote-bound request carries no endpoint descriptor".into())
            })?;
        let wire = WorkerRequestV2::parse(&body.canonical_body)
            .map_err(|e| fault(format!("durable request body does not parse: {e}")))?;

        let mut transport = self
            .sessions
            .open(endpoint, launch.now_unix_seconds * 1000)?;

        // --- recorded start: replay proceeds from durable state ------
        // A recorded start implies the credential already crossed on
        // an earlier session (delivery precedes the recorded start in
        // program order) and the recorded binding already seals the
        // launch identity — replay needs neither credential providers
        // nor the provider document locally, so a provider outage or a
        // moved file can never gate the replay of a start the endpoint
        // may already be executing.
        let recorded_start = remote_read(store, |tx| {
            tx.executor_operations_for_request(&request.request_id)
        })
        .map_err(|e| fault(e.to_string()))?
        .iter()
        .any(|o| o.operation_kind == OperationKind::Start);

        // --- §7 worker boundary: resolve before any ops --------------
        // The declared credential reference resolves once per dispatch
        // attempt, before anything is sent: a provider that cannot
        // produce is a terminal placement refusal, never a fallback to
        // an unmounted launch. The endpoint still enforces its staged
        // bound at delivery — the same bound is checked here so a
        // hopeless dispatch fails before an op is recorded.
        let worker_secret = if recorded_start {
            None
        } else {
            match launch
                .worker_egress
                .and_then(|e| e.credential_ref.as_deref())
            {
                None => None,
                Some(reference) => {
                    let resolved = crate::credentials::resolve(reference)
                        .map_err(|e| unavailable(format!("worker credential: {e}")))?;
                    if resolved.bytes().is_empty()
                        || resolved.bytes().len() > MAX_RUNTIME_SECRET_BYTES as usize
                    {
                        return Err(unavailable(
                            "worker credential: credential.unresolvable outside the staged-secret bound"
                                .into(),
                        ));
                    }
                    Some(resolved)
                }
            }
        };
        // The provider contract crosses as a digested staged item —
        // one bounded descriptor-level read yields both the validated
        // document and the exact bytes exported: the file can never be
        // swapped between check and send, and the content digest pins
        // it into the launch identity.
        let provider_item: Option<Vec<u8>> = if recorded_start {
            None
        } else {
            match launch
                .worker_egress
                .and_then(|e| e.provider_config.as_deref())
            {
                None => None,
                Some(path) => Some(
                    crate::bindings::load(path, worker_secret.as_ref().map(|r| r.bytes()))
                        .map_err(|e| unavailable(format!("worker provider config: {e}")))?,
                ),
            }
        };

        // --- durable executor binding + prepare + delivery -----------
        // With no recorded start the dispatch still owes the endpoint
        // a launch: derive the boundary identity, seal the binding,
        // stage the inputs, deliver the credential, and only then mint
        // the start. With a recorded start none of that can change —
        // the recorded binding already seals the launch identity.
        let (fields, prepared_id) = if recorded_start {
            // The recorded ops imply the recorded binding — replay
            // under it verbatim rather than re-deriving an identity
            // that would need the local boundary inputs again.
            let fields = match remote_read(store, |tx| tx.executor_binding(&request.request_id))
                .map_err(|e| fault(e.to_string()))?
            {
                Some(existing) => existing
                    .fields()
                    .map_err(|e| fault(format!("recorded binding is corrupt: {e}")))?,
                None => {
                    return Err(fault(
                        "a recorded start implies a recorded executor binding".into(),
                    ));
                }
            };
            // A different responder under a recorded binding is the
            // incarnation fence reconcile owns — dispatch never sends
            // a command under it.
            if transport.session_incarnation() != fields.bound_incarnation_id {
                return Err(fault(format!(
                    "responder incarnation {} differs from recorded binding incarnation {}",
                    transport.session_incarnation(),
                    fields.bound_incarnation_id
                )));
            }
            (fields, None)
        } else {
            let launch_config = launch_config_for(
                request,
                &wire,
                launch,
                invocation_id,
                provider_item.as_deref().map(item_content_digest).as_deref(),
            );
            let canonical_config = executor_canonical_json(&launch_config)
                .map_err(|e| fault(format!("launch config cannot canonicalize: {e}")))?;
            let lc_digest = launch_config_digest(&canonical_config);
            let fields = ExecutorBindingFields {
                installation_id: endpoint.installation_id.clone(),
                endpoint_id: endpoint.endpoint_id.clone(),
                endpoint_identity_digest: endpoint.expected_identity_digest.clone(),
                bound_incarnation_id: transport.session_incarnation().to_string(),
                protocol_version: transport.protocol_version().to_string(),
                capabilities_digest: ExecutorHelloReplyV1::capabilities_digest_of(
                    transport.capabilities(),
                )
                .map_err(|e| fault(format!("capabilities digest: {e}")))?,
                launch_config_digest: lc_digest.clone(),
                request_id: request.request_id.clone(),
                invocation_id: invocation_id.0.clone(),
                request_digest: wire.request_digest.clone(),
                deadline_unix_ms: launch.deadline_unix_ms,
                limits: launch.limits.clone(),
            };
            let binding = ExecutorBinding::new(fields.clone())
                .map_err(|e| fault(format!("executor binding refused: {e}")))?;
            let fields = match remote_read(store, |tx| tx.executor_binding(&request.request_id))
                .map_err(|e| fault(e.to_string()))?
            {
                Some(existing) if existing.binding_body == binding.binding_body => binding
                    .fields()
                    .map_err(|e| fault(format!("recorded binding is corrupt: {e}")))?,
                Some(_) => {
                    return Err(unavailable(format!(
                        "durable executor binding for {} names a different launch identity",
                        request.request_id
                    )));
                }
                None => {
                    rs_write(store, |tx| {
                        tx.apply(&Effect::InsertExecutorBinding {
                            binding: binding.clone(),
                        })
                    })
                    .map_err(|e| match e {
                        StoreError::ConstraintConflict { detail } => unavailable(detail),
                        e => fault(e.to_string()),
                    })?;
                    fields
                }
            };
            // A different responder under a recorded binding is the
            // incarnation fence reconcile owns — dispatch never sends
            // a command under it.
            if transport.session_incarnation() != fields.bound_incarnation_id {
                return Err(fault(format!(
                    "responder incarnation {} differs from recorded binding incarnation {}",
                    transport.session_incarnation(),
                    fields.bound_incarnation_id
                )));
            }

            // --- input export: deterministic for one request ---------
            let repository = workloop_core::identity::RepositoryRef {
                host: workloop_core::identity::HostInstanceId::trusted(
                    wire.repository.host.clone(),
                ),
                repository: workloop_core::identity::RepositoryId::trusted(
                    wire.repository.repository.clone(),
                ),
            };
            let source = launch.dispatch.source_for(&repository).ok_or_else(|| {
                unavailable(format!(
                    "no source configured for repository {}/{}",
                    wire.repository.host, wire.repository.repository
                ))
            })?;
            let scratch = launch.scratch_root.join(format!(
                "remote-{}",
                crate::isolation::sanitize_key(&request.request_id)
            ));
            let exported = crate::remote_export::export_items(
                body,
                store.body_catalog(),
                &launch.dispatch.bodies,
                source,
                launch.handoff_repo,
                &scratch,
                &input_transfer_id(&request.request_id),
                &request.request_id,
                PREPARE_CHUNK_BYTES,
            )
            .map_err(|e| match e {
                crate::remote_export::ExportError::Refusal(refusal) => {
                    unavailable(refusal.to_string())
                }
                crate::remote_export::ExportError::Fault(detail) => fault(detail),
            })?;
            let provider_bytes = provider_item.as_ref().map(|b| b.len() as u64).unwrap_or(0);
            let provider_count = u64::from(provider_item.is_some());
            if exported.manifest.total_bytes + provider_bytes > launch.limits.max_input_bytes
                || exported.manifest.item_count + provider_count > launch.limits.max_item_count
            {
                return Err(unavailable(format!(
                    "exported input {}B/{} items exceeds bound limits",
                    exported.manifest.total_bytes + provider_bytes,
                    exported.manifest.item_count + provider_count
                )));
            }

            // --- prepare: inline when the command fits, §6 chunked
            // when it does not ---------------------------------------
            let mut payload = prepare_payload(
                &fields,
                &launch_config,
                &lc_digest,
                &exported,
                launch.now_unix_seconds,
            )
            .map_err(|e| fault(e.to_string()))?;
            // The validated provider contract travels as one digested
            // item at the `provider` destination — fixed name, at most
            // one; its digest binds the content the endpoint mounts
            // read-only.
            if let Some(bytes) = &provider_item {
                payload["items"]
                    .as_array_mut()
                    .expect("prepare payload items is an array")
                    .push(json!({
                        "item_id": "provider-config",
                        "dest": "provider",
                        "path": "provider-config",
                        "digest": item_content_digest(bytes),
                        "bytes": bytes.len(),
                        "data_b64": base64_encode(bytes),
                    }));
            }
            let inline_command = mint_command(&fields, OperationKind::Prepare, 0, payload.clone())
                .map_err(|e| fault(e.to_string()))?;
            let chunked = inline_command
                .to_canonical_bytes()
                .map_err(|e| fault(format!("prepare command: {e}")))?
                .len() as u64
                > workloop_core::executor::MAX_COMMAND_BYTES;
            // The chunked sequence is the endpoint's declared
            // mechanism — an endpoint that only speaks the inline
            // shape refuses before any operation is recorded, the
            // same terminal verdict the inline bound itself was.
            if chunked
                && !transport
                    .capabilities()
                    .iter()
                    .any(|c| c == CHUNKED_PREPARE_CAPABILITY)
            {
                return Err(unavailable(format!(
                    "exported input exceeds the {}-byte inline prepare bound and the endpoint does not declare chunked_prepare",
                    workloop_core::executor::MAX_COMMAND_BYTES
                )));
            }

            // One minted operation through the recorded-receipt layer:
            // a recorded receipt returns verbatim, an unreceipted
            // record travels the wire — the resume rule every prepare
            // leg shares. The reply keeps the two apart: a replayed
            // `unknown` is an unproven answer the leg may retry under
            // a fresh op id, while a wire answer — `unknown` or not —
            // is this pass's one attempt.
            let mut issue = |op: ExecutorOperation| -> Result<LegReply, RemoteDispatchError> {
                // Only this leg's own record — the full-ledger
                // read would re-fetch every leg's ~1 MiB body per
                // leg, quadratic on a many-chunked export.
                let recorded = remote_read(store, |tx| {
                    tx.executor_operation(&request.request_id, &op.operation_id)
                })
                .map_err(|e| fault(e.to_string()))?;
                match recorded {
                    Some(recorded) => {
                        let replayed = recorded.receipt_body.is_some();
                        match issue_or_replay(store, &mut *transport, &recorded)
                            .map_err(|e| fault(e.to_string()))?
                        {
                            Answer::Receipt(r) if replayed => Ok(LegReply::Replayed(*r)),
                            Answer::Receipt(r) => Ok(LegReply::Issued(Some(*r))),
                            Answer::Fault => Ok(LegReply::Issued(None)),
                        }
                    }
                    None => Ok(LegReply::Issued(
                        record_and_issue(store, &mut *transport, op)
                            .map_err(|e| fault(e.to_string()))?,
                    )),
                }
            };

            let prepared_id = if chunked {
                chunked_prepare(
                    &fields,
                    &launch_config,
                    &lc_digest,
                    &exported,
                    provider_item.as_deref(),
                    launch,
                    &mut issue,
                )?
            } else {
                let receipt = issue_prepare_leg(&fields, 0, 1, payload, &mut issue)?;
                let status = receipt
                    .result
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("unknown");
                match status {
                    "prepared" => receipt
                        .result
                        .get("prepared_id")
                        .and_then(|p| p.as_str())
                        .map(str::to_string)
                        .ok_or_else(|| fault("prepared receipt carries no prepared_id".into()))?,
                    "refused" => {
                        return Err(unavailable(format!(
                            "remote prepare refused: {}",
                            receipt_reason(Some(&receipt))
                        )));
                    }
                    other => {
                        return Err(fault(format!(
                            "prepare answered {other} — outcome unproven"
                        )));
                    }
                }
            };

            // --- runtime credential delivery (contract §7) -----------
            // The secret crosses as a session message while the request
            // is `prepared` — this arm runs only while no start is yet
            // recorded: a recorded start implies the credential already
            // crossed on an earlier session (delivery precedes
            // recording the start in program order). The endpoint
            // re-stages idempotently while `prepared`; a refused ack is
            // a terminal placement refusal, and a transport fault is
            // the bounded-retry class the rest of the sequence uses.
            if let Some(resolved) = &worker_secret {
                match transport
                    .deliver_credential(
                        &request.request_id,
                        &invocation_id.0,
                        &fields.launch_config_digest,
                        resolved.bytes(),
                    )
                    .map_err(|e| fault(format!("credential delivery: {}", e.detail)))?
                {
                    CredentialDeliveryOutcome::Staged => {}
                    CredentialDeliveryOutcome::Refused { reason } => {
                        return Err(unavailable(format!(
                            "remote credential delivery refused: {reason}"
                        )));
                    }
                }
            }

            (fields, Some(prepared_id))
        };

        // --- the single start slot -----------------------------------
        let ops = remote_read(store, |tx| {
            tx.executor_operations_for_request(&request.request_id)
        })
        .map_err(|e| fault(e.to_string()))?;
        if terminal_receipt(&ops, &fields.bound_incarnation_id).is_some() {
            return Err(fault(
                "remote writer proven stopped before dispatch committed".into(),
            ));
        }
        let start_op = ops
            .iter()
            .find(|o| o.operation_kind == OperationKind::Start);

        let receipt = match start_op {
            Some(op) => match issue_or_replay(store, &mut *transport, op)
                .map_err(|e| fault(e.to_string()))?
            {
                Answer::Receipt(r) => *r,
                Answer::Fault => {
                    return Err(fault("recorded start answer could not be delivered".into()));
                }
            },
            None => {
                let mut payload = deadline_payload(&fields, launch.now_unix_seconds);
                payload["prepared_id"] = json!(
                    prepared_id.expect("a fresh start follows a prepared receipt in this arm")
                );
                payload["launch_config_digest"] = json!(fields.launch_config_digest);
                let command = mint_command(&fields, OperationKind::Start, 0, payload)
                    .map_err(|e| fault(e.to_string()))?;
                let op = ExecutorOperation::new(&command)
                    .map_err(|e| fault(format!("start command cannot seal: {e}")))?;
                record_and_issue(store, &mut *transport, op)
                    .map_err(|e| fault(e.to_string()))?
                    .ok_or_else(|| fault("start answer could not be delivered".into()))?
            }
        };
        let status = receipt
            .result
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("unknown");
        match status {
            "started" => {}
            "known_not_started" | "refused" => {
                return Err(unavailable(format!(
                    "remote start refused: {}",
                    receipt_reason(Some(&receipt))
                )));
            }
            _ => {
                return Err(fault(format!("start answered {status} — outcome unproven")));
            }
        }

        // --- the consume commit: Invocation + consumed mark -----------
        let invocation = Invocation {
            id: invocation_id.clone(),
            request_id: request.request_id.clone(),
            execution_id: request.execution_id.clone(),
            role: request.role.clone(),
            state: InvocationState::Prepared,
            process_identity: None,
            descendants: vec![],
            required_artifacts: crate::supervisor::required_artifacts(request),
            evidence_refs: vec![],
        };
        rs_write(store, |tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: invocation.clone(),
            })?;
            tx.apply(&Effect::MarkRequestConsumed {
                request_id: request.request_id.clone(),
            })?;
            Ok(())
        })
        .map_err(|e| fault(e.to_string()))?;

        Ok(RemoteDispatchOutcome {
            invocation_id: invocation_id.clone(),
            process_identity: remote_identity(&fields),
            bound_incarnation_id: fields.bound_incarnation_id.clone(),
        })
    }

    fn session(
        &self,
        endpoint: &BoundEndpoint,
        now_unix_ms: i64,
    ) -> Result<Box<dyn RemoteTransport>, RemoteDispatchError> {
        self.sessions.open(endpoint, now_unix_ms)
    }
}

/// A transport that answers every issue with the same fault — the
/// sweep's stand-in when an endpoint session cannot be opened, so a
/// down endpoint's recorded operations still count against the
/// bounded fault budget instead of waiting silently.
struct NullTransport {
    incarnation: String,
    detail: String,
}

impl RemoteTransport for NullTransport {
    fn session_incarnation(&self) -> &str {
        &self.incarnation
    }
    fn protocol_version(&self) -> &str {
        "taisan.executor/1"
    }
    fn capabilities(&self) -> &[String] {
        &[]
    }
    fn issue_recorded(
        &mut self,
        _command: &ExecutorCommandV1,
    ) -> Result<ExecutorReceiptV1, TransportError> {
        Err(TransportError {
            detail: self.detail.clone(),
        })
    }
    fn deliver_credential(
        &mut self,
        _request_id: &str,
        _invocation_id: &str,
        _launch_config_digest: &str,
        _secret: &[u8],
    ) -> Result<CredentialDeliveryOutcome, TransportError> {
        Err(TransportError {
            detail: self.detail.clone(),
        })
    }
}

/// The environment the remote sweep collects under — the CAS body
/// store report/log retention writes into, the artifact repository a
/// producing role's quarantine import resolves through, and the
/// verification placement the collection pins on the handoff row it
/// creates.
pub struct RemoteSweepEnv<'a> {
    /// The CAS root report/log evidence retains into — `None` fails
    /// collection for remote invocations rather than recording
    /// evidence that cannot resolve (reconcile still runs).
    pub bodies: Option<&'a crate::bodies::BodyStore>,
    /// The installation artifact repository (`refs/taisan/*`) —
    /// producing roles only; report-only roles never touch it.
    pub repository: &'a Path,
    /// Bounded scratch root for staged collection materialization.
    pub scratch_root: &'a Path,
    /// The coordinator's verification placement at collection time —
    /// pinned on the handoff row that collection creates.
    pub verification_placement: PlacementTarget,
    /// The bound remote executor identity deferred verification
    /// evidence names — set exactly when `verification_placement` is
    /// `Remote`.
    pub remote_verification_executor: Option<String>,
}

/// What one remote sweep produced for the run loop's bookkeeping.
#[derive(Debug, Default)]
pub struct RemoteSweepReport {
    /// Reconcile outcomes folded across every bound request.
    pub reconcile: ReconcileReport,
    /// Requests whose remote collection landed (or replayed) this pass.
    pub collected: Vec<String>,
}

/// The remote lifecycle step of one run-loop pass: reconcile every
/// durable binding over a live session to its bound endpoint, then
/// drive `collect` + `acknowledge` for writers whose terminal stop
/// proof is on record and whose report is still uncollected.
///
/// A session that cannot be opened still counts against each bound
/// request's fault budget through the `NullTransport` — a down
/// endpoint neither wedges the pass nor escapes the bounded fence.
/// One request's failure never aborts the sweep for the others.
pub fn drive_remote(
    store: &impl Store,
    config: &WorkloopConfig,
    port: &dyn RemoteDispatch,
    env: &RemoteSweepEnv<'_>,
    scope: Option<&WorkId>,
    now_unix_seconds: i64,
) -> Result<RemoteSweepReport, ExecError> {
    let mut report = RemoteSweepReport::default();
    let bindings: Vec<ExecutorBinding> = store.transact(|tx| tx.executor_bindings())?;

    // Bucket the bindings by their recorded endpoint — each request's
    // placement record carries the descriptor, so a config reload can
    // never retarget a bound request.
    let mut by_endpoint: BTreeMap<String, (BoundEndpoint, Vec<ExecutorBinding>)> = BTreeMap::new();
    for binding in &bindings {
        let Some(request) = store.transact(|tx| tx.request(&binding.request_id))? else {
            continue;
        };
        if let Some(work_id) = scope
            && &request.work_id != work_id
        {
            continue;
        }
        let Some(endpoint) = request
            .placement
            .as_ref()
            .and_then(|p| p.endpoint.as_ref())
            .cloned()
        else {
            continue;
        };
        by_endpoint
            .entry(endpoint.endpoint_id.clone())
            .or_insert_with(|| (endpoint, Vec::new()))
            .1
            .push(binding.clone());
    }

    // The durable retry set: resolved invocations whose WorkerReport
    // is uncollected. Remote collect runs only for this set.
    let pending: HashSet<String> = store
        .transact(|tx| tx.pending_report_invocations())?
        .iter()
        .map(|i| i.request_id.clone())
        .collect();

    for (_endpoint_id, (endpoint, group)) in by_endpoint {
        let mut shared = port
            .session(&endpoint, now_unix_seconds.saturating_mul(1000))
            .ok();
        for binding in &group {
            let fields = match binding.fields() {
                Ok(f) => f,
                Err(e) => {
                    // A corrupt binding row is reconcile's RecordCorrupt
                    // fence — emit it durably, the same arm
                    // `reconcile_one_inner` runs: the fenced cursor is
                    // what keeps this request closed on later passes,
                    // and the report the caller discards is not it.
                    if let Err(fence_err) = emit_fence(
                        store,
                        config,
                        &binding.request_id,
                        RemoteFenceClass::RecordCorrupt,
                        &format!("executor binding failed verification: {e}"),
                        now_unix_seconds,
                        &mut report.reconcile,
                    ) {
                        report
                            .reconcile
                            .faults
                            .push((binding.request_id.clone(), fence_err.to_string()));
                    }
                    continue;
                }
            };
            let mut null = NullTransport {
                incarnation: fields.bound_incarnation_id.clone(),
                detail: format!("endpoint {} session unavailable", endpoint.endpoint_id),
            };
            // The one real session answers for every binding on this
            // endpoint; on open failure each binding reconciles over a
            // transport that only faults — recorded operations still
            // count against the bounded budget instead of waiting.
            let transport: &mut dyn RemoteTransport = match &mut shared {
                Some(t) => &mut **t,
                None => &mut null,
            };
            match reconcile_request(
                store,
                config,
                transport,
                &binding.request_id,
                now_unix_seconds,
            ) {
                Ok(part) => report.reconcile.merge(part),
                Err(e) => report
                    .reconcile
                    .faults
                    .push((binding.request_id.clone(), e.to_string())),
            }

            // The collection drive: a bound-incarnation terminal proof
            // plus an open collection question is the eligibility
            // pair — either the report slot is still uncollected, or a
            // durable `Collected` row still owes the endpoint its
            // acknowledgement. The report fact landing is what removes
            // a request from `pending`; it never discharges the ack a
            // recorded-but-unacknowledged collection carries.
            let ack_owed = match store.transact(|tx| tx.executor_collection(&binding.request_id)) {
                Ok(collection) => {
                    collection.is_some_and(|c| c.state == ExecutorCollectionState::Collected)
                }
                // Enter the drive on a read failure too: an
                // integrity-corrupt row is fenced by the drive's
                // collection arm; any other store error surfaces as a
                // bounded per-binding fault. Skipping here would leave
                // both silently unhandled.
                Err(_) => true,
            };
            if pending.contains(&binding.request_id) || ack_owed {
                match drive_collection(
                    store,
                    config,
                    transport,
                    env,
                    &fields,
                    &binding.request_id,
                    now_unix_seconds,
                ) {
                    Ok(true) => report.collected.push(binding.request_id.clone()),
                    Ok(false) => {}
                    Err(e) => report
                        .reconcile
                        .faults
                        .push((binding.request_id.clone(), e.to_string())),
                }
            }
        }
    }
    sweep_collect_scratch(store, env, &bindings, &pending);
    Ok(report)
}

/// Bound `.invocations/remote-collect*` growth: a request's staging
/// trees are live only while its collect question is open — the
/// report slot uncollected, or a `Collected` row still owing the
/// endpoint its acknowledge — because both the pull resume and the
/// `collect_remote` replay arm re-read them. Once the drive closes
/// (`Acknowledged` + report landed, or terminally invalid), and once
/// the reconcile cursor fences the request whatever the slots say,
/// the bounded-per-request trees are dead weight and the pass
/// reclaims them.
fn sweep_collect_scratch(
    store: &impl Store,
    env: &RemoteSweepEnv<'_>,
    bindings: &[ExecutorBinding],
    pending: &HashSet<String>,
) {
    let mut live: HashSet<&str> = pending.iter().map(String::as_str).collect();
    for binding in bindings {
        let owed = store
            .transact(|tx| tx.executor_collection(&binding.request_id))
            .ok()
            .flatten()
            .is_some_and(|c| c.state == ExecutorCollectionState::Collected);
        if owed {
            live.insert(&binding.request_id);
        }
    }
    live.retain(|request_id| {
        !store
            .transact(|tx| tx.executor_reconcile(request_id))
            .ok()
            .flatten()
            .is_some_and(|cursor| cursor.fenced_class.is_some())
    });
    let mut keep: HashSet<PathBuf> = live
        .into_iter()
        .flat_map(|request_id| {
            let key = crate::isolation::sanitize_key(request_id);
            [
                env.scratch_root.join("remote-collect").join(&key),
                env.scratch_root.join("remote-collect-transfer").join(&key),
            ]
        })
        .collect();
    // A remote-verification pull journals into the same
    // `remote-collect-transfer` container keyed by verification id
    // (#658): every non-terminal run keeps its staged prefix —
    // verification only ever drives runs on *acknowledged* handoffs,
    // which `incomplete_handoffs` never names — or a reconcile pass
    // would reclaim an in-flight pull's journal and force it to
    // re-serve from zero.
    // The runs enumeration failing closed is the conservative
    // direction: an `Err` means the live set is unknown, so the
    // transfer container is left untouched this pass — reclaiming an
    // in-flight pull's journal on a transient store error would
    // reintroduce the restart-from-zero the keep-set exists to
    // prevent.
    let transfer_sweepable = match store.transact(|tx| tx.live_verification_runs()) {
        Ok(runs) => {
            for run in &runs {
                keep.insert(
                    env.scratch_root
                        .join("remote-collect-transfer")
                        .join(crate::isolation::sanitize_key(&run.verification_id)),
                );
            }
            true
        }
        Err(_) => false,
    };
    crate::isolation::sweep_children(&env.scratch_root.join("remote-collect"), &keep);
    if transfer_sweepable {
        crate::isolation::sweep_children(&env.scratch_root.join("remote-collect-transfer"), &keep);
    }
}

/// The `collect` → `acknowledge` drive for one proven-terminal
/// request. Returns `true` when a collection row is on record at the
/// end of the pass (freshly landed, replayed, or terminally invalid).
fn drive_collection(
    store: &impl Store,
    config: &WorkloopConfig,
    transport: &mut dyn RemoteTransport,
    env: &RemoteSweepEnv<'_>,
    fields: &ExecutorBindingFields,
    request_id: &str,
    now_unix_seconds: i64,
) -> Result<bool, ExecError> {
    let ops = store.transact(|tx| tx.executor_operations_for_request(request_id))?;
    let Some(request) = store.transact(|tx| tx.request(request_id))? else {
        return Ok(false);
    };
    let Some(invocation) = store.transact(|tx| tx.invocation_for_request(request_id))? else {
        return Ok(false);
    };
    let prior = store.transact(|tx| tx.executor_reconcile(request_id))?;
    // A fenced request mints nothing — the fence already stands.
    if prior.as_ref().is_some_and(|c| c.fenced_class.is_some()) {
        return Ok(false);
    }
    // The same persisted backoff gate reconcile applies.
    if prior
        .as_ref()
        .is_some_and(|c| now_unix_seconds.saturating_mul(1000) < c.next_attempt_unix_ms)
    {
        return Ok(false);
    }
    let policy = store
        .transact(|tx| tx.work(&request.work_id))?
        .map(|w| w.policy)
        .unwrap_or_default();
    let max_faults = policy.transport_max_retries.max(1);
    let Some(terminal) = terminal_receipt(&ops, &fields.bound_incarnation_id) else {
        // No bound proof — the writer's liveness is reconcile's
        // question, never a collection authorization.
        return Ok(false);
    };
    let mut local_report = ReconcileReport::default();
    let collection = match store.transact(|tx| tx.executor_collection(request_id)) {
        Ok(collection) => collection,
        Err(StoreError::Internal { ref detail })
            if detail.contains("failed integrity verification") =>
        {
            // A row the read-side digest check refuses is the same
            // corruption class a bad binding is — fence durably and
            // still resolve the report slot, rather than faulting
            // into the discarded report every pass while the
            // invocation wedges in the pending set.
            fence_corrupt_collection(
                store,
                config,
                &request,
                &invocation,
                &format!("executor collection failed verification: {detail}"),
                now_unix_seconds,
                &mut local_report,
            )?;
            return Ok(true);
        }
        Err(e) => return Err(e.into()),
    };
    // The invocation's report slot: a `Collected`/`Acknowledged` row
    // that committed while its `WorkerReport` emit was lost — a crash
    // or fault between the row commit and the fact write — still owes
    // the fact, repaired below from the recorded collect receipt.
    // Derived from the observations themselves, never the caller's
    // pending set, so a repair pass and a fresh pass decide alike.
    let report_pending = !store.transact(|tx| {
        Ok::<_, StoreError>(
            tx.observations_for_execution(&request.execution_id)?
                .iter()
                .any(|o| {
                    matches!(
                        &o.fact,
                        ObservationFact::WorkerReport { invocation_id, .. }
                            if invocation_id == &invocation.id
                    )
                }),
        )
    })?;
    match collection.as_ref().map(|c| c.state) {
        Some(ExecutorCollectionState::Acknowledged) => {
            // Rows committed before the emit-repair existed can be
            // `Acknowledged` with the report emit lost — the recorded
            // collect receipt repairs it verbatim (the acknowledge is
            // idempotent on an already-terminal row).
            if report_pending
                && let Some(collect_receipt) =
                    collect_receipt_for(&ops, collection.as_ref().expect("matched Some"))
            {
                return collect_items(
                    store,
                    config,
                    transport,
                    env,
                    fields,
                    &collect_receipt,
                    &request,
                    &invocation,
                    &terminal,
                    &policy,
                    max_faults,
                    now_unix_seconds,
                    &mut local_report,
                );
            }
            return Ok(true);
        }
        Some(ExecutorCollectionState::Invalid) => {
            // A durable `invalid` row is terminal — never
            // acknowledged, never recollected — but the invocation's
            // report slot still resolves here: a pass that crashed
            // between the row commit and the report emit repairs on
            // this pass, deriving the identical classification from
            // the sealed row and the recorded collect receipt.
            let wire = store
                .transact(|tx| tx.worker_request_body(request_id))?
                .and_then(|b| WorkerRequestV2::parse(&b.canonical_body).ok())
                .ok_or_else(|| {
                    ExecError::Fault("durable request body missing for collect".into())
                })?;
            let collection = collection.as_ref().expect("matched Some");
            let collect_receipt = collect_receipt_for(&ops, collection);
            let member_dir = transfer_member_dir(env, request_id);
            emit_terminal_collection_report(
                store,
                config,
                &request,
                &invocation,
                collection,
                &wire,
                env.bodies,
                collect_receipt.as_ref(),
                member_dir.as_deref(),
                now_unix_seconds,
                &mut local_report,
            )?;
            return Ok(true);
        }
        Some(ExecutorCollectionState::Collected) => {
            if report_pending {
                // The row committed but its report fact never landed.
                // The recorded collect receipt that committed this row
                // replays the materialize → classify → emit →
                // acknowledge tail verbatim — never a second collect
                // over the wire.
                if let Some(collect_receipt) =
                    collect_receipt_for(&ops, collection.as_ref().expect("matched Some"))
                {
                    return collect_items(
                        store,
                        config,
                        transport,
                        env,
                        fields,
                        &collect_receipt,
                        &request,
                        &invocation,
                        &terminal,
                        &policy,
                        max_faults,
                        now_unix_seconds,
                        &mut local_report,
                    );
                }
                // No receipted collect to repair from — fall through
                // to the minted collect; the endpoint replays its
                // recorded bodies (`attach_bodies`).
            } else {
                drive_acknowledge(
                    store,
                    config,
                    transport,
                    fields,
                    &ops,
                    collection.as_ref().expect("matched Some"),
                    &request,
                    &policy,
                    max_faults,
                    now_unix_seconds,
                    &mut local_report,
                    request_id,
                )?;
                return Ok(true);
            }
        }
        _ => {}
    }

    // A recorded-but-unreceipted collect is the pending attempt:
    // replay its recorded command verbatim. The generic reconcile
    // replay stage never reaches here — bound-terminal adoption
    // returns first — so minting from `count_kind` alone would count
    // the pending op toward a fresh ordinal and supersede it, leaving
    // an orphan the endpoint never answers.
    let receipt = match unreceipted_op(&ops, OperationKind::Collect) {
        Some(recorded) => {
            // Capability honesty is per session (#650): a recorded
            // `transfer`-member leg never resends to a session that
            // does not declare `chunked_collect`. The reconcile
            // replay stage skips such legs first; this arm is the
            // bounded fault the skip owes, and the gate for any leg
            // the replay fan-out cap left unreached.
            if required_transfer_capability(recorded) == Some(CHUNKED_COLLECT_CAPABILITY)
                && !transport
                    .capabilities()
                    .iter()
                    .any(|c| c == CHUNKED_COLLECT_CAPABILITY)
            {
                count_fault(
                    store,
                    config,
                    request_id,
                    &prior,
                    &policy,
                    max_faults,
                    RemoteFenceClass::Unanswerable,
                    "collect transfer legs require the chunked_collect capability",
                    now_unix_seconds,
                    &mut local_report,
                )?;
                return Ok(false);
            }
            match issue_or_replay(store, transport, recorded)? {
                Answer::Receipt(r) => Some(*r),
                Answer::Fault => None,
            }
        }
        // Mint the collect — deterministic ordinal over the recorded
        // attempts; a fresh id only once every recorded collect is
        // receipted.
        None => {
            // A series already carrying §6 transfer legs is a pull in
            // flight halted with every leg receipted — an `unknown`
            // answer or a bounded fault. Resuming the walk is the
            // journaled store's whole purpose: a bare mint here would
            // answer `incomplete` over the same over-bound collection
            // and the walk would read that stray receipt as a leg's
            // answer, sealing `limit_exceeded` over a collection the
            // endpoint still serves (#650).
            if collect_transfer_in_flight(&ops) {
                return drive_collect_transfer(
                    store,
                    config,
                    transport,
                    env,
                    fields,
                    &request,
                    &invocation,
                    &terminal,
                    &policy,
                    max_faults,
                    now_unix_seconds,
                    &mut local_report,
                );
            }
            let ordinal = count_kind(&ops, OperationKind::Collect);
            let mut payload = deadline_payload(fields, now_unix_seconds);
            payload["stop_proof_receipt"] = json!(terminal.receipt_digest);
            let command = mint_command(fields, OperationKind::Collect, ordinal, payload)?;
            let op = ExecutorOperation::new(&command)
                .map_err(|e| ExecError::Fault(format!("collect command cannot seal: {e}")))?;
            record_and_issue(store, transport, op)?
        }
    };
    let Some(receipt) = receipt else {
        count_fault(
            store,
            config,
            request_id,
            &prior,
            &policy,
            max_faults,
            RemoteFenceClass::TransportExhausted,
            "transport fault issuing collect",
            now_unix_seconds,
            &mut local_report,
        )?;
        return Ok(false);
    };
    let status = receipt
        .result
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown");
    match status {
        "collected" => collect_items(
            store,
            config,
            transport,
            env,
            fields,
            &receipt,
            &request,
            &invocation,
            &terminal,
            &policy,
            max_faults,
            now_unix_seconds,
            &mut local_report,
        ),
        "incomplete" => {
            // An over-budget collection is only undeliverable inline:
            // an endpoint advertising `chunked_collect` serves it over
            // the §6 pull (#650) instead of sealing the refusal.
            if receipt_reason(Some(&receipt)) == "limit_exceeded"
                && transport
                    .capabilities()
                    .iter()
                    .any(|c| c == CHUNKED_COLLECT_CAPABILITY)
            {
                return drive_collect_transfer(
                    store,
                    config,
                    transport,
                    env,
                    fields,
                    &request,
                    &invocation,
                    &terminal,
                    &policy,
                    max_faults,
                    now_unix_seconds,
                    &mut local_report,
                );
            }
            // The endpoint's reason is part of the closed invalid
            // vocabulary: a produced-but-undeliverable collection is
            // `limit_exceeded` — the same token `collect_remote`
            // persists for an over-limit declared set — while an
            // absent member is `collection_incomplete`. Every other
            // wire reason records the closed default; the
            // classification matches what a repair pass re-derives
            // from the sealed row.
            let reason = match receipt_reason(Some(&receipt)).as_str() {
                "limit_exceeded" => "limit_exceeded",
                _ => "collection_incomplete",
            };
            record_terminal_collection(
                store,
                fields,
                request_id,
                &invocation,
                &terminal,
                reason,
                now_unix_seconds,
            )?;
            let classification = match reason {
                "collection_incomplete" => ReportClassification::Absent,
                other => ReportClassification::Invalid {
                    reasons: vec![other.to_string()],
                },
            };
            emit_remote_report(
                store,
                config,
                &request,
                &invocation,
                classification,
                None,
                None,
                now_unix_seconds,
            )?;
            Ok(true)
        }
        // A `pending` receipt can only come from a transfer leg —
        // recorded declare/chunk ops replayed or issued this pass.
        // The walk resumes from the recorded series.
        "pending" => drive_collect_transfer(
            store,
            config,
            transport,
            env,
            fields,
            &request,
            &invocation,
            &terminal,
            &policy,
            max_faults,
            now_unix_seconds,
            &mut local_report,
        ),
        "invalid" => {
            // A resent leg answered `invalid` under `conflicting_replay`
            // names durable divergence — the same fence the walk's
            // refusal arm gives, never a terminal seal (#650).
            if fence_conflicting_collect(
                store,
                config,
                request_id,
                "collect leg answered conflicting_replay",
                &receipt,
                now_unix_seconds,
                &mut local_report,
            )? {
                return Ok(false);
            }
            record_terminal_collection(
                store,
                fields,
                request_id,
                &invocation,
                &terminal,
                "collection_invalid",
                now_unix_seconds,
            )?;
            emit_remote_report(
                store,
                config,
                &request,
                &invocation,
                ReportClassification::Invalid {
                    reasons: vec!["collection_invalid".into()],
                },
                None,
                None,
                now_unix_seconds,
            )?;
            Ok(true)
        }
        "refused" => {
            if fence_conflicting_collect(
                store,
                config,
                request_id,
                "endpoint refused a recorded collect",
                &receipt,
                now_unix_seconds,
                &mut local_report,
            )? {
                return Ok(false);
            }
            count_fault(
                store,
                config,
                request_id,
                &prior,
                &policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collect refused: {}", receipt_reason(Some(&receipt))),
                now_unix_seconds,
                &mut local_report,
            )?;
            Ok(false)
        }
        _ => {
            count_fault(
                store,
                config,
                request_id,
                &prior,
                &policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collect answered {status}"),
                now_unix_seconds,
                &mut local_report,
            )?;
            Ok(false)
        }
    }
}

/// True when the recorded `collect` series already carries a §6
/// transfer leg (#650) — a pull in flight the next pass must resume
/// from the journaled store and the receipted series, never re-enter
/// through the bare inline form. The leg membership lives in the
/// recorded command's own `transfer` member, so a replayed ledger
/// alone decides it.
fn collect_transfer_in_flight(ops: &[ExecutorOperation]) -> bool {
    ops.iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .filter_map(|o| ExecutorCommandV1::parse(&o.command_body).ok())
        .any(|c| c.payload.get("transfer").is_some())
}

/// The `conflicting_replay` verdict — wherever a collect answer
/// carries it — names durable divergence, never an undeliverable
/// collection: fence the request instead of sealing or faulting.
/// `true` when the fence stands.
#[allow(clippy::too_many_arguments)]
fn fence_conflicting_collect(
    store: &impl Store,
    config: &WorkloopConfig,
    request_id: &str,
    context: &str,
    receipt: &ExecutorReceiptV1,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<bool, ExecError> {
    let reason = receipt_reason(Some(receipt));
    if !reason.contains("conflicting_replay") {
        return Ok(false);
    }
    emit_fence(
        store,
        config,
        request_id,
        RemoteFenceClass::ConflictingReplay,
        &format!("{context}: {reason}"),
        now_unix_seconds,
        report,
    )?;
    Ok(true)
}

/// The recorded `collect` receipt that committed this durable row —
/// selected by the row's own collection identity, never by position.
/// A receipted `collect` answering a different declared digest is a
/// different collection's evidence: replaying it against this row is
/// the contract's `conflicting_replay`, not a repair source.
fn collect_receipt_for(
    ops: &[ExecutorOperation],
    collection: &ExecutorCollection,
) -> Option<ExecutorReceiptV1> {
    ops.iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .filter_map(|o| o.receipt_body.as_ref())
        .filter_map(|body| ExecutorReceiptV1::parse(body).ok())
        .find(|receipt| {
            receipt.result.get("status").and_then(|s| s.as_str()) == Some("collected")
                && receipt.result.get("collection_id").and_then(|c| c.as_str())
                    == Some(collection.collection_id.as_str())
                && receipt
                    .result
                    .get("collection_digest")
                    .and_then(|c| c.as_str())
                    == Some(collection.collection_digest.as_str())
        })
}

/// The `transfer.phase` a recorded collect leg carries (#650) —
/// `None` for the bare inline form or an unparseable record: neither
/// is a walk answer, so the series drain steps over both.
fn collect_leg_phase(recorded: &ExecutorOperation) -> Option<String> {
    ExecutorCommandV1::parse(&recorded.command_body)
        .ok()?
        .payload
        .get("transfer")?
        .get("phase")?
        .as_str()
        .map(str::to_string)
}

/// Mint one collect transfer leg at the recorded series' end —
/// persist-before-send — and issue it (contract §6, #650). `None`
/// on a transport fault leaves the recorded op unreceipted for the
/// next pass's verbatim resend.
fn mint_collect_leg(
    store: &impl Store,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    series: &mut Vec<ExecutorOperation>,
    payload: &Value,
) -> Result<Option<ExecutorReceiptV1>, ExecError> {
    let command = mint_command(
        fields,
        OperationKind::Collect,
        series.len(),
        payload.clone(),
    )?;
    if command
        .to_canonical_bytes()
        .map_err(|e| ExecError::Fault(format!("collect command: {e}")))?
        .len() as u64
        > workloop_core::executor::MAX_COMMAND_BYTES
    {
        return Err(ExecError::Fault(format!(
            "collect op {} exceeds the {}-byte command bound",
            series.len() + 1,
            workloop_core::executor::MAX_COMMAND_BYTES
        )));
    }
    let op = ExecutorOperation::new(&command)
        .map_err(|e| ExecError::Fault(format!("collect command cannot seal: {e}")))?;
    series.push(op.clone());
    record_and_issue(store, transport, op)
}

/// Seal the durable `invalid{limit_exceeded}` row and resolve the
/// report slot — the terminal disposition every over-bound signal
/// the collect pull can observe converges on (#650): an endpoint
/// declaring an extent past the output bound, a staged extent that
/// crosses it mid-pull, or the bare `incomplete` a non-capable
/// endpoint answered.
#[allow(clippy::too_many_arguments)]
fn seal_collect_limit_exceeded(
    store: &impl Store,
    config: &WorkloopConfig,
    fields: &ExecutorBindingFields,
    invocation: &Invocation,
    request: &InvocationRequest,
    terminal: &ExecutorReceiptV1,
    now_unix_seconds: i64,
) -> Result<(), ExecError> {
    record_terminal_collection(
        store,
        fields,
        &fields.request_id,
        invocation,
        terminal,
        "limit_exceeded",
        now_unix_seconds,
    )?;
    emit_remote_report(
        store,
        config,
        request,
        invocation,
        ReportClassification::Invalid {
            reasons: vec!["limit_exceeded".into()],
        },
        None,
        None,
        now_unix_seconds,
    )?;
    Ok(())
}

/// The non-serving answer a collect transfer leg can give, mapped to
/// the collection drive's terminal/fault vocabulary — the same
/// disposition the inline collect's status match gives: `incomplete`
/// and `invalid` seal the durable terminal row and resolve the
/// report slot; a conflicting replay fences; everything else counts
/// against the bounded fault budget.
#[allow(clippy::too_many_arguments)]
fn collect_transfer_refusal(
    store: &impl Store,
    config: &WorkloopConfig,
    request: &InvocationRequest,
    invocation: &Invocation,
    fields: &ExecutorBindingFields,
    terminal: &ExecutorReceiptV1,
    prior: &Option<ExecutorReconcile>,
    policy: &workloop_core::domain::WorkPolicy,
    max_faults: u32,
    receipt: &ExecutorReceiptV1,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<bool, ExecError> {
    let request_id = &fields.request_id;
    match receipt
        .result
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown")
    {
        "incomplete" => {
            let reason = match receipt_reason(Some(receipt)).as_str() {
                "limit_exceeded" => "limit_exceeded",
                _ => "collection_incomplete",
            };
            record_terminal_collection(
                store,
                fields,
                request_id,
                invocation,
                terminal,
                reason,
                now_unix_seconds,
            )?;
            let classification = match reason {
                "collection_incomplete" => ReportClassification::Absent,
                other => ReportClassification::Invalid {
                    reasons: vec![other.to_string()],
                },
            };
            emit_remote_report(
                store,
                config,
                request,
                invocation,
                classification,
                None,
                None,
                now_unix_seconds,
            )?;
            Ok(true)
        }
        "invalid" => {
            // `conflicting_replay` under `invalid` is the endpoint's
            // verdict for a foreign transfer/collection id or a
            // finalize manifest that does not re-derive — durable
            // state divergence, the same fence class the `refused`
            // arm names; only a plain `invalid` seals the row.
            if fence_conflicting_collect(
                store,
                config,
                request_id,
                "collect leg answered conflicting_replay",
                receipt,
                now_unix_seconds,
                report,
            )? {
                return Ok(false);
            }
            record_terminal_collection(
                store,
                fields,
                request_id,
                invocation,
                terminal,
                "collection_invalid",
                now_unix_seconds,
            )?;
            emit_remote_report(
                store,
                config,
                request,
                invocation,
                ReportClassification::Invalid {
                    reasons: vec!["collection_invalid".into()],
                },
                None,
                None,
                now_unix_seconds,
            )?;
            Ok(true)
        }
        "refused" => {
            if fence_conflicting_collect(
                store,
                config,
                request_id,
                "endpoint refused a recorded collect",
                receipt,
                now_unix_seconds,
                report,
            )? {
                return Ok(false);
            }
            count_fault(
                store,
                config,
                request_id,
                prior,
                policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collect refused: {}", receipt_reason(Some(receipt))),
                now_unix_seconds,
                report,
            )?;
            Ok(false)
        }
        other => {
            count_fault(
                store,
                config,
                request_id,
                prior,
                policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collect answered {other}"),
                now_unix_seconds,
                report,
            )?;
            Ok(false)
        }
    }
}

/// The §6 chunked-output sequence a `limit_exceeded` inline collect
/// falls back to when the endpoint advertises `chunked_collect`
/// (#650): the endpoint is the transfer's sender — a `declare` leg
/// commits the durable collection and names the manifest its
/// retained bodies serve under, one `chunk` leg per journaled
/// segment pulls a bounded slice into the coordinator's
/// `TransferStore`, and a `finalize` leg seals the collection once
/// the reported manifest re-derives byte-identically. Every leg is a
/// recorded `collect` of this request, so a resume re-walks the
/// receipted series verbatim and the journaled store position
/// decides what is still owed.
#[allow(clippy::too_many_arguments)]
fn drive_collect_transfer(
    store: &impl Store,
    config: &WorkloopConfig,
    transport: &mut dyn RemoteTransport,
    env: &RemoteSweepEnv<'_>,
    fields: &ExecutorBindingFields,
    request: &InvocationRequest,
    invocation: &Invocation,
    terminal: &ExecutorReceiptV1,
    policy: &workloop_core::domain::WorkPolicy,
    max_faults: u32,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<bool, ExecError> {
    let request_id = fields.request_id.clone();
    let prior = store.transact(|tx| tx.executor_reconcile(&request_id))?;
    // Capability honesty is per session, not per series (#650): a
    // session that does not declare `chunked_collect` gets no
    // `transfer` member — no fresh mint, no recorded resend — even
    // when the recorded pull began under a session that declared it.
    // A `pending` answer that reaches here on such a session is out
    // of vocabulary either way: count the bounded fault.
    if !transport
        .capabilities()
        .iter()
        .any(|c| c == CHUNKED_COLLECT_CAPABILITY)
    {
        count_fault(
            store,
            config,
            &request_id,
            &prior,
            policy,
            max_faults,
            RemoteFenceClass::Unanswerable,
            "collect transfer legs require the chunked_collect capability",
            now_unix_seconds,
            report,
        )?;
        return Ok(false);
    }
    let store_root = env
        .scratch_root
        .join("remote-collect-transfer")
        .join(crate::isolation::sanitize_key(&request_id));
    let transfers = crate::remote_transfer::TransferStore::new(store_root);
    let bound = crate::remote_transfer::TransferBound::output(&fields.limits);
    let mut series: Vec<ExecutorOperation> = store
        .transact(|tx| tx.executor_operations_for_request(&request_id))?
        .into_iter()
        .filter(|o| o.operation_kind == OperationKind::Collect)
        .collect();
    let faulted = |report: &mut ReconcileReport, detail: String| {
        count_fault(
            store,
            config,
            &request_id,
            &prior,
            policy,
            max_faults,
            RemoteFenceClass::TransportExhausted,
            &detail,
            now_unix_seconds,
            report,
        )
    };

    // --- recorded series drain --------------------------------------
    // Position 0 is the bare inline collect the caller consumed —
    // transfer legs occupy positions 1.. in the order earlier passes
    // minted them, and each answers where it stands: a receipted leg
    // replays its durable receipt verbatim, an unreceipted one resends
    // the recorded bytes, a recorded `unknown` is skipped as unproven
    // (its retry mints fresh below), and an op carrying no `transfer`
    // member is never a walk answer. The journaled store — not the
    // series position — decides what the pull still owes, so a resume
    // over an accepted prefix neither re-serves nor mis-reads the
    // recorded legs (#650).
    let mut declared: Option<(ExecutorTransferV1, BTreeMap<String, u64>)> = None;
    // Wire issuances this pass — resends and fresh mints alike count
    // against the shared session (see MAX_COLLECT_OPS_PER_PASS).
    let mut issued = 0usize;
    let mut cursor = 1usize;
    while let Some(recorded) = series.get(cursor) {
        cursor += 1;
        let Some(phase) = collect_leg_phase(recorded) else {
            continue;
        };
        let receipt = match &recorded.receipt_body {
            Some(body) => {
                let receipt = ExecutorReceiptV1::parse(body).map_err(|e| {
                    ExecError::Fault(format!(
                        "recorded receipt {}/{} unparseable: {e}",
                        recorded.request_id, recorded.operation_id
                    ))
                })?;
                if receipt.result.get("status").and_then(|s| s.as_str()) == Some("unknown") {
                    // A recorded `unknown` proves nothing — the leg's
                    // retry mints fresh once the drain ends.
                    continue;
                }
                receipt
            }
            None => {
                if issued == MAX_COLLECT_OPS_PER_PASS {
                    return Ok(false);
                }
                issued += 1;
                match issue_or_replay(store, transport, recorded)? {
                    Answer::Receipt(receipt) => *receipt,
                    Answer::Fault => {
                        faulted(
                            report,
                            format!(
                                "transport fault reissuing collect leg {}",
                                recorded.operation_id
                            ),
                        )?;
                        return Ok(false);
                    }
                }
            }
        };
        let status = || {
            receipt
                .result
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("unknown")
        };
        match phase.as_str() {
            "declare" => {
                if status() != "pending" {
                    return collect_transfer_refusal(
                        store,
                        config,
                        request,
                        invocation,
                        fields,
                        terminal,
                        &prior,
                        policy,
                        max_faults,
                        &receipt,
                        now_unix_seconds,
                        report,
                    );
                }
                let parsed = receipt
                    .result
                    .get("manifest")
                    .and_then(|m| serde_json::to_vec(m).ok())
                    .and_then(|raw| ExecutorTransferV1::parse(&raw).ok());
                let Some(manifest) = parsed else {
                    faulted(
                        report,
                        "declare receipt carries no parseable manifest".into(),
                    )?;
                    return Ok(false);
                };
                match transfers.declare(&manifest, &bound) {
                    Ok(progress) => {
                        declared = Some((manifest, progress.into_iter().collect()));
                    }
                    Err(crate::remote_transfer::TransferError::ConflictingReplay { detail }) => {
                        emit_fence(
                            store,
                            config,
                            &request_id,
                            RemoteFenceClass::ConflictingReplay,
                            &format!("collection transfer conflicts: {detail}"),
                            now_unix_seconds,
                            report,
                        )?;
                        return Ok(false);
                    }
                    Err(crate::remote_transfer::TransferError::LimitExceeded { .. }) => {
                        seal_collect_limit_exceeded(
                            store,
                            config,
                            fields,
                            invocation,
                            request,
                            terminal,
                            now_unix_seconds,
                        )?;
                        return Ok(true);
                    }
                    Err(e) => {
                        faulted(report, format!("collection transfer declare: {e}"))?;
                        return Ok(false);
                    }
                }
            }
            "chunk" => {
                if status() != "pending" {
                    return collect_transfer_refusal(
                        store,
                        config,
                        request,
                        invocation,
                        fields,
                        terminal,
                        &prior,
                        policy,
                        max_faults,
                        &receipt,
                        now_unix_seconds,
                        report,
                    );
                }
                let Some((manifest, progress)) = declared.as_mut() else {
                    faulted(report, "recorded chunk leg precedes its declare".into())?;
                    return Ok(false);
                };
                let chunk = receipt
                    .result
                    .get("chunk")
                    .and_then(|c| serde_json::to_vec(c).ok())
                    .and_then(|raw| ExecutorChunkV1::parse(&raw).ok());
                let body = receipt
                    .result
                    .get("data_b64")
                    .and_then(|d| d.as_str())
                    .and_then(|s| base64_decode(s).ok());
                let (Some(chunk), Some(body)) = (chunk, body) else {
                    faulted(
                        report,
                        "chunk receipt carries no parseable header or body".into(),
                    )?;
                    return Ok(false);
                };
                // The recorded leg's own slice — the journal, not the
                // position, is the resume truth: the receipt's bytes
                // re-verify against the staged range (`Replayed`) or
                // diverge into `ConflictingReplay`.
                match transfers.accept_chunk(manifest, &bound, &chunk, &body) {
                    Ok(crate::remote_transfer::ChunkOutcome::Accepted { next_offset })
                    | Ok(crate::remote_transfer::ChunkOutcome::Replayed { next_offset })
                    | Err(crate::remote_transfer::TransferError::OutOfOrder { next_offset }) => {
                        progress.insert(chunk.item_id.clone(), next_offset);
                    }
                    Err(crate::remote_transfer::TransferError::ConflictingReplay { detail }) => {
                        emit_fence(
                            store,
                            config,
                            &request_id,
                            RemoteFenceClass::ConflictingReplay,
                            &format!("collection chunk conflicts: {detail}"),
                            now_unix_seconds,
                            report,
                        )?;
                        return Ok(false);
                    }
                    Err(e) => {
                        // A served slice violating its own declared
                        // manifest (LimitExceeded), a body failing its
                        // declared digest, or any other store refusal
                        // is the wire's unproven outcome — bounded
                        // like a fault, never a terminal verdict.
                        faulted(report, format!("collection chunk refused: {e}"))?;
                        return Ok(false);
                    }
                }
            }
            "finalize" => {
                if status() == "collected" {
                    return collect_items(
                        store,
                        config,
                        transport,
                        env,
                        fields,
                        &receipt,
                        request,
                        invocation,
                        terminal,
                        policy,
                        max_faults,
                        now_unix_seconds,
                        report,
                    );
                }
                return collect_transfer_refusal(
                    store,
                    config,
                    request,
                    invocation,
                    fields,
                    terminal,
                    &prior,
                    policy,
                    max_faults,
                    &receipt,
                    now_unix_seconds,
                    report,
                );
            }
            // A phase outside declare|chunk|finalize is never a walk
            // answer — the drain steps over it.
            _ => continue,
        }
    }

    // --- declare -------------------------------------------------
    // The drain ends with either the declared manifest or nothing —
    // no recorded declare means the pull never started, so it mints
    // here at the series end.
    let (manifest, mut progress) = match declared {
        Some(declared) => declared,
        None => {
            if issued == MAX_COLLECT_OPS_PER_PASS {
                return Ok(false);
            }
            let mut payload = deadline_payload(fields, now_unix_seconds);
            payload["stop_proof_receipt"] = json!(terminal.receipt_digest);
            payload["transfer"] = json!({"phase": "declare"});
            issued += 1;
            let Some(receipt) = mint_collect_leg(store, transport, fields, &mut series, &payload)?
            else {
                faulted(report, "transport fault issuing collect declare".into())?;
                return Ok(false);
            };
            let status = receipt
                .result
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("unknown");
            if status != "pending" {
                return collect_transfer_refusal(
                    store,
                    config,
                    request,
                    invocation,
                    fields,
                    terminal,
                    &prior,
                    policy,
                    max_faults,
                    &receipt,
                    now_unix_seconds,
                    report,
                );
            }
            let parsed = receipt
                .result
                .get("manifest")
                .and_then(|m| serde_json::to_vec(m).ok())
                .and_then(|raw| ExecutorTransferV1::parse(&raw).ok());
            let Some(manifest) = parsed else {
                faulted(
                    report,
                    "declare receipt carries no parseable manifest".into(),
                )?;
                return Ok(false);
            };
            match transfers.declare(&manifest, &bound) {
                Ok(progress) => (manifest, progress.into_iter().collect()),
                Err(crate::remote_transfer::TransferError::ConflictingReplay { detail }) => {
                    emit_fence(
                        store,
                        config,
                        &request_id,
                        RemoteFenceClass::ConflictingReplay,
                        &format!("collection transfer conflicts: {detail}"),
                        now_unix_seconds,
                        report,
                    )?;
                    return Ok(false);
                }
                Err(crate::remote_transfer::TransferError::LimitExceeded { .. }) => {
                    seal_collect_limit_exceeded(
                        store,
                        config,
                        fields,
                        invocation,
                        request,
                        terminal,
                        now_unix_seconds,
                    )?;
                    return Ok(true);
                }
                Err(e) => {
                    faulted(report, format!("collection transfer declare: {e}"))?;
                    return Ok(false);
                }
            }
        }
    };

    // --- chunks ----------------------------------------------------
    // The series is drained: every leg minted below is a fresh op at
    // the end, and the journal is authoritative for what is owed.
    for item in &manifest.items {
        loop {
            let staged = progress.get(&item.item_id).copied().unwrap_or(0);
            if staged >= item.bytes {
                break;
            }
            let want = (item.bytes - staged).min(manifest.chunk_size);
            if issued == MAX_COLLECT_OPS_PER_PASS {
                return Ok(false);
            }
            let mut payload = deadline_payload(fields, now_unix_seconds);
            payload["stop_proof_receipt"] = json!(terminal.receipt_digest);
            payload["transfer"] = json!({
                "phase": "chunk",
                "transfer_id": manifest.transfer_id,
                "collection_id": manifest.collection_id,
                "item_id": item.item_id,
                "offset": staged,
                "bytes": want,
            });
            issued += 1;
            let Some(receipt) = mint_collect_leg(store, transport, fields, &mut series, &payload)?
            else {
                faulted(report, "transport fault issuing collect chunk".into())?;
                return Ok(false);
            };
            let status = receipt
                .result
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("unknown");
            if status != "pending" {
                return collect_transfer_refusal(
                    store,
                    config,
                    request,
                    invocation,
                    fields,
                    terminal,
                    &prior,
                    policy,
                    max_faults,
                    &receipt,
                    now_unix_seconds,
                    report,
                );
            }
            // The served header is authoritative: it must name the
            // slice this leg requested — any other answer is the
            // wire's unproven outcome, bounded like a fault.
            let chunk = receipt
                .result
                .get("chunk")
                .and_then(|c| serde_json::to_vec(c).ok())
                .and_then(|raw| ExecutorChunkV1::parse(&raw).ok());
            let body = receipt
                .result
                .get("data_b64")
                .and_then(|d| d.as_str())
                .and_then(|s| base64_decode(s).ok());
            let (Some(chunk), Some(body)) = (chunk, body) else {
                faulted(
                    report,
                    "chunk receipt carries no parseable header or body".into(),
                )?;
                return Ok(false);
            };
            if chunk.item_id != item.item_id || chunk.offset != staged {
                faulted(
                    report,
                    format!(
                        "chunk receipt serves {:?}@{}, requested {:?}@{staged}",
                        chunk.item_id, chunk.offset, item.item_id
                    ),
                )?;
                return Ok(false);
            }
            match transfers.accept_chunk(&manifest, &bound, &chunk, &body) {
                Ok(crate::remote_transfer::ChunkOutcome::Accepted { next_offset })
                | Ok(crate::remote_transfer::ChunkOutcome::Replayed { next_offset }) => {
                    progress.insert(chunk.item_id.clone(), next_offset);
                }
                Err(crate::remote_transfer::TransferError::OutOfOrder { next_offset }) => {
                    progress.insert(chunk.item_id.clone(), next_offset);
                }
                Err(crate::remote_transfer::TransferError::ConflictingReplay { detail }) => {
                    emit_fence(
                        store,
                        config,
                        &request_id,
                        RemoteFenceClass::ConflictingReplay,
                        &format!("collection chunk conflicts: {detail}"),
                        now_unix_seconds,
                        report,
                    )?;
                    return Ok(false);
                }
                Err(e) => {
                    // A served slice violating its own declared
                    // manifest (LimitExceeded), a body failing its
                    // declared digest, or any other store refusal is
                    // the wire's unproven outcome — bounded like a
                    // fault, never a terminal verdict.
                    faulted(report, format!("collection chunk refused: {e}"))?;
                    return Ok(false);
                }
            }
        }
    }

    // --- finalize ---------------------------------------------------
    // Local verification runs before the sealing op: every declared
    // item must be whole and re-digest to the manifest — a staged set
    // that fails its declared digest can never become the durable
    // collection, so it seals `invalid`, never `collected`.
    match transfers.finalize(&manifest) {
        Ok(_) => {}
        Err(crate::remote_transfer::TransferError::ConflictingReplay { detail }) => {
            emit_fence(
                store,
                config,
                &request_id,
                RemoteFenceClass::ConflictingReplay,
                &format!("collection transfer finalize conflicts: {detail}"),
                now_unix_seconds,
                report,
            )?;
            return Ok(false);
        }
        Err(crate::remote_transfer::TransferError::DigestMismatch { detail }) => {
            record_terminal_collection(
                store,
                fields,
                &request_id,
                invocation,
                terminal,
                "collection_invalid",
                now_unix_seconds,
            )?;
            emit_remote_report(
                store,
                config,
                request,
                invocation,
                ReportClassification::Invalid {
                    reasons: vec!["collection_invalid".into()],
                },
                None,
                None,
                now_unix_seconds,
            )?;
            let _ = detail;
            return Ok(true);
        }
        Err(e) => {
            faulted(report, format!("collection transfer finalize: {e}"))?;
            return Ok(false);
        }
    }
    if issued == MAX_COLLECT_OPS_PER_PASS {
        return Ok(false);
    }
    let manifest_json = serde_json::to_value(&manifest)
        .map_err(|e| ExecError::Fault(format!("transfer manifest cannot serialize: {e}")))?;
    let mut payload = deadline_payload(fields, now_unix_seconds);
    payload["stop_proof_receipt"] = json!(terminal.receipt_digest);
    payload["transfer"] = json!({
        "phase": "finalize",
        "manifest": manifest_json,
    });
    let Some(receipt) = mint_collect_leg(store, transport, fields, &mut series, &payload)? else {
        faulted(report, "transport fault issuing collect finalize".into())?;
        return Ok(false);
    };
    let status = receipt
        .result
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown");
    match status {
        "collected" => collect_items(
            store,
            config,
            transport,
            env,
            fields,
            &receipt,
            request,
            invocation,
            terminal,
            policy,
            max_faults,
            now_unix_seconds,
            report,
        ),
        _ => collect_transfer_refusal(
            store,
            config,
            request,
            invocation,
            fields,
            terminal,
            &prior,
            policy,
            max_faults,
            &receipt,
            now_unix_seconds,
            report,
        ),
    }
}

/// The `collected` branch: materialize the receipt's inline items
/// into the canonical transfer layout, run the durable collection
/// commit, emit the `WorkerReport` fact, then drive `acknowledge`.
#[allow(clippy::too_many_arguments)]
fn collect_items(
    store: &impl Store,
    config: &WorkloopConfig,
    transport: &mut dyn RemoteTransport,
    env: &RemoteSweepEnv<'_>,
    fields: &ExecutorBindingFields,
    receipt: &ExecutorReceiptV1,
    request: &InvocationRequest,
    invocation: &Invocation,
    terminal: &ExecutorReceiptV1,
    policy: &workloop_core::domain::WorkPolicy,
    max_faults: u32,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<bool, ExecError> {
    let request_id = &fields.request_id;
    let wire = store
        .transact(|tx| tx.worker_request_body(request_id))?
        .and_then(|b| WorkerRequestV2::parse(&b.canonical_body).ok())
        .ok_or_else(|| ExecError::Fault("durable request body missing for collect".into()))?;

    let transfer_dir = env
        .scratch_root
        .join("remote-collect")
        .join(crate::isolation::sanitize_key(request_id));
    // A `collected` receipt whose items carry no inline bodies is the
    // chunked-pull path's `finalize` seal (#650) — the bodies live in
    // the coordinator's transfer store, materialized under the same
    // canonical layout the inline arm stages.
    let transfer_store_root = env
        .scratch_root
        .join("remote-collect-transfer")
        .join(crate::isolation::sanitize_key(request_id));
    let materialized = match if receipt_is_transfer(receipt) {
        materialize_transfer_items(
            &transfer_dir,
            &transfer_store_root,
            &fields.limits,
            request_id,
            receipt,
        )
    } else {
        materialize_receipt_items(&transfer_dir, &fields.limits, request_id, receipt)
    } {
        Ok(m) => m,
        Err(MaterializeRefusal::Invalid(reason)) => {
            record_terminal_collection(
                store,
                fields,
                request_id,
                invocation,
                terminal,
                reason,
                now_unix_seconds,
            )?;
            emit_remote_report(
                store,
                config,
                request,
                invocation,
                ReportClassification::Invalid {
                    reasons: vec![reason.to_string()],
                },
                None,
                None,
                now_unix_seconds,
            )?;
            return Ok(true);
        }
        // A staging io fault or a failed local digest is
        // coordinator-side infrastructure — the same bounded
        // retryable fault a `collect_remote` fault counts —
        // never durable terminal evidence an honest retry would
        // have to overwrite.
        Err(MaterializeRefusal::Fault(detail)) => {
            count_fault(
                store,
                config,
                request_id,
                &store.transact(|tx| tx.executor_reconcile(request_id))?,
                policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collection materialization failed: {detail}"),
                now_unix_seconds,
                report,
            )?;
            return Ok(false);
        }
    };

    let Some(bodies) = env.bodies else {
        count_fault(
            store,
            config,
            request_id,
            &store.transact(|tx| tx.executor_reconcile(request_id))?,
            policy,
            max_faults,
            RemoteFenceClass::Unanswerable,
            "remote collection requires the CAS body store",
            now_unix_seconds,
            report,
        )?;
        return Ok(false);
    };
    let layout = crate::remote_collect::RemoteCollectLayout {
        repository: env.repository.to_path_buf(),
        bodies: bodies.clone(),
        verification_placement: env.verification_placement,
        remote_verification_executor: env.remote_verification_executor.clone(),
    };
    let collected = match crate::remote_collect::collect_remote(
        store,
        &layout,
        &transfer_dir,
        &materialized.manifest,
        &fields.limits,
        request_id,
        &materialized.collection_id,
        &materialized.collection_digest,
        Some(&materialized.entries),
        &terminal.receipt_digest,
        now_unix_seconds,
    ) {
        Ok(collected) => collected,
        Err(crate::remote_collect::CollectError::Foreign { detail, .. })
        | Err(crate::remote_collect::CollectError::Store(StoreError::ConstraintConflict {
            detail,
        })) => {
            emit_fence(
                store,
                config,
                request_id,
                RemoteFenceClass::ConflictingReplay,
                &detail,
                now_unix_seconds,
                report,
            )?;
            return Ok(false);
        }
        Err(e) => {
            count_fault(
                store,
                config,
                request_id,
                &store.transact(|tx| tx.executor_reconcile(request_id))?,
                policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("collection materialization failed: {e}"),
                now_unix_seconds,
                report,
            )?;
            return Ok(false);
        }
    };

    // A durable `invalid` collection resolves the report slot and is
    // never acknowledged — the worker's own report classification
    // never rides in as Present evidence over a row the contract
    // calls terminal-invalid.
    if collected.collection.state == ExecutorCollectionState::Invalid {
        let member_dir = crate::remote_transfer::TransferStore::new(transfer_store_root)
            .completed(&output_transfer_id(request_id));
        emit_terminal_collection_report(
            store,
            config,
            request,
            invocation,
            &collected.collection,
            &wire,
            Some(bodies),
            Some(receipt),
            member_dir.as_deref(),
            now_unix_seconds,
            report,
        )?;
        return Ok(true);
    }

    // The per-required-artifact verdicts the produced-object
    // validation derived — the same `Artifact` evidence a local
    // finish records. Emitted before the report so the lane reads
    // them in the local order; a repair pass re-derives the identical
    // verdicts from the identical collection, so the deterministic
    // delivery id dedupes instead of double-recording.
    for (required, fact) in &collected.artifacts {
        report_fact(
            store,
            config,
            request,
            ObservationFact::Artifact {
                invocation_id: invocation.id.clone(),
                required_artifact: required.kind.clone(),
                state: fact.clone(),
            },
            format!("rec:{request_id}:artifact:{}", required.kind),
            now_unix_seconds,
        )?;
    }

    // The report evidence: classify the receipt's report bytes
    // against the recorded request binding and retain them — a
    // replayed durable row still carries the receipt bytes for the
    // dedup check.
    if let Some(report_body) = materialized.item_body("report") {
        // `inconclusive` claims judgment of the whole approved set:
        // resolve the set the request bound so coverage coherence
        // classifies at ingestion, not just at bind.
        let approved_set = match &wire.task {
            TaskBody::InvariantCheck { invariant_set, .. } => {
                crate::assessment_v2::resolve_invariant_set(store, bodies, invariant_set)?
            }
            _ => None,
        };
        let classified = classify_report(
            report_body,
            &ReportBinding {
                request_id,
                invocation_id: &invocation.id.0,
                request_digest: &wire.request_digest,
                role: wire.role,
                invariant_set: approved_set.as_ref().map(|s| s.items.as_slice()),
            },
            wire.budget.max_report_bytes,
        );
        let catalog = store.body_catalog();
        let truncated = report_body.len() as u64 > wire.budget.max_report_bytes;
        let kept = &report_body[..(wire.budget.max_report_bytes as usize).min(report_body.len())];
        let report_evidence = Some(crate::report_v2::retain_evidence(
            bodies,
            catalog,
            kept,
            truncated,
            now_unix_seconds,
        )?);
        let log_evidence = materialized
            .item_body("log")
            .map(|log_body| {
                let log_truncated = log_body.len() as u64 > wire.budget.max_log_bytes;
                let kept = &log_body[..(wire.budget.max_log_bytes as usize).min(log_body.len())];
                crate::report_v2::retain_evidence(
                    bodies,
                    catalog,
                    kept,
                    log_truncated,
                    now_unix_seconds,
                )
            })
            .transpose()?;
        emit_remote_report(
            store,
            config,
            request,
            invocation,
            classified.classification,
            report_evidence,
            log_evidence,
            now_unix_seconds,
        )?;
    }
    drive_acknowledge(
        store,
        config,
        transport,
        fields,
        &store.transact(|tx| tx.executor_operations_for_request(request_id))?,
        &store
            .transact(|tx| tx.executor_collection(request_id))?
            .ok_or_else(|| ExecError::Fault("collection row vanished".into()))?,
        request,
        policy,
        max_faults,
        now_unix_seconds,
        report,
        request_id,
    )?;
    Ok(true)
}

/// Drive the `acknowledge` op for a `Collected` durable row: the
/// acknowledgement binds `collection_id` + `collection_digest`, the
/// receipt's `acknowledged` moves the row terminal, and a typed
/// conflict is the ledger's `conflicting_replay` fence.
#[allow(clippy::too_many_arguments)]
fn drive_acknowledge(
    store: &impl Store,
    config: &WorkloopConfig,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    ops: &[ExecutorOperation],
    collection: &ExecutorCollection,
    _request: &InvocationRequest,
    policy: &workloop_core::domain::WorkPolicy,
    max_faults: u32,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
    request_id: &str,
) -> Result<bool, ExecError> {
    // The acknowledge is idempotent on an already-terminal row: a
    // repair pass that re-runs the emit tail for a lost WorkerReport
    // never sends a second ack the endpoint would answer `conflict`.
    if collection.state == ExecutorCollectionState::Acknowledged {
        return Ok(true);
    }
    let prior = store.transact(|tx| tx.executor_reconcile(request_id))?;
    // A recorded-but-unreceipted acknowledge is the pending attempt —
    // replay its recorded command verbatim rather than minting a fresh
    // ordinal that supersedes it (the reconcile replay stage never
    // reaches this drive; see the collect arm above).
    let receipt = match unreceipted_op(ops, OperationKind::Acknowledge) {
        Some(recorded) => match issue_or_replay(store, transport, recorded)? {
            Answer::Receipt(r) => Some(*r),
            Answer::Fault => None,
        },
        None => {
            let ordinal = count_kind(ops, OperationKind::Acknowledge);
            let mut payload = deadline_payload(fields, now_unix_seconds);
            payload["collection_id"] = json!(collection.collection_id);
            payload["collection_digest"] = json!(collection.collection_digest);
            let command = mint_command(fields, OperationKind::Acknowledge, ordinal, payload)?;
            let op = ExecutorOperation::new(&command)
                .map_err(|e| ExecError::Fault(format!("acknowledge command cannot seal: {e}")))?;
            record_and_issue(store, transport, op)?
        }
    };
    let Some(receipt) = receipt else {
        count_fault(
            store,
            config,
            request_id,
            &prior,
            policy,
            max_faults,
            RemoteFenceClass::TransportExhausted,
            "transport fault issuing acknowledge",
            now_unix_seconds,
            report,
        )?;
        return Ok(false);
    };
    let status = receipt
        .result
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown");
    match status {
        "acknowledged" => {
            let record = collection
                .record()
                .map_err(|e| ExecError::Fault(format!("durable collection is corrupt: {e}")))?;
            let mut next =
                ExecutorCollection::new(record, ExecutorCollectionState::Acknowledged, None, 0)
                    .map_err(|e| ExecError::Fault(format!("acknowledged row: {e}")))?;
            store.transact(|tx| {
                next.recorded_seq = tx.alloc_seq()?;
                tx.apply(&Effect::UpsertExecutorCollection {
                    collection: next.clone(),
                    expected_seq: collection.recorded_seq,
                })
            })?;
            Ok(true)
        }
        // The deployed endpoint answers a mismatched acknowledgement
        // `{"status":"conflict","reason":"acknowledgement_conflict"}`
        // — a ledger disagreement, the `conflicting_replay` fence,
        // never a retryable fault (the earlier vocabulary's bare
        // `acknowledgement_conflict` status stays matched).
        "conflict" | "acknowledgement_conflict" => {
            emit_fence(
                store,
                config,
                request_id,
                RemoteFenceClass::ConflictingReplay,
                &format!(
                    "endpoint refused the acknowledgement as conflicting: {}",
                    receipt_reason(Some(&receipt))
                ),
                now_unix_seconds,
                report,
            )?;
            Ok(false)
        }
        other => {
            count_fault(
                store,
                config,
                request_id,
                &prior,
                policy,
                max_faults,
                RemoteFenceClass::Unanswerable,
                &format!("acknowledge answered {other}"),
                now_unix_seconds,
                report,
            )?;
            Ok(false)
        }
    }
}

/// Write the terminal `invalid` collection row for a receipt-level
/// refusal that carries no items — `incomplete`/`invalid`/receipt
/// mismatch — so the next pass replays the durable verdict, never a
/// second collection.
fn record_terminal_collection(
    store: &impl Store,
    _fields: &ExecutorBindingFields,
    request_id: &str,
    invocation: &Invocation,
    terminal: &ExecutorReceiptV1,
    reason: &str,
    now_unix_seconds: i64,
) -> Result<(), ExecError> {
    let _ = now_unix_seconds;
    if store
        .transact(|tx| tx.executor_collection(request_id))?
        .is_some()
    {
        return Ok(());
    }
    let record = ExecutorCollectionRecord {
        request_id: request_id.into(),
        invocation_id: invocation.id.0.clone(),
        collection_id: request_id.into(),
        collection_digest: collection_digest(&[])
            .map_err(|e| ExecError::Fault(format!("collection digest: {e}")))?,
        stop_proof: terminal.receipt_digest.clone(),
        entries: vec![],
        artifact_ids: vec![],
        report_truncated: false,
        log_truncated: false,
    };
    let mut row = ExecutorCollection::new(
        record,
        ExecutorCollectionState::Invalid,
        Some(reason.to_string()),
        0,
    )
    .map_err(|e| ExecError::Fault(format!("invalid collection row: {e}")))?;
    store.transact(|tx| {
        row.recorded_seq = tx.alloc_seq()?;
        tx.apply(&Effect::UpsertExecutorCollection {
            collection: row.clone(),
            expected_seq: 0,
        })
    })?;
    Ok(())
}

/// Emit the `WorkerReport` fact a remote collection produces — the
/// same dedup/conflict tail `report_v2::collect` holds: identical
/// accepted evidence replays silently; different bytes under the
/// Invocation's identity are a `WorkerReportConflict`, never an
/// overwrite.
#[allow(clippy::too_many_arguments)]
fn emit_remote_report(
    store: &impl Store,
    config: &WorkloopConfig,
    request: &InvocationRequest,
    invocation: &Invocation,
    classification: ReportClassification,
    report_evidence: Option<WorkerReportEvidence>,
    log_evidence: Option<WorkerReportEvidence>,
    now_unix_seconds: i64,
) -> Result<(), ExecError> {
    let prior = store.transact(|tx| {
        Ok::<_, StoreError>(
            tx.observations_for_execution(&request.execution_id)?
                .into_iter()
                .find(|o| {
                    matches!(
                        &o.fact,
                        ObservationFact::WorkerReport { invocation_id, .. }
                            if invocation_id == &invocation.id
                    )
                }),
        )
    })?;
    if let Some(prior) = prior {
        let ObservationFact::WorkerReport {
            report: accepted,
            classification: accepted_classification,
            ..
        } = prior.fact
        else {
            unreachable!("filtered to WorkerReport facts")
        };
        if accepted == report_evidence && accepted_classification == classification {
            return Ok(());
        }
        return report_fact(
            store,
            config,
            request,
            ObservationFact::WorkerReportConflict {
                invocation_id: invocation.id.clone(),
                request_id: request.request_id.clone(),
                accepted_report: accepted,
                observed_report: report_evidence,
            },
            format!(
                "rec:{}:report-conflict:{}",
                request.request_id, invocation.id.0
            ),
            now_unix_seconds,
        );
    }
    let marker = report_body_digest_marker(&report_evidence);
    report_fact(
        store,
        config,
        request,
        ObservationFact::WorkerReport {
            invocation_id: invocation.id.clone(),
            request_id: request.request_id.clone(),
            classification,
            report: report_evidence,
            log: log_evidence,
        },
        format!("rec:{}:report:{}", request.request_id, marker),
        now_unix_seconds,
    )
}

fn report_body_digest_marker(evidence: &Option<WorkerReportEvidence>) -> String {
    evidence
        .as_ref()
        .map(|e| e.body_id.clone())
        .unwrap_or_else(|| "absent".to_string())
}

/// A collection row that fails sealed verification — whether at the
/// store's read-side integrity check or `record()`'s re-verify — is
/// the same corruption class a bad binding is: fence it durably
/// instead of faulting into the discarded report every pass, and
/// still resolve the report slot as `collection_invalid` so the
/// invocation leaves the pending-report set.
fn fence_corrupt_collection(
    store: &impl Store,
    config: &WorkloopConfig,
    request: &InvocationRequest,
    invocation: &Invocation,
    detail: &str,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<(), ExecError> {
    emit_fence(
        store,
        config,
        &request.request_id,
        RemoteFenceClass::RecordCorrupt,
        detail,
        now_unix_seconds,
        report,
    )?;
    emit_remote_report(
        store,
        config,
        request,
        invocation,
        ReportClassification::Invalid {
            reasons: vec!["collection_invalid".to_string()],
        },
        None,
        None,
        now_unix_seconds,
    )
}

/// Emit the terminal `WorkerReport` classification a durable
/// `invalid` collection resolves to — derived from durable state so
/// the committing pass and every later repair pass emit the
/// identical fact and `emit_remote_report`'s dedup replays it
/// silently. A report member the sealed row declares is evidence in
/// its own right: its bytes re-derive from the recorded `collect`
/// receipt's verbatim items, re-verify against the entry's content
/// digest, and must be what `collect_remote` actually retained — the
/// catalogue row for the bounded prefix's content id marks the member
/// evidence, so a reason sealed before any item read
/// (`limit_exceeded`) keeps its closed class instead of classifying
/// refused wire bytes — then classify under the request's recorded
/// binding exactly as `collect_items` classifies a `Collected` row's.
/// Only a worker's `failed`/`unavailable` report records its own
/// class over the sealed row (#641); a `success`/`negative` claim can
/// never upgrade produce the contract refused to adopt, so it falls
/// back to the collection's closed reason.
/// A `collection_incomplete` row that carried no report member is
/// `Absent`; a member whose bytes cannot be re-derived or were never
/// retained — no recorded receipt, a decoded body that fails the
/// sealed digest, no `present` catalogue row — keeps the collection's
/// closed reason. An invalid collection is never acknowledged and
/// never produces `Present` evidence
/// (`ExecutorCollectionState::Invalid`, contract §6).
#[allow(clippy::too_many_arguments)]
fn emit_terminal_collection_report(
    store: &impl Store,
    config: &WorkloopConfig,
    request: &InvocationRequest,
    invocation: &Invocation,
    collection: &ExecutorCollection,
    wire: &WorkerRequestV2,
    bodies: Option<&crate::bodies::BodyStore>,
    receipt: Option<&ExecutorReceiptV1>,
    member_dir: Option<&Path>,
    now_unix_seconds: i64,
    report: &mut ReconcileReport,
) -> Result<(), ExecError> {
    let record = match collection.record() {
        Ok(record) => record,
        Err(e) => {
            return fence_corrupt_collection(
                store,
                config,
                request,
                invocation,
                &format!("executor collection failed verification: {e}"),
                now_unix_seconds,
                report,
            );
        }
    };
    let reason = collection
        .invalid_reason
        .clone()
        .unwrap_or_else(|| "collection_invalid".to_string());
    // One collection member's retained evidence re-derived from the
    // recorded receipt — returned only when the decoded body
    // re-verifies against the sealed entry's declared digest AND the
    // bounded prefix the fact would reference is what `collect_remote`
    // actually retained in the catalogue. A reason the collection
    // sealed before any item body was read (`limit_exceeded`) retained
    // nothing, so the receipt's bytes are refused wire data — never a
    // classifiable claim, and a `body_id` that was never registered
    // would dangle as reclaimed evidence for every downstream read.
    let catalog = store.body_catalog();
    let member_bytes = |member: &str,
                        bound: u64|
     -> Result<Option<(Vec<u8>, WorkerReportEvidence)>, ExecError> {
        let Some(entry) = record
            .entries
            .iter()
            .find(|e| canonical_item_id(&e.item_id) == member)
        else {
            return Ok(None);
        };
        // The body re-derives from the receipt's inline member, or —
        // on the chunked-pull path whose receipts carry descriptors
        // only — from the finalized transfer dir's staged body
        // (#650): same digest verification below either way.
        let receipt_body = receipt
            .and_then(|r| r.result.get("items"))
            .and_then(|items| items.as_array())
            .and_then(|items| {
                items.iter().find(|i| {
                    i.get("item_id")
                        .and_then(|v| v.as_str())
                        .map(canonical_item_id)
                        == Some(member)
                })
            })
            .and_then(|item| item.get("data_b64"))
            .and_then(|v| v.as_str())
            .and_then(|s| base64_decode(s).ok());
        let Some(body) = receipt_body.or_else(|| {
            member_dir.and_then(|dir| {
                std::fs::read(crate::remote_transfer::item_path(dir, &entry.item_id)).ok()
            })
        }) else {
            return Ok(None);
        };
        if body.len() as u64 != entry.bytes || item_content_digest(&body) != entry.content_digest {
            return Ok(None);
        }
        // The retention shape `collect_remote` committed: the bounded
        // prefix under its CAS content id, honestly flagged.
        let kept = (bound as usize).min(body.len());
        let evidence = WorkerReportEvidence {
            body_id: crate::bodies::content_id(&body[..kept]),
            bytes: kept as u64,
            truncated: body.len() as u64 > bound,
        };
        let retained = catalog
            .body_entry(&evidence.body_id)?
            .is_some_and(|row| row.state == "present" && row.bytes == evidence.bytes);
        Ok(retained.then_some((body, evidence)))
    };
    let report_entry = record
        .entries
        .iter()
        .find(|e| canonical_item_id(&e.item_id) == "report");
    let report_member = member_bytes("report", wire.budget.max_report_bytes)?;
    let (classification, report_evidence) = match (report_entry, report_member) {
        (Some(_entry), Some((bytes, evidence))) => {
            // `inconclusive` claims judgment of the whole approved
            // set: resolve the set the request bound so coverage
            // coherence classifies at ingestion, not just at bind.
            let approved_set = match (bodies, &wire.task) {
                (Some(bodies), TaskBody::InvariantCheck { invariant_set, .. }) => {
                    crate::assessment_v2::resolve_invariant_set(store, bodies, invariant_set)?
                }
                _ => None,
            };
            let classified = classify_report(
                &bytes,
                &ReportBinding {
                    request_id: &request.request_id,
                    invocation_id: &invocation.id.0,
                    request_digest: &wire.request_digest,
                    role: wire.role.clone(),
                    invariant_set: approved_set.as_ref().map(|s| s.items.as_slice()),
                },
                wire.budget.max_report_bytes,
            );
            // Only the report's terminal classes may ride over the
            // collection's sealed verdict (#641): a `success`/
            // `negative` claim over an invalid collection is a rosy
            // claim against produce the contract never adopted, so it
            // falls back to the row's closed reason — while a
            // malformed report keeps its own `invalid` diagnosis.
            let classification = match classified.classification {
                failure @ ReportClassification::Failure { .. } => failure,
                ReportClassification::Unavailable => ReportClassification::Unavailable,
                ReportClassification::Invalid { reasons } => {
                    ReportClassification::Invalid { reasons }
                }
                _ => ReportClassification::Invalid {
                    reasons: vec![reason],
                },
            };
            (classification, Some(evidence))
        }
        (Some(_entry), None) => (
            ReportClassification::Invalid {
                reasons: vec![reason],
            },
            None,
        ),
        (None, _) if reason == "collection_incomplete" => (ReportClassification::Absent, None),
        (None, _) => (
            ReportClassification::Invalid {
                reasons: vec![reason],
            },
            None,
        ),
    };
    let log_evidence = member_bytes("log", wire.budget.max_log_bytes)?.map(|(_, e)| e);
    emit_remote_report(
        store,
        config,
        request,
        invocation,
        classification,
        report_evidence,
        log_evidence,
        now_unix_seconds,
    )
}

/// The items a `collected` receipt carried, staged into the
/// canonical transfer layout `collect_remote` reads. Item ids are
/// normalized from the endpoint's file-named vocabulary
/// (`report.json`, `objects.bundle`, ...) into the canonical set
/// (`report`, `export-bundle`, ...); content digests are re-verified
/// before a manifest is declared over them.
struct MaterializedCollection {
    manifest: ExecutorTransferV1,
    collection_id: String,
    /// The endpoint-declared collection digest — verified against
    /// the receipt's verbatim entries before it is accepted; the
    /// durable row carries it so `acknowledge` names the identity
    /// the endpoint recorded.
    collection_digest: String,
    /// The receipt's verbatim entry set — the set the declared
    /// digest covers, in the endpoint's own item-id/source
    /// vocabulary. The durable row stores these: the sealed record
    /// re-derives `collection_digest(&entries)` on read.
    entries: Vec<workloop_core::executor::CollectionEntry>,
    bodies: Vec<(String, Vec<u8>)>,
}

impl MaterializedCollection {
    fn item_body(&self, item_id: &str) -> Option<&[u8]> {
        self.bodies
            .iter()
            .find(|(id, _)| id == item_id)
            .map(|(_, body)| body.as_slice())
    }
}

/// The endpoint's file-named item ids → the canonical collection
/// item ids `collect_remote` declares.
fn canonical_item_id(endpoint_id: &str) -> &str {
    match endpoint_id {
        "report.json" | "report" => "report",
        "runtime.log" | "log" => "log",
        "handoff.json" | "handoff" => "handoff",
        "checkpoint.json" | "checkpoint" => "checkpoint",
        "objects.bundle" | "export-bundle" => "export-bundle",
        other => other,
    }
}

/// Why the receipt's inline items did not materialize — the same
/// split `collect_remote`'s `ProducedRefusal` keeps. `Invalid` names
/// the durable row's terminal closed reason — the declared item set
/// itself is refused; `Fault` is transient coordinator-side
/// infrastructure (staging io, local digest/manifest construction) —
/// retryable, never persisted as invalid evidence.
enum MaterializeRefusal {
    Invalid(&'static str),
    Fault(String),
}

fn materialize_receipt_items(
    transfer_dir: &Path,
    limits: &workloop_core::executor::ExecutorLimits,
    request_id: &str,
    receipt: &ExecutorReceiptV1,
) -> Result<MaterializedCollection, MaterializeRefusal> {
    let items = receipt
        .result
        .get("items")
        .and_then(|i| i.as_array())
        .cloned()
        .unwrap_or_default();
    if items.len() as u64 > limits.max_item_count {
        return Err(MaterializeRefusal::Invalid("limit_exceeded"));
    }
    let collection_id = receipt
        .result
        .get("collection_id")
        .and_then(|c| c.as_str())
        .unwrap_or(request_id)
        .to_string();
    let mut bodies: Vec<(String, Vec<u8>)> = Vec::new();
    let mut declared: Vec<TransferItemV1> = Vec::new();
    let mut entries: Vec<workloop_core::executor::CollectionEntry> = Vec::new();
    let mut total = 0u64;
    for item in &items {
        let endpoint_id = item
            .get("item_id")
            .and_then(|i| i.as_str())
            .ok_or(MaterializeRefusal::Invalid("collection_invalid"))?;
        let item_id = canonical_item_id(endpoint_id);
        let raw = item
            .get("data_b64")
            .and_then(|d| d.as_str())
            .ok_or(MaterializeRefusal::Invalid("collection_invalid"))?;
        let body =
            base64_decode(raw).map_err(|_| MaterializeRefusal::Invalid("collection_invalid"))?;
        total = total.saturating_add(body.len() as u64);
        if total > limits.max_output_bytes {
            return Err(MaterializeRefusal::Invalid("limit_exceeded"));
        }
        let digest = item_content_digest(&body);
        if item
            .get("content_digest")
            .or_else(|| item.get("digest"))
            .and_then(|d| d.as_str())
            .is_some_and(|d| d != digest)
        {
            return Err(MaterializeRefusal::Invalid("collection_invalid"));
        }
        let path = item
            .get("path")
            .and_then(|p| p.as_str())
            .unwrap_or(endpoint_id)
            .to_string();
        // The digest entries are the endpoint's own recipe inputs —
        // verbatim item id, byte count, content digest, and source —
        // so the declared collection digest re-verifies here before
        // it is trusted for the durable row's acknowledge binding.
        entries.push(workloop_core::executor::CollectionEntry {
            item_id: endpoint_id.to_string(),
            bytes: body.len() as u64,
            content_digest: digest.clone(),
            source: item
                .get("source")
                .and_then(|s| s.as_str())
                .unwrap_or("worker")
                .to_string(),
        });
        declared.push(TransferItemV1 {
            item_id: item_id.to_string(),
            path,
            bytes: body.len() as u64,
            digest,
        });
        bodies.push((item_id.to_string(), body));
    }
    let computed_digest = collection_digest(&entries)
        .map_err(|e| MaterializeRefusal::Fault(format!("collection digest: {e}")))?;
    let collection_digest = receipt
        .result
        .get("collection_digest")
        .and_then(|c| c.as_str())
        .unwrap_or_default()
        .to_string();
    if collection_digest != computed_digest {
        return Err(MaterializeRefusal::Invalid("collection_invalid"));
    }
    // Stage the bodies where `collect_remote`'s `verified_item`
    // reads them: `items/<item_file_name(id)>` per item.
    let items_dir = transfer_dir.join("items");
    std::fs::create_dir_all(&items_dir)
        .map_err(|e| MaterializeRefusal::Fault(format!("collection staging: {e}")))?;
    for (item_id, body) in &bodies {
        std::fs::write(
            crate::remote_transfer::item_path(transfer_dir, item_id),
            body,
        )
        .map_err(|e| MaterializeRefusal::Fault(format!("collection staging: {e}")))?;
    }
    let manifest = ExecutorTransferV1::declared(
        format!("tr-out-{request_id}"),
        &collection_id,
        PREPARE_CHUNK_BYTES,
        declared,
    )
    .map_err(|_| MaterializeRefusal::Invalid("collection_invalid"))?;
    Ok(MaterializedCollection {
        manifest,
        collection_id,
        collection_digest,
        entries,
        bodies,
    })
}

/// True when a `collected` receipt carries item descriptors only —
/// the chunked-pull `finalize` seal (#650), whose bodies live in the
/// coordinator's transfer store rather than inline `data_b64`.
fn receipt_is_transfer(receipt: &ExecutorReceiptV1) -> bool {
    receipt
        .result
        .get("items")
        .and_then(|i| i.as_array())
        .is_some_and(|items| items.iter().any(|i| i.get("data_b64").is_none()))
}

/// The finalized transfer dir a request's pulled collection staged
/// under — `None` when no collect transfer ever completed locally
/// (the inline path leaves none).
fn transfer_member_dir(env: &RemoteSweepEnv<'_>, request_id: &str) -> Option<PathBuf> {
    crate::remote_transfer::TransferStore::new(
        env.scratch_root
            .join("remote-collect-transfer")
            .join(crate::isolation::sanitize_key(request_id)),
    )
    .completed(&output_transfer_id(request_id))
}

/// Materialize a `collected` finalize receipt's items out of the
/// coordinator's finalized transfer store — the pull direction's
/// counterpart to `materialize_receipt_items` (#650). The declared
/// manifest and its per-item digests are the endpoint's own
/// commitment; the staged bodies already passed per-chunk and
/// whole-item verification, and each is re-digested here against the
/// receipt's verbatim descriptors before the canonical manifest
/// re-declares it under the normalized ids `collect_remote` reads.
fn materialize_transfer_items(
    transfer_dir: &Path,
    store_root: &Path,
    limits: &workloop_core::executor::ExecutorLimits,
    request_id: &str,
    receipt: &ExecutorReceiptV1,
) -> Result<MaterializedCollection, MaterializeRefusal> {
    let transfers = crate::remote_transfer::TransferStore::new(store_root.to_path_buf());
    let staged_manifest = transfers
        .manifest(&output_transfer_id(request_id))
        .map_err(|e| MaterializeRefusal::Fault(format!("collection transfer manifest: {e}")))?;
    let dir = transfers
        .finalize(&staged_manifest)
        .map_err(|e| MaterializeRefusal::Fault(format!("collection transfer finalize: {e}")))?;
    let items = receipt
        .result
        .get("items")
        .and_then(|i| i.as_array())
        .cloned()
        .unwrap_or_default();
    if items.len() as u64 > limits.max_item_count {
        return Err(MaterializeRefusal::Invalid("limit_exceeded"));
    }
    let collection_id = receipt
        .result
        .get("collection_id")
        .and_then(|c| c.as_str())
        .unwrap_or(request_id)
        .to_string();
    let mut bodies: Vec<(String, Vec<u8>)> = Vec::new();
    let mut declared: Vec<TransferItemV1> = Vec::new();
    let mut entries: Vec<workloop_core::executor::CollectionEntry> = Vec::new();
    let mut total = 0u64;
    for item in &items {
        let endpoint_id = item
            .get("item_id")
            .and_then(|i| i.as_str())
            .ok_or(MaterializeRefusal::Invalid("collection_invalid"))?;
        // The staged body is bound twice: the declared manifest's
        // item digest the endpoint committed, then the receipt's own
        // descriptor — both must name the same bytes.
        let Some(declared_item) = staged_manifest.item(endpoint_id) else {
            return Err(MaterializeRefusal::Invalid("collection_invalid"));
        };
        let body =
            std::fs::read(crate::remote_transfer::item_path(&dir, endpoint_id)).map_err(|e| {
                MaterializeRefusal::Fault(format!("staged collection body {endpoint_id:?}: {e}"))
            })?;
        total = total.saturating_add(body.len() as u64);
        if total > limits.max_output_bytes {
            return Err(MaterializeRefusal::Invalid("limit_exceeded"));
        }
        let digest = item_content_digest(&body);
        if body.len() as u64 != declared_item.bytes || digest != declared_item.digest {
            return Err(MaterializeRefusal::Invalid("collection_invalid"));
        }
        if item
            .get("content_digest")
            .and_then(|d| d.as_str())
            .is_some_and(|d| d != digest)
        {
            return Err(MaterializeRefusal::Invalid("collection_invalid"));
        }
        entries.push(workloop_core::executor::CollectionEntry {
            item_id: endpoint_id.to_string(),
            bytes: body.len() as u64,
            content_digest: digest.clone(),
            source: item
                .get("source")
                .and_then(|s| s.as_str())
                .unwrap_or("worker")
                .to_string(),
        });
        let item_id = canonical_item_id(endpoint_id);
        declared.push(TransferItemV1 {
            item_id: item_id.to_string(),
            path: endpoint_id.to_string(),
            bytes: body.len() as u64,
            digest,
        });
        bodies.push((item_id.to_string(), body));
    }
    let computed_digest = collection_digest(&entries)
        .map_err(|e| MaterializeRefusal::Fault(format!("collection digest: {e}")))?;
    let collection_digest = receipt
        .result
        .get("collection_digest")
        .and_then(|c| c.as_str())
        .unwrap_or_default()
        .to_string();
    if collection_digest != computed_digest {
        return Err(MaterializeRefusal::Invalid("collection_invalid"));
    }
    // Stage the bodies where `collect_remote`'s `verified_item`
    // reads them — `items/<item_file_name(canonical id)>` per item,
    // the same layout the inline arm writes.
    let items_dir = transfer_dir.join("items");
    std::fs::create_dir_all(&items_dir)
        .map_err(|e| MaterializeRefusal::Fault(format!("collection staging: {e}")))?;
    for (item_id, body) in &bodies {
        std::fs::write(
            crate::remote_transfer::item_path(transfer_dir, item_id),
            body,
        )
        .map_err(|e| MaterializeRefusal::Fault(format!("collection staging: {e}")))?;
    }
    let manifest = ExecutorTransferV1::declared(
        output_transfer_id(request_id),
        &collection_id,
        PREPARE_CHUNK_BYTES,
        declared,
    )
    .map_err(|_| MaterializeRefusal::Invalid("collection_invalid"))?;
    Ok(MaterializedCollection {
        manifest,
        collection_id,
        collection_digest,
        entries,
        bodies,
    })
}

// ---------------------------------------------------------------------
// Base64 (URL-safe, no padding) — the wire body encoding. Kept local:
// workloop-executor's `auth` helpers are a different crate's
// internals and the envelope grammar needs no shared code.
// ---------------------------------------------------------------------

fn base64_encode(bytes: &[u8]) -> String {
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

fn base64_decode(s: &str) -> Result<Vec<u8>, ()> {
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c).ok_or(())? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for case in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"the quick brown fox jumps over the lazy dog",
        ] {
            assert_eq!(base64_decode(&base64_encode(case)).unwrap(), case);
        }
        assert!(base64_decode("a").is_err());
        assert!(base64_decode("a=a!").is_err());
    }
}
