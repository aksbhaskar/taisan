//! The coordinator-side remote-verification drive (`#383`,
//! `docs/remote-executor.md` §5): a remote-pinned handoff's declared
//! verification argv runs on the bound remote executor as a
//! supervisor-authorized `verify` request — never the local runner,
//! never a Worker claim.
//!
//! One run covers one artifact's whole declared command set: the
//! staged `taisan.executor.verify-task/1` body seals the verification
//! identity (`verify/<artifact_id>[/<attempt>]`), the produced
//! commit, the argv, the declared environment, and the per-command
//! bounds; the produced object closure travels as a `source.bundle`
//! workspace item exactly like an Invocation dispatch's. Evidence
//! returns inside the `collected` receipt as `verification.json`, a
//! `verify-result/1` body whose own digests re-verify at record time.
//!
//! The durable `verification_runs` row is the run's ledger — the
//! executor operation tables are Worker-request territory
//! (`executor_bindings.request_id` foreign-keys `invocation_requests`),
//! so the run row records the sealed digests, the phase the drive
//! reached, the durable stop intent, and the collected evidence.
//! Minted operations are re-derivable from the row: each op of a kind
//! mints under a monotonic ordinal persisted in the run's detail
//! before it is sent, so a crash mid-drive replays without minting a
//! conflicting command under a spent operation id.
//!
//! Invariants this module holds:
//!
//! - **Placement is the row's pin.** A remote-pinned artifact never
//!   verifies locally; the drive answers to the endpoint the run was
//!   bound to — a different configured endpoint descriptor leaves the
//!   run pending, never retargets it.
//! - **Resume only under the bound incarnation.** A session whose
//!   responder incarnation differs from the recorded one means the
//!   endpoint restarted — the run marks `lost` (a possibly-live
//!   verifier's evidence is never adopted) and a fresh attempt mints
//!   under a new verification identity, bounded by
//!   [`MAX_VERIFY_ATTEMPTS`].
//! - **No release without proof.** Collection requires a `stopped`
//!   receipt whose proof names the bound incarnation; `running`,
//!   `exited`, `unknown`, and transport faults defer the pass.
//! - **Evidence binds before it records.** `verification.json`
//!   re-parses and re-binds verification id, artifact, produced
//!   commit, command-set digest, and the declared environment — a
//!   mismatch refuses the collection and records nothing.
//! - **Inconclusive stays honest.** Refused, lost, interrupted, or
//!   evidence-less requirements keep an `Inconclusive` record — a
//!   bound marker, never a fabricated environment digest — and a
//!   bounded retry mints a fresh attempt identity.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use workloop_core::domain::{ArtifactHandoff, VerificationOutcome, VerificationResult};
use workloop_core::executor::{
    CollectionEntry, ExecutorBindingFields, ExecutorChunkV1, ExecutorHelloReplyV1, ExecutorLimits,
    ExecutorReceiptV1, ExecutorTransferV1, HandoffRepository, MAX_COMMAND_BYTES,
    MAX_VERIFY_COMMANDS, MAX_VERIFY_TASK_BYTES, OperationKind, TransferItemV1,
    VerificationRunRecord, VerifyBounds, VerifyResultV1, VerifyTaskEnvironment, VerifyTaskV1,
    collection_digest, executor_canonical_json, input_transfer_id, item_content_digest,
    launch_config_digest, request_collection_id, verify_command_set_digest,
};
use workloop_core::placement::{BoundEndpoint, PlacementTarget};
use workloop_core::store::{Effect, Store, StoreError};
use workloop_core::worker_v2::WorkerRequestV2;

use crate::handoff::{
    self, HandoffError, HandoffLayout, HandoffSeed, artifact_ref, placement_bound_marker,
};
use crate::remote_dispatch::{RemoteDispatch, RemoteDispatchError};
use crate::remote_reconcile::{
    CHUNKED_COLLECT_CAPABILITY, CHUNKED_PREPARE_CAPABILITY, RemoteTransport, deadline_payload,
    mint_command, receipt_reason,
};
use crate::remote_transfer::{TransferBound, TransferError, TransferStore, item_path};

/// The total remote run attempts one artifact's verification admits —
/// a fresh attempt mints only when the previous run is terminal
/// (`refused`/`lost`) or acknowledged with unsettled requirements.
/// Retries beyond the bound leave the pending marker standing: the
/// requirement stays unproven rather than retrying forever.
const MAX_VERIFY_ATTEMPTS: usize = 3;
/// The stop grace the minted verify launch config grants — the same
/// bounded escalation window the Invocation dispatch declares.
const VERIFY_STOP_GRACE_MS: u64 = 5_000;
/// Margin beyond the per-command timeouts the run deadline carries —
/// staging, workspace construction, and collection time.
const VERIFY_RUN_MARGIN_SECONDS: i64 = 120;
/// The staged `verification.json` collection item id.
const VERIFICATION_JSON_ITEM: &str = "verification.json";
/// A sanity bound on transfer legs one pass issues — far past any
/// legitimate manifest (the declared input/output bound over the
/// chunk size), so reaching it means a misbehaving peer's answers
/// never advanced the journaled position.
const MAX_TRANSFER_LEGS_PER_PASS: usize = 4096;

/// The wired remote-verification drive carried on the handoff layout:
/// present exactly when the placement policy pins verification remote
/// and a remote dispatch port is configured. `None` keeps the
/// recorded deferral — remote-pending markers stand with no drive.
pub struct RemoteVerifyDrive {
    /// The session factory — the same port Invocation dispatch uses.
    pub port: std::sync::Arc<dyn RemoteDispatch>,
    /// The verification executor descriptor the run binds — the
    /// placement policy's endpoint, pinned when the row bound remote.
    pub endpoint: BoundEndpoint,
    /// The remote launch limits every minted command binds.
    pub limits: ExecutorLimits,
    /// Coordinator scratch root the source bundle stages under.
    pub scratch_root: PathBuf,
    /// The isolation profile id the task's environment declares — the
    /// coordinator's honest expectation; the endpoint refuses a task
    /// naming a profile it does not run.
    pub profile_id: String,
}

impl Clone for RemoteVerifyDrive {
    fn clone(&self) -> Self {
        Self {
            port: self.port.clone(),
            endpoint: self.endpoint.clone(),
            limits: self.limits.clone(),
            scratch_root: self.scratch_root.clone(),
            profile_id: self.profile_id.clone(),
        }
    }
}

impl std::fmt::Debug for RemoteVerifyDrive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteVerifyDrive")
            .field("endpoint_id", &self.endpoint.endpoint_id)
            .field("profile_id", &self.profile_id)
            .finish_non_exhaustive()
    }
}

/// The milestone state the run row's `detail` carries while the drive
/// is live: the staged `prepared_id`, the proving receipt a collect
/// must name, the collection identity an acknowledge must name, the
/// per-kind mint ordinals (persisted before send so a crash never
/// re-mints a spent operation id), and the sealed per-command bounds a
/// resumed run must re-derive byte-identically. Terminal phases reuse
/// `note` for the bounded refusal/loss reason.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct RunDetail {
    prepared_id: Option<String>,
    stop_receipt: Option<String>,
    collection_id: Option<String>,
    op_counts: BTreeMap<String, u64>,
    timeout_ms: u64,
    output_cap: u64,
    note: Option<String>,
    /// The recorded refusal is deterministic — a retried attempt
    /// derives the identical task and refuses identically, so the
    /// drive never spends another attempt identity on it.
    #[serde(default)]
    deterministic_refusal: bool,
    /// The endpoint's journaled per-item position mid chunked
    /// prepare: the `pending` answer's `next_offset` for the item the
    /// leg covered — the resume cursor a later pass continues from
    /// instead of re-sending landed bytes.
    #[serde(default)]
    prepare_offsets: BTreeMap<String, u64>,
    /// A chunked collect pull is in flight — later passes skip the
    /// bare `collect` probe and resume the pull directly, since the
    /// bare answer (`incomplete`/`limit_exceeded`) only re-engages
    /// the same pull anyway.
    #[serde(default)]
    collect_pull: bool,
}

impl RunDetail {
    fn decode(raw: Option<&str>) -> Self {
        raw.and_then(|d| serde_json::from_str(d).ok())
            .unwrap_or_default()
    }
}

/// One staged input body — the verify task or the produced object
/// closure — carried to the endpoint either inline (`data_b64`
/// inside one `MAX_COMMAND_BYTES` command) or as a chunked
/// `ExecutorTransferV1` manifest item.
struct StagedItem {
    item_id: &'static str,
    path: &'static str,
    body: Vec<u8>,
}

/// The inputs one run attempt is minted from — everything a resumed
/// `bound` run re-derives byte-identically.
struct RunMaterial {
    task: VerifyTaskV1,
    launch_config: Value,
    items: Vec<StagedItem>,
}

/// The material build's two outcomes: the sealed staging inputs, or a
/// deterministic refusal — a task the validator declines (a spent
/// bound zeroes the per-command timeout) or a bundle over the
/// inline-item bound re-derives identically on every attempt, so the
/// refusal mints terminal rather than faulting the pass.
enum Material {
    Ready(RunMaterial),
    Refused {
        task: VerifyTaskV1,
        launch_config: Value,
        reason: String,
    },
}

/// Drive remote verification for one remote-pinned acknowledged
/// handoff: resume the in-flight run or mint the next attempt, then
/// advance it as far as this pass can — bind → prepare → start →
/// observe → collect → record → acknowledge. A transport fault or an
/// unproven answer leaves the run in its recorded phase for the next
/// pass; a terminal `refused`/`lost` run records bounded `Inconclusive`
/// evidence for every still-unsettled requirement.
///
/// Callers hold the pass-level markers: requirements without terminal
/// evidence already carry their remote-pending marker, so an
/// unsettled requirement is never silent while the drive waits on
/// remote progress.
#[allow(clippy::too_many_arguments)]
pub fn drive(
    store: &impl Store,
    layout: &HandoffLayout,
    remote: &RemoteVerifyDrive,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    recorded: &HashMap<String, VerificationResult>,
    now_unix_seconds: i64,
) -> Result<(), HandoffError> {
    let Some(produced) = handoff.produced.clone() else {
        return Ok(());
    };
    let argv_set = &seed.verification_argv;
    // An empty declared set settles nothing — no requirement exists
    // to refuse. A non-empty declaration the wire schema can never
    // validate (an argv over the element bound, an element over the
    // string bound, a set over the command bound) fails
    // `VerifyTaskV1::validate` at mint and lands as a deterministic
    // terminal refusal — never a silent re-index of honest entries,
    // never a requirement left pending forever.
    if argv_set.is_empty() {
        return Ok(());
    }
    // The drive answers to the executor the handoff row pinned —
    // never the live configuration. A config reload naming a
    // different endpoint leaves every run pending: the live-run check
    // below already refuses resumption, and the same pin gates the
    // mint path so a fresh attempt can never bind the reloaded
    // endpoint (and terminated markers keep naming the pinned one).
    if handoff.verification_placement.as_ref().is_some_and(|pin| {
        pin.target != PlacementTarget::Remote || pin.executor != remote.endpoint.endpoint_id
    }) {
        return Ok(());
    }
    // Every requirement already carrying terminal evidence for this
    // argv and produced commit is final — the drive owes nothing.
    let unsettled: Vec<usize> = (0..argv_set.len())
        .filter(|i| {
            let requirement = format!("verification_argv[{i}]");
            !recorded.get(&requirement).is_some_and(|r| {
                matches!(
                    r.result,
                    VerificationOutcome::Pass | VerificationOutcome::Fail
                ) && r.argv == argv_set[*i]
                    && r.produced == produced
            })
        })
        .collect();
    if unsettled.is_empty() {
        return Ok(());
    }

    let mut runs = store.transact(|tx| tx.verification_runs_for_artifact(&handoff.artifact_id))?;
    runs.sort_by_key(|r| r.updated_seq);
    let live = runs.last().filter(|r| !is_terminal(&r.phase)).cloned();

    // A run bound to a different endpoint descriptor than the
    // configured verification executor can never be resumed — the
    // recorded identity refuses retargeting. The run stays pending.
    if let Some(run) = &live
        && run.endpoint_id != remote.endpoint.endpoint_id
    {
        return Ok(());
    }
    if live.is_none() && runs.len() >= MAX_VERIFY_ATTEMPTS {
        return Ok(());
    }
    // A recorded deterministic refusal is durable knowledge under
    // the material rules that wrote it — but the staged-input
    // surface has since grown a chunked path, so the verdict is
    // re-derived before another pass stands down on it: if the next
    // attempt's material still refuses deterministically, no attempt
    // identity is spent; if it now builds, the fresh attempt mints
    // below under its own verification identity.
    if live.is_none()
        && runs.last().is_some_and(|r| {
            r.phase == "refused" && RunDetail::decode(r.detail.as_deref()).deterministic_refusal
        })
        && matches!(
            attempt_material(
                store,
                remote,
                layout,
                handoff,
                seed,
                argv_set,
                &produced,
                runs.len(),
                now_unix_seconds,
            )?
            .material,
            Material::Refused { .. }
        )
    {
        return Ok(());
    }

    let mut transport = match remote
        .port
        .session(&remote.endpoint, now_unix_seconds.saturating_mul(1000))
    {
        Ok(t) => t,
        Err(RemoteDispatchError::Unavailable { detail })
        | Err(RemoteDispatchError::Fault(detail)) => {
            return Err(HandoffError::Transport(format!(
                "remote verification session: {detail}"
            )));
        }
    };

    // A live run resumed under a foreign incarnation: the endpoint
    // restarted and the bound verifier's fate is unproven — the run
    // is lost; nothing it might have produced is ever adopted.
    let mut run = match live {
        Some(mut run) if transport.session_incarnation() != run.bound_incarnation_id => {
            let mut detail = RunDetail::decode(run.detail.as_deref());
            detail.note = Some(format!(
                "bound incarnation {} no longer answers",
                run.bound_incarnation_id
            ));
            run.phase = "lost".into();
            persist_run(store, &mut run, &detail)?;
            record_terminal_inconclusive(
                store,
                remote,
                handoff,
                argv_set,
                &produced,
                recorded,
                "remote run lost: bound endpoint incarnation no longer answers",
            )?;
            if runs.len() >= MAX_VERIFY_ATTEMPTS {
                return Ok(());
            }
            match mint_run(
                store,
                remote,
                layout,
                handoff,
                seed,
                argv_set,
                &produced,
                runs.len(),
                transport.as_mut(),
                now_unix_seconds,
            )? {
                Some(run) => run,
                None => return Ok(()),
            }
        }
        Some(run) => run,
        None => match mint_run(
            store,
            remote,
            layout,
            handoff,
            seed,
            argv_set,
            &produced,
            runs.len(),
            transport.as_mut(),
            now_unix_seconds,
        )? {
            Some(run) => run,
            None => return Ok(()),
        },
    };

    // A bounded refusal at mint (an oversized source bundle) leaves a
    // terminal row and no wire traffic — land the terminated-unproven
    // evidence over the pending markers and stop.
    if is_terminal(&run.phase) {
        let detail = RunDetail::decode(run.detail.as_deref());
        record_terminal_inconclusive(
            store,
            remote,
            handoff,
            argv_set,
            &produced,
            recorded,
            detail.note.as_deref().unwrap_or("remote run refused"),
        )?;
        return Ok(());
    }

    drive_run(
        store,
        remote,
        transport.as_mut(),
        layout,
        handoff,
        seed,
        &mut run,
        recorded,
        now_unix_seconds,
    )
}

fn is_terminal(phase: &str) -> bool {
    matches!(phase, "refused" | "lost" | "acknowledged")
}

/// Mint the next attempt's durable run row: the verify task, the
/// sealed launch config, the staged source bundle, and the `bound`
/// record committed before any operation exists. `attempt` is the
/// count of prior runs — the verification identity derives it, so a
/// lost run's retry never reuses a spent request id.
/// The identity, deadline, and staged material one attempt
/// re-derives — shared by the bound-row mint and the
/// deterministic-refusal probe so a re-derived attempt is judged by
/// the identical inputs it would mint under.
struct AttemptMaterial {
    verification_id: String,
    deadline: i64,
    material: Material,
}

#[allow(clippy::too_many_arguments)]
fn attempt_material(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    argv_set: &[Vec<String>],
    produced: &str,
    attempt: usize,
    now_unix_seconds: i64,
) -> Result<AttemptMaterial, HandoffError> {
    let verification_id = if attempt == 0 {
        format!("verify/{}", handoff.artifact_id)
    } else {
        format!("verify/{}/{attempt}", handoff.artifact_id)
    };
    let (timeout, output_cap) =
        handoff::verification_bounds(store, &handoff.artifact_id, now_unix_seconds)?;
    let (wire_deadline, repository) = request_anchor(store, handoff)?;
    // The run's absolute deadline: the wire request's own deadline
    // when the body carries one, else the per-command bounds summed
    // with the staging margin — each attempt binds its own budget
    // fresh, never refunding a spent one.
    let needed = timeout.as_secs() as i64 * argv_set.len() as i64 + VERIFY_RUN_MARGIN_SECONDS;
    let deadline = match wire_deadline {
        Some(wire) => wire.min(now_unix_seconds + needed),
        None => now_unix_seconds + needed,
    };
    let material = build_material(
        remote,
        layout,
        handoff,
        seed,
        argv_set,
        produced,
        &verification_id,
        repository,
        (timeout, output_cap),
        deadline,
    )?;
    Ok(AttemptMaterial {
        verification_id,
        deadline,
        material,
    })
}

#[allow(clippy::too_many_arguments)]
fn mint_run(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    argv_set: &[Vec<String>],
    produced: &str,
    attempt: usize,
    transport: &mut dyn RemoteTransport,
    now_unix_seconds: i64,
) -> Result<Option<VerificationRunRecord>, HandoffError> {
    let attempt_inputs = attempt_material(
        store,
        remote,
        layout,
        handoff,
        seed,
        argv_set,
        produced,
        attempt,
        now_unix_seconds,
    )?;
    let verification_id = attempt_inputs.verification_id;
    let deadline = attempt_inputs.deadline;
    let material = attempt_inputs.material;
    let (task, launch_config, refusal) = match material {
        Material::Ready(m) => (m.task, m.launch_config, None),
        Material::Refused {
            task,
            launch_config,
            reason,
        } => (task, launch_config, Some(reason)),
    };
    let canonical_config = executor_canonical_json(&launch_config)
        .map_err(|e| HandoffError::Transport(format!("launch config: {e}")))?;
    let capabilities_digest =
        ExecutorHelloReplyV1::capabilities_digest_of(transport.capabilities())
            .map_err(|e| HandoffError::Transport(format!("capabilities digest: {e}")))?;
    let detail = RunDetail {
        timeout_ms: task.bounds.per_command_timeout_ms,
        output_cap: task.bounds.output_cap_bytes,
        note: refusal.clone(),
        // A material refusal derives identically on every attempt —
        // the refusal is durable knowledge, not a retryable fault.
        deterministic_refusal: refusal.is_some(),
        ..RunDetail::default()
    };
    let mut run = VerificationRunRecord {
        verification_id,
        artifact_id: handoff.artifact_id.clone(),
        endpoint_id: remote.endpoint.endpoint_id.clone(),
        bound_incarnation_id: transport.session_incarnation().to_string(),
        endpoint_identity_digest: remote.endpoint.expected_identity_digest.clone(),
        protocol_version: transport.protocol_version().to_string(),
        capabilities_digest,
        launch_config_digest: launch_config_digest(&canonical_config),
        request_digest: task
            .digest()
            .map_err(|e| HandoffError::Transport(format!("task digest: {e}")))?,
        deadline_unix_seconds: deadline,
        // A bounded refusal mints terminal: no operation is ever
        // issued, the durable row records why, and the caller lands
        // the terminated-unproven evidence.
        phase: if refusal.is_some() {
            "refused".into()
        } else {
            "bound".into()
        },
        stop_intent: false,
        collection_body: None,
        collection_digest: None,
        detail: None,
        updated_seq: 0,
    };
    // The bound row commits before the first operation mints — the
    // sealed digests are what every later command derives from.
    match store.transact(|tx| {
        run.updated_seq = tx.alloc_seq()?;
        run.detail = Some(
            serde_json::to_string(&detail).map_err(|_| StoreError::Internal {
                detail: "run detail cannot serialize".into(),
            })?,
        );
        tx.apply(&Effect::UpsertVerificationRun {
            run: run.clone(),
            expected_seq: 0,
        })
    }) {
        // A concurrent supervisor minted first — resume theirs.
        Err(StoreError::ConstraintConflict { .. }) => {
            Ok(store.transact(|tx| tx.verification_run(&run.verification_id))?)
        }
        other => Ok(other.map(|_| Some(run))?),
    }
}

/// The task + launch config + staged items one attempt mints —
/// deterministic for one (verification identity, handoff, seed,
/// bounds, deadline) tuple so a resumed `bound` run rebuilds the
/// byte-identical payload.
#[allow(clippy::too_many_arguments)]
fn build_material(
    remote: &RemoteVerifyDrive,
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    argv_set: &[Vec<String>],
    produced: &str,
    verification_id: &str,
    repository: HandoffRepository,
    bounds: (Duration, u64),
    deadline_unix_seconds: i64,
) -> Result<Material, HandoffError> {
    let egress_hosts = declared_egress(seed);
    let task = VerifyTaskV1 {
        format_version: workloop_core::executor::VERIFY_TASK_V1_FORMAT.into(),
        verification_id: verification_id.to_string(),
        artifact_id: handoff.artifact_id.clone(),
        repository,
        base_commit: handoff.base.clone(),
        produced_commit: produced.to_string(),
        argv: argv_set.to_vec(),
        environment: VerifyTaskEnvironment {
            profile_id: remote.profile_id.to_string(),
            egress_hosts,
        },
        bounds: VerifyBounds {
            per_command_timeout_ms: bounds.0.as_millis() as u64,
            output_cap_bytes: bounds.1,
        },
    };

    let launch_config = json!({
        "profile_id": remote.profile_id,
        // The verify workspace is endpoint-built from the staged
        // object closure — the verifier needs a writable tree for
        // build outputs; the read-only grant would demand a
        // capability the honest descriptor never requires.
        "workspace_grant": "writable",
        "workspace_git": true,
        "work_id": handoff.work_id.0,
        "deadline_unix_seconds": deadline_unix_seconds,
        "stop_grace_ms": VERIFY_STOP_GRACE_MS,
        "limits": {
            "max_input_bytes": remote.limits.max_input_bytes,
            "max_output_bytes": remote.limits.max_output_bytes,
            "max_item_count": remote.limits.max_item_count,
            "operation_timeout_ms": remote.limits.operation_timeout_ms,
        },
        "required_capabilities": ["artifact_verification"],
        "runtime_auth_mount": false,
    });

    // A task the validator declines is a deterministic refusal — a
    // spent request deadline zeroes the per-command bound, and any
    // declaration outside the wire bounds (an over-long element or
    // identity, an over-sized argv or command set, a malformed egress
    // host) lands here too. The refusal mints terminal instead of
    // faulting the pass: no retry repairs a bound that can only
    // shrink further.
    if let Err(e) = task.validate() {
        return Ok(Material::Refused {
            task,
            launch_config,
            reason: format!("verify task refused: {e}"),
        });
    }

    // A shape-valid task can still exceed the canonical wire bound —
    // the prepare frame must carry it inline beside the bundle inside
    // one MAX_COMMAND_BYTES command. Same deterministic-refusal
    // treatment: a send that can never succeed spends no retry loop.
    let task_bytes = task
        .to_canonical_bytes()
        .map_err(|e| HandoffError::Transport(format!("verify task: {e}")))?;
    if task_bytes.len() as u64 > MAX_VERIFY_TASK_BYTES {
        return Ok(Material::Refused {
            task,
            launch_config,
            reason: format!(
                "verify task {} bytes exceeds the {MAX_VERIFY_TASK_BYTES}-byte canonical bound",
                task_bytes.len()
            ),
        });
    }

    // The produced object closure: one bundle pinning the artifact
    // ref the produced commit is acknowledged under — the endpoint
    // verifies the bundle, imports the pinned commit, and checks it
    // out detached. The declared input bound is checked on the
    // staged file before a single byte is read: an input no
    // staging path can ever carry refuses deterministically rather
    // than reading unbounded bytes.
    let bundle_path = stage_source_bundle(layout, handoff, produced, verification_id)?;
    let bundle_bytes = std::fs::metadata(&bundle_path)?.len();
    let total = task_bytes.len() as u64 + bundle_bytes;
    if total > remote.limits.max_input_bytes {
        return Ok(Material::Refused {
            task,
            launch_config,
            reason: format!(
                "staged input {total} bytes (task {} + bundle {bundle_bytes}) exceeds the declared input bound {}",
                task_bytes.len(),
                remote.limits.max_input_bytes
            ),
        });
    }
    let bundle = std::fs::read(&bundle_path)?;
    let items = vec![
        StagedItem {
            item_id: crate::remote_export::REQUEST_ITEM,
            path: crate::remote_export::REQUEST_PATH,
            body: task_bytes,
        },
        StagedItem {
            item_id: crate::remote_export::SOURCE_ITEM,
            path: crate::remote_export::SOURCE_PATH,
            body: bundle,
        },
    ];
    Ok(Material::Ready(RunMaterial {
        task,
        launch_config,
        items,
    }))
}

/// The normalized egress host set the task declares — lowercased and
/// deduplicated, the same set `record_evidence` re-binds the reported
/// environment against.
fn declared_egress(seed: &HandoffSeed) -> Vec<String> {
    seed.verification_egress_hosts
        .iter()
        .map(|h| h.to_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The v2 request body's wire deadline and repository identity — the
/// same immutable anchors `verification_bounds` reads. A v1 artifact
/// carries neither: the deadline is unbounded and the repository
/// identity is the local artifact store's own.
fn request_anchor(
    store: &impl Store,
    handoff: &ArtifactHandoff,
) -> Result<(Option<i64>, HandoffRepository), HandoffError> {
    let local = HandoffRepository {
        host: "local".into(),
        repository: handoff.artifact_id.clone(),
    };
    let body = store.transact(|tx| tx.worker_request_body(&handoff.request_id))?;
    let Some(body) = body else {
        return Ok((None, local));
    };
    let req = WorkerRequestV2::parse(&body.canonical_body).map_err(|e| StoreError::Internal {
        detail: format!("worker request body unreadable: {e}"),
    })?;
    Ok((
        Some(req.budget.deadline_unix_seconds),
        HandoffRepository {
            host: req.repository.host.clone(),
            repository: req.repository.repository.clone(),
        },
    ))
}

/// `git bundle create` over the artifact ref inside the installation
/// repository — the produced commit's full reachable history under
/// the ref name the endpoint resolves. Staged under a deterministic
/// per-attempt path so a crashed mint reuses the exact bytes; the
/// caller bounds and reads the file itself.
fn stage_source_bundle(
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    produced: &str,
    verification_id: &str,
) -> Result<PathBuf, HandoffError> {
    let reference = artifact_ref(&handoff.artifact_id);
    let resolved = handoff::git(&layout.repository, &["rev-parse", "--verify", &reference])?;
    if resolved != produced {
        return Err(HandoffError::Transport(format!(
            "ref {reference} resolves {resolved}, not {produced}"
        )));
    }
    let dir = layout.out_root.join("remote-verify");
    std::fs::create_dir_all(&dir)?;
    let bundle = dir.join(format!(
        "{}.bundle",
        crate::isolation::sanitize_key(verification_id)
    ));
    if !bundle.exists() {
        handoff::git(
            &layout.repository,
            &[
                "bundle",
                "create",
                bundle.to_str().unwrap_or_default(),
                &reference,
            ],
        )?;
    }
    Ok(bundle)
}

/// The `ExecutorBindingFields` shape a mint derives from — the run
/// row's sealed identity: a verify request's `invocation_id` is the
/// verification identity itself (no Invocation exists for it).
fn fields_for(
    run: &VerificationRunRecord,
    endpoint: &BoundEndpoint,
    limits: &ExecutorLimits,
) -> ExecutorBindingFields {
    ExecutorBindingFields {
        installation_id: endpoint.installation_id.clone(),
        endpoint_id: run.endpoint_id.clone(),
        endpoint_identity_digest: run.endpoint_identity_digest.clone(),
        bound_incarnation_id: run.bound_incarnation_id.clone(),
        protocol_version: run.protocol_version.clone(),
        capabilities_digest: run.capabilities_digest.clone(),
        launch_config_digest: run.launch_config_digest.clone(),
        request_id: run.verification_id.clone(),
        invocation_id: run.verification_id.clone(),
        request_digest: run.request_digest.clone(),
        deadline_unix_ms: run.deadline_unix_seconds.saturating_mul(1000),
        limits: limits.clone(),
    }
}

/// Write the run row: detail serialized, fresh seq, compare-and-set on
/// the seq the caller last persisted at — a concurrent supervisor's
/// write conflicts instead of silently regressing.
fn persist_run(
    store: &impl Store,
    run: &mut VerificationRunRecord,
    detail: &RunDetail,
) -> Result<(), HandoffError> {
    let expected = run.updated_seq;
    let mut next = run.clone();
    next.detail = Some(
        serde_json::to_string(detail)
            .map_err(|_| HandoffError::Transport("run detail cannot serialize".into()))?,
    );
    store.transact(|tx| {
        next.updated_seq = tx.alloc_seq()?;
        tx.apply(&Effect::UpsertVerificationRun {
            run: next.clone(),
            expected_seq: expected,
        })
    })?;
    run.updated_seq = next.updated_seq;
    run.detail = next.detail;
    Ok(())
}

/// Persist the mint ordinal for one operation kind before the command
/// it numbers is sent — the run row's copy of persist-before-send. A
/// transport fault leaves no answer: the run stays in its phase and
/// the next pass mints the following ordinal, whose fresh operation
/// id the endpoint answers fresh — never a conflicting replay.
#[allow(clippy::too_many_arguments)]
fn mint_and_issue(
    store: &impl Store,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    kind: OperationKind,
    payload: Value,
) -> Result<Option<ExecutorReceiptV1>, HandoffError> {
    let ordinal = *detail
        .op_counts
        .entry(kind.as_str().to_string())
        .or_insert(0);
    let command = mint_command(fields, kind, ordinal as usize, payload)
        .map_err(|e| HandoffError::Transport(format!("{e:?}")))?;
    *detail
        .op_counts
        .entry(kind.as_str().to_string())
        .or_insert(0) += 1;
    persist_run(store, run, detail)?;
    match transport.issue_recorded(&command) {
        Ok(receipt) => Ok(Some(receipt)),
        Err(_) => Ok(None),
    }
}

fn receipt_status(receipt: &ExecutorReceiptV1) -> String {
    receipt
        .result
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("unknown")
        .to_string()
}

/// Whether a `stopped` receipt's proof names the run's bound
/// incarnation — the only release the verification reservation admits.
fn proof_binds(receipt: &ExecutorReceiptV1, bound_incarnation_id: &str) -> bool {
    receipt
        .result
        .get("proof")
        .and_then(|p| p.get("incarnation_id"))
        .and_then(|i| i.as_str())
        == Some(bound_incarnation_id)
}

/// One bounded drive pass over a live run — advances phases until a
/// remote answer leaves the drive waiting (running/exited/unknown/
/// transport fault), terminal, or complete.
#[allow(clippy::too_many_arguments)]
fn drive_run(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    transport: &mut dyn RemoteTransport,
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    run: &mut VerificationRunRecord,
    recorded: &HashMap<String, VerificationResult>,
    now_unix_seconds: i64,
) -> Result<(), HandoffError> {
    let fields = fields_for(run, &remote.endpoint, &remote.limits);
    let mut detail = RunDetail::decode(run.detail.as_deref());
    let produced = handoff.produced.clone().unwrap_or_default();
    // At most this many stage advances per pass — a fresh observe
    // mint per pass keeps a long verifier's polling bounded.
    for _ in 0..16 {
        match run.phase.as_str() {
            // A run whose deadline elapsed before the remote run ever
            // started refuses outright — a persistently faulting
            // endpoint can hold `bound`/`prepared` no longer than the
            // authorized window.
            "bound" | "prepared" if now_unix_seconds >= run.deadline_unix_seconds => {
                return terminal_refused(
                    store,
                    remote,
                    run,
                    &mut detail,
                    handoff,
                    &seed.verification_argv,
                    recorded,
                    "verification deadline elapsed before the remote run started",
                );
            }
            "bound" => {
                // Rebuild the staged material byte-identically: the
                // sealed bounds live in the run's detail and the
                // sealed deadline on the row, so a resumed prepare is
                // the same payload a crash interrupted.
                let (_, repository) = request_anchor(store, handoff)?;
                let material = build_material(
                    remote,
                    layout,
                    handoff,
                    seed,
                    &seed.verification_argv,
                    &produced,
                    &run.verification_id,
                    repository,
                    (Duration::from_millis(detail.timeout_ms), detail.output_cap),
                    run.deadline_unix_seconds,
                )?;
                let material = match material {
                    Material::Ready(m) => m,
                    Material::Refused { reason, .. } => {
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            &reason,
                        );
                    }
                };
                if material
                    .task
                    .digest()
                    .map_err(|e| HandoffError::Transport(format!("task digest: {e}")))?
                    != run.request_digest
                {
                    run.phase = "lost".into();
                    detail.note = Some("rebuilt task no longer matches the sealed digest".into());
                    persist_run(store, run, &detail)?;
                    continue;
                }
                let mut payload = deadline_payload(&fields, now_unix_seconds);
                payload["launch_config"] = material.launch_config.clone();
                payload["launch_config_digest"] = json!(run.launch_config_digest);
                // The inline-vs-chunked decision is priced from the
                // staged byte counts before any wire shape is built:
                // the canonical command is strictly larger than the
                // raw bodies it base64-encodes, so a raw total past
                // the frame bound can only ride the transfer legs —
                // materializing the oversized inline shape just to
                // measure it would hold several hundred MB for a
                // `max_input_bytes`-sized closure on every pass.
                let raw_items: u64 = material.items.iter().map(|i| i.body.len() as u64).sum();
                // The inline prepare stays the wire shape whenever the
                // sealed command fits one `MAX_COMMAND_BYTES` frame —
                // byte-identical to the pre-transfer path. Past the
                // bound the staged items ride the §6 transfer legs
                // instead (#658): the same declare → chunk×N →
                // finalize sequence Invocation dispatch drives, the
                // endpoint's journaled store resuming exactly where a
                // faulted pass left off.
                let chunked = raw_items > MAX_COMMAND_BYTES || {
                    payload["items"] = Value::Array(inline_items(&material));
                    mint_command(
                        &fields,
                        OperationKind::Prepare,
                        detail
                            .op_counts
                            .get(OperationKind::Prepare.as_str())
                            .copied()
                            .unwrap_or(0) as usize,
                        payload.clone(),
                    )
                    .map_err(|e| HandoffError::Transport(format!("{e:?}")))?
                    .to_canonical_bytes()
                    .map_err(|e| HandoffError::Transport(format!("prepare command: {e}")))?
                    .len() as u64
                        > MAX_COMMAND_BYTES
                };
                if chunked {
                    // The chunked sequence is the endpoint's declared
                    // mechanism — an endpoint that only speaks the
                    // inline shape refuses the attempt before any
                    // transfer leg mints, the same terminal verdict
                    // the inline bound itself was.
                    if !transport
                        .capabilities()
                        .iter()
                        .any(|c| c == CHUNKED_PREPARE_CAPABILITY)
                    {
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            "staged input exceeds the inline prepare bound and the endpoint does not declare chunked_prepare",
                        );
                    }
                    match drive_prepare_transfer(
                        store,
                        run,
                        &mut detail,
                        transport,
                        &fields,
                        &material,
                        now_unix_seconds,
                    )? {
                        PrepareLeg::Prepared { prepared_id } => {
                            detail.prepared_id = prepared_id;
                            run.phase = "prepared".into();
                            persist_run(store, run, &detail)?;
                        }
                        PrepareLeg::Refused { reason } => {
                            return terminal_refused(
                                store,
                                remote,
                                run,
                                &mut detail,
                                handoff,
                                &seed.verification_argv,
                                recorded,
                                &reason,
                            );
                        }
                        PrepareLeg::Pending => return Ok(()),
                    }
                    continue;
                }
                let Some(receipt) = mint_and_issue(
                    store,
                    run,
                    &mut detail,
                    transport,
                    &fields,
                    OperationKind::Prepare,
                    payload,
                )?
                else {
                    return Ok(());
                };
                match receipt_status(&receipt).as_str() {
                    "prepared" => {
                        detail.prepared_id = receipt
                            .result
                            .get("prepared_id")
                            .and_then(|p| p.as_str())
                            .map(str::to_string);
                        run.phase = "prepared".into();
                        persist_run(store, run, &detail)?;
                    }
                    "refused" => {
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            &receipt_reason(Some(&receipt)),
                        );
                    }
                    _ => return Ok(()),
                }
            }
            "prepared" => {
                let mut payload = deadline_payload(&fields, now_unix_seconds);
                payload["prepared_id"] = json!(
                    detail
                        .prepared_id
                        .clone()
                        .unwrap_or_else(|| format!("prep-{}", &run.request_digest[..16]))
                );
                payload["launch_config_digest"] = json!(run.launch_config_digest);
                let Some(receipt) = mint_and_issue(
                    store,
                    run,
                    &mut detail,
                    transport,
                    &fields,
                    OperationKind::Start,
                    payload,
                )?
                else {
                    return Ok(());
                };
                match receipt_status(&receipt).as_str() {
                    "started" => {
                        run.phase = "started".into();
                        persist_run(store, run, &detail)?;
                    }
                    "known_not_started" | "refused" => {
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            &receipt_reason(Some(&receipt)),
                        );
                    }
                    _ => return Ok(()),
                }
            }
            "started" | "stopping" => {
                if detail.stop_receipt.is_none() {
                    // A spent deadline commits a durable stop intent —
                    // the endpoint's own sweep SIGKILLs on its clock
                    // either way; the intent makes the stop
                    // authorized, never resumed.
                    if run.phase == "started" && now_unix_seconds >= run.deadline_unix_seconds {
                        run.stop_intent = true;
                        run.phase = "stopping".into();
                        persist_run(store, run, &detail)?;
                        continue;
                    }
                    let kind = if run.phase == "stopping"
                        && detail.op_counts.get("request_stop").copied().unwrap_or(0) == 0
                    {
                        OperationKind::RequestStop
                    } else {
                        OperationKind::Observe
                    };
                    let payload = deadline_payload(&fields, now_unix_seconds);
                    let Some(receipt) =
                        mint_and_issue(store, run, &mut detail, transport, &fields, kind, payload)?
                    else {
                        return Ok(());
                    };
                    if receipt_status(&receipt) == "stopped"
                        && proof_binds(&receipt, &run.bound_incarnation_id)
                    {
                        detail.stop_receipt = Some(receipt.receipt_digest.clone());
                        persist_run(store, run, &detail)?;
                    } else {
                        // running / exited / unknown / foreign proof —
                        // nothing proven, nothing released.
                        return Ok(());
                    }
                }
                // Stop proof held — the collect tail (bare probe or
                // §6 pull) is budgeted inside the run's deadline:
                // VERIFY_RUN_MARGIN_SECONDS prices staging and
                // collection into it, so a spent deadline with the
                // body still outstanding refuses rather than waiting
                // on sessions that may never arrive.
                if now_unix_seconds >= run.deadline_unix_seconds {
                    return terminal_refused(
                        store,
                        remote,
                        run,
                        &mut detail,
                        handoff,
                        &seed.verification_argv,
                        recorded,
                        "verification deadline elapsed with the collection still outstanding",
                    );
                }
                // Collect is authorized by the proving receipt's
                // digest. A pull in flight skips the bare probe and
                // resumes directly: the bare answer it would get is
                // the `incomplete`/`limit_exceeded` that engaged the
                // pull in the first place.
                let receipt = if detail.collect_pull {
                    None
                } else {
                    let mut payload = deadline_payload(&fields, now_unix_seconds);
                    payload["stop_proof_receipt"] = json!(detail.stop_receipt);
                    mint_and_issue(
                        store,
                        run,
                        &mut detail,
                        transport,
                        &fields,
                        OperationKind::Collect,
                        payload,
                    )?
                };
                let Some(receipt) = receipt else {
                    match drive_collect_pull(
                        store,
                        remote,
                        run,
                        &mut detail,
                        transport,
                        &fields,
                        now_unix_seconds,
                    )? {
                        CollectLeg::Collected => continue,
                        CollectLeg::Refused { reason } => {
                            return terminal_refused(
                                store,
                                remote,
                                run,
                                &mut detail,
                                handoff,
                                &seed.verification_argv,
                                recorded,
                                &reason,
                            );
                        }
                        CollectLeg::Pending => return Ok(()),
                    }
                };
                match receipt_status(&receipt).as_str() {
                    "collected" => {
                        let body = match evidence_body(&receipt) {
                            Some(body) => body,
                            None => {
                                return terminal_refused(
                                    store,
                                    remote,
                                    run,
                                    &mut detail,
                                    handoff,
                                    &seed.verification_argv,
                                    recorded,
                                    "collected set lacks verification.json",
                                );
                            }
                        };
                        run.collection_body = Some(body);
                        detail.collection_id = receipt
                            .result
                            .get("collection_id")
                            .and_then(|c| c.as_str())
                            .map(str::to_string);
                        run.collection_digest = receipt
                            .result
                            .get("collection_digest")
                            .and_then(|c| c.as_str())
                            .map(str::to_string);
                        run.phase = "collected".into();
                        persist_run(store, run, &detail)?;
                    }
                    "incomplete" => {
                        // An over-budget collection is only
                        // undeliverable inline: an endpoint
                        // advertising `chunked_collect` serves it over
                        // the §6 pull (#650) instead of sealing the
                        // refusal.
                        if receipt_reason(Some(&receipt)) == "limit_exceeded"
                            && transport
                                .capabilities()
                                .iter()
                                .any(|c| c == CHUNKED_COLLECT_CAPABILITY)
                        {
                            detail.collect_pull = true;
                            match drive_collect_pull(
                                store,
                                remote,
                                run,
                                &mut detail,
                                transport,
                                &fields,
                                now_unix_seconds,
                            )? {
                                CollectLeg::Collected => continue,
                                CollectLeg::Refused { reason } => {
                                    return terminal_refused(
                                        store,
                                        remote,
                                        run,
                                        &mut detail,
                                        handoff,
                                        &seed.verification_argv,
                                        recorded,
                                        &reason,
                                    );
                                }
                                CollectLeg::Pending => return Ok(()),
                            }
                        }
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            &receipt_reason(Some(&receipt)),
                        );
                    }
                    "invalid" => {
                        return terminal_refused(
                            store,
                            remote,
                            run,
                            &mut detail,
                            handoff,
                            &seed.verification_argv,
                            recorded,
                            &receipt_reason(Some(&receipt)),
                        );
                    }
                    _ => return Ok(()),
                }
            }
            "collected" => {
                // Evidence is durable — derive the requirement rows
                // before the acknowledge tombstone lands so a crash
                // re-derives from the recorded body, never a
                // re-collection.
                if !record_evidence(
                    store,
                    remote,
                    run,
                    &mut detail,
                    handoff,
                    seed,
                    &seed.verification_argv,
                    recorded,
                )? {
                    return Ok(());
                }
                let mut payload = deadline_payload(&fields, now_unix_seconds);
                payload["collection_id"] = json!(detail.collection_id);
                payload["collection_digest"] = json!(run.collection_digest);
                let Some(receipt) = mint_and_issue(
                    store,
                    run,
                    &mut detail,
                    transport,
                    &fields,
                    OperationKind::Acknowledge,
                    payload,
                )?
                else {
                    return Ok(());
                };
                match receipt_status(&receipt).as_str() {
                    "acknowledged" => {
                        run.phase = "acknowledged".into();
                        persist_run(store, run, &detail)?;
                        return Ok(());
                    }
                    // A conflict or unknown answer keeps the run
                    // collected — the acknowledge replays next pass.
                    _ => return Ok(()),
                }
            }
            _ => return Ok(()),
        }
    }
    Ok(())
}

/// The staged items in their inline wire shape — `data_b64` bodies
/// inside the prepare payload's `items` array, the exact members the
/// pre-transfer prepare carried.
fn inline_items(material: &RunMaterial) -> Vec<Value> {
    material
        .items
        .iter()
        .map(|i| {
            json!({
                "item_id": i.item_id,
                "dest": if i.item_id == crate::remote_export::REQUEST_ITEM {
                    "request"
                } else {
                    "workspace"
                },
                "path": i.path,
                "digest": item_content_digest(&i.body),
                "bytes": i.body.len(),
                "data_b64": base64_encode(&i.body),
            })
        })
        .collect()
}

/// The declared input transfer the staged items ride when the inline
/// command cannot carry them: `tr-in-`/collection identities derive
/// from the verification identity — safe inside the transfer-id
/// grammar even though `verify/...` request ids carry `/` (#658).
fn prepare_manifest(run: &VerificationRunRecord, material: &RunMaterial) -> ExecutorTransferV1 {
    ExecutorTransferV1::declared(
        input_transfer_id(&run.verification_id),
        request_collection_id(&run.verification_id),
        crate::remote_driver::PREPARE_CHUNK_BYTES,
        material
            .items
            .iter()
            .map(|i| TransferItemV1 {
                item_id: i.item_id.into(),
                path: i.path.into(),
                bytes: i.body.len() as u64,
                digest: item_content_digest(&i.body),
            })
            .collect(),
    )
    .expect("staged items always declare a valid transfer manifest")
}

/// One chunked prepare's outcome for this pass: the staged tree
/// committed (`prepared`), a terminal typed refusal, or an
/// unproven/deferred answer the next pass resumes from.
enum PrepareLeg {
    Prepared { prepared_id: Option<String> },
    Refused { reason: String },
    Pending,
}

/// Drive the §6 `declare → chunk×N → finalize` sequence carrying the
/// staged inputs — the same mechanism Invocation dispatch uses
/// (#642), minted as `Prepare` operations under the run's ordinal
/// ledger. The endpoint's journaled store is the resume authority:
/// `detail.prepare_offsets` mirrors each item's acknowledged position
/// so a faulted pass re-sends only what the journal lacks, and an
/// endpoint answer reporting a position behind the cursor resyncs the
/// cursor rather than faulting the pass.
fn drive_prepare_transfer(
    store: &impl Store,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    material: &RunMaterial,
    now_unix_seconds: i64,
) -> Result<PrepareLeg, HandoffError> {
    let manifest = prepare_manifest(run, material);
    let manifest_json = serde_json::to_value(&manifest)
        .map_err(|e| HandoffError::Transport(format!("transfer manifest: {e}")))?;

    // declare — the journaled position the endpoint already holds
    // replays as `pending`; a `prepared` verdict is the bound-request
    // shortcut answering for a committed request.
    let mut legs = 0usize;
    match issue_prepare_leg(
        store,
        run,
        detail,
        transport,
        fields,
        material,
        &manifest,
        now_unix_seconds,
        json!({"phase": "declare", "manifest": manifest_json}),
    )? {
        LegAnswer::Prepared { prepared_id } => return Ok(PrepareLeg::Prepared { prepared_id }),
        LegAnswer::Refused { reason } => return Ok(PrepareLeg::Refused { reason }),
        LegAnswer::Pending => return Ok(PrepareLeg::Pending),
        LegAnswer::At { .. } | LegAnswer::Staged => {}
    }
    legs += 1;

    // chunks — per-item cursors resume at the position the endpoint
    // last acknowledged; an answer behind the cursor rewinds it (the
    // endpoint's journal is authoritative), an answer past it skips
    // landed bytes.
    for item in &material.items {
        loop {
            let staged = detail
                .prepare_offsets
                .get(item.item_id)
                .copied()
                .unwrap_or(0);
            if staged >= item.body.len() as u64 {
                break;
            }
            if legs >= MAX_TRANSFER_LEGS_PER_PASS {
                return Ok(PrepareLeg::Pending);
            }
            let end = (staged + manifest.chunk_size).min(item.body.len() as u64);
            let body = &item.body[staged as usize..end as usize];
            let chunk = ExecutorChunkV1::new(
                manifest.transfer_id.clone(),
                manifest.collection_id.clone(),
                item.item_id,
                staged,
                body,
            );
            let transfer = json!({
                "phase": "chunk",
                "chunk": serde_json::to_value(&chunk)
                    .map_err(|e| HandoffError::Transport(format!("chunk header: {e}")))?,
                "data_b64": base64_encode(body),
            });
            match issue_prepare_leg(
                store,
                run,
                detail,
                transport,
                fields,
                material,
                &manifest,
                now_unix_seconds,
                transfer,
            )? {
                LegAnswer::Prepared { prepared_id } => {
                    return Ok(PrepareLeg::Prepared { prepared_id });
                }
                LegAnswer::Refused { reason } => return Ok(PrepareLeg::Refused { reason }),
                // A chunk answer without the journaled position is the
                // wire's unproven outcome — the pass defers rather
                // than re-sending a leg the endpoint may have
                // sequenced.
                LegAnswer::Pending | LegAnswer::Staged => return Ok(PrepareLeg::Pending),
                LegAnswer::At { next_offset } => {
                    legs += 1;
                    detail
                        .prepare_offsets
                        .insert(item.item_id.to_string(), next_offset);
                }
            }
        }
    }

    // finalize — the endpoint commits the declared manifest into the
    // same prepared tree the inline path produces.
    if legs >= MAX_TRANSFER_LEGS_PER_PASS {
        return Ok(PrepareLeg::Pending);
    }
    match issue_prepare_leg(
        store,
        run,
        detail,
        transport,
        fields,
        material,
        &manifest,
        now_unix_seconds,
        json!({"phase": "finalize", "manifest": manifest_json}),
    )? {
        LegAnswer::Prepared { prepared_id } => Ok(PrepareLeg::Prepared { prepared_id }),
        LegAnswer::Refused { reason } => Ok(PrepareLeg::Refused { reason }),
        LegAnswer::Pending | LegAnswer::Staged | LegAnswer::At { .. } => Ok(PrepareLeg::Pending),
    }
}

/// Mint and issue one chunked-prepare leg under the run's `Prepare`
/// ordinal ledger — the declared envelope members the inline prepare
/// carries (`launch_config`/`launch_config_digest`/deadline) plus the
/// `transfer` frame, so the endpoint validates the same binding a
/// bare prepare names.
#[allow(clippy::too_many_arguments)]
fn issue_prepare_leg(
    store: &impl Store,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    material: &RunMaterial,
    manifest: &ExecutorTransferV1,
    now_unix_seconds: i64,
    transfer: Value,
) -> Result<LegAnswer, HandoffError> {
    let mut payload = deadline_payload(fields, now_unix_seconds);
    payload["launch_config"] = material.launch_config.clone();
    payload["launch_config_digest"] = json!(run.launch_config_digest);
    payload["transfer"] = transfer;
    let Some(receipt) = mint_and_issue(
        store,
        run,
        detail,
        transport,
        fields,
        OperationKind::Prepare,
        payload,
    )?
    else {
        return Ok(LegAnswer::Pending);
    };
    Ok(leg_answer(&receipt, manifest))
}

/// A `pending` receipt's journaled position for the leg's item, or
/// the terminal answer the leg carried — `pending` without an
/// attached position is the declare leg's progress signal.
enum LegAnswer {
    /// `pending`, no per-item position to apply (declare replay).
    Staged,
    /// `pending` reporting the journaled end for the leg's item.
    At {
        next_offset: u64,
    },
    Prepared {
        prepared_id: Option<String>,
    },
    Refused {
        reason: String,
    },
    /// Transport fault or an unproven status — the pass defers.
    Pending,
}

/// Classify one transfer leg's receipt: `pending` answers carry the
/// endpoint's journaled position (validated against the leg's own
/// transfer id), `prepared` commits, `refused` is the typed terminal
/// verdict, anything else is unproven.
fn leg_answer(receipt: &ExecutorReceiptV1, manifest: &ExecutorTransferV1) -> LegAnswer {
    match receipt_status(receipt).as_str() {
        "pending" => {
            if receipt.result.get("transfer_id").and_then(|t| t.as_str())
                != Some(manifest.transfer_id.as_str())
            {
                return LegAnswer::Pending;
            }
            match receipt.result.get("next_offset").and_then(|n| n.as_u64()) {
                Some(next_offset) => LegAnswer::At { next_offset },
                None => LegAnswer::Staged,
            }
        }
        "prepared" => LegAnswer::Prepared {
            prepared_id: receipt
                .result
                .get("prepared_id")
                .and_then(|p| p.as_str())
                .map(str::to_string),
        },
        "refused" => LegAnswer::Refused {
            reason: receipt_reason(Some(receipt)),
        },
        _ => LegAnswer::Pending,
    }
}

/// One chunked collect pull's outcome for this pass.
enum CollectLeg {
    Collected,
    Refused { reason: String },
    Pending,
}

/// Drive the §6 `declare → chunk×N → finalize` pull the endpoint
/// serves an over-inline collection under (#650): `Collect`
/// operations minted under the run's ordinal ledger, staged bodies
/// journaled into the coordinator's own transfer store so a faulted
/// pull re-serves nothing. The finalize `collected` receipt's
/// descriptors re-verify against the staged bytes before any evidence
/// lands — the same binding the inline arm's `data_b64` bodies carry.
#[allow(clippy::too_many_arguments)]
fn drive_collect_pull(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    now_unix_seconds: i64,
) -> Result<CollectLeg, HandoffError> {
    // Capability honesty is per session, not per pull (#650): both
    // entries into a recorded pull — the persisted `collect_pull`
    // resume and the faulted bare probe's fallback — re-check the
    // live session before any leg mints, so a session that does not
    // declare `chunked_collect` never sees a `transfer` member. The
    // pull stays open: a later capable session resumes it from the
    // journaled position, and the run's deadline bounds the wait.
    if !transport
        .capabilities()
        .iter()
        .any(|c| c == CHUNKED_COLLECT_CAPABILITY)
    {
        return Ok(CollectLeg::Pending);
    }
    let store_root = remote
        .scratch_root
        .join("remote-collect-transfer")
        .join(crate::isolation::sanitize_key(&run.verification_id));
    let transfers = TransferStore::new(store_root);
    let bound = TransferBound::output(&remote.limits);
    let stop_receipt = detail.stop_receipt.clone();

    // declare — the endpoint commits (or replays) its durable
    // collection and names the manifest its retained bodies serve
    // under; the coordinator's store journals what the pull still
    // owes.
    let Some(receipt) = issue_collect_leg(
        store,
        run,
        detail,
        transport,
        fields,
        stop_receipt.clone(),
        now_unix_seconds,
        json!({"phase": "declare"}),
    )?
    else {
        return Ok(CollectLeg::Pending);
    };
    let status = receipt_status(&receipt);
    if status != "pending" {
        return Ok(collect_leg_refusal(&receipt, &status));
    }
    let manifest = receipt
        .result
        .get("manifest")
        .and_then(|m| serde_json::to_vec(m).ok())
        .and_then(|raw| ExecutorTransferV1::parse(&raw).ok());
    let Some(manifest) = manifest else {
        return Ok(CollectLeg::Refused {
            reason: "declare receipt carries no parseable manifest".into(),
        });
    };
    let mut progress: BTreeMap<String, u64> = match transfers.declare(&manifest, &bound) {
        Ok(progress) => progress.into_iter().collect(),
        Err(TransferError::ConflictingReplay { detail: d }) => {
            return Ok(CollectLeg::Refused {
                reason: format!("collection transfer conflicts: {d}"),
            });
        }
        Err(TransferError::LimitExceeded { detail: d }) => {
            return Ok(CollectLeg::Refused {
                reason: format!("limit_exceeded: {d}"),
            });
        }
        Err(e) => {
            return Ok(CollectLeg::Refused {
                reason: format!("collection transfer declare: {e}"),
            });
        }
    };

    // chunks — only the ranges the coordinator's journal still owes.
    let mut legs = 1usize;
    for item in &manifest.items {
        loop {
            let staged = progress.get(&item.item_id).copied().unwrap_or(0);
            if staged >= item.bytes {
                break;
            }
            if legs >= MAX_TRANSFER_LEGS_PER_PASS {
                return Ok(CollectLeg::Pending);
            }
            let want = (item.bytes - staged).min(manifest.chunk_size);
            let Some(receipt) = issue_collect_leg(
                store,
                run,
                detail,
                transport,
                fields,
                stop_receipt.clone(),
                now_unix_seconds,
                json!({
                    "phase": "chunk",
                    "transfer_id": manifest.transfer_id,
                    "collection_id": manifest.collection_id,
                    "item_id": item.item_id,
                    "offset": staged,
                    "bytes": want,
                }),
            )?
            else {
                return Ok(CollectLeg::Pending);
            };
            let status = receipt_status(&receipt);
            if status != "pending" {
                return Ok(collect_leg_refusal(&receipt, &status));
            }
            // The served header names the slice this leg requested —
            // anything else is the wire's unproven outcome.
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
                return Ok(CollectLeg::Pending);
            };
            if chunk.item_id != item.item_id || chunk.offset != staged {
                return Ok(CollectLeg::Pending);
            }
            match transfers.accept_chunk(&manifest, &bound, &chunk, &body) {
                Ok(crate::remote_transfer::ChunkOutcome::Accepted { next_offset })
                | Ok(crate::remote_transfer::ChunkOutcome::Replayed { next_offset })
                | Err(TransferError::OutOfOrder { next_offset }) => {
                    progress.insert(item.item_id.clone(), next_offset);
                    legs += 1;
                }
                // Served bytes that fail the declared descriptor are
                // the endpoint's own evidence refusing the manifest —
                // `collection_invalid`, the same verdict an inline
                // digest mismatch carries.
                Err(TransferError::DigestMismatch { .. }) | Err(TransferError::Foreign { .. }) => {
                    return Ok(CollectLeg::Refused {
                        reason: "collection_invalid".into(),
                    });
                }
                Err(TransferError::ConflictingReplay { detail: d }) => {
                    return Ok(CollectLeg::Refused {
                        reason: format!("collection transfer conflicts: {d}"),
                    });
                }
                Err(TransferError::LimitExceeded { detail: d }) => {
                    return Ok(CollectLeg::Refused {
                        reason: format!("limit_exceeded: {d}"),
                    });
                }
                Err(_) => {
                    return Ok(CollectLeg::Pending);
                }
            }
        }
    }

    // finalize — local verification runs before the sealing op:
    // every declared item whole and re-digesting to the manifest.
    let staged_dir = match transfers.finalize(&manifest) {
        Ok(dir) => dir,
        // The whole set landed but fails its declared digests — the
        // endpoint's retained bodies refuse the manifest the declare
        // leg named; `collection_invalid`, never evidence.
        Err(TransferError::DigestMismatch { .. })
        | Err(TransferError::ConflictingReplay { .. }) => {
            return Ok(CollectLeg::Refused {
                reason: "collection_invalid".into(),
            });
        }
        Err(TransferError::LimitExceeded { detail: d }) => {
            return Ok(CollectLeg::Refused {
                reason: format!("limit_exceeded: {d}"),
            });
        }
        Err(_) => return Ok(CollectLeg::Pending),
    };
    let manifest_json = serde_json::to_value(&manifest)
        .map_err(|e| HandoffError::Transport(format!("transfer manifest: {e}")))?;
    let Some(receipt) = issue_collect_leg(
        store,
        run,
        detail,
        transport,
        fields,
        stop_receipt.clone(),
        now_unix_seconds,
        json!({"phase": "finalize", "manifest": manifest_json}),
    )?
    else {
        return Ok(CollectLeg::Pending);
    };
    let status = receipt_status(&receipt);
    if status != "collected" {
        return Ok(collect_leg_refusal(&receipt, &status));
    }
    match verified_collect_bodies(&receipt, &manifest, &staged_dir, remote) {
        Ok(bodies) => {
            let Some((_, body)) = bodies.iter().find(|(id, _)| id == VERIFICATION_JSON_ITEM) else {
                return Ok(CollectLeg::Refused {
                    reason: "collected set lacks verification.json".into(),
                });
            };
            run.collection_body = Some(body.clone());
            detail.collect_pull = false;
            detail.collection_id = receipt
                .result
                .get("collection_id")
                .and_then(|c| c.as_str())
                .map(str::to_string);
            run.collection_digest = receipt
                .result
                .get("collection_digest")
                .and_then(|c| c.as_str())
                .map(str::to_string);
            run.phase = "collected".into();
            persist_run(store, run, detail)?;
            Ok(CollectLeg::Collected)
        }
        Err(reason) => Ok(CollectLeg::Refused { reason }),
    }
}

/// Mint and issue one chunked-collect leg under the run's `Collect`
/// ordinal ledger — the proving receipt the bare collect carries
/// plus the `transfer` frame, so the endpoint validates the same
/// stop-proof binding.
#[allow(clippy::too_many_arguments)]
fn issue_collect_leg(
    store: &impl Store,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    transport: &mut dyn RemoteTransport,
    fields: &ExecutorBindingFields,
    stop_receipt: Option<String>,
    now_unix_seconds: i64,
    transfer: Value,
) -> Result<Option<ExecutorReceiptV1>, HandoffError> {
    let mut payload = deadline_payload(fields, now_unix_seconds);
    payload["stop_proof_receipt"] = json!(stop_receipt);
    payload["transfer"] = transfer;
    mint_and_issue(
        store,
        run,
        detail,
        transport,
        fields,
        OperationKind::Collect,
        payload,
    )
}

/// A non-`pending`/`collected` leg answer mapped to the pull's
/// outcome: the endpoint's typed `incomplete`/`invalid` are terminal
/// refusals; `unknown` and anything else is the wire's unproven
/// answer the next pass re-drives.
fn collect_leg_refusal(receipt: &ExecutorReceiptV1, status: &str) -> CollectLeg {
    match status {
        "incomplete" | "invalid" | "refused" | "conflict" => CollectLeg::Refused {
            reason: receipt_reason(Some(receipt)),
        },
        _ => CollectLeg::Pending,
    }
}

/// The staged bodies a finalize `collected` receipt names — each
/// re-digested against the manifest's declared descriptor, the
/// receipt's own `content_digest`, and the receipt's
/// `collection_digest` over the whole set. A body that fails any
/// binding is `collection_invalid`, never evidence.
fn verified_collect_bodies(
    receipt: &ExecutorReceiptV1,
    manifest: &ExecutorTransferV1,
    dir: &Path,
    remote: &RemoteVerifyDrive,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let items = receipt
        .result
        .get("items")
        .and_then(|i| i.as_array())
        .cloned()
        .unwrap_or_default();
    if items.len() as u64 > remote.limits.max_item_count {
        return Err("limit_exceeded".into());
    }
    let mut bodies = Vec::with_capacity(items.len());
    let mut entries = Vec::with_capacity(items.len());
    let mut total = 0u64;
    for item in &items {
        let item_id = item
            .get("item_id")
            .and_then(|i| i.as_str())
            .ok_or_else(|| "collection_invalid".to_string())?;
        let Some(declared) = manifest.item(item_id) else {
            return Err("collection_invalid".into());
        };
        let body = std::fs::read(item_path(dir, item_id))
            .map_err(|e| format!("staged collection body {item_id:?}: {e}"))?;
        total = total.saturating_add(body.len() as u64);
        if total > remote.limits.max_output_bytes {
            return Err("limit_exceeded".into());
        }
        let digest = item_content_digest(&body);
        if body.len() as u64 != declared.bytes || digest != declared.digest {
            return Err("collection_invalid".into());
        }
        if item
            .get("content_digest")
            .and_then(|d| d.as_str())
            .is_some_and(|d| d != digest)
        {
            return Err("collection_invalid".into());
        }
        entries.push(CollectionEntry {
            item_id: item_id.to_string(),
            bytes: body.len() as u64,
            content_digest: digest,
            source: item
                .get("source")
                .and_then(|s| s.as_str())
                .unwrap_or("out")
                .to_string(),
        });
        bodies.push((item_id.to_string(), body));
    }
    let computed = collection_digest(&entries).map_err(|e| format!("collection digest: {e}"))?;
    let named = receipt
        .result
        .get("collection_digest")
        .and_then(|c| c.as_str())
        .unwrap_or_default();
    if computed != named {
        return Err("collection_invalid".into());
    }
    Ok(bodies)
}

/// The `verification.json` member body inside a `collected` receipt's
/// inline items.
fn evidence_body(receipt: &ExecutorReceiptV1) -> Option<Vec<u8>> {
    let items = receipt.result.get("items")?.as_array()?;
    for item in items {
        if item.get("item_id").and_then(|i| i.as_str()) != Some(VERIFICATION_JSON_ITEM) {
            continue;
        }
        let encoded = item.get("data_b64").and_then(|d| d.as_str())?;
        return base64_decode(encoded).ok();
    }
    None
}

/// Derive the `VerificationResult` rows a `collected` run owes:
/// re-parse the recorded evidence, re-bind it to the sealed run, and
/// upsert one row per finished command whose requirement slot is not
/// already terminal. `false` means the evidence could not bind — the
/// run is marked `refused` and the drive stops.
#[allow(clippy::too_many_arguments)]
fn record_evidence(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
    argv_set: &[Vec<String>],
    recorded: &HashMap<String, VerificationResult>,
) -> Result<bool, HandoffError> {
    let Some(body) = &run.collection_body else {
        return Ok(true);
    };
    let parsed = VerifyResultV1::parse(body, MAX_VERIFY_COMMANDS as u64).map_err(|e| {
        HandoffError::Transport(format!("recorded verify evidence unreadable: {e}"))
    })?;
    let produced = handoff.produced.clone().unwrap_or_default();
    let (_, repository) = request_anchor(store, handoff)?;
    let egress_hosts = declared_egress(seed);
    // The whole-task binding: identity, artifact, produced commit,
    // the exact repository, the sealed command set, and the declared
    // environment — profile id, the enforced egress set, and an
    // honest enforcement label. A forged or drifted field binds
    // nothing.
    let command_set = verify_command_set_digest(argv_set)
        .map_err(|e| HandoffError::Transport(format!("command set digest: {e}")))?;
    if parsed.verification_id != run.verification_id
        || parsed.artifact_id != run.artifact_id
        || parsed.repository != repository
        || parsed.produced_commit != produced
        || parsed.command_set_digest != command_set
        || parsed.environment.profile_id != remote.profile_id
        || parsed.environment.egress_hosts != egress_hosts
        || !matches!(
            parsed.environment.enforcement.as_str(),
            "contained" | "hygiene"
        )
        || parsed.results.len() > argv_set.len()
        || parsed
            .results
            .iter()
            .enumerate()
            .any(|(i, e)| e.argv != argv_set[i])
    {
        detail.note = Some("collected evidence does not bind the sealed run".into());
        run.phase = "refused".into();
        persist_run(store, run, detail)?;
        record_terminal_inconclusive(
            store,
            remote,
            handoff,
            argv_set,
            &produced,
            recorded,
            "remote evidence did not bind the sealed verification run",
        )?;
        return Ok(false);
    }
    for (i, evidence) in parsed.results.iter().enumerate() {
        let requirement = format!("verification_argv[{i}]");
        let (outcome, output) = match evidence.outcome.as_str() {
            "pass" => (VerificationOutcome::Pass, evidence.output_tail.clone()),
            "fail" => (VerificationOutcome::Fail, evidence.output_tail.clone()),
            _ => (
                VerificationOutcome::Inconclusive,
                if evidence.detail.is_empty() {
                    evidence.output_tail.clone()
                } else {
                    format!("{}\n{}", evidence.detail, evidence.output_tail)
                },
            ),
        };
        // A recorded terminal result for this argv and produced is
        // final — remote evidence never rewrites it — and an
        // identical row already landed by a faulted pass is a replay,
        // never a second evidence record.
        if recorded.get(&requirement).is_some_and(|r| {
            r.argv == argv_set[i]
                && r.produced == produced
                && (matches!(
                    r.result,
                    VerificationOutcome::Pass | VerificationOutcome::Fail
                ) || (r.environment_digest == parsed.environment_digest
                    && r.result == outcome
                    && r.output == output))
        }) {
            continue;
        }
        let mut result = VerificationResult {
            id: String::new(),
            artifact_id: run.artifact_id.clone(),
            requirement,
            argv: argv_set[i].clone(),
            produced: produced.clone(),
            environment_digest: parsed.environment_digest.clone(),
            result: outcome,
            output,
            recorded_seq: 0,
        };
        store.transact(|tx| {
            result.recorded_seq = tx.alloc_seq()?;
            result.id = tx.alloc_id("verify")?;
            tx.apply(&Effect::InsertVerificationResult {
                result: result.clone(),
            })
        })?;
    }
    Ok(true)
}

/// Terminal refusal/loss: the run goes terminal and every still-
/// unsettled requirement records one bounded `Inconclusive` whose
/// marker names the bound executor — the same placement-bound marker
/// the deferral writes, never a fabricated environment.
#[allow(clippy::too_many_arguments)]
fn terminal_refused(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    run: &mut VerificationRunRecord,
    detail: &mut RunDetail,
    handoff: &ArtifactHandoff,
    argv_set: &[Vec<String>],
    recorded: &HashMap<String, VerificationResult>,
    reason: &str,
) -> Result<(), HandoffError> {
    detail.note = Some(reason.chars().take(1024).collect());
    run.phase = "refused".into();
    persist_run(store, run, detail)?;
    record_terminal_inconclusive(
        store,
        remote,
        handoff,
        argv_set,
        &handoff.produced.clone().unwrap_or_default(),
        recorded,
        reason,
    )
}

/// Write the terminal `Inconclusive` rows a `refused`/`lost` run
/// leaves: one per unsettled requirement, marker-bound to the
/// executor that owed the run.
#[allow(clippy::too_many_arguments)]
fn record_terminal_inconclusive(
    store: &impl Store,
    remote: &RemoteVerifyDrive,
    handoff: &ArtifactHandoff,
    argv_set: &[Vec<String>],
    produced: &str,
    recorded: &HashMap<String, VerificationResult>,
    reason: &str,
) -> Result<(), HandoffError> {
    let marker = placement_bound_marker(&remote.endpoint.endpoint_id);
    for (i, argv) in argv_set.iter().enumerate() {
        let requirement = format!("verification_argv[{i}]");
        let output = format!(
            "remote verification on executor '{}' terminated unproven: {reason}",
            remote.endpoint.endpoint_id
        );
        // A recorded terminal result for this argv and produced is
        // final, and an identical terminated row already landed by a
        // faulted pass is a replay, never a second evidence record.
        if recorded.get(&requirement).is_some_and(|r| {
            r.argv == *argv
                && r.produced == produced
                && (matches!(
                    r.result,
                    VerificationOutcome::Pass | VerificationOutcome::Fail
                ) || (r.environment_digest == marker
                    && r.result == VerificationOutcome::Inconclusive
                    && r.output == output))
        }) {
            continue;
        }
        let mut result = VerificationResult {
            id: String::new(),
            artifact_id: handoff.artifact_id.clone(),
            requirement,
            argv: argv.clone(),
            produced: produced.to_string(),
            environment_digest: marker.clone(),
            result: VerificationOutcome::Inconclusive,
            output,
            recorded_seq: 0,
        };
        store.transact(|tx| {
            result.recorded_seq = tx.alloc_seq()?;
            result.id = tx.alloc_id("verify")?;
            tx.apply(&Effect::InsertVerificationResult {
                result: result.clone(),
            })
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Base64 (URL-safe, no padding) — the wire body encoding, kept local
// to match remote_driver's envelope grammar.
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

fn base64_decode(text: &str) -> Result<Vec<u8>, ()> {
    let mut table = [255u8; 256];
    for (i, b) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        .iter()
        .enumerate()
    {
        table[*b as usize] = i as u8;
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let v = table[c as usize];
            if v == 255 {
                return Err(());
            }
            n |= (v as u32) << (18 - 6 * i);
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
    Ok(out)
}
