//! Contract fixtures for the remote executor endpoint (#377):
//! lifecycle, replay, stop, reconnect, restart, and refusal cases
//! proven against a scripted process table — no live remote host,
//! matching the task's fixture rule. The only real channel the suite
//! exercises is a local `UnixStream` pair between the coordinator-side
//! adapter and the endpoint's session loop.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;
use workloop_core::domain::{ExecutionId, InvocationId, InvocationRole, sha256_hex};
use workloop_core::executor::{
    CollectionEntry, EXECUTOR_PROTOCOL_V1, EnvelopeError, ExecutorChunkV1, ExecutorCommandV1,
    ExecutorIdentity, ExecutorReceiptV1, ExecutorTransferV1, OperationKind, TransferItemV1,
    collection_digest, endpoint_identity_digest, executor_canonical_json, item_content_digest,
    launch_config_digest,
};
use workloop_core::identity::AdapterId;
use workloop_core::ports::ProbeOutcome;
use workloop_core::provenance::{SelfEffectAuthority, checkpoint_effect_digest};
use workloop_core::worker_v2::{
    GoalRef, RequestBase, RequestBudget, RequiredCapabilities, SpecRef, TaskBody,
    WORKER_REQUEST_V2_FORMAT, WireRepository, WorkerRequestV2, WorkspaceGrant,
};
use workloop_exec::adapter::WorkerDeclaration;
use workloop_exec::scripted::{ScriptedProcessControl, SpawnPlan};
use workloop_exec::self_effect;
use workloop_executor::adapter::RemoteExecutor;
use workloop_executor::auth::CredentialDelivery;
use workloop_executor::config::{CoordinatorEndpoint, EndpointConfig};
use workloop_executor::service::ExecutorService;
use workloop_executor::state::EndpointState;

const INSTALLATION: &str = "inst-fixture";
const ENDPOINT: &str = "ep-fixture";
const ENDPOINT_CRED: &[u8] = b"endpoint-credential-fixture";
const COORDINATOR_CRED: &[u8] = b"coordinator-credential-fixture";
const PROFILE: &str = workloop_core::worker::FIXTURE_ISOLATION_PROFILE_ID;

/// The declaration the scripted `describe` probe answers — the same
/// shape the fixture worker emits over `--wire v2`.
const DECLARATION: &str = r#"{
    "format_version": "taisan.worker.declaration/1",
    "adapter": "workloop-fixture-worker",
    "adapter_version": "1.0.0",
    "runtime": {"product": "fixture-runtime", "version": "fixture-1.0.0"},
    "protocol_versions": ["taisan.worker.request/2", "taisan.worker.report/2"],
    "roles": ["coding", "fix", "invariant_check", "review"],
    "capabilities": ["workspace_write", "workspace_read_only", "artifact_json", "process_control"],
    "resume": "unsupported",
    "checkpoints": "workspace_commits",
    "runtime_artifact_store": null,
    "local_retries": "runtime_internal"
}"#;

fn declaration_surface() -> WorkerDeclaration {
    WorkerDeclaration {
        adapter: AdapterId::new("workloop-fixture-worker").expect("adapter id"),
        adapter_version: "1.0.0".into(),
        runtime_product: "fixture-runtime".into(),
        runtime_version: "fixture-1.0.0".into(),
        protocol_versions: vec![
            "taisan.worker.request/2".into(),
            "taisan.worker.report/2".into(),
        ],
        roles: vec![
            "coding".into(),
            "fix".into(),
            "invariant_check".into(),
            "review".into(),
        ],
        capabilities: vec![
            "workspace_write".into(),
            "workspace_read_only".into(),
            "artifact_json".into(),
            "process_control".into(),
        ],
        declared_surface: json!({
            "resume": "unsupported",
            "checkpoints": "workspace_commits",
            "runtime_artifact_store": null,
            "local_retries": "runtime_internal",
        }),
    }
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_dir(name: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "taisan-executor-test-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("test dir");
    dir
}

fn write_credentials(dir: &Path) {
    std::fs::write(dir.join("endpoint.cred"), ENDPOINT_CRED).expect("endpoint cred");
    std::fs::write(dir.join("coordinator.cred"), COORDINATOR_CRED).expect("coordinator cred");
}

fn endpoint_config(dir: &Path) -> EndpointConfig {
    EndpointConfig {
        installation_id: INSTALLATION.into(),
        endpoint_id: ENDPOINT.into(),
        state_root: dir.join("state"),
        socket_path: dir.join("executor.sock"),
        endpoint_credential_file: dir.join("endpoint.cred"),
        coordinator_credential_file: dir.join("coordinator.cred"),
        worker_argv: vec!["fixture-worker".into()],
        isolation_profile_id: PROFILE.into(),
        supported_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
        max_clock_offset_ms: 0,
        max_one_way_delay_ms: 0,
        max_state_bytes: 256 * 1024 * 1024,
        verification: None,
        worker_model_api_hosts: Vec::new(),
    }
}

fn coordinator_binding() -> CoordinatorEndpoint {
    CoordinatorEndpoint {
        installation_id: INSTALLATION.into(),
        endpoint_id: ENDPOINT.into(),
        expected_identity_digest: endpoint_identity_digest(ENDPOINT_CRED),
        endpoint_credential: ENDPOINT_CRED.to_vec(),
        coordinator_credential: COORDINATOR_CRED.to_vec(),
        allowed_protocols: vec![EXECUTOR_PROTOCOL_V1.into()],
    }
}

struct Fixture {
    service: ExecutorService,
    port: ScriptedProcessControl,
    _dir: PathBuf,
    state: EndpointState,
}

fn fixture(name: &str) -> Fixture {
    let dir = test_dir(name);
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service boots");
    let state = EndpointState::open(dir.join("state")).expect("state");
    Fixture {
        service,
        port,
        _dir: dir,
        state,
    }
}

/// A fixture endpoint carrying a worker model-API egress allowlist —
/// the §7 governance surface (`worker_model_egress` capability +
/// the prepare-time subset gate).
fn egress_fixture(name: &str, hosts: &[&str]) -> Fixture {
    let dir = test_dir(name);
    write_credentials(&dir);
    let mut config = endpoint_config(&dir);
    config.worker_model_api_hosts = hosts.iter().map(|s| s.to_string()).collect();
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service boots");
    let state = EndpointState::open(dir.join("state")).expect("state");
    Fixture {
        service,
        port,
        _dir: dir,
        state,
    }
}

fn launch_config(deadline_unix_seconds: i64) -> serde_json::Value {
    json!({
        "profile_id": PROFILE,
        "work_id": "w-fixture",
        "workspace_grant": "writable",
        "workspace_git": false,
        "worker_binding": {
            "adapter": "workloop-fixture-worker",
            "adapter_version": "1.0.0",
            "runtime_version": "fixture-1.0.0",
            "capability_digest": declaration_surface().capability_digest(),
        },
        "required_capabilities": [],
        "limits": {
            "max_input_bytes": 1048576,
            "max_output_bytes": 1048576,
            "max_item_count": 32,
            "operation_timeout_ms": 60000
        },
        "deadline_unix_seconds": deadline_unix_seconds,
        "stop_grace_ms": 250,
        "runtime_auth_mount": false
    })
}

fn launch_config_digest_of(config: &serde_json::Value) -> String {
    launch_config_digest(&executor_canonical_json(config).expect("canonical"))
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

const REQUEST_ID: &str = "e-7:inv:2";
const INVOCATION_ID: &str = "inv-41";

fn request_body() -> Vec<u8> {
    br#"{"format_version":"taisan.worker.request/2","work":"fixture"}"#.to_vec()
}

fn request_digest() -> String {
    sha256_hex("taisan.test.request", &request_body())
}

fn identity(service: &ExecutorService) -> ExecutorIdentity {
    ExecutorIdentity {
        installation_id: INSTALLATION.into(),
        endpoint_id: ENDPOINT.into(),
        endpoint_identity_digest: endpoint_identity_digest(ENDPOINT_CRED),
        bound_incarnation_id: service.incarnation().to_string(),
        request_id: REQUEST_ID.into(),
        invocation_id: INVOCATION_ID.into(),
        request_digest: request_digest(),
    }
}

fn prepare_payload(launch_config: &serde_json::Value) -> serde_json::Value {
    let body = request_body();
    json!({
        "launch_config": launch_config,
        "launch_config_digest": launch_config_digest_of(launch_config),
        "items": [
            {
                "item_id": "request",
                "dest": "request",
                "path": "",
                "digest": item_content_digest(&body),
                "bytes": body.len(),
                "data_b64": workloop_executor::auth::base64_nopad_encode(&body),
            },
            {
                "item_id": "input-1",
                "dest": "input",
                "path": "inputs/seed.txt",
                "digest": item_content_digest(b"seed"),
                "bytes": 4,
                "data_b64": workloop_executor::auth::base64_nopad_encode(b"seed"),
            }
        ]
    })
}

/// Issue a command in-process (no session) and parse the receipt.
fn issue(
    service: &ExecutorService,
    op_id: &str,
    kind: OperationKind,
    payload: serde_json::Value,
) -> Result<ExecutorReceiptV1, EnvelopeError> {
    let command =
        ExecutorCommandV1::new(identity(service), op_id, kind, payload).expect("command seals");
    issue_command(service, &command)
}

fn issue_command(
    service: &ExecutorService,
    command: &ExecutorCommandV1,
) -> Result<ExecutorReceiptV1, EnvelopeError> {
    let bytes = service.handle(command)?;
    ExecutorReceiptV1::parse(&bytes)
}

fn issue_raw(
    service: &ExecutorService,
    command: &ExecutorCommandV1,
) -> Result<Vec<u8>, EnvelopeError> {
    service.handle(command)
}

fn prepare(service: &ExecutorService, op: &str, deadline: i64) -> ExecutorReceiptV1 {
    let config = launch_config(deadline);
    issue(
        service,
        op,
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("prepare receipt parses")
}

fn start(service: &ExecutorService, op: &str, deadline: i64) -> ExecutorReceiptV1 {
    let config = launch_config(deadline);
    issue(
        service,
        op,
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start receipt parses")
}

// ---------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------

/// The wire item digest is pinned to the contract §6 tag: fixtures that
/// build digests through the same function on both sides stay green even
/// if the tag drifts, so the `\0`-terminated convention is pinned here.
#[test]
fn wire_item_digest_matches_the_contract_tag() {
    assert_eq!(
        item_content_digest(b"seed"),
        "91ae14cf9e9a6874edd62e56b6717907035547ce1e62781ff47d077e73c48775"
    );
}

#[test]
fn full_lifecycle_over_one_session() {
    let fx = fixture("lifecycle");
    let request_dir = fx.state.request_path(REQUEST_ID);
    // One deadline shared by prepare and start: the launch_config_digest
    // must name byte-identical content on both commands.
    let deadline = now_seconds() + 3600;

    let receipt = prepare(&fx.service, "op-prepare", deadline);
    assert_eq!(receipt.result["status"], "prepared");
    let prepared_id = receipt.result["prepared_id"].as_str().unwrap().to_string();

    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");
    let evidence = receipt.result["process"]["evidence_ref"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(prepared_id.starts_with("prep-"));

    // A second start names the recorded state, never a second tree.
    let receipt = start(&fx.service, "op-start-again", deadline);
    assert_eq!(receipt.result["status"], "started");
    assert_eq!(receipt.result["process"]["evidence_ref"], evidence);
    assert_eq!(fx.port.spawn_calls(), 1);

    let receipt = issue(
        &fx.service,
        "op-observe-1",
        OperationKind::Observe,
        json!({}),
    )
    .expect("observe");
    assert_eq!(receipt.result["status"], "running");

    // The Worker writes its report and exits.
    std::fs::create_dir_all(request_dir.join("out")).expect("out dir");
    std::fs::write(
        request_dir.join("out/report.json"),
        br#"{"format_version":"taisan.worker.report/2","status":"completed"}"#,
    )
    .expect("report");
    std::fs::write(request_dir.join("out/runtime.log"), b"log line\n").expect("log");
    fx.port.exit_all(0);

    let receipt = issue(
        &fx.service,
        "op-observe-2",
        OperationKind::Observe,
        json!({}),
    )
    .expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    assert!(receipt.result["proof"]["proof_digest"].is_string());
    let proof_receipt_digest = receipt.receipt_digest.clone();

    // collect names the stop-proof receipt that authorizes it.
    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof_receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "collected");
    let collection_id = receipt.result["collection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let declared_collection_digest = receipt.result["collection_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let item_ids: Vec<&str> = receipt.result["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["item_id"].as_str().unwrap())
        .collect();
    assert!(item_ids.contains(&"report.json"));
    assert!(item_ids.contains(&"runtime.log"));

    // The collection digests re-derive from the wire items exactly as
    // the coordinator's materialize step re-verifies them — a divergent
    // tag convention must fail here, not at a real endpoint.
    let mut entries: Vec<CollectionEntry> = Vec::new();
    for item in receipt.result["items"].as_array().unwrap() {
        let body = workloop_executor::auth::base64_nopad_decode(item["data_b64"].as_str().unwrap())
            .expect("item body decodes");
        let digest = item_content_digest(&body);
        assert_eq!(item["bytes"].as_u64().unwrap(), body.len() as u64);
        assert_eq!(item["content_digest"].as_str().unwrap(), digest);
        entries.push(CollectionEntry {
            item_id: item["item_id"].as_str().unwrap().to_string(),
            bytes: body.len() as u64,
            content_digest: digest,
            source: item["source"].as_str().unwrap_or("worker").to_string(),
        });
    }
    entries.sort_by(|a, b| a.item_id.cmp(&b.item_id));
    assert_eq!(
        collection_digest(&entries).expect("collection digest"),
        declared_collection_digest
    );

    let receipt = issue(
        &fx.service,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": collection_id, "collection_digest": declared_collection_digest}),
    )
    .expect("acknowledge");
    assert_eq!(receipt.result["status"], "acknowledged");
    // The tombstone released the bodies; metadata stays.
    assert!(!request_dir.join("out").exists());
    assert!(request_dir.join("binding.json").exists());
    assert!(request_dir.join("ack.json").exists());
}

// ---------------------------------------------------------------------
// Replay and fencing
// ---------------------------------------------------------------------

#[test]
fn identical_replay_returns_the_stored_receipt_bytes() {
    let fx = fixture("replay");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let command = ExecutorCommandV1::new(
        identity(&fx.service),
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");

    let first = issue_raw(&fx.service, &command).expect("first receipt");
    let replayed = issue_raw(&fx.service, &command).expect("replay receipt");
    assert_eq!(first, replayed, "the stored receipt replays byte-for-byte");
}

#[test]
fn same_operation_id_with_different_bytes_conflicts() {
    let fx = fixture("conflict");
    let deadline = now_seconds() + 3600;
    let mut config = launch_config(deadline);
    let first = ExecutorCommandV1::new(
        identity(&fx.service),
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &first).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    config["stop_grace_ms"] = json!(999);
    let different = ExecutorCommandV1::new(
        identity(&fx.service),
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &different).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "conflicting_replay");
}

#[test]
fn durable_stop_intent_refuses_a_late_start() {
    let fx = fixture("stop-intent");
    let deadline = now_seconds() + 3600;
    let receipt = prepare(&fx.service, "op-prepare", deadline);
    assert_eq!(receipt.result["status"], "prepared");

    // A stop on a never-started request leaves durable intent; the
    // process inspection itself is honestly unknown.
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "unknown");

    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(fx.port.spawn_calls(), 0);
}

#[test]
fn concurrent_invocation_refuses_the_single_slot() {
    let fx = fixture("one-slot");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");

    // A second request binding to the live incarnation prepares fine…
    let config = launch_config(deadline);
    let other_identity = ExecutorIdentity {
        request_id: "e-9:inv:9".into(),
        invocation_id: "inv-42".into(),
        request_digest: sha256_hex("taisan.test.request", b"other"),
        ..identity(&fx.service)
    };
    let prepare2 = ExecutorCommandV1::new(
        other_identity.clone(),
        "op-prepare-2",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &prepare2).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    // …but its start cannot occupy the taken slot.
    fx.port.push_plan(SpawnPlan::Resident);
    let start2 = ExecutorCommandV1::new(
        other_identity,
        "op-start-2",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &sha256_hex("taisan.test.request", b"other")[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &start2).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
    assert_eq!(fx.port.spawn_calls(), 1);
}

#[test]
fn a_corrupt_binding_record_fails_the_slot_check_closed() {
    let fx = fixture("corrupt-slot");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);

    // One unreadable binding record aborts the slot-check scan; the
    // start must refuse rather than let a second Invocation slip the
    // single execution slot.
    let corrupt = fx.state.request_path("corrupt-request");
    std::fs::create_dir_all(&corrupt).expect("corrupt dir");
    std::fs::write(corrupt.join("binding.json"), b"{ not json").expect("corrupt");

    let config = launch_config(deadline);
    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "unavailable");
    assert_eq!(fx.port.spawn_calls(), 0);
}

// ---------------------------------------------------------------------
// Reconnect and restart
// ---------------------------------------------------------------------

#[test]
fn reconnect_recovers_durable_state_without_reissue() {
    let dir = test_dir("reconnect");
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        Arc::new(ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service"));

    // Session 1: authenticate, prepare, start.
    let (mut end, client) = std::os::unix::net::UnixStream::pair().expect("pair");
    let served = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.serve_stream(&mut end))
    };
    let mut adapter =
        RemoteExecutor::connect(client, &coordinator_binding(), now_ms()).expect("session opens");
    assert_eq!(adapter.view().bound_incarnation_id, service.incarnation());

    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let receipt = adapter
        .issue(
            "op-prepare",
            OperationKind::Prepare,
            REQUEST_ID,
            INVOCATION_ID,
            &request_digest(),
            prepare_payload(&config),
        )
        .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");
    port.push_plan(SpawnPlan::Resident);
    let receipt = adapter
        .issue(
            "op-start",
            OperationKind::Start,
            REQUEST_ID,
            INVOCATION_ID,
            &request_digest(),
            json!({
                "prepared_id": format!("prep-{}", &request_digest()[..16]),
                "launch_config_digest": launch_config_digest_of(&config),
            }),
        )
        .expect("start");
    assert_eq!(receipt.result["status"], "started");
    drop(adapter);
    served
        .join()
        .expect("session ended cleanly")
        .expect("stream");

    // Session 2: the Invocation's evidence is still reachable — the
    // transport session's death meant nothing to it.
    let (mut end, client) = std::os::unix::net::UnixStream::pair().expect("pair");
    let served = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.serve_stream(&mut end))
    };
    let mut adapter =
        RemoteExecutor::connect(client, &coordinator_binding(), now_ms()).expect("session opens");
    let receipt = adapter
        .issue(
            "op-observe",
            OperationKind::Observe,
            REQUEST_ID,
            INVOCATION_ID,
            &request_digest(),
            json!({}),
        )
        .expect("observe");
    assert_eq!(receipt.result["status"], "running");
    drop(adapter);
    served.join().expect("session ended").expect("stream");
}

#[test]
fn restart_rekeys_incarnation_and_keeps_typed_evidence() {
    let dir = test_dir("restart");
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config.clone(), Arc::new(port.clone())).expect("service");
    let first_incarnation = service.incarnation().to_string();

    // A request prepared but never started under the first incarnation.
    let deadline = now_seconds() + 3600;
    let receipt = prepare(&service, "op-prepare", deadline);
    assert_eq!(receipt.result["status"], "prepared");

    // Reboot: a fresh service over the same state root mints a new
    // incarnation. A new incarnation may not create a start for the
    // bound request — typed refusal, never a liveness guess.
    let service2 =
        ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service reboots");
    assert_ne!(service2.incarnation(), first_incarnation);

    let id = ExecutorIdentity {
        bound_incarnation_id: first_incarnation.clone(),
        ..identity(&service2)
    };
    let command = ExecutorCommandV1::new(id, "op-observe", OperationKind::Observe, json!({}))
        .expect("command");
    let receipt = issue_command(&service2, &command).expect("receipt");
    assert_eq!(receipt.result["status"], "unknown");
    assert_eq!(receipt.result["reason"], "incarnation_mismatch");

    let id = ExecutorIdentity {
        bound_incarnation_id: first_incarnation,
        ..identity(&service2)
    };
    let command = ExecutorCommandV1::new(
        id,
        "op-start-again",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&launch_config(deadline)),
        }),
    )
    .expect("command");
    let receipt = issue_command(&service2, &command).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "incarnation_mismatch");
    assert_eq!(port.spawn_calls(), 0);
}

#[test]
fn durable_stop_proof_survives_incarnation_change() {
    let dir = test_dir("restart-proof");
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config.clone(), Arc::new(port.clone())).expect("service");
    let first_incarnation = service.incarnation().to_string();

    let deadline = now_seconds() + 3600;
    let _ = prepare(&service, "op-prepare", deadline);
    port.push_plan(SpawnPlan::Resident);
    let _ = start(&service, "op-start", deadline);
    let receipt = issue(&service, "op-stop", OperationKind::RequestStop, json!({})).expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    // Reboot and observe: durable proof answers, no inspection needed.
    let service2 =
        ExecutorService::boot_with_port(config, Arc::new(port)).expect("service reboots");
    let id = ExecutorIdentity {
        bound_incarnation_id: first_incarnation,
        ..identity(&service2)
    };
    let command = ExecutorCommandV1::new(id, "op-observe", OperationKind::Observe, json!({}))
        .expect("command");
    let receipt = issue_command(&service2, &command).expect("receipt");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(
        receipt.result["proof"]["incarnation_id"].as_str().unwrap(),
        receipt.bound_incarnation_id
    );
}

// ---------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------

#[test]
fn undeclared_required_capability_is_refused() {
    let fx = fixture("capability");
    let mut config = launch_config(now_seconds() + 3600);
    config["required_capabilities"] = json!(["cpu_hard_limit"]);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

#[test]
fn read_only_grant_without_containment_is_refused() {
    let fx = fixture("read-only");
    let mut config = launch_config(now_seconds() + 3600);
    config["workspace_grant"] = json!("read_only");
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

// ---------------------------------------------------------------------
// §7 worker boundary: model-API egress governance + provider staging
// ---------------------------------------------------------------------

/// The `worker_model_egress` capability is honest: declared only when
/// the endpoint configures a model-API allowlist AND the profile can
/// contain the proxy mount — an empty allowlist denies every Worker
/// egress declaration, and an allowlisted but uncontained endpoint
/// still cannot claim the grant.
#[test]
fn worker_model_egress_capability_is_honest() {
    let fx = fixture("egress-honesty-off");
    assert!(
        !fx.service
            .declared_capabilities()
            .iter()
            .any(|c| c == "worker_model_egress"),
        "no allowlist, no egress capability"
    );
    // The fixture profile carries no sandbox primitive: the allowlist
    // alone can never produce the proxy-mounted grant the capability
    // names, so it stays undeclared.
    let fx = egress_fixture("egress-honesty-on", &["api.model.example"]);
    assert!(
        !fx.service
            .declared_capabilities()
            .iter()
            .any(|c| c == "worker_model_egress"),
        "an uncontained endpoint never claims worker egress"
    );
}

/// A malformed worker model-API allowlist fails config validation at
/// boot — the endpoint never runs a gate whose own rule set it could
/// not parse (bare lowercase hosts, sorted and deduplicated).
#[test]
fn a_malformed_worker_model_api_allowlist_fails_boot() {
    let dir = test_dir("worker-egress-bad-allowlist");
    write_credentials(&dir);
    // Entries the CONNECT proxy could only ever deny — a port, a
    // scheme, a path, a wildcard, an unsorted set — refuse at the load
    // boundary, never as allowlist members that can match nothing.
    for hosts in [
        vec!["api.example:443"],
        vec!["https://api.example"],
        vec!["api.example/path"],
        vec!["*.api.example"],
        vec!["b.example", "a.example"],
    ] {
        let mut config = endpoint_config(&dir);
        config.worker_model_api_hosts = hosts.iter().map(|s| s.to_string()).collect();
        let port = ScriptedProcessControl::new();
        match ExecutorService::boot_with_port(config, Arc::new(port)) {
            Err(e) => assert!(
                e.contains("worker model-API host"),
                "unexpected error for {hosts:?}: {e}"
            ),
            Ok(_) => panic!("allowlist {hosts:?} must refuse boot"),
        }
    }
}

/// A worker launch's declared model-API hosts must live inside the
/// endpoint's configured allowlist — an unlisted host refuses the
/// whole request at prepare, never degrades to a no-egress launch.
#[test]
fn a_worker_launch_refuses_unlisted_model_api_hosts() {
    let fx = egress_fixture("worker-egress-unlisted", &["api.model.example"]);
    let mut config = launch_config(now_seconds() + 3600);
    config["model_api_hosts"] = json!(["unlisted.example"]);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

/// An allowlisted declaration still refuses on an uncontained
/// endpoint: the egress grant is a containment mechanism, so the
/// subset gate passing cannot produce a launch — the prepare answers
/// `capability_missing`, and `worker_model_egress` is absent from the
/// honest capability set.
#[test]
fn a_worker_launch_inside_the_allowlist_still_refuses_uncontained() {
    let fx = egress_fixture("worker-egress-ok", &["api.model.example"]);
    let mut config = launch_config(now_seconds() + 3600);
    config["model_api_hosts"] = json!(["api.model.example"]);
    config["required_capabilities"] = json!(["worker_model_egress"]);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
    assert!(
        !fx.service
            .declared_capabilities()
            .iter()
            .any(|c| c == "worker_model_egress"),
        "an uncontained endpoint never claims worker egress"
    );
}

/// A non-string `model_api_hosts` element is a malformed declaration,
/// not a narrowed one — the prepare refuses `input_invalid` instead of
/// silently dropping the element the endpoint was asked to enforce.
#[test]
fn a_worker_launch_refuses_a_non_string_model_api_host() {
    let fx = egress_fixture("worker-egress-non-string", &["api.model.example"]);
    let mut config = launch_config(now_seconds() + 3600);
    config["model_api_hosts"] = json!(["api.model.example", 7]);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

/// Declared model-API egress requires containment: on an endpoint
/// whose profile carries no sandbox primitive a launch naming hosts
/// refuses at prepare `capability_missing` — the proxy mount is a
/// containment mechanism, never an uncontained grant, so the refusal
/// lands before any input is staged.
#[test]
fn model_api_egress_without_containment_refuses_at_prepare() {
    let fx = egress_fixture("worker-egress-uncontained", &["api.model.example"]);
    let deadline = now_seconds() + 3600;
    let mut config = launch_config(deadline);
    config["model_api_hosts"] = json!(["api.model.example"]);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

/// A `provider`-destined prepare item stages at the fixed
/// `provider-config` name — the declared path is never consulted, and
/// at most one such item may cross.
#[test]
fn a_provider_item_stages_at_the_fixed_name() {
    let fx = fixture("provider-stage");
    let config = launch_config(now_seconds() + 3600);
    let mut payload = prepare_payload(&config);
    let doc = br#"{"format_version":"taisan.worker.bindings/1","model":"model-a"}"#;
    payload["items"].as_array_mut().unwrap().push(json!({
        "item_id": "provider-config",
        "dest": "provider",
        "path": "anything/at/all",
        "digest": item_content_digest(doc),
        "bytes": doc.len(),
        "data_b64": workloop_executor::auth::base64_nopad_encode(doc),
    }));
    let receipt =
        issue(&fx.service, "op-prepare", OperationKind::Prepare, payload).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");
    assert_eq!(
        std::fs::read(
            fx.state
                .request_path(REQUEST_ID)
                .join("prepared/provider-config")
        )
        .expect("provider contract staged at the fixed name"),
        doc
    );
}

#[test]
fn foreign_endpoint_identity_is_refused() {
    let fx = fixture("identity");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let id = ExecutorIdentity {
        endpoint_identity_digest: "0".repeat(64),
        ..identity(&fx.service)
    };
    let command = ExecutorCommandV1::new(
        id,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &command).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "endpoint_identity_mismatch");
}

#[test]
fn tampered_item_body_is_refused_before_staging() {
    let fx = fixture("tamper");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let mut payload = prepare_payload(&config);
    payload["items"][1]["data_b64"] =
        json!(workloop_executor::auth::base64_nopad_encode(b"tampered"));
    let receipt =
        issue(&fx.service, "op-prepare", OperationKind::Prepare, payload).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

#[test]
fn start_with_drifting_worker_binding_is_refused() {
    let fx = fixture("drift");
    // Prepare and start must name the same launch configuration bytes:
    // a second `now_seconds()` call can cross a second boundary and
    // turn this binding-drift test into a request-identity mismatch.
    let deadline = now_seconds() + 3600;
    let mut drifted = launch_config(deadline);
    drifted["worker_binding"]["runtime_version"] = json!("fixture-9.9.9");
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&drifted),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&drifted),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "known_not_started");
    assert_eq!(receipt.result["reason"], "configuration_mismatch");
    assert_eq!(fx.port.spawn_calls(), 0);
}

#[test]
fn a_dead_leader_still_enforces_the_deadline_on_surviving_descendants() {
    let fx = fixture("deadline-descendants");
    // Far enough out to start, close enough to expire in-test.
    let deadline = now_seconds() + 2;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");
    let leader = fx.port.spawned()[0].pid;

    // The leader exits but an in-group descendant survives — the case
    // the deadline sweep and the Exited observation used to skip.
    fx.port.adopt_child_in_group(leader, "descendant-writer");
    fx.port.exit(leader, 0);
    while now_ms() <= deadline * 1000 {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    // The endpoint enforces the bound itself: the surviving member is
    // stopped and the durable record frees the execution slot.
    assert_eq!(receipt.result["status"], "stopped");
    let record = fx.state.request(REQUEST_ID).expect("read").expect("record");
    assert_eq!(record.state, "stopped");
    assert!(fx.port.signals().iter().any(|s| s.pgid == Some(leader)));
}

#[test]
fn expired_deadline_refuses_the_start() {
    let fx = fixture("deadline-past");
    let config = launch_config(now_seconds() - 60);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "known_not_started");
    assert_eq!(fx.port.spawn_calls(), 0);
}

// ---------------------------------------------------------------------
// Collect / acknowledge authorization
// ---------------------------------------------------------------------

#[test]
fn collect_requires_the_proven_stop_and_acknowledge_conflicts() {
    let fx = fixture("collect-gate");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);

    // Live Invocation: no stop proof exists.
    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": "0".repeat(64)}),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");

    // Acknowledge without a collection is refused.
    let receipt = issue(
        &fx.service,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": "col-none", "collection_digest": "0".repeat(64)}),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "collection_incomplete");
}

#[test]
fn acknowledge_of_a_different_collection_conflicts() {
    let fx = fixture("ack-conflict");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    std::fs::write(request_dir.join("out/report.json"), b"{}").expect("report");
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "collected");

    let receipt = issue(
        &fx.service,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": "col-foreign", "collection_digest": "f".repeat(64)}),
    )
    .expect("ack");
    assert_eq!(receipt.result["status"], "conflict");
    assert_eq!(receipt.result["reason"], "acknowledgement_conflict");
}

#[test]
fn an_overbound_output_member_is_refused_and_reclaimed() {
    let fx = fixture("output-bound");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    // Over the launch's max_output_bytes (1 MiB) — refused before the
    // body is buffered, and the retained bodies are reclaimed so the
    // storage bound holds on disk.
    std::fs::write(
        request_dir.join("out/report.json"),
        vec![b'x'; 2 * 1024 * 1024],
    )
    .expect("report");
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
    assert!(!request_dir.join("out").exists());
}

/// An over-bound gather's refusal is durable (#650): the reclaimed
/// `out/` cannot be re-gathered, so a replayed collect or a
/// chunked-pull `declare` must re-derive `limit_exceeded` — never
/// `collection_incomplete` — from the tombstone the refusal left.
#[test]
fn an_overbound_reclaim_replays_limit_exceeded() {
    let fx = fixture("output-bound-replay");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    std::fs::write(
        request_dir.join("out/report.json"),
        vec![b'x'; 2 * 1024 * 1024],
    )
    .expect("report");
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
    assert!(!request_dir.join("out").exists());

    // A fresh collect — new op id, same verdict: the reclaimed tree
    // is a produced-but-undeliverable output, never an absent one.
    let receipt = issue(
        &fx.service,
        "op-collect-again",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect again");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");

    // The pull's `declare` re-derives the same verdict — the
    // coordinator seals `limit_exceeded` and pauses for repair
    // instead of misclassifying the collection as absent.
    let receipt = issue(
        &fx.service,
        "op-collect-declare",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof, "transfer": {"phase": "declare"}}),
    )
    .expect("declare");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
}

#[test]
fn produced_output_shares_the_endpoint_storage_bound() {
    let dir = test_dir("state-bound");
    write_credentials(&dir);
    let mut config = endpoint_config(&dir);
    // Small enough that a modest produced body overruns it while
    // staying under the launch's max_output_bytes.
    config.max_state_bytes = 4096;
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service boots");
    let state = EndpointState::open(dir.join("state")).expect("state");
    let request_dir = state.request_path(REQUEST_ID);

    let deadline = now_seconds() + 3600;
    let _ = prepare(&service, "op-prepare", deadline);
    port.push_plan(SpawnPlan::Resident);
    let _ = start(&service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    std::fs::write(request_dir.join("out/report.json"), vec![b'x'; 4096]).expect("report");
    let receipt = issue(&service, "op-stop", OperationKind::RequestStop, json!({})).expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    let receipt = issue(
        &service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
}

/// The chunked-output pull (#650, contract §6): a collection past
/// the inline collect budget cannot ride a receipt, but the same
/// durable record serves it — `declare` commits the collection and
/// names its manifest, `chunk` legs pull bounded slices under the
/// declared coordinates, and `finalize` seals the same collection a
/// bare `collect` would have.
#[test]
fn a_collection_over_the_inline_bound_serves_by_chunked_pull() {
    let fx = fixture("collect-pull");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    // Past the 737,280-byte inline collect budget, under the launch's
    // 1 MiB output bound — the inv-40 class: producible, retained,
    // but too large for any receipt.
    let report: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    let log = b"log tail\n".to_vec();
    std::fs::write(request_dir.join("out/report.json"), &report).expect("report");
    std::fs::write(request_dir.join("out/runtime.log"), &log).expect("log");
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    // The inline path still refuses — the collection's own bound
    // never moved; the pull path exists to serve it.
    let receipt = issue(
        &fx.service,
        "op-collect-inline",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");

    // `declare` commits the durable collection and answers the
    // manifest its retained bodies serve under.
    let receipt = issue(
        &fx.service,
        "op-collect-declare",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof, "transfer": {"phase": "declare"}}),
    )
    .expect("declare");
    assert_eq!(receipt.result["status"], "pending");
    let manifest = receipt.result["manifest"].clone();
    assert_eq!(
        manifest["transfer_id"],
        json!(format!("tr-out-{REQUEST_ID}"))
    );
    let transfer_id = manifest["transfer_id"].as_str().unwrap().to_string();
    let collection_id = manifest["collection_id"].as_str().unwrap().to_string();
    let chunk_size = manifest["chunk_size"].as_u64().unwrap();
    let items = manifest["items"].as_array().unwrap();
    let declared_report = items
        .iter()
        .find(|i| i["item_id"] == json!("report.json"))
        .expect("report declared");
    assert_eq!(declared_report["bytes"], json!(report.len() as u64));
    assert_eq!(
        declared_report["digest"],
        json!(item_content_digest(&report))
    );
    let declared_log = items
        .iter()
        .find(|i| i["item_id"] == json!("runtime.log"))
        .expect("log declared");
    assert_eq!(declared_log["bytes"], json!(log.len() as u64));

    // Pull every declared item — the report needs several chunk legs
    // under the manifest's bound, the log fits one.
    let mut legs = 0;
    for (item_id, body) in [("report.json", &report), ("runtime.log", &log)] {
        let mut offset = 0u64;
        while offset < body.len() as u64 {
            let want = (body.len() as u64 - offset).min(chunk_size);
            let receipt = issue(
                &fx.service,
                &format!("op-collect-chunk-{legs}"),
                OperationKind::Collect,
                json!({
                    "stop_proof_receipt": proof,
                    "transfer": {
                        "phase": "chunk",
                        "transfer_id": transfer_id,
                        "collection_id": collection_id,
                        "item_id": item_id,
                        "offset": offset,
                        "bytes": want,
                    }
                }),
            )
            .expect("chunk");
            assert_eq!(receipt.result["status"], "pending");
            let served = workloop_executor::auth::base64_nopad_decode(
                receipt.result["data_b64"].as_str().unwrap(),
            )
            .expect("chunk body decodes");
            let end = offset as usize + want as usize;
            assert_eq!(served, body[offset as usize..end].to_vec());
            let chunk = &receipt.result["chunk"];
            assert_eq!(chunk["item_id"], json!(item_id));
            assert_eq!(chunk["offset"], json!(offset));
            assert_eq!(chunk["bytes"], json!(served.len() as u64));
            assert_eq!(
                chunk["chunk_digest"],
                json!(workloop_core::executor::chunk_body_digest(&served))
            );
            offset += served.len() as u64;
            legs += 1;
        }
    }
    assert!(legs > 1, "the pull took multiple chunk legs: {legs}");

    // `finalize` seals the collection — descriptors only, no bodies:
    // the coordinator already holds them under its transfer store.
    let receipt = issue(
        &fx.service,
        "op-collect-finalize",
        OperationKind::Collect,
        json!({
            "stop_proof_receipt": proof,
            "transfer": {"phase": "finalize", "manifest": manifest}
        }),
    )
    .expect("finalize");
    assert_eq!(receipt.result["status"], "collected");
    assert_eq!(receipt.result["collection_id"], json!(collection_id));
    let mut entries: Vec<CollectionEntry> = Vec::new();
    for item in receipt.result["items"].as_array().unwrap() {
        assert!(
            item.get("data_b64").is_none(),
            "a finalize seal carries no inline body"
        );
        entries.push(CollectionEntry {
            item_id: item["item_id"].as_str().unwrap().to_string(),
            bytes: item["bytes"].as_u64().unwrap(),
            content_digest: item["content_digest"].as_str().unwrap().to_string(),
            source: item["source"].as_str().unwrap().to_string(),
        });
    }
    assert_eq!(
        receipt.result["collection_digest"],
        json!(collection_digest(&entries).unwrap())
    );

    // A re-issued declare replays the sealed record's manifest
    // byte-identically — the collection is already durable.
    let receipt = issue(
        &fx.service,
        "op-collect-declare-again",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof, "transfer": {"phase": "declare"}}),
    )
    .expect("declare replay");
    assert_eq!(receipt.result["status"], "pending");
    assert_eq!(receipt.result["manifest"], manifest);
}

/// Every pull coordinate is checked against the manifest the durable
/// record re-derives (#650): a foreign transfer or collection
/// conflicts, an undeclared item or out-of-range slice is
/// `collection_invalid`, a malformed phase or payload is
/// `input_invalid` under `invalid`, and a finalize manifest the
/// record does not re-derive can never seal it.
#[test]
fn collect_transfer_legs_refuse_foreign_coordinates() {
    let fx = fixture("collect-pull-refusals");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    std::fs::write(request_dir.join("out/report.json"), b"{}").expect("report");
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    let collect = |op: &str, transfer: serde_json::Value| {
        issue(
            &fx.service,
            op,
            OperationKind::Collect,
            json!({"stop_proof_receipt": proof, "transfer": transfer}),
        )
        .expect("receipt")
    };

    // An unknown phase and a chunk missing its coordinates are
    // malformed ops — `input_invalid` under `invalid` (collect's
    // closed vocabulary has no `refused`), never dispatched.
    let receipt = collect("op-bad-phase", json!({"phase": "peek"}));
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "input_invalid");
    let receipt = collect("op-bare-chunk", json!({"phase": "chunk"}));
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "input_invalid");

    let receipt = collect("op-declare", json!({"phase": "declare"}));
    assert_eq!(receipt.result["status"], "pending");
    let manifest = receipt.result["manifest"].clone();
    let transfer_id = manifest["transfer_id"].as_str().unwrap().to_string();
    let collection_id = manifest["collection_id"].as_str().unwrap().to_string();
    let chunk_size = manifest["chunk_size"].as_u64().unwrap();
    let chunk = |op: &str, item_id: &str, offset: u64, bytes: u64| {
        collect(
            op,
            json!({
                "phase": "chunk",
                "transfer_id": transfer_id,
                "collection_id": collection_id,
                "item_id": item_id,
                "offset": offset,
                "bytes": bytes,
            }),
        )
    };

    // A foreign transfer id or collection id names a different
    // session — the endpoint's replay vocabulary, not an invalid op.
    let receipt = collect(
        "op-chunk-foreign-tr",
        json!({
            "phase": "chunk",
            "transfer_id": "tr-out-foreign",
            "collection_id": collection_id,
            "item_id": "report.json",
            "offset": 0,
            "bytes": 2,
        }),
    );
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "conflicting_replay");
    let receipt = collect(
        "op-chunk-foreign-col",
        json!({
            "phase": "chunk",
            "transfer_id": transfer_id,
            "collection_id": "col-foreign",
            "item_id": "report.json",
            "offset": 0,
            "bytes": 2,
        }),
    );
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "conflicting_replay");

    // An undeclared item, a slice over the declared end, a zero
    // request, and a request over the manifest's chunk bound are all
    // `collection_invalid` — the endpoint may serve fewer bytes than
    // asked, never more.
    let receipt = chunk("op-chunk-undeclared", "nope.bin", 0, 1);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
    let receipt = chunk("op-chunk-over-end", "report.json", 1, 2);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
    let receipt = chunk("op-chunk-zero", "report.json", 0, 0);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
    let receipt = chunk("op-chunk-over-size", "report.json", 0, chunk_size + 1);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");

    // A finalize manifest the durable record does not re-derive
    // byte-identically conflicts — never seals a different set.
    let mut foreign = manifest.clone();
    foreign["chunk_size"] = json!(chunk_size + 1);
    let receipt = collect(
        "op-finalize-foreign",
        json!({"phase": "finalize", "manifest": foreign}),
    );
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "conflicting_replay");

    // A finalize member that is not a manifest at all is malformed.
    let receipt = collect(
        "op-finalize-bad",
        json!({"phase": "finalize", "manifest": {"no": "fields"}}),
    );
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

#[test]
fn acknowledge_reclaims_the_worker_scratch_tree() {
    let fx = fixture("scratch-reclaim");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    // isolation::prepare built the worker HOME/TMPDIR/gitconfig here.
    assert!(request_dir.join("scratch").is_dir());
    std::fs::create_dir_all(request_dir.join("out")).expect("out");
    std::fs::write(request_dir.join("out/report.json"), b"{}").expect("report");
    fx.port.exit_all(0);

    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "collected");
    let collection_id = receipt.result["collection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let collection_digest = receipt.result["collection_digest"]
        .as_str()
        .unwrap()
        .to_string();
    let receipt = issue(
        &fx.service,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": collection_id, "collection_digest": collection_digest}),
    )
    .expect("ack");
    assert_eq!(receipt.result["status"], "acknowledged");
    assert!(!request_dir.join("scratch").exists());
}

// ---------------------------------------------------------------------
// Session authentication
// ---------------------------------------------------------------------

#[test]
fn wrong_credential_closes_the_session() {
    let dir = test_dir("auth");
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    let service =
        Arc::new(ExecutorService::boot_with_port(config, Arc::new(port)).expect("service"));
    let (mut end, client) = std::os::unix::net::UnixStream::pair().expect("pair");
    let served = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.serve_stream(&mut end))
    };
    let mut binding = coordinator_binding();
    binding.coordinator_credential = b"forged".to_vec();
    let outcome = RemoteExecutor::connect(client, &binding, now_ms());
    assert!(
        outcome.is_err(),
        "a forged credential never opens a session"
    );
    served.join().expect("session ended").expect_err("refused");
}

#[test]
fn credential_delivery_stages_and_binds() {
    let dir = test_dir("credential");
    write_credentials(&dir);
    let config = endpoint_config(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        Arc::new(ExecutorService::boot_with_port(config.clone(), Arc::new(port)).expect("service"));
    let (mut end, client) = std::os::unix::net::UnixStream::pair().expect("pair");
    let served = {
        let service = Arc::clone(&service);
        std::thread::spawn(move || service.serve_stream(&mut end))
    };
    let mut adapter =
        RemoteExecutor::connect(client, &coordinator_binding(), now_ms()).expect("session");

    // A prepared request the credential binds to — staging is bound
    // to the launch-config digest, independent of the mount flag.
    let mut config_json = launch_config(now_seconds() + 3600);
    config_json["runtime_auth_mount"] = json!(false);
    let receipt = adapter
        .issue(
            "op-prepare",
            OperationKind::Prepare,
            REQUEST_ID,
            INVOCATION_ID,
            &request_digest(),
            prepare_payload(&config_json),
        )
        .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");

    let ack = adapter
        .deliver_credential(
            REQUEST_ID,
            INVOCATION_ID,
            &launch_config_digest_of(&config_json),
            b"runtime-secret",
        )
        .expect("ack");
    assert_eq!(ack.status, "staged");
    let staged = service_fixture_state(&dir)
        .request_path(REQUEST_ID)
        .join("runtime-auth");
    assert_eq!(
        std::fs::read(&staged).expect("credential"),
        b"runtime-secret"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&staged)
                .expect("credential metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "the staged credential is owner-only from creation"
        );
    }

    drop(adapter);
    served.join().expect("session ended").expect("stream");
}

/// An uncontained endpoint refuses `runtime_auth_mount` at prepare —
/// the mount is a containment mechanism the profile cannot provide —
/// and never advertises `runtime_auth_delivery` in its honest
/// capability set.
#[test]
fn an_uncontained_endpoint_refuses_runtime_auth_at_prepare() {
    let fx = fixture("uncontained-runtime-auth");
    assert!(
        !fx.service
            .declared_capabilities()
            .iter()
            .any(|c| c == "runtime_auth_delivery"),
        "an uncontained endpoint never claims runtime-auth delivery"
    );
    let mut config = launch_config(now_seconds() + 3600);
    config["runtime_auth_mount"] = json!(true);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

/// The staged `runtime-auth` file's retention ends with the terminal
/// answer, not with a stop proof that requires a process record: a
/// refused start, a proven-not-started start, and a `prepared` record
/// whose bound deadline has passed each drop the file.
#[test]
fn staged_credentials_are_removed_after_start_refusal_or_prepare_expiry() {
    // (a) A refused start — the durable answer is terminal for the
    // request, so the staged secret's retention ends with it.
    let fx = fixture("cred-refused-start");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let staged = fx.state.request_path(REQUEST_ID).join("runtime-auth");
    let ack = fx.service.handle_credential(&CredentialDelivery::new(
        REQUEST_ID,
        INVOCATION_ID,
        &launch_config_digest_of(&config),
        b"runtime-secret",
    ));
    assert_eq!(ack.status, "staged");
    assert!(staged.is_file(), "the credential is staged");

    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": "prep-wrong",
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert!(
        !staged.exists(),
        "a refused start releases the staged credential"
    );

    // (b) A start that can prove no process exists releases the same
    // way — here a staged provider contract the launch's re-validation
    // refuses, a `known_not_started` independent of the deadline sweep.
    let fx = fixture("cred-not-started");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let mut payload = prepare_payload(&config);
    let doc = b"not-a-bindings-document";
    payload["items"].as_array_mut().unwrap().push(json!({
        "item_id": "provider-config",
        "dest": "provider",
        "path": "provider-config",
        "digest": item_content_digest(doc),
        "bytes": doc.len(),
        "data_b64": workloop_executor::auth::base64_nopad_encode(doc),
    }));
    let receipt =
        issue(&fx.service, "op-prepare", OperationKind::Prepare, payload).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let staged = fx.state.request_path(REQUEST_ID).join("runtime-auth");
    let ack = fx.service.handle_credential(&CredentialDelivery::new(
        REQUEST_ID,
        INVOCATION_ID,
        &launch_config_digest_of(&config),
        b"runtime-secret",
    ));
    assert_eq!(ack.status, "staged");
    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "known_not_started");
    assert!(
        !staged.exists(),
        "a proven-not-started answer releases the staged credential"
    );

    // (c) A `prepared` request whose bound deadline has passed can
    // never launch — the sweep's next pass drops the staged secret
    // without waiting on an acknowledgement that may never arrive.
    let fx = fixture("cred-prepared-expiry");
    let deadline = now_seconds() + 2;
    let config = launch_config(deadline);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let staged = fx.state.request_path(REQUEST_ID).join("runtime-auth");
    let ack = fx.service.handle_credential(&CredentialDelivery::new(
        REQUEST_ID,
        INVOCATION_ID,
        &launch_config_digest_of(&config),
        b"runtime-secret",
    ));
    assert_eq!(ack.status, "staged");
    while now_ms() <= deadline * 1000 {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    // Any incoming op ticks the deadline sweep.
    let _ = issue(&fx.service, "op-observe", OperationKind::Observe, json!({}));
    assert!(
        !staged.exists(),
        "an expired prepared request's staged credential is swept"
    );
}

/// A `prepared` record bound to a dead incarnation reaches the same
/// removal point as a live-bound one: the incarnation filter must not
/// strand its staged credential — a new incarnation cannot adopt a
/// bound request, so after a restart the deadline sweep is the only
/// removal path the file has.
#[test]
fn a_prepared_record_bound_to_a_dead_incarnation_releases_its_staged_credential() {
    let dir = test_dir("cred-dead-incarnation");
    write_credentials(&dir);
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service_a = ExecutorService::boot_with_port(endpoint_config(&dir), Arc::new(port.clone()))
        .expect("service boots");
    let incarnation_a = service_a.incarnation().to_string();

    let deadline = now_seconds() + 3;
    let config = launch_config(deadline);
    let receipt = issue(
        &service_a,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let staged = service_fixture_state(&dir)
        .request_path(REQUEST_ID)
        .join("runtime-auth");
    let ack = service_a.handle_credential(&CredentialDelivery::new(
        REQUEST_ID,
        INVOCATION_ID,
        &launch_config_digest_of(&config),
        b"runtime-secret",
    ));
    assert_eq!(ack.status, "staged");
    assert!(staged.is_file(), "the credential is staged");
    drop(service_a);

    // The reboot mints a fresh incarnation; the record stays bound to
    // the dead one. Before the bound deadline the file keeps the same
    // retention a live-bound record has.
    let service_b = ExecutorService::boot_with_port(endpoint_config(&dir), Arc::new(port))
        .expect("service reboots");
    assert_ne!(service_b.incarnation(), incarnation_a);
    let _ = issue(
        &service_b,
        "op-observe-1",
        OperationKind::Observe,
        json!({}),
    );
    assert!(
        staged.is_file(),
        "a dead-incarnation prepared record keeps the same retention as a live-bound one until expiry"
    );

    // Past the bound deadline the record can never launch under any
    // incarnation — the next sweep releases the staged credential.
    while now_ms() <= deadline * 1000 {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let _ = issue(
        &service_b,
        "op-observe-2",
        OperationKind::Observe,
        json!({}),
    );
    assert!(
        !staged.exists(),
        "a prepared record bound to a dead incarnation releases its staged credential at expiry"
    );
}

fn service_fixture_state(dir: &Path) -> EndpointState {
    EndpointState::open(dir.join("state")).expect("state")
}

// ---------------------------------------------------------------------
// Deadline enforcement (executor-side)
// ---------------------------------------------------------------------

#[test]
fn the_executor_enforces_the_authorized_runtime_itself() {
    let fx = fixture("deadline-enforce");
    // Far enough out to start, close enough to expire in-test. The
    // deadline is checked after start, not raced against the second
    // boundary the way a `now_seconds() + 1` window was.
    let deadline = now_seconds() + 2;
    let config = launch_config(deadline);
    let receipt = issue(
        &fx.service,
        "op-prepare",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = issue(
        &fx.service,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &request_digest()[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("receipt");
    assert_eq!(receipt.result["status"], "started");

    while now_ms() <= deadline * 1000 {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    // The executor stopped it under the bound deadline — the worker
    // got the full signaled-escalation proof, no coordinator needed.
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(receipt.result["proof"]["manner"], "signaled");
}

// ---------------------------------------------------------------------
// Start fencing after stop intent and unproven outcomes
// ---------------------------------------------------------------------

#[test]
fn a_delayed_start_after_stop_intent_is_refused_not_replayed() {
    let fx = fixture("stop-then-start");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");

    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    // A delayed start on a fresh operation id must be refused by the
    // durable stop intent — the recorded process evidence may not
    // answer `started` for an Invocation already proven stopped.
    let receipt = start(&fx.service, "op-start-late", deadline);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(
        receipt.result["reason"], "request_identity_mismatch",
        "the durable stop intent refuses the delayed start"
    );
    assert_eq!(fx.port.spawn_calls(), 1);
}

#[test]
fn a_second_start_after_an_unknown_outcome_stays_unknown() {
    let fx = fixture("unknown-then-start");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    // Identity capture failed after a possible spawn — the record
    // advances to `live_unknown` and the workspace now exists.
    fx.port.push_plan(SpawnPlan::Unknown {
        reason: "identity capture failed".into(),
    });
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "unknown");

    // A second start with a new operation id must replay the recorded
    // `unknown` — never re-dispatch (a second writer) and never
    // answer `known_not_started` (durable state cannot prove no
    // process exists).
    let receipt = start(&fx.service, "op-start-2", deadline);
    assert_eq!(receipt.result["status"], "unknown");
    assert_eq!(receipt.result["reason"], "process_identity_unavailable");
    assert_eq!(fx.port.spawn_calls(), 1);
}

#[test]
fn a_proven_stop_advances_the_record_and_frees_the_slot() {
    let fx = fixture("slot-freed");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");

    // A second request prepares while the first is live.
    let config = launch_config(deadline);
    let other_identity = ExecutorIdentity {
        request_id: "e-9:inv:9".into(),
        invocation_id: "inv-42".into(),
        request_digest: sha256_hex("taisan.test.request", b"other"),
        ..identity(&fx.service)
    };
    let prepare2 = ExecutorCommandV1::new(
        other_identity.clone(),
        "op-prepare-2",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &prepare2).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    // The first Invocation exits; observe proves the stop. The proof
    // must advance the durable record — a stale `started` state would
    // pin the single execution slot until collect/ack.
    fx.port.exit_all(0);
    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(
        fx.state
            .request(REQUEST_ID)
            .expect("request")
            .expect("record")
            .state,
        "stopped"
    );

    // The freed slot admits the second request's start.
    fx.port.push_plan(SpawnPlan::Resident);
    let start2 = ExecutorCommandV1::new(
        other_identity,
        "op-start-2",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &sha256_hex("taisan.test.request", b"other")[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &start2).expect("receipt");
    assert_eq!(receipt.result["status"], "started");
    assert_eq!(fx.port.spawn_calls(), 2);
}

#[cfg(unix)]
#[test]
fn a_start_intent_that_cannot_commit_spawns_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture("unwritable-binding");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);

    // The durable start intent must commit before any spawn: with the
    // request's binding directory unwritable the start answers
    // `unknown`, spawns nothing, and leaves the record `prepared` so a
    // repaired store retries cleanly.
    let request_dir = fx.state.request_path(REQUEST_ID);
    let saved = std::fs::metadata(&request_dir)
        .expect("metadata")
        .permissions();
    let mut readonly = saved.clone();
    readonly.set_mode(0o555);
    std::fs::set_permissions(&request_dir, readonly).expect("readonly");
    // A privileged runner ignores the mode bits — probe for that and
    // skip rather than assert a guarantee this environment lacks.
    if std::fs::write(request_dir.join(".perm-probe"), b"x").is_ok() {
        let _ = std::fs::remove_file(request_dir.join(".perm-probe"));
        std::fs::set_permissions(&request_dir, saved).expect("restore");
        return;
    }

    let receipt = start(&fx.service, "op-start", deadline);

    std::fs::set_permissions(&request_dir, saved).expect("restore");
    assert_eq!(receipt.result["status"], "unknown");
    assert_eq!(receipt.result["reason"], "unavailable");
    assert_eq!(fx.port.spawn_calls(), 0);
    assert_eq!(
        fx.state
            .request(REQUEST_ID)
            .expect("request")
            .expect("record")
            .state,
        "prepared"
    );

    let receipt = start(&fx.service, "op-start-retry", deadline);
    assert_eq!(receipt.result["status"], "started");
    assert_eq!(fx.port.spawn_calls(), 1);
}

#[test]
fn an_unproven_start_keeps_the_execution_slot() {
    let fx = fixture("unproven-slot");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    // Identity capture failed after a possible spawn — the outcome is
    // unproven, so the writer reservation must hold for everyone.
    fx.port.push_plan(SpawnPlan::Unknown {
        reason: "identity capture failed".into(),
    });
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "unknown");

    // A different request's start is refused by the held slot — a
    // second writer is never admitted while the first is unproven.
    let config = launch_config(deadline);
    let other_identity = ExecutorIdentity {
        request_id: "e-9:inv:9".into(),
        invocation_id: "inv-42".into(),
        request_digest: sha256_hex("taisan.test.request", b"other"),
        ..identity(&fx.service)
    };
    let prepare2 = ExecutorCommandV1::new(
        other_identity.clone(),
        "op-prepare-2",
        OperationKind::Prepare,
        prepare_payload(&config),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &prepare2).expect("receipt");
    assert_eq!(receipt.result["status"], "prepared");

    fx.port.push_plan(SpawnPlan::Resident);
    let start2 = ExecutorCommandV1::new(
        other_identity,
        "op-start-2",
        OperationKind::Start,
        json!({
            "prepared_id": format!("prep-{}", &sha256_hex("taisan.test.request", b"other")[..16]),
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("command");
    let receipt = issue_command(&fx.service, &start2).expect("receipt");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
    assert_eq!(fx.port.spawn_calls(), 1);
}

#[test]
fn an_unverifiable_descendant_is_never_a_silent_stopped() {
    let fx = fixture("unknown-descendant");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");
    let leader = fx.port.spawned()[0].pid;

    // A setsid-escaped descendant is merged into the recorded set by
    // the stop-time snapshot; its liveness read is unverifiable, so
    // nothing may report `stopped` while it is unaccounted for.
    let child = fx.port.adopt_child(leader);
    fx.port
        .set_inspect_unknown(child, Some("liveness read unavailable".into()));

    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "unknown");
    assert!(
        fx.state.stop_proof(REQUEST_ID).expect("proof").is_none(),
        "no stop proof exists while a recorded identity is unverifiable"
    );
    assert_eq!(
        fx.state
            .request(REQUEST_ID)
            .expect("request")
            .expect("record")
            .state,
        "started"
    );
}

#[test]
fn an_unverifiable_group_member_is_never_a_silent_stopped() {
    let fx = fixture("unknown-group-member");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");
    let leader = fx.port.spawned()[0].pid;

    // A group member adopted after the launch snapshot is only
    // visible through group_members; an unverifiable read on it must
    // keep the leader's own exit from releasing a stop proof.
    let member = fx.port.adopt_child_in_group(leader, "group-writer");
    fx.port
        .set_inspect_unknown(member, Some("liveness read unavailable".into()));
    fx.port.exit(leader, 0);

    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "unknown");
    assert!(
        fx.state.stop_proof(REQUEST_ID).expect("proof").is_none(),
        "no stop proof exists while a group member is unverifiable"
    );
    assert_eq!(
        fx.state
            .request(REQUEST_ID)
            .expect("request")
            .expect("record")
            .state,
        "started"
    );
}

// ---------------------------------------------------------------------
// Worker-controlled out/ entries
// ---------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn a_symlinked_out_member_is_refused_not_followed() {
    use std::os::unix::fs::symlink;
    let fx = fixture("out-symlink");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);

    // The Worker controls out/: a symlinked report.json at a host
    // path would exfiltrate it into the collection.
    let out = request_dir.join("out");
    std::fs::create_dir_all(&out).expect("out");
    let sentinel = fx._dir.join("host-secret");
    std::fs::write(&sentinel, b"host-secret-bytes").expect("sentinel");
    symlink(&sentinel, out.join("report.json")).expect("symlink");

    let stop = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(stop.result["status"], "stopped");

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": stop.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
    // The needle must be the sentinel's encoding under the same nopad
    // base64 `data_b64` carries — a padded literal can never occur.
    let sentinel_b64 = workloop_executor::auth::base64_nopad_encode(b"host-secret-bytes");
    assert!(
        !receipt
            .result
            .get("items")
            .and_then(|i| i.as_array())
            .is_some_and(|items| items.iter().any(|i| i["data_b64"]
                .as_str()
                .is_some_and(|b| b.contains(&sentinel_b64)))),
        "the symlink target's bytes never enter the collection"
    );

    // The same symlink at a name outside the collected whitelist is
    // never opened — a real `collected` receipt still must not carry
    // the target's bytes.
    std::fs::remove_file(out.join("report.json")).expect("remove symlink");
    std::fs::write(
        out.join("report.json"),
        br#"{"format_version":"taisan.worker.report/2","status":"completed"}"#,
    )
    .expect("report");
    symlink(&sentinel, out.join("unlisted")).expect("symlink");
    let receipt = issue(
        &fx.service,
        "op-collect-2",
        OperationKind::Collect,
        json!({"stop_proof_receipt": stop.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "collected");
    let items = receipt.result["items"].as_array().expect("items");
    assert!(!items.is_empty());
    assert!(
        !items.iter().any(|i| i["data_b64"]
            .as_str()
            .is_some_and(|b| b.contains(&sentinel_b64))),
        "the symlink target's bytes never enter the collection"
    );
}

#[cfg(unix)]
#[test]
fn a_fifo_out_member_is_refused_before_it_can_block() {
    use std::os::unix::ffi::OsStrExt;
    let fx = fixture("out-fifo");
    let request_dir = fx.state.request_path(REQUEST_ID);
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);

    // A valid report plus a FIFO under an optional whitelist name —
    // an unguarded open would block the service lock forever.
    let out = request_dir.join("out");
    std::fs::create_dir_all(&out).expect("out");
    std::fs::write(out.join("report.json"), b"{}").expect("report");
    let fifo = out.join("runtime.log");
    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("fifo path");
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

// ---------------------------------------------------------------------
// #381: git-managed workspaces and the exit-code wire field
// ---------------------------------------------------------------------

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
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

/// A digest-bound `taisan.worker.request/2` Coding request pinned at
/// `base` — the staged `request.json` the workspace rebuild parses
/// for its pin, exactly what `dispatch_remote` materializes.
fn v2_request_body(base: &str) -> Vec<u8> {
    use workloop_core::domain::InvocationRole;
    use workloop_core::worker_v2::*;
    let goal = b"build the thing\n";
    let repository = WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    };
    let mut request = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: REQUEST_ID.into(),
        invocation_id: INVOCATION_ID.into(),
        request_digest: String::new(),
        store_id: "store-1".into(),
        work_id: "w-fixture".into(),
        execution_id: "e-7".into(),
        role: InvocationRole::Coding,
        repository: repository.clone(),
        base: RequestBase {
            repository,
            object: base.into(),
        },
        spec: SpecRef {
            revision: 1,
            digest: "a".repeat(64),
        },
        workspace: WorkspaceGrant {
            workspace_id: "ws-w-fixture".into(),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: RequestBudget {
            deadline_unix_seconds: now_seconds() + 3600,
            max_runtime_seconds: 1800,
            max_turns: 8,
            max_report_bytes: 1 << 20,
            max_log_bytes: 1 << 20,
            max_verification_commands: 4,
            max_continuation_refs: 4,
        },
        required_capabilities: RequiredCapabilities {
            role: InvocationRole::Coding,
            protocol_versions: vec![],
            capabilities: vec![],
            resume: "unsupported".into(),
            verification_egress_hosts: vec![],
        },
        continuation: vec![],
        task: TaskBody::Coding {
            goal: GoalRef {
                body_ref: "bodies/goal/g".into(),
                media_type: "text/markdown".into(),
                bytes: goal.len() as u64,
                digest: sha256_hex("goal-v1", goal),
            },
            issues: vec![],
            constraints: vec![],
            verification_argv: vec![],
        },
    };
    request.request_digest = request.digest();
    request.to_canonical_bytes()
}

/// Commands bound to the V2 request body: the endpoint binds
/// `request_digest` at prepare and every later command must carry the
/// same one, so the fixture identity re-derives it over these bytes.
fn v2_identity(service: &ExecutorService, body: &[u8]) -> ExecutorIdentity {
    ExecutorIdentity {
        installation_id: INSTALLATION.into(),
        endpoint_id: ENDPOINT.into(),
        endpoint_identity_digest: endpoint_identity_digest(ENDPOINT_CRED),
        bound_incarnation_id: service.incarnation().to_string(),
        request_id: REQUEST_ID.into(),
        invocation_id: INVOCATION_ID.into(),
        request_digest: sha256_hex("taisan.test.request", body),
    }
}

fn issue_v2(
    service: &ExecutorService,
    body: &[u8],
    op_id: &str,
    kind: OperationKind,
    payload: serde_json::Value,
) -> Result<ExecutorReceiptV1, EnvelopeError> {
    let command =
        ExecutorCommandV1::new(v2_identity(service, body), op_id, kind, payload).expect("seal");
    issue_command(service, &command)
}

/// The coordinator-exported object closure: one commit under
/// `refs/taisan/export/base`, shipped as a full (non-thin) bundle —
/// the bytes a real `source.bundle` item carries.
fn source_bundle(dir: &Path, name: &str) -> (String, Vec<u8>) {
    let src = dir.join("source");
    std::fs::create_dir_all(&src).unwrap();
    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.email", "fixture@example"]);
    git(&src, &["config", "user.name", "fixture"]);
    std::fs::write(src.join("seed.txt"), "base").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-qm", "base"]);
    let base = git(&src, &["rev-parse", "HEAD"]);
    git(&src, &["update-ref", "refs/taisan/export/base", &base]);
    let bundle_path = dir.join(format!("{name}.bundle"));
    git(
        &src,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            "refs/taisan/export/base",
        ],
    );
    (base, std::fs::read(&bundle_path).unwrap())
}

/// A `workspace_git` start rebuilds the managed tree from the
/// `source.bundle` item at the request's pinned head: the bundle
/// verifies, its recorded tip is the request base, the managed branch
/// checks out clean there, the bundle itself never lands in the
/// workspace, and overlay items apply after checkout. The launch env
/// carries the remote marker the shim reads for the remote handoff.
#[test]
fn a_git_workspace_rebuilds_at_the_pinned_head_from_the_bundle() {
    let dir = test_dir("git-workspace");
    write_credentials(&dir);
    let (base, bundle) = source_bundle(&dir, "source");
    let body = v2_request_body(&base);
    let mut config = launch_config(now_seconds() + 3600);
    config["workspace_git"] = json!(true);
    let items = json!([
        {
            "item_id": "request",
            "dest": "request",
            "path": "",
            "digest": item_content_digest(&body),
            "bytes": body.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&body),
        },
        {
            "item_id": "source-bundle",
            "dest": "workspace",
            "path": "source.bundle",
            "digest": item_content_digest(&bundle),
            "bytes": bundle.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&bundle),
        },
        {
            "item_id": "overlay",
            "dest": "workspace",
            "path": "notes/extra.txt",
            "digest": item_content_digest(b"extra"),
            "bytes": 5,
            "data_b64": workloop_executor::auth::base64_nopad_encode(b"extra"),
        },
    ]);
    let payload = json!({
        "launch_config": config,
        "launch_config_digest": launch_config_digest_of(&config),
        "items": items,
    });
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service = ExecutorService::boot_with_port(endpoint_config(&dir), Arc::new(port.clone()))
        .expect("service");
    let state = EndpointState::open(dir.join("state")).expect("state");
    let request_dir = state.request_path(REQUEST_ID);

    let receipt = issue_v2(
        &service,
        &body,
        "op-prepare",
        OperationKind::Prepare,
        payload,
    )
    .expect("prepare receipt");
    assert_eq!(receipt.result["status"], "prepared");
    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_v2(
        &service,
        &body,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start receipt");
    assert_eq!(
        receipt.result["status"], "started",
        "start refused: {}",
        receipt.result
    );

    // The managed tree: git-managed, checked out clean at the exact
    // pinned head, the bundle excluded, overlay items applied.
    let ws = request_dir.join("workspace");
    assert!(ws.join(".git").is_dir(), "the workspace is git-managed");
    assert_eq!(
        git(&ws, &["rev-parse", "HEAD"]),
        base,
        "HEAD is the request's pinned base"
    );
    assert!(
        git(&ws, &["status", "--porcelain", "--untracked-files=no"]).is_empty(),
        "the managed checkout's tracked tree is clean"
    );
    assert!(ws.join("seed.txt").is_file(), "the base tree materialized");
    assert!(
        !ws.join("source.bundle").exists(),
        "the object transport never lands in the workspace"
    );
    assert!(
        ws.join("notes/extra.txt").is_file(),
        "overlay items apply after checkout"
    );
    assert!(
        git(&ws, &["remote"]).is_empty() && git(&ws, &["rev-parse", "HEAD"]) == base,
        "no remotes ride the managed tree"
    );

    // The remote marker reaches the Worker's scrubbed environment —
    // the shim keys the remote handoff off it.
    let envs = port.spawn_envs();
    assert_eq!(envs.len(), 1);
    assert!(
        envs[0]
            .vars
            .iter()
            .any(|(k, v)| k == "TAISAN_REMOTE_INVOCATION" && v == "1"),
        "the remote marker reaches the worker env"
    );
}

/// A start torn after the managed checkout but before the staged
/// overlay applied leaves a pinned, clean tree — the retry reuses the
/// checkout but must still lay the staged workspace items, the same
/// files a clean build produces.
#[test]
fn a_reused_torn_start_workspace_reapplies_staged_overlays() {
    let dir = test_dir("git-torn-reuse");
    write_credentials(&dir);
    let (base, bundle) = source_bundle(&dir, "source");
    let body = v2_request_body(&base);
    let mut config = launch_config(now_seconds() + 3600);
    config["workspace_git"] = json!(true);
    let items = json!([
        {
            "item_id": "request",
            "dest": "request",
            "path": "",
            "digest": item_content_digest(&body),
            "bytes": body.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&body),
        },
        {
            "item_id": "source-bundle",
            "dest": "workspace",
            "path": "source.bundle",
            "digest": item_content_digest(&bundle),
            "bytes": bundle.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&bundle),
        },
        {
            "item_id": "overlay",
            "dest": "workspace",
            "path": "notes/extra.txt",
            "digest": item_content_digest(b"extra"),
            "bytes": 5,
            "data_b64": workloop_executor::auth::base64_nopad_encode(b"extra"),
        },
    ]);
    let payload = json!({
        "launch_config": config,
        "launch_config_digest": launch_config_digest_of(&config),
        "items": items,
    });
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service = ExecutorService::boot_with_port(endpoint_config(&dir), Arc::new(port.clone()))
        .expect("service");
    let state = EndpointState::open(dir.join("state")).expect("state");
    let request_dir = state.request_path(REQUEST_ID);

    let receipt = issue_v2(
        &service,
        &body,
        "op-prepare",
        OperationKind::Prepare,
        payload,
    )
    .expect("prepare receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let prepared_id = receipt.result["prepared_id"].clone();

    // The first start builds the workspace and then dies at spawn —
    // `known_not_started` returns the record to `prepared`, so the
    // retry walks the workspace build again.
    port.push_plan(SpawnPlan::Refused {
        reason: "no capacity".into(),
    });
    let receipt = issue_v2(
        &service,
        &body,
        "op-start-1",
        OperationKind::Start,
        json!({
            "prepared_id": prepared_id,
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start receipt");
    assert_eq!(
        receipt.result["status"], "known_not_started",
        "start outcome: {}",
        receipt.result
    );

    // The torn state the reuse path exists for: a pinned, clean
    // checkout whose staged overlay never ran — indistinguishable
    // from a start torn between checkout and overlay.
    let ws = request_dir.join("workspace");
    std::fs::remove_file(ws.join("notes/extra.txt")).unwrap();
    assert!(
        git(&ws, &["status", "--porcelain"]).is_empty(),
        "the torn tree still verifies pinned and clean"
    );

    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_v2(
        &service,
        &body,
        "op-start-2",
        OperationKind::Start,
        json!({
            "prepared_id": prepared_id,
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start receipt");
    assert_eq!(
        receipt.result["status"], "started",
        "start refused: {}",
        receipt.result
    );
    assert!(
        ws.join("notes/extra.txt").is_file(),
        "a reused torn tree re-applies the staged overlay"
    );
}

/// A staged bundle whose recorded tips do not pin the request's base
/// is refused at the workspace build — `known_not_started`, never a
/// workspace rebuilt at a foreign head.
#[test]
fn a_bundle_without_the_pinned_base_is_refused() {
    let dir = test_dir("git-wrong-pin");
    write_credentials(&dir);
    let (_base, bundle) = source_bundle(&dir, "source");
    // The bundle pins *some* commit, but the request names a base the
    // recorded tips do not carry.
    let body = v2_request_body(&"0".repeat(40));
    let mut config = launch_config(now_seconds() + 3600);
    config["workspace_git"] = json!(true);
    let items = json!([
        {
            "item_id": "request",
            "dest": "request",
            "path": "",
            "digest": item_content_digest(&body),
            "bytes": body.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&body),
        },
        {
            "item_id": "source-bundle",
            "dest": "workspace",
            "path": "source.bundle",
            "digest": item_content_digest(&bundle),
            "bytes": bundle.len(),
            "data_b64": workloop_executor::auth::base64_nopad_encode(&bundle),
        },
    ]);
    let payload = json!({
        "launch_config": config,
        "launch_config_digest": launch_config_digest_of(&config),
        "items": items,
    });
    let port = ScriptedProcessControl::new();
    let service =
        ExecutorService::boot_with_port(endpoint_config(&dir), Arc::new(port)).expect("service");

    let receipt = issue_v2(
        &service,
        &body,
        "op-prepare",
        OperationKind::Prepare,
        payload,
    )
    .expect("prepare receipt");
    assert_eq!(receipt.result["status"], "prepared");
    let receipt = issue_v2(
        &service,
        &body,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start receipt");
    assert_eq!(receipt.result["status"], "known_not_started");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

/// The stopped proof carries the leader's proven exit status in the
/// `proof` member — the coordinator's `Exited` fact reads it, and a
/// status-zero gate can only count what was recorded.
#[test]
fn the_stopped_proof_carries_the_leader_exit_code() {
    let fx = fixture("exit-code");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    fx.port.exit_all(7);
    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(receipt.result["proof"]["leader_exit_code"], json!(7));
}

/// A stop proven by `request_stop` carries the leader's proven exit
/// status just like the observe path — the coordinator's `Exited`
/// fact reads the durable record, not which operation proved the
/// stop, and the escalation's inspection may be the first terminal
/// evidence (a natural exit before any observe ran).
#[test]
fn a_request_stop_proof_carries_the_exited_leader_code() {
    let fx = fixture("exit-code-stop");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    fx.port.exit_all(7);
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(receipt.result["proof"]["leader_exit_code"], json!(7));
}

/// A leader the escalation ended by signal carries no proven exit
/// status — absent stays absent, and a status-zero gate can never
/// count a fabricated code.
#[test]
fn a_signaled_leader_proof_records_no_exit_code() {
    let fx = fixture("exit-code-signaled");
    let deadline = now_seconds() + 3600;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    let receipt = issue(
        &fx.service,
        "op-stop",
        OperationKind::RequestStop,
        json!({}),
    )
    .expect("stop");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(receipt.result["proof"]["leader_exit_code"], json!(null));
}

/// A stop proven by deadline enforcement — not the observe arm —
/// carries the leader's proven exit status too: a worker that exited
/// normally before its bound elapsed earns its code on the sweep
/// path. `manner: signaled` proves the proof came from the
/// escalation, never the observe arm's `exit`.
#[test]
fn a_deadline_enforced_stop_carries_the_exited_leader_code() {
    let fx = fixture("exit-code-deadline");
    // Far enough out to start, close enough to expire in-test.
    let deadline = now_seconds() + 2;
    let _ = prepare(&fx.service, "op-prepare", deadline);
    fx.port.push_plan(SpawnPlan::Resident);
    let _ = start(&fx.service, "op-start", deadline);
    // The worker exits normally before the bound elapses; no observe
    // ran, so the sweep's escalation is the first terminal evidence.
    fx.port.exit_all(0);
    while now_ms() <= deadline * 1000 {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    assert_eq!(receipt.result["proof"]["manner"], "signaled");
    assert_eq!(receipt.result["proof"]["leader_exit_code"], json!(0));
}

// ---------------------------------------------------------------------
// Checkpoint flush self-effect gate
// ---------------------------------------------------------------------

const EXECUTION_ID: &str = "e-7";

/// A parseable `taisan.worker.request/2` body — the stamp and gate
/// read the staged request for the Execution/Invocation identity, so
/// a checkpoint-bearing collect needs a real v2 body staged at
/// prepare, not the minimal placeholder the other fixtures stage.
fn checkpoint_request_body() -> Vec<u8> {
    let repo = || WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    };
    let request = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: REQUEST_ID.into(),
        invocation_id: INVOCATION_ID.into(),
        request_digest: "0".repeat(64),
        store_id: "store-fixture".into(),
        work_id: "w-fixture".into(),
        execution_id: EXECUTION_ID.into(),
        role: InvocationRole::Coding,
        repository: repo(),
        base: RequestBase {
            repository: repo(),
            object: "0".repeat(40),
        },
        spec: SpecRef {
            revision: 1,
            digest: "0".repeat(64),
        },
        workspace: WorkspaceGrant {
            workspace_id: "ws-w-fixture".into(),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: RequestBudget {
            deadline_unix_seconds: now_seconds() + 3600,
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
    serde_json::to_vec(&request).expect("request serializes")
}

/// The item digest a staged request declares — the shared
/// `item_content_digest` convention the runner verifies.
fn item_digest(bytes: &[u8]) -> String {
    workloop_core::executor::item_content_digest(bytes)
}

fn prepare_checkpoint(service: &ExecutorService, op: &str, deadline: i64) -> ExecutorReceiptV1 {
    let config = launch_config(deadline);
    let body = checkpoint_request_body();
    issue(
        service,
        op,
        OperationKind::Prepare,
        json!({
            "launch_config": config,
            "launch_config_digest": launch_config_digest_of(&config),
            "items": [
                {
                    "item_id": "request",
                    "dest": "request",
                    "path": "",
                    "digest": item_digest(&body),
                    "bytes": body.len(),
                    "data_b64": workloop_executor::auth::base64_nopad_encode(&body),
                }
            ]
        }),
    )
    .expect("prepare receipt parses")
}

/// Prepare → start → Worker writes report + checkpoint → stop → the
/// first collect. Returns the collect receipt and the stop-proof
/// digest a replayed collect names.
fn drive_to_collected(fx: &Fixture, checkpoint: &[u8]) -> (ExecutorReceiptV1, String) {
    let deadline = now_seconds() + 3600;
    let receipt = prepare_checkpoint(&fx.service, "op-prepare", deadline);
    assert_eq!(receipt.result["status"], "prepared");
    fx.port.push_plan(SpawnPlan::Resident);
    let receipt = start(&fx.service, "op-start", deadline);
    assert_eq!(receipt.result["status"], "started");

    let request_dir = fx.state.request_path(REQUEST_ID);
    std::fs::create_dir_all(request_dir.join("out")).expect("out dir");
    std::fs::write(
        request_dir.join("out/report.json"),
        br#"{"format_version":"taisan.worker.report/2","status":"completed"}"#,
    )
    .expect("report");
    std::fs::write(request_dir.join("out/checkpoint.json"), checkpoint).expect("checkpoint");
    fx.port.exit_all(0);

    let receipt =
        issue(&fx.service, "op-observe", OperationKind::Observe, json!({})).expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    let receipt = issue(
        &fx.service,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect");
    (receipt, proof)
}

/// A replayed collect re-runs the serve-time gate against the durable
/// collection — the checkpoint body is read back, stamped state is
/// re-verified, and a tampered residue fails closed.
fn collect_again(fx: &Fixture, op: &str, proof: &str) -> ExecutorReceiptV1 {
    issue(
        &fx.service,
        op,
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect")
}

fn stamp_dir_of(fx: &Fixture) -> PathBuf {
    fx.state
        .request_path(REQUEST_ID)
        .join(self_effect::SELF_EFFECT_DIR)
}

#[test]
fn checkpoint_flush_gate_serves_the_lane_stamped_checkpoint() {
    let fx = fixture("flush-gate-own");
    let checkpoint = br#"{"stage":"settle","commit":"a"}"#;
    let (receipt, _proof) = drive_to_collected(&fx, checkpoint);
    assert_eq!(receipt.result["status"], "collected");
    let item_ids: Vec<&str> = receipt.result["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["item_id"].as_str().unwrap())
        .collect();
    assert!(item_ids.contains(&"checkpoint.json"));

    // The collect-path stamp verifies under the single installation
    // key at the state root — the same authority the serve-time gate
    // loads.
    let authority = self_effect::load_authority(fx.state.root())
        .unwrap()
        .expect("collect mints the state-root key");
    self_effect::verify_checkpoint(
        &stamp_dir_of(&fx),
        &authority,
        &ExecutionId(EXECUTION_ID.into()),
        &InvocationId(INVOCATION_ID.into()),
        INVOCATION_ID,
        checkpoint,
    )
    .expect("the checkpoint stamp binds the served body");
}

#[test]
fn checkpoint_flush_gate_refuses_a_missing_stamp() {
    let fx = fixture("flush-gate-missing");
    let (receipt, proof) = drive_to_collected(&fx, br#"{"stage":"settle"}"#);
    assert_eq!(receipt.result["status"], "collected");

    // Residue of a crash between stamp and collect — or a deleted
    // marker: the body stays unserved, fail closed.
    let stamp = std::fs::read_dir(stamp_dir_of(&fx))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .expect("one stamp file");
    std::fs::remove_file(stamp).unwrap();

    let receipt = collect_again(&fx, "op-collect-again", &proof);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

#[test]
fn checkpoint_flush_gate_refuses_a_non_binding_checkpoint_body() {
    let fx = fixture("flush-gate-digest");
    let (receipt, proof) = drive_to_collected(&fx, br#"{"stage":"settle"}"#);
    assert_eq!(receipt.result["status"], "collected");

    // Retained bytes that no longer match the stamped digest: the
    // stamp never authenticates bytes it did not bind.
    std::fs::write(
        fx.state
            .request_path(REQUEST_ID)
            .join("out/checkpoint.json"),
        br#"{"stage":"settle","commit":"tampered"}"#,
    )
    .unwrap();

    let receipt = collect_again(&fx, "op-collect-again", &proof);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

#[test]
fn checkpoint_flush_gate_refuses_when_the_state_root_key_is_absent() {
    let fx = fixture("flush-gate-nokey");
    let (receipt, proof) = drive_to_collected(&fx, br#"{"stage":"settle"}"#);
    assert_eq!(receipt.result["status"], "collected");

    // Key material gone after the stamp landed (restore, migration):
    // the read path never re-mints, and the placeholder authority
    // cannot verify — fail closed, never serve unverifiable bytes.
    std::fs::remove_file(fx.state.root().join(self_effect::SELF_EFFECT_KEY_FILE)).unwrap();

    let receipt = collect_again(&fx, "op-collect-again", &proof);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

#[test]
fn checkpoint_flush_gate_refuses_a_forged_known_key_stamp() {
    let fx = fixture("flush-gate-forged");
    let checkpoint = br#"{"stage":"settle"}"#;
    let (receipt, proof) = drive_to_collected(&fx, checkpoint);
    assert_eq!(receipt.result["status"], "collected");

    // Key material gone — and a stamp minted under the *published*
    // placeholder key an attacker who can reach the stamp dir could
    // compute: the gate's stand-in authority is freshly minted per
    // call, so the forged MAC/key_id never verifies.
    std::fs::remove_file(fx.state.root().join(self_effect::SELF_EFFECT_KEY_FILE)).unwrap();
    let forged = SelfEffectAuthority::new("checkpoint-flush", [0; 32]).stamp(
        &ExecutionId(EXECUTION_ID.into()),
        &InvocationId(INVOCATION_ID.into()),
        &format!("checkpoint:{INVOCATION_ID}"),
        &checkpoint_effect_digest(checkpoint),
    );
    self_effect::write_stamp(&stamp_dir_of(&fx), &forged).unwrap();

    let receipt = collect_again(&fx, "op-collect-again", &proof);
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

// ---------------------------------------------------------------------
// #383: `verify-task/1` requests — the supervisor-authorized
// verification boundary. A `verify/*` request stages a verify task
// body, launches the endpoint-configured verifier binary — never the
// Worker adapter — and collects `verification.json` evidence that
// re-binds to the sealed task. Fixtures run the real service with a
// scripted process table; the verifier is a spawned command line,
// never a live binary.
// ---------------------------------------------------------------------

const VERIFY_ARTIFACT: &str = "inv-v/patch";
const VERIFY_ID: &str = "verify/inv-v/patch";

fn verify_endpoint_config(dir: &Path) -> EndpointConfig {
    let mut config = endpoint_config(dir);
    config.verification = Some(workloop_executor::config::VerificationConfig {
        verifier_argv: vec!["/opt/taisan/taisan-verifier".into()],
        egress_allowlist: vec!["allowed.example".into()],
        toolchain: None,
        caches: vec![],
    });
    config
}

fn verify_fixture(
    dir: &Path,
    config: EndpointConfig,
) -> (ExecutorService, ScriptedProcessControl, EndpointState) {
    let port = ScriptedProcessControl::new();
    port.set_default_probe(Ok(ProbeOutcome::Exited {
        stdout: DECLARATION.as_bytes().to_vec(),
        success: true,
    }));
    let service =
        ExecutorService::boot_with_port(config, Arc::new(port.clone())).expect("service boots");
    let state = EndpointState::open(dir.join("state")).expect("state");
    (service, port, state)
}

/// The staged verify task body — `verify/<artifact>` naming the
/// produced commit the staged bundle pins.
fn verify_task_body(
    artifact_id: &str,
    base: &str,
    produced: &str,
    argv_set: Vec<Vec<String>>,
    egress_hosts: Vec<String>,
) -> Vec<u8> {
    verify_task_body_with_profile(artifact_id, base, produced, argv_set, egress_hosts, PROFILE)
}

/// The same body under a caller-chosen environment profile — the
/// profile-coupling tests' foreign descriptor.
fn verify_task_body_with_profile(
    artifact_id: &str,
    base: &str,
    produced: &str,
    argv_set: Vec<Vec<String>>,
    egress_hosts: Vec<String>,
    profile_id: &str,
) -> Vec<u8> {
    let task = workloop_core::executor::VerifyTaskV1 {
        format_version: workloop_core::executor::VERIFY_TASK_V1_FORMAT.into(),
        verification_id: format!("verify/{artifact_id}"),
        artifact_id: artifact_id.into(),
        repository: workloop_core::executor::HandoffRepository {
            host: "local".into(),
            repository: artifact_id.into(),
        },
        base_commit: base.into(),
        produced_commit: produced.into(),
        argv: argv_set,
        environment: workloop_core::executor::VerifyTaskEnvironment {
            profile_id: profile_id.into(),
            egress_hosts,
        },
        bounds: workloop_core::executor::VerifyBounds {
            per_command_timeout_ms: 60_000,
            output_cap_bytes: 64 * 1024,
        },
    };
    task.to_canonical_bytes().expect("task canonicalizes")
}

fn verify_identity(service: &ExecutorService, task: &[u8]) -> ExecutorIdentity {
    ExecutorIdentity {
        installation_id: INSTALLATION.into(),
        endpoint_id: ENDPOINT.into(),
        endpoint_identity_digest: endpoint_identity_digest(ENDPOINT_CRED),
        bound_incarnation_id: service.incarnation().to_string(),
        request_id: VERIFY_ID.into(),
        invocation_id: VERIFY_ID.into(),
        request_digest: sha256_hex("taisan.test.request", task),
    }
}

fn issue_verify(
    service: &ExecutorService,
    task: &[u8],
    op_id: &str,
    kind: OperationKind,
    payload: serde_json::Value,
) -> Result<ExecutorReceiptV1, EnvelopeError> {
    let command =
        ExecutorCommandV1::new(verify_identity(service, task), op_id, kind, payload).expect("seal");
    issue_command(service, &command)
}

fn verify_launch_config(deadline: i64) -> serde_json::Value {
    json!({
        "profile_id": PROFILE,
        "work_id": "w-fixture",
        "workspace_grant": "writable",
        "workspace_git": true,
        "required_capabilities": ["artifact_verification"],
        "limits": {
            "max_input_bytes": 1048576,
            "max_output_bytes": 1048576,
            "max_item_count": 32,
            "operation_timeout_ms": 60000
        },
        "deadline_unix_seconds": deadline,
        "stop_grace_ms": 250,
        "runtime_auth_mount": false
    })
}

fn verify_prepare_payload(
    task: &[u8],
    bundle: &[u8],
    config: &serde_json::Value,
) -> serde_json::Value {
    json!({
        "launch_config": config,
        "launch_config_digest": launch_config_digest_of(config),
        "items": [
            {
                "item_id": "request",
                "dest": "request",
                "path": "request.json",
                "digest": item_content_digest(task),
                "bytes": task.len(),
                "data_b64": workloop_executor::auth::base64_nopad_encode(task),
            },
            {
                "item_id": "source-bundle",
                "dest": "workspace",
                "path": "source.bundle",
                "digest": item_content_digest(bundle),
                "bytes": bundle.len(),
                "data_b64": workloop_executor::auth::base64_nopad_encode(bundle),
            },
        ]
    })
}

/// A `verify-result/1` body binding the sealed task — every digest by
/// the verifier's own recipe.
fn verify_result_body(task: &workloop_core::executor::VerifyTaskV1, outcome: &str) -> Vec<u8> {
    use workloop_core::executor::*;
    let command_set_digest = verify_command_set_digest(&task.argv).unwrap();
    let environment = VerifyEnvironmentReport {
        profile_id: task.environment.profile_id.clone(),
        enforcement: "hygiene".into(),
        egress_hosts: task.environment.egress_hosts.clone(),
        toolchain_digest: None,
        cache_digests: vec![],
    };
    let environment_digest = verify_environment_digest(
        &environment,
        &task.artifact_id,
        &task.produced_commit,
        &command_set_digest,
        &task.verification_id,
    )
    .unwrap();
    let results: Vec<VerifyCommandEvidence> = task
        .argv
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
        verification_id: task.verification_id.clone(),
        artifact_id: task.artifact_id.clone(),
        repository: task.repository.clone(),
        produced_commit: task.produced_commit.clone(),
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

/// The whole bound lifecycle: a verify task prepares, launches the
/// endpoint's verifier binary (never the Worker adapter), and
/// collects `verification.json` evidence that re-binds to the sealed
/// task — plus the durable record carrying `task_kind: verify`.
#[test]
fn a_verify_request_lifecycle_collects_bounded_evidence() {
    let dir = test_dir("verify-lifecycle");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let task_bytes = verify_task_body(VERIFY_ARTIFACT, "", &produced, argv_set, vec![]);
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let request_dir = state.request_path(VERIFY_ID);

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");
    assert_eq!(
        state.request(VERIFY_ID).unwrap().unwrap().task_kind,
        "verify",
        "the durable record carries the verify task kind"
    );

    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start");
    assert_eq!(
        receipt.result["status"], "started",
        "start refused: {}",
        receipt.result
    );

    // The verifier — not the Worker adapter — was spawned over the
    // rebuilt workspace pinned at the produced commit.
    let commands = port.spawned_commands();
    assert_eq!(commands.len(), 1);
    assert!(
        commands[0].contains("taisan-verifier") && commands[0].contains(" run "),
        "the verifier binary runs the verify task: {}",
        commands[0]
    );
    let ws = request_dir.join("workspace");
    assert!(ws.join(".git").is_dir());
    assert_eq!(git(&ws, &["rev-parse", "HEAD"]), produced);

    // The verifier exits having written its evidence.
    let parsed_task =
        workloop_core::executor::VerifyTaskV1::parse(&task_bytes).expect("task parses");
    std::fs::create_dir_all(request_dir.join("out")).unwrap();
    std::fs::write(
        request_dir.join("out/verification.json"),
        verify_result_body(&parsed_task, "pass"),
    )
    .unwrap();
    std::fs::write(request_dir.join("out/verification.log"), b"verifier log\n").unwrap();
    port.exit_all(0);

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-observe",
        OperationKind::Observe,
        json!({}),
    )
    .expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "collected");
    let items = receipt.result["items"].as_array().unwrap();
    let ids: Vec<&str> = items
        .iter()
        .map(|i| i["item_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"verification.json"));
    assert!(ids.contains(&"verification.log"));
    assert!(
        !ids.contains(&"report.json"),
        "a verify run carries no worker report"
    );
    // The collected evidence re-parses and binds the sealed task.
    let evidence_item = items
        .iter()
        .find(|i| i["item_id"] == "verification.json")
        .unwrap();
    let body =
        workloop_executor::auth::base64_nopad_decode(evidence_item["data_b64"].as_str().unwrap())
            .unwrap();
    let evidence = workloop_core::executor::VerifyResultV1::parse(&body, 64).unwrap();
    assert_eq!(evidence.verification_id, VERIFY_ID);
    assert_eq!(evidence.produced_commit, produced);

    let collection_id = receipt.result["collection_id"].clone();
    let collection_digest_value = receipt.result["collection_digest"].clone();
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": collection_id, "collection_digest": collection_digest_value}),
    )
    .expect("acknowledge");
    assert_eq!(receipt.result["status"], "acknowledged");
}

/// The §6 chunked prepare under a `verify/...` request id (#658):
/// request ids carry `/`, outside the transfer-id grammar, so the
/// declared collection binds the deterministic `col-<digest>` token
/// both peers derive — never the raw request id. The finalize commits
/// the same verify task kind and staged tree the inline shape does.
#[test]
fn a_verify_prepare_over_the_inline_bound_stages_by_chunked_transfer() {
    let dir = test_dir("verify-chunked-prepare");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let task_bytes = verify_task_body(VERIFY_ARTIFACT, "", &produced, argv_set, vec![]);
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, _port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let request_dir = state.request_path(VERIFY_ID);

    let collection_id = workloop_core::executor::request_collection_id(VERIFY_ID);
    assert!(
        collection_id.starts_with("col-"),
        "a /-bearing request id derives the col- token: {collection_id}"
    );
    let manifest = test_manifest(
        &workloop_core::executor::input_transfer_id(VERIFY_ID),
        &collection_id,
        &[
            ("request", "request.json", &task_bytes),
            ("source-bundle", "source.bundle", &bundle),
        ],
    );

    // A manifest claiming a foreign collection is the same refusal a
    // mismatched request binding is — a valid token naming anything
    // but the derived identity never binds.
    let foreign = test_manifest(
        "tr-in-foreign",
        "col-foreign",
        &[("request", "request.json", &task_bytes)],
    );
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-declare-foreign",
        OperationKind::Prepare,
        transfer_payload(
            &config,
            json!({
                "phase": "declare",
                "manifest": serde_json::to_value(&foreign).unwrap(),
            }),
        ),
    )
    .expect("foreign declare");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "request_identity_mismatch");

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-declare",
        OperationKind::Prepare,
        transfer_payload(
            &config,
            json!({
                "phase": "declare",
                "manifest": serde_json::to_value(&manifest).unwrap(),
            }),
        ),
    )
    .expect("declare");
    assert_eq!(receipt.result["status"], "pending");
    assert_eq!(receipt.result["next_offset"], 0);

    for (item_id, _, body) in [
        ("request", "", task_bytes.as_slice()),
        ("source-bundle", "", bundle.as_slice()),
    ] {
        for (n, (chunk, bytes)) in
            workloop_exec::remote_transfer::item_chunks(&manifest, item_id, body)
                .into_iter()
                .enumerate()
        {
            let receipt = issue_verify(
                &service,
                &task_bytes,
                &format!("op-chunk-{item_id}-{n}"),
                OperationKind::Prepare,
                transfer_payload(
                    &config,
                    json!({
                        "phase": "chunk",
                        "chunk": serde_json::to_value(&chunk).unwrap(),
                        "data_b64": workloop_executor::auth::base64_nopad_encode(bytes),
                    }),
                ),
            )
            .expect("chunk");
            assert_eq!(receipt.result["status"], "pending");
        }
    }
    // No request record exists until the finalize commits one.
    assert!(state.request(VERIFY_ID).unwrap().is_none());

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-finalize",
        OperationKind::Prepare,
        transfer_payload(
            &config,
            json!({
                "phase": "finalize",
                "manifest": serde_json::to_value(&manifest).unwrap(),
            }),
        ),
    )
    .expect("finalize");
    assert_eq!(receipt.result["status"], "prepared");
    assert_eq!(
        state.request(VERIFY_ID).unwrap().unwrap().task_kind,
        "verify",
        "the chunked finalize commits the verify task kind"
    );
    assert_eq!(
        std::fs::read(request_dir.join("prepared/request.json")).unwrap(),
        task_bytes
    );
    assert_eq!(
        std::fs::read(request_dir.join("prepared/workspace-items/source.bundle")).unwrap(),
        bundle
    );
}

/// The §6 chunked collect under the verify collection (#658): the
/// durable verify collection's identities are the same derived
/// `col-`/`tr-out-` tokens the prepare direction binds, and every
/// served slice concatenates back to the retained evidence bodies.
#[test]
fn a_verify_collection_over_the_inline_bound_serves_by_chunked_pull() {
    let dir = test_dir("verify-chunked-collect");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let argv_set = vec![vec!["cargo".to_string(), "test".to_string()]];
    let task_bytes = verify_task_body(VERIFY_ARTIFACT, "", &produced, argv_set, vec![]);
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let request_dir = state.request_path(VERIFY_ID);

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");
    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start");
    assert_eq!(receipt.result["status"], "started");

    // A retained verifier log past the inline collect budget but
    // inside the 1 MiB output bound — producible evidence no single
    // receipt can carry.
    let parsed_task =
        workloop_core::executor::VerifyTaskV1::parse(&task_bytes).expect("task parses");
    let evidence = verify_result_body(&parsed_task, "pass");
    let log: Vec<u8> = (0..800_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::create_dir_all(request_dir.join("out")).unwrap();
    std::fs::write(request_dir.join("out/verification.json"), &evidence).unwrap();
    std::fs::write(request_dir.join("out/verification.log"), &log).unwrap();
    port.exit_all(0);

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-observe",
        OperationKind::Observe,
        json!({}),
    )
    .expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    let proof = receipt.receipt_digest.clone();

    // The inline collect still refuses — the budget never moved.
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "incomplete");
    assert_eq!(receipt.result["reason"], "limit_exceeded");

    // `declare` commits the durable collection and names the
    // derived-token manifest its retained bodies serve under.
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-declare",
        OperationKind::Collect,
        json!({"stop_proof_receipt": proof, "transfer": {"phase": "declare"}}),
    )
    .expect("declare");
    assert_eq!(receipt.result["status"], "pending");
    let manifest = receipt.result["manifest"].clone();
    assert_eq!(
        manifest["transfer_id"].as_str().unwrap(),
        workloop_core::executor::output_transfer_id(VERIFY_ID)
    );
    assert_eq!(
        manifest["collection_id"].as_str().unwrap(),
        workloop_core::executor::request_collection_id(VERIFY_ID)
    );
    let chunk_size = manifest["chunk_size"].as_u64().unwrap();

    // Every declared item serves in bounded slices that concatenate
    // back to the retained bodies byte-for-byte.
    for item in manifest["items"].as_array().unwrap() {
        let item_id = item["item_id"].as_str().unwrap();
        let declared = item["bytes"].as_u64().unwrap();
        let mut assembled = Vec::new();
        let mut offset = 0u64;
        while offset < declared {
            let want = (declared - offset).min(chunk_size);
            let receipt = issue_verify(
                &service,
                &task_bytes,
                &format!("op-chunk-{item_id}-{offset}"),
                OperationKind::Collect,
                json!({
                    "stop_proof_receipt": proof,
                    "transfer": {
                        "phase": "chunk",
                        "transfer_id": manifest["transfer_id"].as_str().unwrap(),
                        "collection_id": manifest["collection_id"].as_str().unwrap(),
                        "item_id": item_id,
                        "offset": offset,
                        "bytes": want,
                    },
                }),
            )
            .expect("chunk");
            assert_eq!(receipt.result["status"], "pending");
            let body = workloop_executor::auth::base64_nopad_decode(
                receipt.result["data_b64"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(body.len() as u64, want);
            assembled.extend_from_slice(&body);
            offset += want;
        }
        let expected = match item_id {
            "verification.json" => &evidence,
            "verification.log" => &log,
            other => panic!("undeclared verify member {other}"),
        };
        assert_eq!(assembled, *expected, "{item_id} serves byte-identically");
    }

    // `finalize` under the byte-identical manifest seals the same
    // collection the inline path would have delivered — descriptors
    // only, the bodies already staged coordinator-side.
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-finalize",
        OperationKind::Collect,
        json!({
            "stop_proof_receipt": proof,
            "transfer": {"phase": "finalize", "manifest": manifest},
        }),
    )
    .expect("finalize");
    assert_eq!(receipt.result["status"], "collected");
    assert!(
        receipt.result["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i.get("data_b64").is_none()),
        "the pulled seal names descriptors, not bodies"
    );
    let collection_id = receipt.result["collection_id"].clone();
    let collection_digest = receipt.result["collection_digest"].clone();
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-ack",
        OperationKind::Acknowledge,
        json!({"collection_id": collection_id, "collection_digest": collection_digest}),
    )
    .expect("acknowledge");
    assert_eq!(receipt.result["status"], "acknowledged");
}

/// An endpoint without `[verification]` refuses the task at prepare —
/// and never declares the capability the coordinator would gate on.
#[test]
fn a_verify_task_refuses_an_unprovisioned_endpoint() {
    let dir = test_dir("verify-unprovisioned");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let task_bytes = verify_task_body(
        VERIFY_ARTIFACT,
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec![],
    );
    let config = verify_launch_config(now_seconds() + 3600);
    // `endpoint_config` carries `verification: None`.
    let (service, _port, _state) = verify_fixture(&dir, endpoint_config(&dir));
    assert!(
        !service
            .declared_capabilities()
            .iter()
            .any(|c| c == "artifact_verification"),
        "the capability is never declared without the section"
    );
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

/// A task naming a verification identity other than the wire request
/// is an identity refusal, never a staged request.
#[test]
fn a_verify_task_refuses_a_mismatched_verification_identity() {
    let dir = test_dir("verify-mismatch");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    // The task body names a different artifact's verification id.
    let task_bytes = verify_task_body(
        "other-artifact",
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec![],
    );
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, _port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "request_identity_mismatch");
    assert!(state.request(VERIFY_ID).unwrap().is_none());
}

/// The profile couple: the coordinator declares the profile the run
/// must answer to, and an endpoint configured for another profile
/// refuses the task at prepare — remote verification needs both
/// installations configured with the same approved profile.
#[test]
fn a_verify_task_naming_another_profile_is_refused() {
    let dir = test_dir("verify-profile");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let task_bytes = verify_task_body_with_profile(
        VERIFY_ARTIFACT,
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec![],
        "foreign-profile-v0.1",
    );
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, _port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "refused");
    assert!(state.request(VERIFY_ID).unwrap().is_none());
}

/// Egress is separately governed: a declared host outside the
/// endpoint's configured allowlist refuses the whole task.
#[test]
fn a_verify_task_refuses_unlisted_egress_hosts() {
    let dir = test_dir("verify-egress");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let task_bytes = verify_task_body(
        VERIFY_ARTIFACT,
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec!["unlisted.example".into()],
    );
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, _port, _state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "capability_missing");
}

/// A verification boundary carries no credential: `runtime_auth_mount`
/// on a verify request is refused at prepare — and a record written
/// around the gate still cannot launch with it.
#[test]
fn a_verify_task_never_mounts_a_runtime_credential() {
    let dir = test_dir("verify-auth-mount");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let task_bytes = verify_task_body(
        VERIFY_ARTIFACT,
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec![],
    );
    let mut config = verify_launch_config(now_seconds() + 3600);
    config["runtime_auth_mount"] = json!(true);
    let (service, _port, _state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

/// A prepare replayed byte-identically returns the recorded
/// `prepared_id` — the endpoint's replay fence makes a coordinator
/// re-mint cheap, never a second staged request.
#[test]
fn an_identical_verify_prepare_replays_the_staged_request() {
    let dir = test_dir("verify-replay");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let task_bytes = verify_task_body(
        VERIFY_ARTIFACT,
        "",
        &produced,
        vec![vec!["true".to_string()]],
        vec![],
    );
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, _port, _state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let payload = verify_prepare_payload(&task_bytes, &bundle, &config);
    let first = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        payload.clone(),
    )
    .expect("prepare");
    let second = issue_verify(
        &service,
        &task_bytes,
        "op-prepare-2",
        OperationKind::Prepare,
        payload,
    )
    .expect("replay");
    assert_eq!(first.result["status"], "prepared");
    assert_eq!(second.result["status"], "prepared");
    assert_eq!(first.result["prepared_id"], second.result["prepared_id"]);
}

/// A staged bundle that cannot prove the task's pinned produced
/// commit refuses the start — the workspace is never built on a
/// commit the task did not seal.
#[test]
fn a_verify_start_refuses_a_bundle_missing_the_produced_commit() {
    let dir = test_dir("verify-wrong-commit");
    write_credentials(&dir);
    let (_produced, bundle) = source_bundle(&dir, "source");
    // A valid 40-hex commit the bundle provably does not carry.
    let foreign_commit = "1".repeat(40);
    let task_bytes = verify_task_body(
        VERIFY_ARTIFACT,
        "",
        &foreign_commit,
        vec![vec!["true".to_string()]],
        vec![],
    );
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, port, _state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");
    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start");
    assert_eq!(receipt.result["status"], "known_not_started");
    assert_eq!(port.spawn_calls(), 0, "the verifier never spawned");
}

/// Evidence naming a foreign verification identity invalidates the
/// collection — the endpoint never ships a body that answers a
/// different task.
#[test]
fn verify_evidence_naming_a_foreign_identity_invalidates_the_collection() {
    let dir = test_dir("verify-foreign-evidence");
    write_credentials(&dir);
    let (produced, bundle) = source_bundle(&dir, "source");
    let argv_set = vec![vec!["true".to_string()]];
    let task_bytes = verify_task_body(VERIFY_ARTIFACT, "", &produced, argv_set.clone(), vec![]);
    let config = verify_launch_config(now_seconds() + 3600);
    let (service, port, state) = verify_fixture(&dir, verify_endpoint_config(&dir));
    let request_dir = state.request_path(VERIFY_ID);

    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-prepare",
        OperationKind::Prepare,
        verify_prepare_payload(&task_bytes, &bundle, &config),
    )
    .expect("prepare");
    assert_eq!(receipt.result["status"], "prepared");
    port.push_plan(SpawnPlan::Resident);
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-start",
        OperationKind::Start,
        json!({
            "prepared_id": receipt.result["prepared_id"],
            "launch_config_digest": launch_config_digest_of(&config),
        }),
    )
    .expect("start");
    assert_eq!(receipt.result["status"], "started");

    // The evidence answers a different verification identity.
    let mut foreign = workloop_core::executor::VerifyTaskV1::parse(&task_bytes).unwrap();
    foreign.verification_id = "verify/other-artifact".into();
    std::fs::create_dir_all(request_dir.join("out")).unwrap();
    std::fs::write(
        request_dir.join("out/verification.json"),
        verify_result_body(&foreign, "pass"),
    )
    .unwrap();
    port.exit_all(0);
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-observe",
        OperationKind::Observe,
        json!({}),
    )
    .expect("observe");
    assert_eq!(receipt.result["status"], "stopped");
    let receipt = issue_verify(
        &service,
        &task_bytes,
        "op-collect",
        OperationKind::Collect,
        json!({"stop_proof_receipt": receipt.receipt_digest}),
    )
    .expect("collect");
    assert_eq!(receipt.result["status"], "invalid");
    assert_eq!(receipt.result["reason"], "collection_invalid");
}

// ---------------------------------------------------------------------
// Chunked input transfer (contract §6, #642): declare/chunk/finalize
// inside `prepare` ops — the wire path an oversized export rides.
// ---------------------------------------------------------------------

/// A chunked `prepare` leg's payload — the launch config every op
/// carries plus the phase member.
fn transfer_payload(config: &serde_json::Value, transfer: serde_json::Value) -> serde_json::Value {
    json!({
        "launch_config": config,
        "launch_config_digest": launch_config_digest_of(config),
        "transfer": transfer,
    })
}

/// A manifest over literal bodies — `(item_id, path, body)` rows in
/// the export's item-id grammar, chunked small enough to exercise
/// multiple segments.
fn test_manifest(
    transfer_id: &str,
    collection_id: &str,
    items: &[(&str, &str, &[u8])],
) -> ExecutorTransferV1 {
    ExecutorTransferV1::declared(
        transfer_id,
        collection_id,
        64,
        items
            .iter()
            .map(|(item_id, path, body)| TransferItemV1 {
                item_id: item_id.to_string(),
                path: path.to_string(),
                bytes: body.len() as u64,
                digest: item_content_digest(body),
            })
            .collect(),
    )
    .expect("manifest declares")
}

/// One `declare` leg.
fn send_declare(
    service: &ExecutorService,
    op: &str,
    manifest: &ExecutorTransferV1,
    config: &serde_json::Value,
) -> ExecutorReceiptV1 {
    issue(
        service,
        op,
        OperationKind::Prepare,
        transfer_payload(
            config,
            json!({
                "phase": "declare",
                "manifest": serde_json::to_value(manifest).unwrap(),
            }),
        ),
    )
    .expect("declare receipt")
}

/// One `finalize` leg.
fn send_finalize(
    service: &ExecutorService,
    op: &str,
    manifest: &ExecutorTransferV1,
    config: &serde_json::Value,
) -> ExecutorReceiptV1 {
    issue(
        service,
        op,
        OperationKind::Prepare,
        transfer_payload(
            config,
            json!({
                "phase": "finalize",
                "manifest": serde_json::to_value(manifest).unwrap(),
            }),
        ),
    )
    .expect("finalize receipt")
}

/// One `chunk` leg with an explicit header — callers build the chunk
/// so out-of-order and conflicting offsets are mintable.
fn send_chunk(
    service: &ExecutorService,
    op: &str,
    chunk: &ExecutorChunkV1,
    body: &[u8],
    config: &serde_json::Value,
) -> ExecutorReceiptV1 {
    issue(
        service,
        op,
        OperationKind::Prepare,
        transfer_payload(
            config,
            json!({
                "phase": "chunk",
                "chunk": serde_json::to_value(chunk).unwrap(),
                "data_b64": workloop_executor::auth::base64_nopad_encode(body),
            }),
        ),
    )
    .expect("chunk receipt")
}

/// A chunked `prepare` stages the exact surface an inline `prepare`
/// does — the same request record, the same `prepared/` layout.
#[test]
fn a_chunked_prepare_stages_the_inline_layout() {
    let fx = fixture("chunked-prepare");
    let deadline = now_seconds() + 3600;
    let config = launch_config(deadline);
    let request = request_body();
    let input: Vec<u8> = b"chunked-input-body".repeat(8);
    let manifest = test_manifest(
        "tr-in-test",
        REQUEST_ID,
        &[
            ("request", "request.json", &request),
            ("input-seed.txt", "input/seed.txt", &input),
            ("source-bundle", "source.bundle", b"bundle-bytes"),
        ],
    );

    let receipt = send_declare(&fx.service, "op-declare", &manifest, &config);
    assert_eq!(receipt.result["status"], "pending");
    assert_eq!(receipt.result["transfer_id"], "tr-in-test");
    assert_eq!(receipt.result["next_offset"], 0);

    // Every chunk lands `pending` with the journaled offset — the
    // transfer's only durable form mid-sequence is the staging.
    for (item_id, _, body) in [
        ("request", "", request.as_slice()),
        ("input-seed.txt", "", input.as_slice()),
        ("source-bundle", "", b"bundle-bytes".as_slice()),
    ] {
        for (n, (chunk, bytes)) in
            workloop_exec::remote_transfer::item_chunks(&manifest, item_id, body)
                .into_iter()
                .enumerate()
        {
            let receipt = send_chunk(
                &fx.service,
                &format!("op-chunk-{item_id}-{n}"),
                &chunk,
                bytes,
                &config,
            );
            assert_eq!(receipt.result["status"], "pending");
            assert_eq!(receipt.result["transfer_id"], "tr-in-test");
        }
    }
    // No request record exists until the finalize op commits one —
    // an interrupted transfer never half-binds the request.
    assert!(fx.state.request(REQUEST_ID).expect("read").is_none());

    let receipt = send_finalize(&fx.service, "op-finalize", &manifest, &config);
    assert_eq!(receipt.result["status"], "prepared");

    let request_dir = fx.state.request_path(REQUEST_ID);
    assert_eq!(
        std::fs::read(request_dir.join("prepared/request.json")).unwrap(),
        request
    );
    assert_eq!(
        std::fs::read(request_dir.join("prepared/input/seed.txt")).unwrap(),
        input
    );
    assert_eq!(
        std::fs::read(request_dir.join("prepared/workspace-items/source.bundle")).unwrap(),
        b"bundle-bytes"
    );
    // The completed transfer's spool is reclaimed — the request owns
    // the staged bodies from here on.
    assert!(!fx._dir.join("state/transfers/complete/tr-in-test").exists());
}

/// A replayed declare and a replayed chunk are the contract's resume:
/// byte-identical content answers `pending` at the journaled offset,
/// a different digest at an occupied offset refuses
/// `conflicting_replay` — and the terminal refusal retires the staged
/// prefix, which no honest sequence can still resume.
#[test]
fn a_chunked_transfer_replays_and_conflicts_by_the_contract() {
    let fx = fixture("chunked-replay");
    let config = launch_config(now_seconds() + 3600);
    let body: Vec<u8> = (0u8..200).collect();
    let manifest = test_manifest(
        "tr-in-replay",
        REQUEST_ID,
        &[
            ("request", "request.json", &request_body()),
            ("input-a", "input/a", &body),
        ],
    );
    send_declare(&fx.service, "op-declare-1", &manifest, &config);
    // A byte-identical redeclare is the resume, not a conflict.
    let receipt = send_declare(&fx.service, "op-declare-2", &manifest, &config);
    assert_eq!(receipt.result["status"], "pending");

    let (first, first_body) =
        workloop_exec::remote_transfer::item_chunks(&manifest, "input-a", &body)
            .into_iter()
            .next()
            .expect("first chunk");
    let receipt = send_chunk(&fx.service, "op-chunk-1", &first, first_body, &config);
    assert_eq!(receipt.result["status"], "pending");
    assert_eq!(receipt.result["next_offset"].as_u64().unwrap(), first.bytes);
    // The same chunk again is a replay — answered at the same offset.
    let receipt = send_chunk(&fx.service, "op-chunk-1b", &first, first_body, &config);
    assert_eq!(receipt.result["status"], "pending");
    // A different body at an occupied offset is a conflicting replay —
    // the header is well-formed over a same-size foreign body, and the
    // staged bytes disagree with it.
    let alt = vec![9u8; first.bytes as usize];
    let mut other = first.clone();
    other.chunk_digest = workloop_core::executor::chunk_body_digest(&alt);
    let receipt = send_chunk(&fx.service, "op-chunk-2", &other, &alt, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "conflicting_replay");
    // The terminal refusal retires the staging — the recorded verdict
    // ends the sender's sequence and the journaled prefix cannot be
    // resumed by it. A further op finds no declared session.
    assert!(
        !fx._dir
            .join("state/transfers/staging/tr-in-replay")
            .exists()
    );
    let (third, third_body) =
        workloop_exec::remote_transfer::item_chunks(&manifest, "input-a", &body)
            .into_iter()
            .nth(2)
            .expect("third chunk");
    let receipt = send_chunk(&fx.service, "op-chunk-3", &third, third_body, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");
}

/// A chunk naming an undeclared transfer, a manifest naming another
/// request's collection, and a manifest over the bound limits all
/// refuse — nothing stages for them.
#[test]
fn a_chunked_prepare_refuses_foreign_and_over_bound_transfers() {
    let fx = fixture("chunked-refusals");
    let config = launch_config(now_seconds() + 3600);
    let manifest = test_manifest(
        "tr-in-a",
        REQUEST_ID,
        &[("request", "request.json", &request_body())],
    );

    // A chunk for a transfer never declared has no staging to land in.
    let body_value = request_body();
    let (chunk, body) =
        workloop_exec::remote_transfer::item_chunks(&manifest, "request", &body_value)
            .into_iter()
            .next()
            .expect("chunk");
    let receipt = send_chunk(&fx.service, "op-chunk-undeclared", &chunk, body, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");

    // A manifest claiming another request's collection never binds —
    // the transfer id alone cannot graft foreign input onto this
    // request.
    let foreign = test_manifest(
        "tr-in-foreign",
        "other-request",
        &[("request", "request.json", &request_body())],
    );
    let receipt = send_declare(&fx.service, "op-declare-foreign", &foreign, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "request_identity_mismatch");

    // A manifest over the bound's declared limits refuses before a
    // single byte stages.
    let big = vec![0u8; 2 * 1024 * 1024];
    let over = test_manifest(
        "tr-in-over",
        REQUEST_ID,
        &[
            ("request", "request.json", &request_body()),
            ("source-bundle", "source.bundle", &big),
        ],
    );
    let receipt = send_declare(&fx.service, "op-declare-over", &over, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "limit_exceeded");
}

/// A finalize over an incomplete transfer is `pending` — the sender
/// resumes, never retries into a different outcome; a tampered body
/// refuses before anything stages.
#[test]
fn a_chunked_finalize_is_pending_until_every_byte_verifies() {
    let fx = fixture("chunked-incomplete");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let input = vec![7u8; 128];
    let manifest = test_manifest(
        "tr-in-incomplete",
        REQUEST_ID,
        &[
            ("request", "request.json", &request),
            ("input-a", "input/a", &input),
        ],
    );
    send_declare(&fx.service, "op-declare", &manifest, &config);

    let receipt = send_finalize(&fx.service, "op-finalize-early", &manifest, &config);
    assert_eq!(receipt.result["status"], "pending");
    assert!(fx.state.request(REQUEST_ID).expect("read").is_none());

    // A chunk body the declared digest does not cover refuses — the
    // journaled offset never advances for it, and the terminal verdict
    // retires the staging.
    let (chunk, _) = workloop_exec::remote_transfer::item_chunks(&manifest, "input-a", &input)
        .into_iter()
        .next()
        .expect("first chunk");
    let tampered = vec![0u8; chunk.bytes as usize];
    let receipt = send_chunk(&fx.service, "op-chunk-tampered", &chunk, &tampered, &config);
    assert_eq!(receipt.result["status"], "refused");
    assert_eq!(receipt.result["reason"], "input_invalid");
    assert!(
        !fx._dir
            .join("state/transfers/staging/tr-in-incomplete")
            .exists()
    );
}

/// The recorded-op replay covers the chunked sequence end to end:
/// the same finalize op answers from its durable receipt, and a new
/// finalize op after the record commits replays `prepared` — never a
/// second stage.
#[test]
fn a_chunked_finalize_replays_through_the_recorded_receipt() {
    let fx = fixture("chunked-finalize-replay");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let manifest = test_manifest(
        "tr-in-done",
        REQUEST_ID,
        &[("request", "request.json", &request)],
    );
    send_declare(&fx.service, "op-declare", &manifest, &config);
    let (chunk, body) = workloop_exec::remote_transfer::item_chunks(&manifest, "request", &request)
        .into_iter()
        .next()
        .expect("chunk");
    send_chunk(&fx.service, "op-chunk", &chunk, body, &config);
    let receipt = send_finalize(&fx.service, "op-finalize", &manifest, &config);
    assert_eq!(receipt.result["status"], "prepared");

    // The same op id returns the recorded receipt verbatim.
    let replay = send_finalize(&fx.service, "op-finalize", &manifest, &config);
    assert_eq!(replay.receipt_digest, receipt.receipt_digest);
    // A fresh op after the binding exists replays `prepared` — the
    // immutable-record rule, never a re-stage.
    let again = send_finalize(&fx.service, "op-finalize-again", &manifest, &config);
    assert_eq!(again.result["status"], "prepared");
}

/// A retryable fault at finalize — the store cannot traverse its own
/// staging — answers `unknown` and keeps the journaled bytes: a
/// re-issued finalize must retry against the same staged copy, not
/// find a dropped directory and wedge at `Incomplete`.
#[test]
#[cfg(unix)]
fn a_chunked_finalize_keeps_staging_through_a_retryable_fault() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        // Root ignores file modes; the fault path needs EACCES.
        return;
    }
    let fx = fixture("chunked-fault-retry");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let input: Vec<u8> = b"retryable-fault-body".repeat(4);
    let manifest = test_manifest(
        "tr-in-fault",
        REQUEST_ID,
        &[
            ("request", "request.json", &request),
            ("input-a", "input/a", &input),
        ],
    );
    send_declare(&fx.service, "op-declare", &manifest, &config);
    for (item_id, body) in [
        ("request", request.as_slice()),
        ("input-a", input.as_slice()),
    ] {
        for (n, (chunk, bytes)) in
            workloop_exec::remote_transfer::item_chunks(&manifest, item_id, body)
                .into_iter()
                .enumerate()
        {
            let receipt = send_chunk(
                &fx.service,
                &format!("op-chunk-{item_id}-{n}"),
                &chunk,
                bytes,
                &config,
            );
            assert_eq!(receipt.result["status"], "pending");
        }
    }

    // The staging directory becomes untraversable between the last
    // chunk and the finalize — a retryable store fault, not a
    // verdict on the staged bytes.
    let staging = fx._dir.join("state/transfers/staging/tr-in-fault");
    let saved = std::fs::metadata(&staging).expect("staging").permissions();
    let mut locked = saved.clone();
    locked.set_mode(0o000);
    std::fs::set_permissions(&staging, locked).expect("lock staging");
    let faulted = send_finalize(&fx.service, "op-finalize-1", &manifest, &config);
    std::fs::set_permissions(&staging, saved).expect("restore staging");

    assert_eq!(faulted.result["status"], "unknown");
    assert!(
        staging.is_dir(),
        "an unknown finalize keeps the journaled staging"
    );

    // A fresh finalize op re-runs the faulted step and commits
    // against the kept bytes — the only recovery path a coordinator
    // has when the first receipt never recorded.
    let retried = send_finalize(&fx.service, "op-finalize-2", &manifest, &config);
    assert_eq!(retried.result["status"], "prepared");
}

/// A retryable `unavailable` at `runner.stage` is an unproven
/// `unknown`, not a recorded `refused` — the verdict would
/// tombstone the request and the finalize arm would drop the
/// finalized transfer, killing a fully-uploaded request on a
/// transient IO error.
#[test]
fn a_chunked_finalize_maps_a_retryable_stage_fault_to_unknown() {
    let fx = fixture("chunked-stage-fault");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let manifest = test_manifest(
        "tr-stage-fault",
        REQUEST_ID,
        &[("request", "request.json", &request)],
    );
    send_declare(&fx.service, "op-declare", &manifest, &config);
    for (n, (chunk, body)) in
        workloop_exec::remote_transfer::item_chunks(&manifest, "request", &request)
            .into_iter()
            .enumerate()
    {
        send_chunk(&fx.service, &format!("op-chunk-{n}"), &chunk, body, &config);
    }

    // A torn file where `runner.stage` must create its staging dir —
    // the first durable write of the commit fails `unavailable`.
    let request_dir = fx.state.request_path(REQUEST_ID);
    std::fs::create_dir_all(&request_dir).expect("request dir");
    let blocker = request_dir.join("staging");
    std::fs::write(&blocker, b"torn").expect("blocker");
    let faulted = send_finalize(&fx.service, "op-finalize-1", &manifest, &config);
    std::fs::remove_file(&blocker).expect("clear blocker");

    assert_eq!(faulted.result["status"], "unknown");
    assert_eq!(faulted.result["reason"], "unavailable");
    assert!(
        fx._dir
            .join("state/transfers/complete/tr-stage-fault")
            .is_dir(),
        "an unknown finalize keeps the finalized transfer for the retry"
    );

    let retried = send_finalize(&fx.service, "op-finalize-2", &manifest, &config);
    assert_eq!(retried.result["status"], "prepared");
}

/// A finalize carrying a different manifest under the same
/// `transfer_id` is `conflicting_replay` — the declared manifest is
/// the session's identity, never the payload's own item set. A
/// subset manifest would otherwise commit a `prepared` tree missing
/// declared bytes.
#[test]
fn a_chunked_finalize_refuses_a_manifest_unequal_to_the_declared() {
    let fx = fixture("chunked-manifest-conflict");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let workspace = b"workspace-body".to_vec();
    let manifest = test_manifest(
        "tr-mismatch",
        REQUEST_ID,
        &[
            ("request", "request.json", &request),
            ("workspace", "workspace.bin", &workspace),
        ],
    );
    send_declare(&fx.service, "op-declare", &manifest, &config);
    for (item_id, body) in [("request", &request), ("workspace", &workspace)] {
        for (n, (chunk, chunk_body)) in
            workloop_exec::remote_transfer::item_chunks(&manifest, item_id, body)
                .into_iter()
                .enumerate()
        {
            send_chunk(
                &fx.service,
                &format!("op-chunk-{item_id}-{n}"),
                &chunk,
                chunk_body,
                &config,
            );
        }
    }

    // A finalize that drops the workspace item — the payload's own
    // item set would stage a request missing declared bytes.
    let subset = test_manifest(
        "tr-mismatch",
        REQUEST_ID,
        &[("request", "request.json", &request)],
    );
    let refused = send_finalize(&fx.service, "op-finalize", &subset, &config);
    assert_eq!(refused.result["status"], "refused");
    assert_eq!(refused.result["reason"], "conflicting_replay");
    assert!(
        !fx._dir.join("state/transfers/staging/tr-mismatch").exists(),
        "a refused verdict retires the staged bytes"
    );
}

/// A finalize for a `transfer_id` that was never declared is
/// `input_invalid` — no declared session exists to prove the item
/// set against, so it can never commit.
#[test]
fn a_chunked_finalize_without_a_declare_is_refused_foreign() {
    let fx = fixture("chunked-undeclared-finalize");
    let config = launch_config(now_seconds() + 3600);
    let request = request_body();
    let manifest = test_manifest(
        "tr-undeclared",
        REQUEST_ID,
        &[("request", "request.json", &request)],
    );
    let refused = send_finalize(&fx.service, "op-finalize", &manifest, &config);
    assert_eq!(refused.result["status"], "refused");
    assert_eq!(refused.result["reason"], "input_invalid");
}
