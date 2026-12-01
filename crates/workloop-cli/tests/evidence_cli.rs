//! CLI contract tests for `evidence export` / `evidence artifact`
//! (proposal T3): exactly one frozen `QueryEnvelope` on stdout, the
//! documented exit classes, boundary validation for paths and digests,
//! and safe artifact publication. Pages are checked by the same
//! `decode_export_envelope` / `validate_snapshot` /
//! `validate_artifact_result` functions the frozen `rui-evidence-v1`
//! fixture suite exercises.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use workloop_core::command::{FindingChoice, FindingDecision};
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::store::Effect;
use workloop_evidence_protocol::*;
use workloop_store::artifact_class::ArtifactClass;
use workloop_store::export_profile::ExportManifest;
use workloop_store::sqlite::SqliteStore;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_workloop-cli"))
}

fn root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-evidence-cli-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn output_at(root: &Path, args: &[&str]) -> Output {
    let db = root.join("workloop.db");
    let config = root.join("config.json");
    let mut full = vec![
        "--db".into(),
        db.to_string_lossy().into_owned(),
        "--config".into(),
        config.to_string_lossy().into_owned(),
    ];
    full.extend(args.iter().map(|s| s.to_string()));
    Command::new(bin())
        .args(&full)
        .output()
        .expect("taisan runs")
}

fn export_envelope(output: &Output) -> QueryEnvelope<ExportPage> {
    decode_export_envelope(&output.stdout)
        .unwrap_or_else(|e| panic!("stdout is a valid export envelope ({e:?})"))
}

// --- a recorded history (same shape as the store contract suite) ---

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("local-repo"))
}

fn populate(db: &Path) {
    let store = SqliteStore::open(db, 2).unwrap();
    let binding = HostBinding::new(
        AdapterId::trusted("fixture"),
        repo(),
        1,
        [],
        vec![RoleBinding {
            role: ActorRole::Publication,
            actor: HostActorRef {
                host: host(),
                actor: HostActorId::trusted("pub-agent"),
            },
            credential_ref: CredentialRef::trusted("cred"),
        }],
    )
    .unwrap();
    let work = Work {
        id: WorkId("w-1".into()),
        version: 1,
        binding,
        spec: 1,
        approved_spec: 1,
        source_gate: SourceGate::NotApplicable,
        policy: WorkPolicy::default(),
        provenance: WorkProvenance::Lane,
        created_seq: 0,
        change_binding: None,
    };
    let spec = SpecSnapshot {
        work_id: work.id.clone(),
        revision: 1,
        payload: SpecPayload {
            intent: "synthetic intent".into(),
            sources: vec![],
            constraints: vec!["no network".into()],
            verification_argv: vec![vec!["cargo".into(), "test".into()]],
            required_checks: vec![],
            lanes: LanePolicy::default(),
        },
        digest: "d".repeat(64),
        approved_by: Actor {
            kind: ActorKind::Human,
            external_id: "tester".into(),
        },
        recorded_seq: 0,
    };
    let mut execution = Execution {
        id: ExecutionId("e-1".into()),
        work_id: work.id.clone(),
        ordinal: 0,
        state: ExecutionState::Running,
        waiting_reason: None,
        desired_action: None,
        terminal_code: None,
        pause_reason: None,
        repair_prerequisites: vec![],
        outcome: None,
        enqueued_seq: 0,
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: false,
            network: false,
        },
        input: InvocationInput {
            input: serde_json::Value::Null,
            resume: false,
            next_execution_input: None,
            previous_execution_outcome: None,
        },
        budget: ExecutionBudget::default(),
        invocations_used: 0,
        review_rounds_used: 0,
        started_seq: None,
        started_unix_seconds: None,
        recovery_attempts_used: 0,
        recovery_deadline_unix_seconds: None,
        uncertain_since_unix_seconds: None,
        paused_since_unix_seconds: None,
        next_role: None,
    };
    let effects = vec![
        Effect::InsertWork {
            work: work.clone(),
            spec,
            issue_refs: vec![],
            claims: vec![],
            usage: WorkUsage::new(&work.id),
        },
        Effect::InsertExecution {
            execution: execution.clone(),
        },
        Effect::InsertRequest {
            request: InvocationRequest {
                placement: None,
                request_id: "req-c1".into(),
                work_id: work.id.clone(),
                execution_id: execution.id.clone(),
                role: InvocationRole::Coding,
                spec_revision: 1,
                payload: serde_json::Value::Null,
                adapter_binding: None,
            },
        },
        Effect::InsertInvocation {
            invocation: Invocation {
                id: InvocationId("inv-c1".into()),
                request_id: "req-c1".into(),
                execution_id: execution.id.clone(),
                role: InvocationRole::Coding,
                state: InvocationState::Done,
                process_identity: None,
                descendants: vec![],
                required_artifacts: vec![],
                evidence_refs: vec![],
            },
        },
        Effect::UpsertHandoff {
            handoff: ArtifactHandoff {
                artifact_id: "art-c1".into(),
                invocation_id: InvocationId("inv-c1".into()),
                request_id: "req-c1".into(),
                work_id: work.id.clone(),
                execution_id: execution.id.clone(),
                base: "base-1".into(),
                produced: Some("head-1".into()),
                manifest_digest: None,
                state: HandoffState::Acknowledged,
                invalid_reason: None,
                attempt: 0,
                verification_placement: None,
                recorded_seq: 0,
            },
            expected_seq: 0,
        },
        Effect::InsertReviewRound {
            round: ReviewRound {
                id: "round-1".into(),
                work_id: work.id.clone(),
                target: DiffTarget {
                    change: ChangeRequestRef {
                        repository: repo(),
                        change_request: ChangeRequestId::trusted("cr-1"),
                        display_number: Some(1),
                    },
                    head: CommitRevision::new(repo(), "head-1").unwrap(),
                    base: None,
                    target_revision: None,
                },
                source: "reviewer".into(),
                source_revision: None,
                completeness: "complete".into(),
                set_digest: "s".repeat(64),
                generation: 1,
                seq: 0,
            },
            occurrences: vec![FindingOccurrence {
                id: "occ-1".into(),
                round_id: "round-1".into(),
                source_key: "key-occ-1".into(),
                content_digest: None,
                severity: Some("warn".into()),
                position: None,
                thread_id: None,
                summary: None,
            }],
        },
        Effect::InsertRoundJudgment {
            judgment: RoundJudgment {
                id: "j-1".into(),
                work_id: work.id.clone(),
                round_id: "round-1".into(),
                set_digest: "s".repeat(64),
                decisions: vec![FindingDecision {
                    occurrence_id: "occ-1".into(),
                    choice: FindingChoice::Fix,
                    rationale: None,
                }],
                actor_id: "tester".into(),
                seq: 0,
            },
        },
        Effect::InsertRequest {
            request: InvocationRequest {
                placement: None,
                request_id: "req-f1".into(),
                work_id: work.id.clone(),
                execution_id: execution.id.clone(),
                role: InvocationRole::Fix,
                spec_revision: 1,
                payload: serde_json::Value::Null,
                adapter_binding: None,
            },
        },
        Effect::UpsertHandoff {
            handoff: ArtifactHandoff {
                artifact_id: "art-f1".into(),
                invocation_id: InvocationId("inv-f1".into()),
                request_id: "req-f1".into(),
                work_id: work.id.clone(),
                execution_id: execution.id.clone(),
                base: "head-1".into(),
                produced: Some("head-2".into()),
                manifest_digest: None,
                state: HandoffState::Acknowledged,
                invalid_reason: None,
                attempt: 0,
                verification_placement: None,
                recorded_seq: 0,
            },
            expected_seq: 0,
        },
        Effect::InsertVerificationResult {
            result: VerificationResult {
                id: "v-1".into(),
                artifact_id: "art-f1".into(),
                requirement: "verification_argv[0]".into(),
                argv: vec!["cargo".into(), "test".into()],
                produced: "head-2".into(),
                environment_digest: "e".repeat(64),
                result: VerificationOutcome::Pass,
                output: "ok".into(),
                recorded_seq: 0,
            },
        },
        {
            execution.state = ExecutionState::Succeeded;
            execution.outcome = Some(workloop_core::observation::Outcome {
                state: ExecutionState::Succeeded,
                code: None,
                detail: None,
                evidence_refs: vec![],
                recorded_seq: 11,
            });
            Effect::UpdateExecution {
                execution,
                expected_state: ExecutionState::Running,
            }
        },
    ];
    for e in &effects {
        store
            .append_event("effect", &serde_json::to_string(e).unwrap())
            .unwrap();
    }
}

fn artifact_bytes(db: &Path) -> BTreeMap<String, Vec<u8>> {
    let snap = SqliteStore::open(db, 2)
        .unwrap()
        .evidence_history()
        .unwrap();
    snap.events
        .iter()
        .map(|e| (format!("event:{}", e.seq), e.payload.clone().into_bytes()))
        .collect()
}

#[test]
fn export_full_sequence_validates_against_the_frozen_contract() {
    let root = root("full");
    populate(&root.join("workloop.db"));
    let output = output_at(&root, &["evidence", "export", "--limit", "500"]);
    let env = export_envelope(&output);
    env.validate_export().unwrap();
    assert!(matches!(env.schema_version, SchemaVersion::V1));
    assert_eq!(
        env.command.as_ref().unwrap().kind,
        CommandKind::EvidenceExport
    );
    let page = env.result.as_ref().unwrap();
    let req = ExportRequest {
        protocol_version: ProtocolVersion::V1,
        after: None,
        cursor: None,
        limit: 500,
    };
    let snapshot = validate_snapshot(
        &[(req, page.clone())],
        None,
        &artifact_bytes(&root.join("workloop.db")),
    )
    .unwrap();
    assert!(snapshot.unsupported_links().is_empty());
    assert_eq!(env.as_of, Some(page.snapshot_seq));
    assert!(!page.entities.is_empty());
}

#[test]
fn paginated_export_and_delta_after_checkpoint() {
    let root = root("paged");
    populate(&root.join("workloop.db"));
    // Drain with limit 2 — several pages, each carrying next_cursor.
    let mut pages: Vec<(ExportRequest, ExportPage)> = Vec::new();
    let mut request = ExportRequest {
        protocol_version: ProtocolVersion::V1,
        after: None,
        cursor: None,
        limit: 2,
    };
    let checkpoint;
    loop {
        let mut args = vec!["evidence", "export", "--limit", "2"];
        let cursor_arg;
        if let Some(c) = &request.cursor {
            cursor_arg = c.clone();
            args.push("--cursor");
            args.push(&cursor_arg);
        }
        let output = output_at(&root, &args);
        let env = export_envelope(&output);
        env.validate_export().unwrap();
        let page = env.result.unwrap();
        let done = page.checkpoint.is_some();
        let used_request = request.clone();
        request.cursor = page.next_cursor.clone();
        pages.push((used_request, page));
        if done {
            checkpoint = pages.last().unwrap().1.checkpoint.clone().unwrap();
            break;
        }
    }
    assert!(pages.len() > 1);
    let bytes = artifact_bytes(&root.join("workloop.db"));
    let history = validate_snapshot(&pages, None, &bytes).unwrap();
    // A delta export after the committed checkpoint validates as the
    // next sequence over the same retained history.
    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--after",
            &checkpoint,
            "--limit",
            "500",
        ],
    );
    let env = export_envelope(&output);
    env.validate_export().unwrap();
    let delta = env.result.unwrap();
    assert_eq!(delta.after_seq, Some(pages[0].1.snapshot_seq));
    let delta_req = ExportRequest {
        protocol_version: ProtocolVersion::V1,
        after: Some(checkpoint),
        cursor: None,
        limit: 500,
    };
    validate_snapshot(&[(delta_req, delta)], Some(&history), &bytes).unwrap();
}

#[test]
fn invalid_cursor_is_a_bounded_rejection() {
    let root = root("badcursor");
    populate(&root.join("workloop.db"));
    let output = output_at(&root, &["evidence", "export", "--cursor", "garbage"]);
    // The frozen exit-class table maps invalid_cursor to class 2.
    assert_eq!(output.status.code(), Some(2));
    let env = export_envelope(&output);
    assert_eq!(env.status, QueryStatus::Error);
    assert_eq!(env.reason.as_ref().unwrap().code, ErrorCode::InvalidCursor);
    env.validate_export().unwrap();
    // A result never leaks a completed checkpoint on failure.
    assert!(env.result.is_none());
}

#[test]
fn argument_shape_failures_are_usage() {
    let root = root("usage");
    populate(&root.join("workloop.db"));
    // Both continuation flags at once is a clap conflict → the CLI's
    // usage envelope, exit 2.
    let output = output_at(
        &root,
        &["evidence", "export", "--after", "a", "--cursor", "c"],
    );
    assert_eq!(output.status.code(), Some(2));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["schema_version"], "1");
    assert_eq!(env["reason"]["code"], "usage");
    // Out-of-range limit.
    let output = output_at(&root, &["evidence", "export", "--limit", "600"]);
    assert_eq!(output.status.code(), Some(2));
    // A malformed digest never reaches the store.
    let output = output_at(
        &root,
        &[
            "evidence", "artifact", "--id", "event:1", "--sha256", "nothex", "--output", "out.bin",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn artifact_writes_exact_bytes_and_refuses_an_existing_path() {
    let root = root("art");
    let db = root.join("workloop.db");
    populate(&db);
    // Resolve a real descriptor from an export page.
    let output = output_at(&root, &["evidence", "export", "--limit", "500"]);
    let env = export_envelope(&output);
    let descriptor = env.result.unwrap().artifacts[0].clone();
    let out_path = root.join("retrieved.json");
    let out = out_path.to_string_lossy().into_owned();
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--id",
            &descriptor.artifact_id,
            "--sha256",
            &descriptor.sha256,
            "--output",
            &out,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let wire: QueryEnvelope<ArtifactResult> = serde_json::from_slice(&output.stdout).unwrap();
    wire.validate_artifact_receipt().unwrap();
    let bytes = std::fs::read(&out_path).unwrap();
    let request = ArtifactRequest {
        protocol_version: ProtocolVersion::V1,
        artifact_id: descriptor.artifact_id.clone(),
        sha256: descriptor.sha256.clone(),
    };
    validate_artifact_result(&request, &descriptor, &wire.result.unwrap(), &bytes).unwrap();
    // The bytes are the exact retained payload.
    let snap = SqliteStore::open(&db, 2)
        .unwrap()
        .evidence_history()
        .unwrap();
    let payload = &snap
        .events
        .iter()
        .find(|e| format!("event:{}", e.seq) == descriptor.artifact_id)
        .unwrap()
        .payload;
    assert_eq!(bytes, payload.as_bytes());
    // Refuse to overwrite the file it just wrote.
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--id",
            &descriptor.artifact_id,
            "--sha256",
            &descriptor.sha256,
            "--output",
            &out,
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    // A digest mismatch is a bounded rejection and publishes nothing.
    let other = root.join("other.json");
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--id",
            &descriptor.artifact_id,
            "--sha256",
            &"0".repeat(64),
            "--output",
            &other.to_string_lossy(),
        ],
    );
    // digest_mismatch maps to exit class 5 per the frozen table.
    assert_eq!(output.status.code(), Some(5));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "digest_mismatch");
    assert!(!other.exists(), "no partial artifact is published");
    // A non-canonical alias parses to the same seq but is not a
    // retained artifact id.
    let alias = descriptor.artifact_id.replacen("event:", "event:0", 1);
    let alias_out = root.join("alias.json");
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--id",
            &alias,
            "--sha256",
            &descriptor.sha256,
            "--output",
            &alias_out.to_string_lossy(),
        ],
    );
    assert_eq!(output.status.code(), Some(5));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "artifact_unavailable");
    assert!(!alias_out.exists());
}

#[test]
fn help_documents_the_supported_protocol() {
    let output = Command::new(bin())
        .args(["evidence", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("rui-evidence/1"), "{text}");
}

// --- sanitized/shared export profiles and leak regression ---------------

const PLAN_MARKER: &str = "PLAN-ONLY-MARKER-2f8c4d1a-SECRET";

/// Append a spec revision whose retained artifact payload carries the
/// private marker in fields the projection copies into exported record
/// bodies — the constraint text (projected as invariant `text`) and the
/// spec intent (projected as work `intent`) — then register the event
/// artifact as plan-class. A following `UpdateWork` names the spec
/// revision so a retained work revision would copy the intent if the
/// exclusion only filtered descriptors. Returns the plan artifact id
/// and its payload digest.
fn append_plan_artifact(db: &Path) -> (String, String) {
    let store = SqliteStore::open(db, 2).unwrap();
    let spec = SpecSnapshot {
        work_id: WorkId("w-1".into()),
        revision: 2,
        payload: SpecPayload {
            intent: PLAN_MARKER.into(),
            sources: vec![SourceSnapshot {
                issue: IssueRef {
                    repository: repo(),
                    issue: IssueId::trusted("issue-plan"),
                    display_number: None,
                },
                source_revision: PLAN_MARKER.into(),
                content_digest: "p".repeat(64),
            }],
            constraints: vec![PLAN_MARKER.into()],
            verification_argv: vec![],
            required_checks: vec![],
            lanes: LanePolicy::default(),
        },
        digest: "d".repeat(64),
        approved_by: Actor {
            kind: ActorKind::Human,
            external_id: "tester".into(),
        },
        recorded_seq: 0,
    };
    let seq = store
        .append_event(
            "effect",
            &serde_json::to_string(&Effect::InsertSpec { spec }).unwrap(),
        )
        .unwrap();
    let id = format!("event:{seq}");
    store.set_artifact_class(&id, ArtifactClass::Plan).unwrap();
    // A work revision naming the excluded spec: without replay-level
    // exclusion this record copies the plan intent into `intent`.
    let work = Work {
        id: WorkId("w-1".into()),
        version: 2,
        binding: HostBinding::new(
            AdapterId::trusted("fixture"),
            repo(),
            1,
            [],
            vec![RoleBinding {
                role: ActorRole::Publication,
                actor: HostActorRef {
                    host: host(),
                    actor: HostActorId::trusted("pub-agent"),
                },
                credential_ref: CredentialRef::trusted("cred"),
            }],
        )
        .unwrap(),
        spec: 2,
        approved_spec: 2,
        source_gate: SourceGate::NotApplicable,
        policy: WorkPolicy::default(),
        provenance: WorkProvenance::Lane,
        created_seq: 0,
        change_binding: None,
    };
    store
        .append_event(
            "effect",
            &serde_json::to_string(&Effect::UpdateWork { work, expected: 1 }).unwrap(),
        )
        .unwrap();
    let snapshot = store.evidence_history().unwrap();
    let descriptor = snapshot
        .events
        .iter()
        .find(|event| event.seq == seq as u64)
        .map(|event| sha256(event.payload.as_bytes()))
        .unwrap();
    (id, descriptor)
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

#[test]
fn sanitized_export_excludes_plan_content_but_retains_integrity_metadata() {
    let root = root("sanitized");
    let db = root.join("workloop.db");
    populate(&db);
    let (plan_id, plan_digest) = append_plan_artifact(&db);
    let out_dir = root.join("shared-export");
    let out = out_dir.to_string_lossy().into_owned();

    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "sanitized",
            "--output",
            &out,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let page = export_envelope(&output).result.unwrap();
    assert!(
        page.artifacts
            .iter()
            .all(|artifact| artifact.artifact_id != plan_id),
        "the excluded artifact descriptor is not exported as content-bearing"
    );

    // Replay-level exclusion: no record projected from the excluded
    // event survives, so no entity or link body may cite it or carry a
    // copy of its payload. The spec's invariant entities are gone, and
    // the work revision naming the excluded spec exports intent: null
    // with the intent-class gap the contract requires.
    let bodies: Vec<serde_json::Value> = page
        .entities
        .iter()
        .chain(page.links.iter())
        .map(|record| serde_json::from_str(&record.body_json).unwrap())
        .collect();
    assert!(
        bodies
            .iter()
            .all(|body| !serde_json::to_string(body).unwrap().contains(PLAN_MARKER)),
        "an exported record body leaked excluded plan content"
    );
    assert!(
        bodies.iter().all(|body| {
            body["source_refs"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|r| r["artifact_id"] != plan_id)
        }),
        "a retained record still cites the excluded artifact"
    );
    for prefix in ["req:w-1:2:", "inv:w-1:2:"] {
        assert!(
            page.entities
                .iter()
                .all(|record| !record.source_id.starts_with(prefix)),
            "spec-revision entities projected from the excluded event must not export"
        );
    }
    let work_body = bodies
        .iter()
        .find(|body| body["source_id"] == "work:w-1" && body["revision"] == "r2")
        .expect("the work revision naming the excluded spec");
    assert!(work_body["payload"]["intent"].is_null());
    assert!(
        page.gaps.iter().any(|gap| {
            gap.evidence_class == EvidenceClass::Intent
                && matches!(
                    &gap.scope,
                    GapScope::Revision { record } if record.source_id == "work:w-1"
                        && record.revision == "r2"
                )
        }),
        "a work with intent: null requires an intent-class gap"
    );

    // The emitted page is a valid export: every source reference
    // resolves against the artifact set the page declares.
    let req = ExportRequest {
        protocol_version: ProtocolVersion::V1,
        after: None,
        cursor: None,
        limit: 500,
    };
    validate_snapshot(&[(req, page.clone())], None, &artifact_bytes(&db)).unwrap();

    let manifest: ExportManifest =
        serde_json::from_slice(&std::fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
    let entry = manifest
        .excluded_artifact(&plan_id)
        .expect("the exclusion keeps an integrity entry");
    assert_eq!(entry.sha256, plan_digest);
    assert_eq!(entry.class, ArtifactClass::Plan);
    assert!(entry.excluded);
    assert!(!entry.content_included);
    assert!(!entry.preview_included);
    assert!(manifest.excludes_planner_content);
    assert!(manifest.excluded_classes.contains(&ArtifactClass::Plan));
    assert!(manifest.default_exclusion_on);

    // Unique-marker regression: no file in the export bundle may carry
    // the plan content, including the manifest and preview renders.
    for file in files_under(&out_dir) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PLAN_MARKER),
            "{} leaked excluded plan content",
            file.display()
        );
    }

    // Re-running into the same directory replaces the bundle without
    // resurrecting the excluded content.
    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "sanitized",
            "--output",
            &out,
        ],
    );
    assert!(output.status.success());
    for file in files_under(&out_dir) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PLAN_MARKER),
            "{} leaked excluded plan content on re-run",
            file.display()
        );
    }

    // The artifact command refuses the excluded class under the same
    // profile, so content cannot be recovered around the export.
    let refused = root.join("refused.json");
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--profile",
            "sanitized",
            "--id",
            &plan_id,
            "--sha256",
            &plan_digest,
            "--output",
            &refused.to_string_lossy(),
        ],
    );
    assert_eq!(output.status.code(), Some(5));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "artifact_unavailable");
    assert!(!refused.exists());
}

/// A narrower re-run into the same directory must not leave an earlier
/// wider run's excluded plan content behind. The bundle owns its
/// `artifacts/` and `previews/` subtrees, so a sanitized export clears
/// files the widened run wrote even though this run emits none of them.
#[test]
fn sanitized_rerun_clears_plan_files_left_by_a_wider_profile() {
    let root = root("sanitized-downgrade");
    let db = root.join("workloop.db");
    populate(&db);
    let (plan_id, plan_digest) = append_plan_artifact(&db);
    let out_dir = root.join("downgraded-export");
    let out = out_dir.to_string_lossy().into_owned();

    // A wider profile first exports the plan content and its preview.
    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "shared",
            "--include-class",
            "plan",
            "--output",
            &out,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        files_under(&out_dir)
            .into_iter()
            .any(
                |file| String::from_utf8_lossy(&std::fs::read(file).unwrap()).contains(PLAN_MARKER)
            ),
        "the widened export writes plan content"
    );

    // Re-export with the strict profile into the same directory.
    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "sanitized",
            "--output",
            &out,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let manifest: ExportManifest =
        serde_json::from_slice(&std::fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
    let entry = manifest
        .excluded_artifact(&plan_id)
        .expect("the exclusion keeps an integrity entry");
    assert_eq!(entry.sha256, plan_digest);
    assert!(entry.excluded);
    assert!(!entry.content_included);
    assert!(!entry.preview_included);

    for file in files_under(&out_dir) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PLAN_MARKER),
            "{} leaked excluded plan content from the wider run",
            file.display()
        );
    }
}

#[test]
fn invalid_profile_class_and_output_fail_closed() {
    let root = root("profile-errors");
    let db = root.join("workloop.db");
    populate(&db);
    for args in [
        vec!["evidence", "export", "--profile", "not-a-profile"],
        vec![
            "evidence",
            "export",
            "--profile",
            "sanitized",
            "--include-class",
            "not-a-class",
        ],
    ] {
        let output = output_at(&root, &args);
        assert_eq!(output.status.code(), Some(2));
        let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(env["reason"]["code"], "usage");
        assert!(env["result"].is_null());
    }
    // An output path that cannot be a directory fails before claiming a
    // bundle exists.
    let blocked = root.join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--profile",
            "sanitized",
            "--output",
            &blocked.to_string_lossy(),
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "usage");
    assert_eq!(std::fs::read(&blocked).unwrap(), b"not a directory");
    assert!(!blocked.join("manifest.json").exists());
}

#[test]
fn widening_a_sanitized_profile_is_explicit_and_recorded() {
    let root = root("widened");
    let db = root.join("workloop.db");
    populate(&db);
    let (plan_id, _) = append_plan_artifact(&db);
    let out_dir = root.join("widened-export");
    let out = out_dir.to_string_lossy().into_owned();

    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "shared",
            "--include-class",
            "plan",
            "--output",
            &out,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest: ExportManifest =
        serde_json::from_slice(&std::fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.profile, "shared");
    assert_eq!(manifest.widened_classes, vec![ArtifactClass::Plan]);
    assert!(!manifest.excluded_classes.contains(&ArtifactClass::Plan));
    let entry = manifest
        .artifacts
        .iter()
        .find(|entry| entry.artifact_id == plan_id)
        .unwrap();
    assert!(!entry.excluded);
    assert!(entry.content_included);
    let leaked = files_under(&out_dir)
        .into_iter()
        .any(|file| String::from_utf8_lossy(&std::fs::read(file).unwrap()).contains(PLAN_MARKER));
    assert!(leaked, "an explicit widening exports the plan content");
}

/// A pre-existing symlinked `artifacts/` subtree must never be
/// followed: the bundle sweep unlinks it rather than deleting regular
/// files under the link target.
#[cfg(unix)]
#[test]
fn export_sweep_unlinks_a_symlinked_artifacts_dir() {
    let root = root("sweep-symlink");
    let db = root.join("workloop.db");
    populate(&db);
    let out_dir = root.join("linked-export");
    std::fs::create_dir_all(&out_dir).unwrap();
    let target = root.join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    let victim = target.join("keep-me.txt");
    std::fs::write(&victim, b"not ours to delete").unwrap();
    std::os::unix::fs::symlink(&target, out_dir.join("artifacts")).unwrap();

    let output = output_at(
        &root,
        &[
            "evidence",
            "export",
            "--limit",
            "500",
            "--profile",
            "sanitized",
            "--output",
            &out_dir.to_string_lossy(),
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"not ours to delete");
    // The link is gone; a real `artifacts/` subtree carries the bundle.
    let metadata = std::fs::symlink_metadata(out_dir.join("artifacts")).unwrap();
    assert!(!metadata.file_type().is_symlink());
    assert!(metadata.is_dir());
    assert!(out_dir.join("manifest.json").is_file());
}

/// A read-only evidence query against a `--db` path that does not
/// exist must fail closed: `SqliteStore::open` would otherwise mint a
/// fresh store — a new `store_id`/`history_epoch` answering with a
/// successful empty export from a nonexistent installation (#546).
#[test]
fn missing_db_fails_closed_without_creating_a_store() {
    let root = root("missing-db");
    let db = root.join("workloop.db");
    // No populate: the path names no store.

    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    // store_unavailable maps to exit class 4 per the frozen table.
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["status"], "error");
    assert_eq!(env["reason"]["code"], "store_unavailable");
    // Diagnostics name the flag, never the resolved host path
    // (proposal T3: codes, counts and safe identifiers only).
    let message = env["reason"]["message"].as_str().unwrap();
    assert!(
        !message.contains(&*db.to_string_lossy()),
        "the refusal must not echo the --db host path: {message}"
    );
    assert!(
        !db.exists(),
        "the evidence query must not mint a store file"
    );

    let out = root.join("retrieved.json");
    let output = output_at(
        &root,
        &[
            "evidence",
            "artifact",
            "--id",
            "event:1",
            "--sha256",
            &"0".repeat(64),
            "--output",
            &out.to_string_lossy(),
        ],
    );
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    let message = env["reason"]["message"].as_str().unwrap();
    assert!(
        !message.contains(&*db.to_string_lossy()),
        "the refusal must not echo the --db host path: {message}"
    );
    assert!(!db.exists());
    assert!(!out.exists());

    // A touched zero-byte file passes `is_file()` but is bootstrap-
    // eligible: `open` reads user_version 0 on a table-less file and
    // mints the schema plus a fresh store_id/history_epoch into it.
    // The gate refuses it the same way as a missing path (#546).
    std::fs::File::create(&db).unwrap();
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    assert_eq!(
        std::fs::metadata(&db).unwrap().len(),
        0,
        "a bootstrap would leave schema bytes behind"
    );

    // File size is not the bootstrap boundary: a valid SQLite file
    // whose tables were all dropped is non-empty yet still unversioned
    // and table-less, so `open` would mint the schema into it. The
    // gate refuses by the version stamp, not the byte length (#546).
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t(x); DROP TABLE t;")
            .unwrap();
    }
    let bytes_before = std::fs::read(&db).unwrap();
    assert!(!bytes_before.is_empty());
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    assert_eq!(
        std::fs::read(&db).unwrap(),
        bytes_before,
        "a bootstrap would mutate the unversioned database"
    );

    // A file that is not a database at all is refused the same way:
    // the probe cannot read it, so the file never reaches `open` —
    // but the refusal reports unreadable, not absent (#546).
    std::fs::write(&db, b"this is not a sqlite database").unwrap();
    let bytes_before = std::fs::read(&db).unwrap();
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    assert!(
        env["reason"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot be read"),
        "an unreadable file is not misreported as absent: {}",
        env["reason"]["message"]
    );
    assert_eq!(std::fs::read(&db).unwrap(), bytes_before);

    // A file stamped NEWER than this build exists — it must not be
    // misreported as absent. The gate routes it to `open`, whose
    // format gate refuses with the unsupported-format store error
    // before any mutating pragma (#546).
    {
        std::fs::remove_file(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "user_version", 999_i64).unwrap();
    }
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store");
    assert!(
        env["reason"]["message"]
            .as_str()
            .unwrap()
            .contains("newer than supported"),
        "a newer stamp is unsupported, not absent: {}",
        env["reason"]["message"]
    );

    // A stamp inside the supported range is not proof of identity:
    // a foreign file claiming v1 without the v1 schema passes the
    // probe but is refused by `open`'s per-version schema gate
    // before any mutating pragma — never migrated or WAL-flipped.
    {
        std::fs::remove_file(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE foreign_t(x);").unwrap();
        conn.pragma_update(None, "user_version", 1_i64).unwrap();
    }
    let bytes_before = std::fs::read(&db).unwrap();
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store");
    assert!(
        env["reason"]["message"]
            .as_str()
            .unwrap()
            .contains("recognized schema"),
        "a foreign stamped file is refused as unsupported, not absent: {}",
        env["reason"]["message"]
    );
    assert_eq!(
        std::fs::read(&db).unwrap(),
        bytes_before,
        "the format gate refuses before WAL or migration touches the file"
    );

    // A negative stamp is existing-but-unsupported too: `open`'s
    // format gate refuses it as `store` (exit 4). Its detail text
    // inherits the store-side "newer than supported" wording — a
    // pre-existing inaccuracy in `open`, not this surface's
    // diagnostic, so only the typed class is pinned here.
    {
        std::fs::remove_file(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.pragma_update(None, "user_version", -5_i64).unwrap();
    }
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store");

    // A version-0 database still carrying user tables is the pre-v1
    // archive shape `open` refuses as UnsupportedFormat — an
    // existing database, not a bootstrap candidate. The gate routes
    // it to `open`, which reports the real class instead of a false
    // "no existing store" (#546).
    {
        std::fs::remove_file(&db).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE archive_t(x);").unwrap();
    }
    let bytes_before = std::fs::read(&db).unwrap();
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store");
    assert!(
        env["reason"]["message"]
            .as_str()
            .unwrap()
            .contains("unversioned"),
        "a table-bearing version-0 file is a pre-v1 archive, not absent: {}",
        env["reason"]["message"]
    );
    assert_eq!(
        std::fs::read(&db).unwrap(),
        bytes_before,
        "the format gate refuses before WAL or bootstrap touches the file"
    );
}

/// A populated store held open by a live WAL connection is still a
/// store: the probe's read-only open reads the stamp from the WAL
/// snapshot, so evidence queries are not misreported as absent. A
/// writer holding the write lock does not fool the probe either —
/// the file reaches `open` and fails with the honest `store` class
/// (database is locked), never a false store_unavailable (#546).
#[test]
fn live_wal_store_is_not_refused_as_absent() {
    let root = root("live-wal");
    let db = root.join("workloop.db");
    populate(&db);
    let held = rusqlite::Connection::open(&db).unwrap();
    held.execute_batch("PRAGMA journal_mode=WAL").unwrap();

    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert!(
        output.status.success(),
        "a live WAL store answers the read-only query: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let env = export_envelope(&output);
    assert_eq!(env.status, QueryStatus::Accepted);

    held.execute_batch("BEGIN IMMEDIATE; CREATE TABLE held_writer(x);")
        .unwrap();
    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    held.execute_batch("ROLLBACK").unwrap();
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        env["reason"]["code"], "store",
        "a store under a blocking writer fails honest, not absent: {env}"
    );
}

/// A regular file the probe cannot open at all — mode 000 on a
/// readable database — is refused as unreadable, not reported as
/// absent: the store it might hold is never claimed missing, and
/// `open` is never given a chance to mint into a file it also could
/// not read (#546).
#[cfg(unix)]
#[test]
fn unreadable_db_fails_closed_without_claiming_absence() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: mode 000 does not deny root");
        return;
    }
    let root = root("unreadable-db");
    let db = root.join("workloop.db");
    // A valid database so permission is the only failure mode.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t(x);").unwrap();
    }
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o000)).unwrap();

    let output = output_at(&root, &["evidence", "export", "--limit", "100"]);
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    let message = env["reason"]["message"].as_str().unwrap();
    assert!(
        message.contains("cannot be read"),
        "an unreadable --db is not misreported as absent: {message}"
    );
    assert!(
        !message.contains(&*db.to_string_lossy()),
        "the refusal must not echo the --db host path: {message}"
    );
}

/// A `--db` under a directory the process cannot stat is refused as
/// unreadable, not reported as absent: `Path::is_file` collapses the
/// EACCES metadata failure to false, so the gate inspects the
/// metadata result itself (#546).
#[cfg(unix)]
#[test]
fn unstatable_db_fails_closed_without_claiming_absence() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: mode 000 does not deny root");
        return;
    }
    let root = root("unstatable-db");
    let sealed = root.join("sealed");
    std::fs::create_dir(&sealed).unwrap();
    let db = sealed.join("workloop.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t(x);").unwrap();
    }
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();

    let config = root.join("config.json");
    let output = Command::new(bin())
        .args([
            "--db",
            &*db.to_string_lossy(),
            "--config",
            &*config.to_string_lossy(),
            "evidence",
            "export",
            "--limit",
            "100",
        ])
        .output()
        .expect("taisan runs");
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(output.status.code(), Some(4));
    let env: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(env["reason"]["code"], "store_unavailable");
    let message = env["reason"]["message"].as_str().unwrap();
    assert!(
        message.contains("cannot be read"),
        "an unstatable --db is not misreported as absent: {message}"
    );
    assert!(
        !message.contains(&*db.to_string_lossy()),
        "the refusal must not echo the --db host path: {message}"
    );
}

/// A `--db` naming a FIFO (or any non-regular file) must be refused
/// without ever being opened — `open(O_RDONLY)` on a FIFO blocks
/// until a writer appears, so the gate checks `is_file` before the
/// stamp probe (#546).
#[cfg(unix)]
#[test]
fn fifo_db_fails_closed_without_blocking() {
    let root = root("fifo-db");
    let db = root.join("workloop.db");
    let config = root.join("config.json");
    let c_path = std::ffi::CString::new(db.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    let mut child = Command::new(bin())
        .args([
            "--db",
            &*db.to_string_lossy(),
            "--config",
            &*config.to_string_lossy(),
            "evidence",
            "export",
            "--limit",
            "100",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("taisan spawns");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(
                status.code(),
                Some(4),
                "a FIFO --db is refused with the store class"
            );
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the evidence query must not block opening a FIFO --db"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
