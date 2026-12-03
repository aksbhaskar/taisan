use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use workloop_core::command::{CommandBody, CommandDecision, CommandEffect, CommandRequest};
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::store::{Effect, Store};
use workloop_core::work::{HostTemplate, WorkloopConfig, admit_queued, handle_command};
use workloop_core::worker_v2::*;
use workloop_exec::handoff::{HandoffLayout, artifact_ref};
use workloop_exec::self_effect;
use workloop_exec::supervisor::{PosixProcessControl, Supervisor};
use workloop_exec::workspace::{PreparationError, RepositorySource};
use workloop_store::sqlite::SqliteStore;

const NOW: i64 = 1_700_000_000;

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-prepare-{}-{}-{}",
        tag,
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

fn host() -> HostInstanceId {
    HostInstanceId::trusted("fixture")
}

fn repo() -> RepositoryRef {
    RepositoryRef {
        host: host(),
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
                    host: host(),
                    actor: HostActorId::trusted("pub-agent"),
                },
                credential_ref: CredentialRef::trusted("cred-publication"),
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
    }
}

fn actor() -> Actor {
    Actor {
        kind: ActorKind::Human,
        external_id: "op".into(),
    }
}

fn admit(store: &SqliteStore, key: &str) -> (WorkId, ExecutionId, String) {
    let req = CommandRequest {
        actor: actor(),
        origin: Origin("cli".into()),
        idempotency_key: key.into(),
        body: CommandBody::Submit {
            intent: "produce an artifact".into(),
            sources: vec![],
            constraints: vec![],
            verification_argv: vec![],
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
    let admitted = store
        .transact(|tx| admit_queued(tx, &config(), &eid, NOW))
        .unwrap();
    assert!(admitted.is_some(), "execution admitted");
    let request_id = format!("{}:inv:0", eid.0);
    (work_id, eid, request_id)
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

fn git_source(root: &Path) -> (PathBuf, String, String) {
    let dir = root.join("source");
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.email", "t@t"]);
    git(&dir, &["config", "user.name", "t"]);
    std::fs::write(dir.join("seed.txt"), "base").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-m", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    std::fs::write(dir.join("seed.txt"), "newer").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-m", "newer"]);
    let newer = git(&dir, &["rev-parse", "HEAD"]);
    (dir, base, newer)
}

fn spec_digest(store: &SqliteStore, work_id: &WorkId) -> String {
    store
        .transact(|tx| tx.spec(work_id, Some(1)))
        .unwrap()
        .unwrap()
        .digest
}

fn store_id(store: &SqliteStore) -> String {
    store.transact(|tx| tx.store_id()).unwrap().0
}

fn wire_repo() -> WireRepository {
    WireRepository {
        host: "fixture".into(),
        repository: "repo".into(),
    }
}

fn budget() -> RequestBudget {
    RequestBudget {
        deadline_unix_seconds: NOW + 3600,
        max_runtime_seconds: 1800,
        max_turns: 200,
        max_report_bytes: 1 << 20,
        max_log_bytes: 1 << 25,
        max_verification_commands: 8,
        max_continuation_refs: 4,
    }
}

fn capabilities(role: InvocationRole) -> RequiredCapabilities {
    RequiredCapabilities {
        role,
        protocol_versions: vec![WORKER_REQUEST_V2_FORMAT.into()],
        capabilities: vec![],
        resume: "unsupported".into(),
        verification_egress_hosts: vec![],
    }
}

fn coding_task(issues: Vec<GroupedIssue>) -> TaskBody {
    TaskBody::Coding {
        goal: GoalRef {
            body_ref: "goal-1".into(),
            media_type: "text/markdown".into(),
            bytes: 4,
            digest: "0".repeat(64),
        },
        issues,
        constraints: vec![],
        verification_argv: vec![],
    }
}

fn v2_request(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    role: InvocationRole,
    base: &str,
    task: TaskBody,
) -> WorkerRequestV2 {
    let mut request = WorkerRequestV2 {
        format_version: WORKER_REQUEST_V2_FORMAT.into(),
        request_id: request_id.into(),
        invocation_id: format!("inv-{request_id}"),
        request_digest: String::new(),
        store_id: store_id(store),
        work_id: work_id.0.clone(),
        execution_id: execution_id.0.clone(),
        role: role.clone(),
        repository: wire_repo(),
        base: RequestBase {
            repository: wire_repo(),
            object: base.into(),
        },
        spec: SpecRef {
            revision: 1,
            digest: spec_digest(store, work_id),
        },
        workspace: WorkspaceGrant {
            workspace_id: format!("ws-{}", work_id.0),
            mount: "/workspace".into(),
            read_only: false,
        },
        budget: budget(),
        required_capabilities: capabilities(role),
        continuation: vec![],
        task,
    };
    request.request_digest = request.digest();
    request
}

fn insert_body(store: &SqliteStore, request: &WorkerRequestV2) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertWorkerRequestBody {
                body: WorkerRequestBody {
                    request_id: request.request_id.clone(),
                    format_version: WORKER_REQUEST_V2_FORMAT.into(),
                    canonical_body: request.to_canonical_bytes(),
                    body_digest: request.digest(),
                },
            })
        })
        .unwrap();
}

fn insert_request_row(
    store: &SqliteStore,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    request_id: &str,
    role: InvocationRole,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertRequest {
                request: InvocationRequest {
                    placement: None,
                    request_id: request_id.into(),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    role,
                    spec_revision: 1,
                    payload: serde_json::json!({}),
                    adapter_binding: None,
                },
            })
        })
        .unwrap();
}

/// The consume-time Invocation row a writer request carries; `paths`
/// is the declared required-artifact set the reuse gate tolerates.
fn declared_invocation(store: &SqliteStore, e: &ExecutionId, rid: &str, paths: &[&str]) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId(format!("inv-{rid}")),
                    request_id: rid.into(),
                    execution_id: e.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Prepared,
                    process_identity: None,
                    required_artifacts: paths
                        .iter()
                        .map(|p| RequiredArtifact {
                            kind: (*p).to_string(),
                            path: (*p).to_string(),
                            expected_digest: None,
                        })
                        .collect(),
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        })
        .unwrap();
}

fn layout(root: &Path) -> HandoffLayout {
    let bare = root.join("handoff.git");
    git(root, &["init", "--bare", bare.to_str().unwrap()]);
    HandoffLayout {
        repository: bare,
        workspace_root: root.join("ws"),
        out_root: root.join("out"),
        state_root: None,
        verification: None,
        verification_placement: workloop_core::placement::PlacementTarget::Local,
        remote_verification_executor: None,
        remote_verify: None,
    }
}

fn supervisor(root: &Path) -> (Supervisor<PosixProcessControl>, HandoffLayout) {
    let layout = layout(root);
    std::fs::create_dir_all(&layout.workspace_root).unwrap();
    (
        Supervisor::new(
            PosixProcessControl,
            layout.workspace_root.clone(),
            vec!["/bin/true".into()],
            config(),
        )
        .with_handoff(layout.clone()),
        layout,
    )
}

fn source(root: &Path, dir: &Path) -> RepositorySource {
    let _ = root;
    RepositorySource {
        repository: repo(),
        path: dir.to_path_buf(),
    }
}

fn coding_fixture(
    store: &SqliteStore,
    key: &str,
    base: &str,
    task: TaskBody,
) -> (WorkId, ExecutionId, String, WorkerRequestV2) {
    let (w, e, rid) = admit(store, key);
    let request = v2_request(store, &w, &e, &rid, InvocationRole::Coding, base, task);
    insert_body(store, &request);
    (w, e, rid, request)
}

fn ws_path(root: &Path, work_id: &WorkId) -> PathBuf {
    root.join("ws").join(format!("ws-{}", work_id.0))
}

fn assert_clean_pinned(ws: &Path, branch: &str, base: &str, head: &str) {
    assert_eq!(git(ws, &["symbolic-ref", "--short", "HEAD"]), branch);
    assert_eq!(git(ws, &["rev-parse", "HEAD"]), head);
    assert_eq!(git(ws, &["rev-parse", "refs/heads/taisan-base"]), base);
    assert!(git(ws, &["status", "--porcelain"]).is_empty());
    assert!(ws.join(".git").is_dir());
    assert!(!ws.join(".git/objects/info/alternates").exists());
    assert!(git(ws, &["remote"]).is_empty());
}

/// The bounded archive one Work's displaced trees land in:
/// `workspace_root/.archive/ws-<work>/`.
fn archive_area(root: &Path, work_id: &WorkId) -> PathBuf {
    root.join("ws")
        .join(".archive")
        .join(format!("ws-{}", work_id.0))
}

fn archive_entries(root: &Path, work_id: &WorkId) -> Vec<PathBuf> {
    let dir = archive_area(root, work_id);
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    entries
}

fn only_archive_entry(root: &Path, work_id: &WorkId) -> PathBuf {
    let entries = archive_entries(root, work_id);
    assert_eq!(entries.len(), 1, "expected exactly one archived tree");
    entries.into_iter().next().unwrap()
}

#[test]
fn coding_workspace_pins_exact_base_not_the_moved_source_head() {
    let root = tmp_root("coding-pin");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, newer) = git_source(&root);
    assert_ne!(base, newer);
    let (w, _e, rid, request) = coding_fixture(&store, "p-pin", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    assert_eq!(prepared.path, ws);
    assert_eq!(prepared.branch, format!("work/{}", w.0));
    assert_eq!(prepared.base, base);
    assert_eq!(prepared.head, base, "pinned to base, not the moved head");
    assert_eq!(prepared.request_digest, request.request_digest);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
}

#[test]
fn prepared_workspace_receipt_carries_a_self_effect_stamp() {
    let root = tmp_root("receipt-stamp");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _newer) = git_source(&root);
    let (w, e, rid, request) = coding_fixture(&store, "p-stamp", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let authority = self_effect::load_or_create_authority(&control).unwrap();
    let receipt_path = control.join(format!(
        "{}.receipt.json",
        workloop_exec::isolation::sanitize_key(&w.0)
    ));
    let bytes = std::fs::read(&receipt_path).unwrap();
    let subject = format!("workspace:ws-{}/receipt", w.0);
    let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
    self_effect::verify_effect(
        &stamp_dir,
        &authority,
        &e,
        &InvocationId(request.invocation_id.clone()),
        &subject,
        &digest,
    )
    .unwrap();
}

/// A stamp only ever binds the receipt bytes durable at the receipt
/// path: residue left by a crash between commit and stamp — an absent
/// stamp, or a stamp asserting other bytes — converges on the next
/// reuse-path prepare instead of persisting a false binding.
#[test]
fn receipt_stamp_binds_only_durable_receipt_bytes() {
    let root = tmp_root("receipt-stamp-converge");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _newer) = git_source(&root);
    let (w, e, rid, request) = coding_fixture(&store, "p-converge", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let source = source(&root, &src);
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{}/receipt", w.0);
    let receipt_path = control.join(format!(
        "{}.receipt.json",
        workloop_exec::isolation::sanitize_key(&w.0)
    ));
    let bytes = std::fs::read(&receipt_path).unwrap();
    let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
    let authority = self_effect::load_or_create_authority(&control).unwrap();
    let verify = || {
        self_effect::verify_effect(
            &stamp_dir,
            &authority,
            &e,
            &InvocationId(request.invocation_id.clone()),
            &subject,
            &digest,
        )
    };

    // Residue one: the receipt is durable but the stamp never landed.
    self_effect::remove_stamp(&stamp_dir, &subject);
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    verify().unwrap();

    // Residue two: a stale stamp asserts bytes that are not the receipt
    // on disk — the reuse path re-binds the durable bytes, it does not
    // leave the false assertion standing.
    self_effect::stamp_effect(
        &stamp_dir,
        &authority,
        &e,
        &InvocationId(request.invocation_id.clone()),
        &subject,
        "stale-binding",
    )
    .unwrap();
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    verify().unwrap();

    // A durable receipt re-encoded to a different byte shape still
    // parses to the same receipt — the reuse path stamps the disk
    // bytes, not a re-serialized copy.
    let pretty =
        serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&bytes).unwrap())
            .unwrap();
    std::fs::write(&receipt_path, &pretty).unwrap();
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    let stamp = self_effect::read_stamp(&stamp_dir, &subject)
        .unwrap()
        .expect("reuse still stamps");
    let disk_bytes = std::fs::read(&receipt_path).unwrap();
    assert_eq!(
        stamp.effect_digest,
        sha256_hex("self-effect-workspace-receipt-v1", &disk_bytes),
        "the stamp binds the durable receipt bytes, not a re-serialized copy"
    );
}

/// A stamp that happens to carry the correct effect digest but does not
/// verify under the lane authority — minted by a foreign key, or
/// asserting a different subject — is not a binding marker. The reuse
/// path's keep decision is cryptographic: only a stamp that verifies
/// *and* binds the durable receipt bytes stays; anything else is
/// re-stamped under the lane authority.
#[test]
fn receipt_stamp_convergence_rejects_a_stamp_that_does_not_verify() {
    let root = tmp_root("receipt-stamp-forged");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, request) = coding_fixture(&store, "p-forged", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let source = source(&root, &src);
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{}/receipt", w.0);
    let receipt_path = control.join(format!(
        "{}.receipt.json",
        workloop_exec::isolation::sanitize_key(&w.0)
    ));
    let bytes = std::fs::read(&receipt_path).unwrap();
    let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
    let authority = self_effect::load_or_create_authority(&control).unwrap();
    let verify = || {
        self_effect::verify_effect(
            &stamp_dir,
            &authority,
            &e,
            &InvocationId(request.invocation_id.clone()),
            &subject,
            &digest,
        )
    };
    verify().unwrap();

    // Residue three: a parseable stamp naming the right digest but
    // minted under a foreign key — matching fields alone must not keep
    // it; convergence re-stamps under the lane authority.
    let foreign = workloop_core::provenance::SelfEffectAuthority::from_secret(
        "foreign-key",
        b"not the lane key",
    );
    self_effect::stamp_effect(
        &stamp_dir,
        &foreign,
        &e,
        &InvocationId(request.invocation_id.clone()),
        &subject,
        &digest,
    )
    .unwrap();
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    verify().unwrap();

    // A stamp already verifiably binding the receipt survives a
    // re-prepare of the same request — convergence keeps what already
    // binds, it does not churn the same attribution.
    let prior = self_effect::read_stamp(&stamp_dir, &subject)
        .unwrap()
        .expect("converged stamp");
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    assert_eq!(
        self_effect::read_stamp(&stamp_dir, &subject).unwrap(),
        Some(prior),
        "a stamp already verifiably binding the receipt is kept, not re-minted"
    );
}

/// A stamp that verifies under the lane authority but names another
/// subject — a valid stamp planted at this subject's path — does not
/// bind this receipt: MAC alone is not the keep decision, the embedded
/// subject must name the effect the path serves.
#[test]
fn receipt_stamp_convergence_rejects_a_subject_mismatched_stamp() {
    let root = tmp_root("receipt-stamp-misplaced");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, request) = coding_fixture(&store, "p-misplaced", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let source = source(&root, &src);
    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{}/receipt", w.0);
    let receipt_path = control.join(format!(
        "{}.receipt.json",
        workloop_exec::isolation::sanitize_key(&w.0)
    ));
    let bytes = std::fs::read(&receipt_path).unwrap();
    let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
    let authority = self_effect::load_or_create_authority(&control).unwrap();

    // Plant a lane-keyed stamp whose embedded subject names a different
    // effect at this subject's path — `write_stamp` always lands on its
    // own subject's path, so reaching this state means the file was
    // moved into place.
    let misplaced = authority.stamp(
        &e,
        &InvocationId(request.invocation_id.clone()),
        "workspace:ws-other/receipt",
        &digest,
    );
    let planted = stamp_dir.join(format!(
        "{}.json",
        sha256_hex("self-effect-stamp-name-v1", subject.as_bytes())
    ));
    std::fs::write(&planted, serde_json::to_vec(&misplaced).unwrap()).unwrap();

    sup.prepare_workspace(&store, &rid, &source, NOW).unwrap();
    let stamp = self_effect::read_stamp(&stamp_dir, &subject)
        .unwrap()
        .expect("the mismatched stamp is replaced");
    assert_eq!(
        stamp.subject, subject,
        "convergence re-stamps the receipt's own subject"
    );
    self_effect::verify_effect(
        &stamp_dir,
        &authority,
        &e,
        &InvocationId(request.invocation_id.clone()),
        &subject,
        &digest,
    )
    .unwrap();
}

/// A successor request that re-binds the receipt writes new durable
/// bytes: any stamp asserting the earlier bytes is dropped before the
/// new receipt lands, and the fresh stamp binds the receipt on disk —
/// never the bytes it replaced.
#[test]
fn rewriting_a_receipt_replaces_a_stale_stamp() {
    let root = tmp_root("receipt-stamp-rewrite");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-rewrite", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{}/receipt", w.0);
    let authority = self_effect::load_or_create_authority(&control).unwrap();

    // A retried Execution's fresh Coding request: same Work, same pin,
    // different durable identity — the receipt is rewritten.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let second_request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &second_request);
    sup.prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();

    let receipt_path = control.join(format!(
        "{}.receipt.json",
        workloop_exec::isolation::sanitize_key(&w.0)
    ));
    let bytes = std::fs::read(&receipt_path).unwrap();
    let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
    self_effect::verify_effect(
        &stamp_dir,
        &authority,
        &e,
        &InvocationId(second_request.invocation_id.clone()),
        &subject,
        &digest,
    )
    .expect("the rewritten receipt's stamp binds the durable bytes");
}

/// Releasing a receipt removes its self-effect stamp too — the marker
/// must not outlive the effect it bound.
#[test]
fn release_receipt_removes_the_stamp() {
    let root = tmp_root("release-stamp");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-release", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();

    let control = root.join("ws").join(".prepare");
    let stamp_dir = control.join(self_effect::SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{}/receipt", w.0);
    assert!(
        self_effect::read_stamp(&stamp_dir, &subject)
            .unwrap()
            .is_some()
    );

    workloop_exec::workspace::release_receipt(&root.join("ws"), &w.0);
    assert!(
        self_effect::read_stamp(&stamp_dir, &subject)
            .unwrap()
            .is_none(),
        "the stamp is released with the receipt it bound"
    );
}

/// `release_archive` follows `release_receipt`'s discipline: a real
/// archive directory is reclaimed, a symlinked `.archive/ws-<work>`
/// is unlinked — never followed into its target — and a foreign
/// non-directory occupier stays as evidence of an unknown writer.
#[test]
fn releasing_the_managed_workspace_reclaims_its_archive() {
    let root = tmp_root("release-archive");
    let ws_root = root.join("ws");
    let archive_root = ws_root.join(".archive");

    // A real archive directory is reclaimed with its contents.
    let w1 = "w-release";
    let w1_archive = archive_root.join(format!("ws-{w1}"));
    std::fs::create_dir_all(
        w1_archive.join("preserved-00000000000000000001-000000-abcdef0123456789"),
    )
    .unwrap();
    workloop_exec::workspace::release_archive(&ws_root, w1, &std::collections::BTreeSet::new());
    assert!(!w1_archive.exists(), "the archive tree is reclaimed");
    assert!(archive_root.is_dir(), "the shared archive root stays");

    // A symlinked entry is unlinked, never followed — the foreign
    // target's contents are untouched.
    let w2 = "w-link";
    let w2_archive = archive_root.join(format!("ws-{w2}"));
    let foreign = root.join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("keep.txt"), "keep").unwrap();
    std::os::unix::fs::symlink(&foreign, &w2_archive).unwrap();
    workloop_exec::workspace::release_archive(&ws_root, w2, &std::collections::BTreeSet::new());
    assert!(
        !std::fs::symlink_metadata(&w2_archive).is_ok(),
        "the symlink itself is removed"
    );
    assert!(
        foreign.join("keep.txt").is_file(),
        "the link target is never followed"
    );

    // A foreign non-directory occupier stays as evidence of an
    // unknown writer; a missing archive is a no-op.
    let w3 = "w-file";
    let w3_archive = archive_root.join(format!("ws-{w3}"));
    std::fs::write(&w3_archive, "foreign").unwrap();
    workloop_exec::workspace::release_archive(&ws_root, w3, &std::collections::BTreeSet::new());
    assert!(w3_archive.is_file(), "a foreign occupier is evidence");
    workloop_exec::workspace::release_archive(
        &ws_root,
        "w-absent",
        &std::collections::BTreeSet::new(),
    );
}

/// The preserved bound evicts our own `preserved-*` trees only: a
/// foreign occupier — an unknown writer's file or directory — is
/// evidence of an unknown writer, never something eviction removes
/// or trips on.
#[test]
fn archive_eviction_leaves_foreign_occupiers_untouched() {
    let root = tmp_root("archive-foreign");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-afr", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // The bound's worth of retained trees plus foreign occupiers.
    let work_archive = archive_area(&root, &w);
    for i in 0..4 {
        std::fs::create_dir_all(work_archive.join(format!("preserved-{i:020}-000000-{:016x}", i)))
            .unwrap();
    }
    std::fs::write(work_archive.join("foreign.txt"), "foreign").unwrap();
    std::fs::create_dir_all(work_archive.join("foreign-dir")).unwrap();

    // The preserved-WIP state a failed run leaves.
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    sup.prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .expect("a foreign occupier never wedges preparation");

    assert!(work_archive.join("foreign.txt").is_file());
    assert!(work_archive.join("foreign-dir").is_dir());
    let preserved = archive_entries(&root, &w)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("preserved-")
        })
        .count();
    assert_eq!(preserved, 4, "the bound counts preserved trees only");
}

/// The archive entry's digest and the handoff seed's digest are the
/// same durable string — the producing request's `request_digest`.
/// A real `prepare` writes both halves: the receipt-bound digest the
/// archive entry's name carries and the request-body digest
/// `handoff_seed` reads back, so a pending export resolves its
/// displaced producing tree with no test-side stitching.
#[test]
fn an_archived_workspace_binds_prepare_digest_to_handoff_seed() {
    let root = tmp_root("digest-bind");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, request1) = coding_fixture(&store, "p-dbind", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // The producing invocation's commit on `work/<work>`, plus the
    // durable Invocation and the in-flight export row that owns it.
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("artifact.json"), "{\"ok\":true}").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "produced"]);
    let produced = git(&ws, &["rev-parse", "HEAD"]);
    let invocation = Invocation {
        id: InvocationId("inv-dbind".into()),
        request_id: rid.clone(),
        execution_id: e.clone(),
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
    };
    let aid = format!("{}/patch", invocation.id.0);
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: invocation.clone(),
            })?;
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: aid.clone(),
                    invocation_id: invocation.id.clone(),
                    request_id: rid.clone(),
                    work_id: w.clone(),
                    execution_id: e.clone(),
                    base: base.clone(),
                    produced: None,
                    manifest_digest: None,
                    state: HandoffState::ExportStarted,
                    invalid_reason: None,
                    attempt: 1,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();

    // The retried request's prepare displaces the producing tree —
    // the archive entry's name carries the receipt-bound digest, which
    // is request1's durable `request_digest`.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    sup.prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();

    let digest16: String = request1.request_digest.chars().take(16).collect();
    let preserved = only_archive_entry(&root, &w);
    let name = preserved.file_name().unwrap().to_str().unwrap().to_string();
    assert!(
        name.starts_with("preserved-") && name.ends_with(&format!("-{digest16}")),
        "the archive entry names the producing request's receipt-bound \
         digest: {name}"
    );
    // The rebuilt tree sits at the retry's own pin — a source read
    // there finds only `branch_start`.
    assert_eq!(git(&ws, &["rev-parse", "HEAD"]), base);

    // A drive pass resolves the pending export's source through the
    // durable digest — no stitching — and lands the produced commit
    // on the artifact ref.
    let mut clock = || NOW;
    sup.drive_handoffs_scoped(&store, Some(&w), &mut clock, None)
        .unwrap();
    let row = store
        .transact(|tx| tx.artifact_handoff(&aid))
        .unwrap()
        .expect("the handoff row persists");
    assert_eq!(
        row.state,
        HandoffState::Acknowledged,
        "invalid_reason={:?}",
        row.invalid_reason
    );
    assert_eq!(row.produced.as_deref(), Some(produced.as_str()));
    assert_eq!(
        git(&layout.repository, &["rev-parse", &artifact_ref(&aid)]),
        produced,
        "the produced commit was exported from the archived tree"
    );
}

/// A self-effect key that violates the `file:` credential acceptance
/// rule fails prepare closed — the lane never stamps under a key it
/// would refuse as secret material.
#[test]
fn prepare_refuses_a_non_owner_only_self_effect_key() {
    let root = tmp_root("prepare-weak-key");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (_w, _e, rid, _r) = coding_fixture(&store, "p-weakkey", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let control = root.join("ws").join(".prepare");
    std::fs::create_dir_all(&control).unwrap();
    let key_path = control.join(self_effect::SELF_EFFECT_KEY_FILE);
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();

    assert!(
        sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
            .is_err(),
        "a group/world-readable self-effect key fails prepare"
    );
}

#[test]
fn grouped_issue_order_is_replayed_verbatim() {
    let root = tmp_root("order");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let issue = |order: u64, id: &str| GroupedIssue {
        order,
        issue: WireIssue {
            host: "fixture".into(),
            repository: "repo".into(),
            issue: id.into(),
        },
        source_revision: "1".into(),
        snapshot_digest: "a".repeat(64),
        body: IssueBodyRef {
            body_ref: format!("body-{id}"),
            bytes: 2,
            digest: "b".repeat(64),
        },
    };
    let issues = vec![issue(7, "11"), issue(3, "22")];
    let (_w, _e, rid, _request) =
        coding_fixture(&store, "p-order", &base, coding_task(issues.clone()));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();

    let body = store
        .transact(|tx| tx.worker_request_body(&rid))
        .unwrap()
        .unwrap();
    let replayed = WorkerRequestV2::parse(&body.canonical_body).unwrap();
    let TaskBody::Coding { issues: kept, .. } = replayed.task else {
        panic!("expected coding task");
    };
    assert_eq!(kept, issues, "stored order survives preparation verbatim");
}

#[test]
fn a_missing_base_is_a_typed_refusal_without_a_workspace() {
    let root = tmp_root("missing-base");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base, _n) = git_source(&root);
    let absent = "1".repeat(40);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-miss", &absent, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::MissingBase { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists());
}

#[test]
fn a_wrong_source_identity_is_a_repository_mismatch() {
    let root = tmp_root("wrong-repo");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (_w, _e, rid, _r) = coding_fixture(&store, "p-repo", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let foreign = RepositorySource {
        repository: RepositoryRef {
            host: host(),
            repository: RepositoryId::trusted("other-repo"),
        },
        path: src,
    };
    let err = sup
        .prepare_workspace(&store, &rid, &foreign, NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::RepositoryMismatch { .. }),
        "{err:?}"
    );
}

#[test]
fn a_missing_source_path_is_typed() {
    let root = tmp_root("missing-src");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (_w, _e, rid, _r) = coding_fixture(&store, "p-src", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let gone = RepositorySource {
        repository: repo(),
        path: src.join("does-not-exist"),
    };
    let err = sup.prepare_workspace(&store, &rid, &gone, NOW).unwrap_err();
    assert!(
        matches!(err, PreparationError::MissingBase { .. }),
        "{err:?}"
    );
}

#[allow(clippy::too_many_arguments)]
fn acknowledge_predecessor(
    store: &SqliteStore,
    layout: &HandoffLayout,
    source_dir: &Path,
    work_id: &WorkId,
    execution_id: &ExecutionId,
    artifact_id: &str,
    produced: &str,
    base: &str,
    manifest: &str,
) {
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-1".into()),
                    request_id: format!("{}:inv:0", execution_id.0),
                    execution_id: execution_id.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        })
        .unwrap();
    git(
        &layout.repository,
        &[
            "fetch",
            source_dir.to_str().unwrap(),
            "+refs/heads/*:refs/taisan/imported/*",
        ],
    );
    git(
        &layout.repository,
        &["update-ref", &artifact_ref(artifact_id), produced],
    );
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: artifact_id.into(),
                    invocation_id: InvocationId("inv-1".into()),
                    request_id: format!("{}:inv:0", execution_id.0),
                    work_id: work_id.clone(),
                    execution_id: execution_id.clone(),
                    base: base.into(),
                    produced: Some(produced.into()),
                    manifest_digest: Some(manifest.into()),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();
}

fn fix_task(artifact_id: &str, manifest: &str, produced: &str) -> TaskBody {
    TaskBody::Fix {
        goal: GoalRef {
            body_ref: "goal-1".into(),
            media_type: "text/markdown".into(),
            bytes: 4,
            digest: "0".repeat(64),
        },
        issues: vec![],
        predecessor: ArtifactRef {
            artifact_id: artifact_id.into(),
            manifest_digest: manifest.into(),
            produced: produced.into(),
        },
        origin: Box::new(FixOrigin::Prepublication {
            failed_evidence: vec![],
        }),
        constraints: vec![],
        verification_argv: vec![],
    }
}

fn fix_fixture(
    store: &SqliteStore,
    root: &Path,
    key: &str,
    manifest: &str,
) -> (WorkId, ExecutionId, String, PathBuf, String, String, String) {
    fix_fixture_aid(store, root, key, manifest, "art-1")
}

fn fix_fixture_aid(
    store: &SqliteStore,
    root: &Path,
    key: &str,
    manifest: &str,
    aid: &str,
) -> (WorkId, ExecutionId, String, PathBuf, String, String, String) {
    let (w, e, _rid0) = admit(store, key);
    let (src, base, _n) = git_source(root);
    std::fs::write(src.join("fix.txt"), "fix").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "produced"]);
    let produced = git(&src, &["rev-parse", "HEAD"]);
    let rid = format!("{}:inv:1", e.0);
    insert_request_row(store, &w, &e, &rid, InvocationRole::Fix);
    let request = v2_request(
        store,
        &w,
        &e,
        &rid,
        InvocationRole::Fix,
        &base,
        fix_task(aid, manifest, &produced),
    );
    insert_body(store, &request);
    (w, e, rid, src, base, produced, aid.into())
}

fn conflict_fix_task(artifact_id: &str, manifest: &str, produced: &str, target: &str) -> TaskBody {
    TaskBody::Fix {
        goal: GoalRef {
            body_ref: "goal-1".into(),
            media_type: "text/markdown".into(),
            bytes: 4,
            digest: "0".repeat(64),
        },
        issues: vec![],
        predecessor: ArtifactRef {
            artifact_id: artifact_id.into(),
            manifest_digest: manifest.into(),
            produced: produced.into(),
        },
        origin: Box::new(FixOrigin::Conflict {
            change: "cr-1".into(),
            source_revision: produced.into(),
            target_revision: target.into(),
            paths: vec![],
        }),
        constraints: vec![],
        verification_argv: vec![],
    }
}

#[allow(clippy::too_many_arguments)]
fn conflict_fix_fixture(
    store: &SqliteStore,
    root: &Path,
    key: &str,
    manifest: &str,
    aid: &str,
) -> (
    WorkId,
    ExecutionId,
    String,
    PathBuf,
    String,
    String,
    String,
    String,
) {
    let (w, e, _rid0) = admit(store, key);
    let (src, base, _n) = git_source(root);
    std::fs::write(src.join("fix.txt"), "fix").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "produced"]);
    let produced = git(&src, &["rev-parse", "HEAD"]);
    // The post-merge target revision the conflict binds: an object the
    // source repo carries but the handoff bare never stages on its own.
    std::fs::write(src.join("target.txt"), "target").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "post-merge target"]);
    let target = git(&src, &["rev-parse", "HEAD"]);
    let rid = format!("{}:inv:1", e.0);
    insert_request_row(store, &w, &e, &rid, InvocationRole::Fix);
    let request = v2_request(
        store,
        &w,
        &e,
        &rid,
        InvocationRole::Fix,
        &base,
        conflict_fix_task(aid, manifest, &produced, &target),
    );
    insert_body(store, &request);
    (w, e, rid, src, base, produced, target, aid.into())
}

#[test]
fn a_conflict_workspace_contains_the_bound_target_revision() {
    let root = tmp_root("fix-conflict");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, target, aid) =
        conflict_fix_fixture(&store, &root, "p-conflict", "m-1", "art-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");

    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, produced);
    let ws = ws_path(&root, &w);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &produced);
    assert_eq!(
        git(&ws, &["cat-file", "-t", &target]),
        "commit",
        "the bound conflict target resolves in the remote-less workspace"
    );
}

#[test]
fn a_reused_workspace_still_carries_the_bound_conflict_target() {
    let root = tmp_root("fix-conflict-reuse");
    let store = SqliteStore::in_memory(1).unwrap();
    // A non-conflict Fix prepared the managed workspace at the
    // produced head; no conflict target was bound to that request.
    let (w, e, rid, src, base, produced, aid) =
        fix_fixture(&store, &root, "p-reuse-conflict", "m-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &produced);

    // The post-merge target revision lands in the source only after
    // the workspace was built — the handoff bare never carries it.
    std::fs::write(src.join("target.txt"), "target").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "post-merge target"]);
    let target = git(&src, &["rev-parse", "HEAD"]);

    // The conflict repair binds the same pins under a fresh request
    // digest, so preparation takes the reuse branch instead of a
    // fresh build — the workspace must still resolve the target.
    let rid2 = format!("{}:inv:2", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        conflict_fix_task(&aid, "m-1", &produced, &target),
    );
    insert_body(&store, &request);

    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws, "the existing workspace is reused");
    assert_eq!(
        git(&ws, &["cat-file", "-t", &target]),
        "commit",
        "the reused workspace resolves the bound conflict target"
    );
}

#[test]
fn a_conflict_target_absent_from_the_source_refuses_before_a_workspace() {
    let root = tmp_root("fix-conflict-missing");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, _rid0) = admit(&store, "p-conflict-missing");
    let (src, base, _n) = git_source(&root);
    std::fs::write(src.join("fix.txt"), "fix").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "produced"]);
    let produced = git(&src, &["rev-parse", "HEAD"]);
    let rid = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid, InvocationRole::Fix);
    let absent = "1".repeat(40);
    let request = v2_request(
        &store,
        &w,
        &e,
        &rid,
        InvocationRole::Fix,
        &base,
        conflict_fix_task("art-1", "m-1", &produced, &absent),
    );
    insert_body(&store, &request);
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(
        &store, &layout, &src, &w, &e, "art-1", &produced, &base, "m-1",
    );

    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::MissingBase { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists());
}

#[test]
fn fix_workspace_starts_at_the_exact_acknowledged_predecessor() {
    let root = tmp_root("fix-ok");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, aid) = fix_fixture(&store, &root, "p-fix", "m-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");

    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, produced);
    assert_clean_pinned(&prepared.path, &format!("work/{}", w.0), &base, &produced);
}

#[test]
fn fix_predecessor_failures_are_all_typed_refusals() {
    let root = tmp_root("fix-bad");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, aid) = fix_fixture(&store, &root, "p-fbad", "m-1");
    let (sup, layout) = supervisor(&root);
    let src_of = || RepositorySource {
        repository: repo(),
        path: src.clone(),
    };

    let err = sup
        .prepare_workspace(&store, &rid, &src_of(), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );

    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");

    git(
        &layout.repository,
        &["update-ref", "-d", &artifact_ref(&aid)],
    );
    let err = sup
        .prepare_workspace(&store, &rid, &src_of(), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );
    git(
        &layout.repository,
        &["update-ref", &artifact_ref(&aid), &produced],
    );

    store
        .transact(|tx| {
            let mut h = tx.artifact_handoff(&aid)?.unwrap();
            let expected = h.recorded_seq;
            h.state = HandoffState::Imported;
            h.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: h,
                expected_seq: expected,
            })
        })
        .unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &src_of(), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );
}

#[test]
fn fix_handoff_base_mismatch_refuses() {
    let root = tmp_root("fix-base");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, aid) = fix_fixture(&store, &root, "p-fbase", "m-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");

    store
        .transact(|tx| {
            let mut h = tx.artifact_handoff(&aid)?.unwrap();
            let expected = h.recorded_seq;
            h.base = produced.clone();
            h.recorded_seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: h,
                expected_seq: expected,
            })
        })
        .unwrap();
    let err = sup
        .prepare_workspace(
            &store,
            &rid,
            &RepositorySource {
                repository: repo(),
                path: src.clone(),
            },
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );
}

#[test]
fn fix_manifest_mismatch_and_non_descendant_refuse() {
    let root = tmp_root("fix-mismatch");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, aid) = fix_fixture(&store, &root, "p-fmis", "m-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");
    let src_of = || RepositorySource {
        repository: repo(),
        path: src.clone(),
    };

    let rid2 = format!("{}:inv:2", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let bad = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task(&aid, "other-manifest", &produced),
    );
    insert_body(&store, &bad);
    let err = sup
        .prepare_workspace(&store, &rid2, &src_of(), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );

    git(&src, &["checkout", "--orphan", "foreign"]);
    std::fs::write(src.join("foreign.txt"), "x").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "foreign produced"]);
    let foreign = git(&src, &["rev-parse", "HEAD"]);
    git(&src, &["checkout", "main"]);
    git(
        &layout.repository,
        &[
            "fetch",
            src.to_str().unwrap(),
            "+refs/heads/foreign:refs/taisan/imported/foreign",
        ],
    );
    let aid2 = "art-2";
    git(
        &layout.repository,
        &["update-ref", &artifact_ref(aid2), &foreign],
    );
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-2".into()),
                    request_id: format!("{}:inv:8", e.0),
                    execution_id: e.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Done,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        })
        .unwrap();
    store
        .transact(|tx| {
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: aid2.into(),
                    invocation_id: InvocationId("inv-2".into()),
                    request_id: rid.clone(),
                    work_id: w.clone(),
                    execution_id: e.clone(),
                    base: base.clone(),
                    produced: Some(foreign.clone()),
                    manifest_digest: Some("m-2".into()),
                    state: HandoffState::Acknowledged,
                    invalid_reason: None,
                    attempt: 0,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();
    let rid3 = format!("{}:inv:3", e.0);
    insert_request_row(&store, &w, &e, &rid3, InvocationRole::Fix);
    let bad2 = v2_request(
        &store,
        &w,
        &e,
        &rid3,
        InvocationRole::Fix,
        &base,
        fix_task(aid2, "m-2", &foreign),
    );
    insert_body(&store, &bad2);
    let err = sup
        .prepare_workspace(&store, &rid3, &src_of(), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidPredecessor { .. }),
        "{err:?}"
    );
    let _ = (rid, produced);
}

#[test]
fn a_clean_restart_reuses_the_same_pinned_workspace() {
    let root = tmp_root("restart");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-restart", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let first = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let second = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(first, second);
    assert_clean_pinned(&ws_path(&root, &w), &format!("work/{}", w.0), &base, &base);
}

#[test]
fn receipt_without_final_reconstructs_the_same_pin() {
    let root = tmp_root("reconstruct");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-recon", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    std::fs::remove_dir_all(ws_path(&root, &w)).unwrap();

    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, base);
    assert_clean_pinned(&prepared.path, &format!("work/{}", w.0), &base, &base);
}

#[test]
fn dirty_or_advanced_or_foreign_workspaces_are_preserved_not_reset() {
    let root = tmp_root("preserve");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-preserve", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    std::fs::write(ws.join("seed.txt"), "wip").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read_to_string(ws.join("seed.txt")).unwrap(), "wip");
    git(&ws, &["checkout", "--", "."]);

    std::fs::write(ws.join("wip.txt"), "wip").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    std::fs::remove_file(ws.join("wip.txt")).unwrap();

    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("ahead.txt"), "ahead").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "wip"]);
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(ws.join("ahead.txt").exists(), "the WIP commit is kept");

    git(&ws, &["checkout", "-b", "foreign", &base]);
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(git(&ws, &["symbolic-ref", "--short", "HEAD"]), "foreign");
}

#[test]
fn declared_untracked_artifacts_are_output_not_dirt() {
    let root = tmp_root("declared-art");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-art", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // With no Invocation row the declared set is empty: even the
    // manifest name still counts as dirt.
    std::fs::write(ws.join("artifact.json"), "{}").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );

    // Once the Invocation declares it, the untracked manifest is the
    // round's expected output and the same request reuses the tree.
    declared_invocation(&store, &e, &rid, &["artifact.json"]);
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);

    // An undeclared untracked file next to it still refuses.
    std::fs::write(ws.join("stray.txt"), "wip").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("stray.txt")).unwrap(),
        "wip"
    );
}

/// Issue #449: a worker runtime leaves interpreter caches in the tree
/// it ran in (`python3 -m unittest` writes `__pycache__/` under every
/// tested package plus loose `*.pyc`/`*.pyo` files). Residue is
/// normalized into `.git/info/exclude` — preserved, never deleted — so
/// reuse proceeds, while genuinely untracked WIP still refuses.
#[test]
fn worker_runtime_residue_never_refuses_reuse_but_wip_still_does() {
    let root = tmp_root("residue");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-residue", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // A fresh workspace is born carrying the residue excludes.
    let exclude = std::fs::read_to_string(ws.join(".git/info/exclude")).unwrap();
    for pattern in ["__pycache__/", "*.pyc", "*.pyo"] {
        assert!(
            exclude.lines().any(|line| line == pattern),
            "{pattern} missing from .git/info/exclude: {exclude}"
        );
    }

    // Residue at two package depths plus a loose compiled file: the
    // same request reuses the tree and nothing is deleted.
    std::fs::create_dir_all(ws.join("__pycache__")).unwrap();
    std::fs::write(ws.join("__pycache__/mod.cpython-311.pyc"), "x").unwrap();
    std::fs::create_dir_all(ws.join("tests/__pycache__")).unwrap();
    std::fs::write(ws.join("tests/__pycache__/test_mod.cpython-311.pyc"), "x").unwrap();
    std::fs::write(ws.join("loose.pyc"), "x").unwrap();
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);
    assert!(
        ws.join("__pycache__/mod.cpython-311.pyc").exists(),
        "residue is preserved, never deleted"
    );
    assert!(
        ws.join("tests/__pycache__/test_mod.cpython-311.pyc")
            .exists()
    );
    assert!(ws.join("loose.pyc").exists());

    // A workspace predating the seeded excludes normalizes on the
    // reuse pass — the upgrade path never needs a rebuild.
    std::fs::write(ws.join(".git/info/exclude"), "").unwrap();
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);
    let exclude = std::fs::read_to_string(ws.join(".git/info/exclude")).unwrap();
    assert!(exclude.lines().any(|line| line == "__pycache__/"));

    // Untracked WIP beside residue still refuses, untouched.
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read_to_string(ws.join("wip.txt")).unwrap(), "wip");
}

/// An `.git/info/exclude` a tool wrote with non-UTF-8 bytes is not a
/// reason to refuse reuse: the seed reads bytes, preserves them, and
/// appends the residue patterns after a newline.
#[test]
fn a_non_utf8_exclude_still_gains_the_residue_patterns() {
    let root = tmp_root("residue-nonutf8");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-nonutf8", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    let foreign: &[u8] = b"\xFF\xFE-not-utf8\n";
    std::fs::write(ws.join(".git/info/exclude"), foreign).unwrap();
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws, "reuse proceeds over the raw bytes");

    let exclude = std::fs::read(ws.join(".git/info/exclude")).unwrap();
    assert!(
        exclude.starts_with(foreign),
        "existing content is byte-preserved: {exclude:?}"
    );
    for pattern in [b"__pycache__/".as_slice(), b"*.pyc", b"*.pyo"] {
        assert!(
            exclude
                .split(|byte| *byte == b'\n')
                .any(|line| line == pattern),
            "{pattern:?} missing from .git/info/exclude: {exclude:?}"
        );
    }
}

/// A `.git/info/exclude` planted as a symlink is never followed: the
/// seed opens O_NOFOLLOW, so reuse refuses instead of writing through
/// to the link target.
#[test]
fn a_symlinked_exclude_refuses_and_never_writes_through() {
    let root = tmp_root("residue-symlink");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-symlink", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    let victim = root.join("victim.txt");
    std::fs::write(&victim, "untouched").unwrap();
    let exclude = ws.join(".git/info/exclude");
    std::fs::remove_file(&exclude).unwrap();
    std::os::unix::fs::symlink(&victim, &exclude).unwrap();

    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(
            err,
            PreparationError::WorkspaceConflict { .. } | PreparationError::Io(_)
        ),
        "a symlinked exclude refuses, never writes through: {err:?}"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
}

#[test]
fn a_retried_request_reuses_a_workspace_holding_declared_output() {
    let root = tmp_root("retry-art");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-retry", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    std::fs::write(ws.join("artifact.json"), "{}").unwrap();

    // A retry records a fresh request under a new digest; it takes the
    // workspace over once the tree verifies, manifest and all.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    declared_invocation(&store, &e, &rid2, &["artifact.json"]);

    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.request_digest, request2.request_digest);
    assert!(ws.join("artifact.json").exists());
}

#[test]
fn a_declared_path_on_a_modified_tracked_file_still_refuses() {
    let root = tmp_root("tracked-art");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, _base0, _n) = git_source(&root);
    // `artifact.json` tracked in the base: a modification is a real
    // change, never the untracked manifest slot the tolerance covers.
    std::fs::write(src.join("artifact.json"), "tracked").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "track artifact"]);
    let base = git(&src, &["rev-parse", "HEAD"]);
    let (w, e, rid, _r) = coding_fixture(&store, "p-track", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    declared_invocation(&store, &e, &rid, &["artifact.json"]);

    std::fs::write(ws.join("artifact.json"), "edited").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("artifact.json")).unwrap(),
        "edited"
    );
}

#[test]
fn a_fix_reuses_the_workspace_its_predecessor_left() {
    let root = tmp_root("fix-reuse");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-fxreuse", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // The Coding writer commits its output on the managed branch and
    // leaves the declared manifest untracked at the workspace root.
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("out.txt"), "produced").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "produced"]);
    let produced = git(&ws, &["rev-parse", "HEAD"]);
    std::fs::write(ws.join("artifact.json"), "{}").unwrap();
    acknowledge_predecessor(
        &store, &layout, &ws, &w, &e, "art-1", &produced, &base, "m-1",
    );

    // The follow-up Fix binds the acknowledged predecessor; the
    // workspace already sits on `produced` with the manifest left
    // over — reuse must succeed, not deadlock on WorkspaceConflict.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task("art-1", "m-1", &produced),
    );
    insert_body(&store, &request2);
    declared_invocation(&store, &e, &rid2, &["artifact.json"]);

    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);
    assert_eq!(prepared.head, produced);
    assert_eq!(prepared.request_digest, request2.request_digest);
    assert!(ws.join("artifact.json").exists());
    assert_eq!(git(&ws, &["rev-parse", "HEAD"]), produced);
}

/// A runtime's `git add -A` can still capture a manifest a previous
/// round left behind — the produced commit then tracks it. The tree
/// is clean and the next round must reuse it: refusing would deadlock
/// a state the writer's own round created. (The shim separately
/// guarantees the file is never a tracked *modification*: tracked
/// repository content is left exactly as it is.)
#[test]
fn a_manifest_captured_by_the_produced_commit_still_verifies_clean() {
    let root = tmp_root("tracked-mf");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-trkmf", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // Round N's produced commit captured the manifest alongside the
    // output: the file is tracked and unmodified.
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("out.txt"), "produced").unwrap();
    std::fs::write(ws.join("artifact.json"), "{}").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "produced"]);
    let produced = git(&ws, &["rev-parse", "HEAD"]);
    acknowledge_predecessor(
        &store, &layout, &ws, &w, &e, "art-1", &produced, &base, "m-1",
    );

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task("art-1", "m-1", &produced),
    );
    insert_body(&store, &request2);
    declared_invocation(&store, &e, &rid2, &["artifact.json"]);

    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);
    assert_eq!(prepared.head, produced);
    assert_eq!(prepared.request_digest, request2.request_digest);
}

#[test]
fn unknown_partial_and_symlinked_workspaces_are_refused_untouched() {
    let root = tmp_root("partial");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-partial", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let ws = ws_path(&root, &w);

    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("leftover"), "x").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(ws.join("leftover").exists());
    std::fs::remove_dir_all(&ws).unwrap();

    let target = root.join("elsewhere");
    std::fs::create_dir_all(&target).unwrap();
    std::os::unix::fs::symlink(&target, &ws).unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(
        std::fs::symlink_metadata(&ws)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the symlink is never followed or replaced"
    );
}

#[test]
fn reservation_and_writer_gates_refuse_before_any_mutation() {
    let root = tmp_root("gates");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-gates", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let ws_res = WriteResource::Workspace {
        workspace_id: format!("ws-{}", w.0),
    };
    let br_res = WriteResource::Branch {
        repository: repo(),
        branch: format!("work/{}", w.0),
    };
    store
        .transact(|tx| {
            tx.apply(&Effect::DeleteReservations {
                resource_keys: vec![ws_res.key(), br_res.key()],
                holder: ReservationHolder::Execution {
                    execution_id: e.clone(),
                },
            })?;
            tx.apply(&Effect::InsertReservation {
                reservation: ResourceReservation {
                    resource_key: ws_res.key(),
                    resource: ws_res.clone(),
                    holder: ReservationHolder::External {
                        actor_id: "other".into(),
                    },
                    expires_at_unix_seconds: Some(NOW + 3600),
                },
            })
        })
        .unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::ReservationConflict { .. }),
        "{err:?}"
    );

    store
        .transact(|tx| {
            tx.apply(&Effect::DeleteReservations {
                resource_keys: vec![ws_res.key()],
                holder: ReservationHolder::External {
                    actor_id: "other".into(),
                },
            })?;
            tx.apply(&Effect::InsertReservation {
                reservation: ResourceReservation {
                    resource_key: ws_res.key(),
                    resource: ws_res.clone(),
                    holder: ReservationHolder::Execution {
                        execution_id: e.clone(),
                    },
                    expires_at_unix_seconds: None,
                },
            })
        })
        .unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::ReservationConflict { .. }),
        "{err:?}"
    );

    store
        .transact(|tx| {
            tx.apply(&Effect::InsertReservation {
                reservation: ResourceReservation {
                    resource_key: br_res.key(),
                    resource: br_res.clone(),
                    holder: ReservationHolder::Execution {
                        execution_id: e.clone(),
                    },
                    expires_at_unix_seconds: None,
                },
            })?;
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-live".into()),
                    request_id: format!("{}:inv:9", e.0),
                    execution_id: e.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Running,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        })
        .unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::ActiveWriter { .. }),
        "{err:?}"
    );
    assert!(
        !ws_path(&root, &w).exists(),
        "no filesystem mutation happened"
    );
}

#[test]
fn a_cancelled_execution_fails_closed() {
    let root = tmp_root("cancelled");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-cancel", &base, coding_task(vec![]));
    store
        .transact(|tx| {
            let mut execution = tx.execution(&e)?.unwrap();
            let expected = execution.state.clone();
            execution.state = ExecutionState::Cancelled;
            tx.apply(&Effect::UpdateExecution {
                execution,
                expected_state: expected,
            })
        })
        .unwrap();
    let (sup, _layout) = supervisor(&root);
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidRequest { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists());
}

#[test]
fn a_second_prepare_cannot_overwrite_the_first() {
    let root = tmp_root("concurrent");
    let store = Arc::new(SqliteStore::in_memory(2).unwrap());
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-conc", &base, coding_task(vec![]));
    let layout = layout(&root);
    std::fs::create_dir_all(&layout.workspace_root).unwrap();
    let layout_a = layout.clone();
    let layout_b = layout.clone();
    let store_a = Arc::clone(&store);
    let src_a = src.clone();
    let rid_a = rid.clone();
    let a = std::thread::spawn(move || {
        mk_supervisor(&layout_a).prepare_workspace(&*store_a, &rid_a, &source_for(&src_a), NOW)
    });
    let store_b = Arc::clone(&store);
    let src_b = src.clone();
    let rid_b = rid.clone();
    let b = std::thread::spawn(move || {
        mk_supervisor(&layout_b).prepare_workspace(&*store_b, &rid_b, &source_for(&src_b), NOW)
    });
    let ra = a.join().unwrap();
    let rb = b.join().unwrap();
    match (ra, rb) {
        (Ok(pa), Ok(pb)) => assert_eq!(pa, pb),
        (Ok(p), Err(e)) | (Err(e), Ok(p)) => {
            assert!(
                matches!(e, PreparationError::WorkspaceConflict { .. }),
                "{e:?}"
            );
            assert_eq!(p.head, base);
        }
        (Err(ea), Err(eb)) => panic!("both failed: {ea:?} {eb:?}"),
    }
    let ws = ws_path(&root, &w);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
}

fn mk_supervisor(layout: &HandoffLayout) -> Supervisor<PosixProcessControl> {
    Supervisor::new(
        PosixProcessControl,
        layout.workspace_root.clone(),
        vec!["/bin/true".into()],
        config(),
    )
    .with_handoff(layout.clone())
}

fn source_for(dir: &Path) -> RepositorySource {
    RepositorySource {
        repository: repo(),
        path: dir.to_path_buf(),
    }
}

#[test]
fn source_configuration_and_credentials_never_reach_the_workspace() {
    let root = tmp_root("secret");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    git(
        &src,
        &["config", "credential.helper", "store --file=/tmp/secret"],
    );
    git(
        &src,
        &[
            "remote",
            "add",
            "origin",
            "https://token:secret@example.invalid/repo.git",
        ],
    );
    std::fs::write(src.join(".git/hooks/pre-commit"), "#!/bin/sh\nexit 1\n").unwrap();
    let (w, _e, rid, _r) = coding_fixture(&store, "p-secret", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws_config = std::fs::read_to_string(prepared.path.join(".git/config")).unwrap();
    assert!(!ws_config.contains("example.invalid"), "{ws_config}");
    assert!(!ws_config.contains("/tmp/secret"), "{ws_config}");
    assert!(!prepared.path.join(".git/hooks/pre-commit").exists());
    assert_clean_pinned(&ws_path(&root, &w), &format!("work/{}", w.0), &base, &base);
}

#[test]
fn a_detached_base_not_on_any_branch_is_imported_exactly() {
    let root = tmp_root("detached-base");
    let store = SqliteStore::in_memory(1).unwrap();
    let src = root.join("source");
    std::fs::create_dir_all(&src).unwrap();
    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.email", "t@t"]);
    git(&src, &["config", "user.name", "t"]);
    std::fs::write(src.join("seed.txt"), "unrelated").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "unrelated"]);
    git(&src, &["checkout", "--orphan", "gone"]);
    git(&src, &["rm", "-rf", "."]);
    std::fs::write(src.join("detached.txt"), "base").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "base"]);
    let base = git(&src, &["rev-parse", "HEAD"]);
    git(&src, &["checkout", "main"]);
    git(&src, &["branch", "-D", "gone"]);
    std::fs::write(src.join("seed.txt"), "newer").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "newer"]);
    let newer = git(&src, &["rev-parse", "HEAD"]);
    assert_ne!(base, newer);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-det", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);

    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, base);
    let ws = ws_path(&root, &w);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
    let refs = git(&ws, &["for-each-ref", "--format=%(refname)"]);
    let mut names: Vec<&str> = refs.lines().collect();
    names.sort();
    let mut expected = vec![
        format!("refs/heads/{}", prepared.branch),
        "refs/heads/taisan-base".into(),
    ];
    expected.sort();
    assert_eq!(names, expected, "no unrelated refs were imported: {refs}");
}

#[test]
fn a_fix_with_a_new_digest_reuses_the_clean_predecessor_workspace() {
    let root = tmp_root("fix-redigest");
    let store = SqliteStore::in_memory(1).unwrap();
    let (w, e, rid, src, base, produced, aid) = fix_fixture(&store, &root, "p-fdig", "m-1");
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");
    let first = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(first.head, produced);

    let rid2 = format!("{}:inv:2", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let second_request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task(&aid, "m-1", &produced),
    );
    insert_body(&store, &second_request);
    assert_ne!(first.request_digest, second_request.request_digest);
    let second = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(second.head, produced);
    assert_eq!(second.request_digest, second_request.request_digest);
}

#[test]
fn a_missing_final_with_a_fix_receipt_rebuilds_at_produced_not_base() {
    let root = tmp_root("fix-recon");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-fre", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    std::fs::remove_dir_all(ws_path(&root, &w)).unwrap();

    std::fs::write(src.join("fix.txt"), "fix").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "produced"]);
    let produced = git(&src, &["rev-parse", "HEAD"]);
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let aid = "art-1";
    let request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task(aid, "m-1", &produced),
    );
    insert_body(&store, &request);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, aid, &produced, &base, "m-1");
    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(
        prepared.head, produced,
        "rebuilt at produced, not the Coding base"
    );
    assert_clean_pinned(&prepared.path, &format!("work/{}", w.0), &base, &produced);
}

#[test]
fn a_successor_request_rebinds_the_receipt_only_while_the_tree_matches() {
    let root = tmp_root("successor-rebind");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-succ", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let first = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(first.head, base);

    // A retried Execution's fresh Coding request: same Work, same pin,
    // different durable identity. The tree still matches the pins, so
    // preparation re-binds the receipt to the new digest.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let second_request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &second_request);
    assert_ne!(first.request_digest, second_request.request_digest);
    let second = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(second.request_digest, second_request.request_digest);
    assert_clean_pinned(&ws_path(&root, &w), &format!("work/{}", w.0), &base, &base);

    // Once the tree moves, another different-digest request archives
    // the moved tree as evidence and rebuilds at its own pins rather
    // than refusing — the WIP commit is kept under `.archive`.
    let ws = ws_path(&root, &w);
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "wip"]);
    let wip_head = git(&ws, &["rev-parse", "HEAD"]);
    let rid3 = format!("{}:inv:2", e.0);
    insert_request_row(&store, &w, &e, &rid3, InvocationRole::Coding);
    let third_request = v2_request(
        &store,
        &w,
        &e,
        &rid3,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &third_request);
    assert_ne!(second_request.request_digest, third_request.request_digest);
    let third = sup
        .prepare_workspace(&store, &rid3, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(third.request_digest, third_request.request_digest);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
    let preserved = only_archive_entry(&root, &w);
    assert_eq!(git(&preserved, &["rev-parse", "HEAD"]), wip_head);
    assert_eq!(
        std::fs::read_to_string(preserved.join("wip.txt")).unwrap(),
        "wip",
        "the WIP commit is preserved under the archive"
    );
}

#[test]
fn a_successor_request_rebuilds_a_missing_workspace_at_the_new_pins() {
    let root = tmp_root("successor-rebuild");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-sreb", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    std::fs::remove_dir_all(ws_path(&root, &w)).unwrap();

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request);
    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, base);
    assert_eq!(prepared.request_digest, request.request_digest);
    assert_clean_pinned(&prepared.path, &format!("work/{}", w.0), &base, &base);
}

/// Issue #591: a workspace `artifact_recovery` preserved dirty after a
/// failed run is evidence, not a refusal. A retried Execution's fresh
/// request archives the preserved tree under `.archive` and rebuilds
/// at its own pin — unattended retry proceeds with no operator
/// cleanup, and the evidence bytes survive intact.
#[test]
fn a_successor_request_archives_a_preserved_dirty_workspace() {
    let root = tmp_root("retry-archive");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-arc", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // The failed run's preserved WIP: files written, no commit — the
    // exact state bounded artifact recovery leaves for evidence.
    std::fs::write(ws.join("seed.txt"), "wip").unwrap();
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();

    // The retried Execution's fresh Coding request: same pin,
    // different durable identity — it previously refused
    // `workspace is not clean` on this expected post-failure state.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);

    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.path, ws);
    assert_eq!(prepared.request_digest, request2.request_digest);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);

    // The preserved tree is evidence under the bounded archive —
    // bytes intact, nothing deleted.
    let preserved = only_archive_entry(&root, &w);
    assert_eq!(
        std::fs::read_to_string(preserved.join("seed.txt")).unwrap(),
        "wip"
    );
    assert_eq!(
        std::fs::read_to_string(preserved.join("wip.txt")).unwrap(),
        "wip"
    );

    // A replayed prepare of the same request reuses the rebuilt tree —
    // the archived evidence is not churned.
    let replayed = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(replayed, prepared);
    assert_eq!(archive_entries(&root, &w).len(), 1);
}

/// Repeated preserved-failure retries stay bounded: each archive keeps
/// the freshest evidence and evicts the oldest once the per-Work bound
/// is reached, so the archive never grows without limit.
#[test]
fn preserved_workspace_archives_are_bounded() {
    let root = tmp_root("archive-bound");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-bnd", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // Six consecutive failed-run → retry cycles: each leaves a dirty
    // tree that the next request archives.
    for cycle in 1..=6 {
        std::fs::write(ws.join(format!("wip-{cycle}.txt")), format!("wip-{cycle}")).unwrap();
        let rid = format!("{}:inv:{cycle}", e.0);
        insert_request_row(&store, &w, &e, &rid, InvocationRole::Coding);
        let request = v2_request(
            &store,
            &w,
            &e,
            &rid,
            InvocationRole::Coding,
            &base,
            coding_task(vec![]),
        );
        insert_body(&store, &request);
        let prepared = sup
            .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
            .unwrap();
        assert_eq!(prepared.request_digest, request.request_digest);
        assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
    }

    let entries = archive_entries(&root, &w);
    assert_eq!(
        entries.len(),
        4,
        "the per-Work archive bound retains the newest evidence only"
    );
    assert!(entries[3].join("wip-6.txt").exists());
    assert!(entries[2].join("wip-5.txt").exists());
    assert!(
        !entries.iter().any(|p| p.join("wip-1.txt").exists()),
        "the oldest archives were evicted"
    );
}

/// Only a conflict verdict archives: an I/O failure inside
/// `verify_existing` still refuses — a transient error is a diagnosis
/// the archive path does not own, never a reason to displace evidence.
#[test]
fn a_successor_request_refuses_a_verify_io_failure_without_archiving() {
    let root = tmp_root("verify-io");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-vio", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // A preserved tree whose .git vanished — the metadata read fails
    // Io, not conflict, so the successor must refuse in place.
    std::fs::remove_dir_all(ws.join(".git")).unwrap();

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    let err = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::Io(_)),
        "an I/O failure still refuses: {err:?}"
    );
    assert!(ws.exists(), "the preserved tree was not displaced");
    assert!(!archive_area(&root, &w).exists());
}

/// The archive area is untrusted-shaped input like every managed path:
/// a symlinked `.archive/ws-<work>` is a typed refusal, never a follow
/// into the link target.
#[test]
fn a_symlinked_work_archive_area_is_refused() {
    let root = tmp_root("archive-symlink");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-asl", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();

    // `.archive` is a real directory but the per-Work entry below it is
    // a symlink into a decoy — listing, eviction, or the rename must
    // never reach through it.
    std::fs::create_dir(root.join("ws").join(".archive")).unwrap();
    let decoy = root.join("decoy");
    std::fs::create_dir(&decoy).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&decoy, archive_area(&root, &w)).unwrap();

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    let err = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "a symlinked archive area refuses: {err:?}"
    );
    assert!(ws.join("wip.txt").exists(), "the preserved tree stayed put");
    assert!(
        std::fs::read_dir(&decoy).unwrap().next().is_none(),
        "nothing was moved through the symlink"
    );
}

/// A crash between the archive rename and the rebuild-finalize leaves
/// an empty `ws-<work>` slot, the predecessor's receipt, and the
/// evidence already under `.archive`. The successor's replayed prepare
/// rebuilds at its own pins — the state converges and the archive is
/// untouched.
#[test]
fn a_successor_request_rebuilds_after_a_crash_between_archive_and_rebuild() {
    let root = tmp_root("archive-crash");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-acr", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    // The crash window: the preserved tree was renamed aside but the
    // staging build never finalized — empty slot, stale receipt, one
    // archived entry.
    std::fs::write(ws.join("wip.txt"), "wip").unwrap();
    let work_archive = archive_area(&root, &w);
    std::fs::create_dir_all(&work_archive).unwrap();
    std::fs::rename(&ws, work_archive.join("preserved-manual")).unwrap();
    assert!(!ws.exists());

    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    let prepared = sup
        .prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.request_digest, request2.request_digest);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &base);
    let preserved = only_archive_entry(&root, &w);
    assert_eq!(
        std::fs::read_to_string(preserved.join("wip.txt")).unwrap(),
        "wip",
        "the archived evidence survived the crash recovery"
    );
}

#[test]
fn a_tampered_receipt_head_under_the_same_digest_is_refused() {
    let root = tmp_root("tamper");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-tam", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let receipt_path = layout
        .workspace_root
        .join(".prepare")
        .join(format!("{}.receipt.json", w.0));
    let raw = std::fs::read_to_string(&receipt_path).unwrap();
    let tampered = raw.replace(&base, &"0".repeat(40));
    assert_ne!(raw, tampered);
    std::fs::write(&receipt_path, tampered).unwrap();

    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );

    std::fs::remove_dir_all(ws_path(&root, &w)).unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
}

#[test]
fn a_hostile_git_dir_never_gets_a_git_invocation() {
    let root = tmp_root("hostile-git");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-hos", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);
    let marker = root.join("filter-ran");
    let script = root.join("evil.sh");
    std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(&script).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(&script, p).unwrap();
    }
    std::fs::write(
        ws.join(".git/config"),
        format!(
            "[core]\n\trepositoryformatversion = 0\n[filter \"x\"]\n\tclean = {}\n",
            script.display()
        ),
    )
    .unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(!marker.exists(), "the hostile filter never ran");

    let outside = root.join("outside-config");
    std::fs::write(&outside, "[user]\n\tname = nobody\n").unwrap();
    std::fs::remove_file(ws.join(".git/config")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join(".git/config")).unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "[user]\n\tname = nobody\n"
    );
}

#[test]
fn a_cross_process_lock_holder_gets_a_prompt_typed_refusal() {
    let root = tmp_root("xproc-lock");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-xl", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let lock = layout
        .workspace_root
        .join(".prepare")
        .join(format!("{}.lock", w.0));
    assert!(lock.exists());
    let mut holder = std::process::Command::new("python3")
        .arg("-c")
        .arg("import fcntl,sys,time\nf=open(sys.argv[1],'r+')\nfcntl.flock(f,fcntl.LOCK_EX)\nsys.stdout.write('R')\nsys.stdout.flush()\ntime.sleep(30)\n")
        .arg(&lock)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Read;
        holder
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut [0u8; 1])
            .unwrap();
    }
    let started = std::time::Instant::now();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    let _ = holder.kill();
    let _ = holder.wait();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the second preparer refused promptly instead of holding the store transaction"
    );
}

#[test]
fn normative_slashed_artifact_ids_are_accepted() {
    let root = tmp_root("aid-slash");
    let store = SqliteStore::in_memory(1).unwrap();
    let aid = "inv-39/artifact.json";
    let (w, e, rid, src, base, produced, aid) = fix_fixture_aid(&store, &root, "p-aid", "m-1", aid);
    let (sup, layout) = supervisor(&root);
    acknowledge_predecessor(&store, &layout, &src, &w, &e, &aid, &produced, &base, "m-1");
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, produced);
}

#[test]
fn an_expired_request_deadline_refuses_before_any_mutation() {
    let root = tmp_root("deadline");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid) = admit(&store, "p-dl");
    let mut request = v2_request(
        &store,
        &w,
        &e,
        &rid,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    request.budget.deadline_unix_seconds = NOW - 1;
    request.request_digest = request.digest();
    insert_body(&store, &request);
    let (sup, _layout) = supervisor(&root);
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::InvalidRequest { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists());
}

#[test]
fn a_coding_workspace_transitions_to_the_acknowledged_fix_head() {
    let root = tmp_root("coding-to-fix");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-c2f", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    let prepared = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(prepared.head, base);
    let ws = ws_path(&root, &w);
    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("fix.txt"), "fix").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "produced"]);
    let produced = git(&ws, &["rev-parse", "HEAD"]);

    let aid = "art-1";
    acknowledge_predecessor(&store, &layout, &ws, &w, &e, aid, &produced, &base, "m-1");
    let rid2 = format!("{}:inv:2", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Fix);
    let request = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Fix,
        &base,
        fix_task(aid, "m-1", &produced),
    );
    insert_body(&store, &request);

    let second = sup
        .prepare_workspace(&store, &rid2, &source(&root, &layout.repository), NOW)
        .unwrap();
    assert_eq!(second.head, produced);
    assert_eq!(second.request_digest, request.request_digest);
    let third = sup
        .prepare_workspace(&store, &rid2, &source(&root, &layout.repository), NOW)
        .unwrap();
    assert_eq!(third, second);
    assert_clean_pinned(&ws, &format!("work/{}", w.0), &base, &produced);

    std::fs::write(ws.join("fix.txt"), "dirty").unwrap();
    let err = sup
        .prepare_workspace(&store, &rid2, &source(&root, &layout.repository), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("fix.txt")).unwrap(),
        "dirty",
        "worker WIP is preserved"
    );
}

#[test]
fn root_control_and_lock_symlinks_are_refused_and_targets_untouched() {
    let root = tmp_root("root-symlink");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (_w, _e, rid, _r) = coding_fixture(&store, "p-rs", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    let real = root.join("real-ws");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::remove_dir_all(&layout.workspace_root).unwrap();
    std::os::unix::fs::symlink(&real, &layout.workspace_root).unwrap();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(
        !real.join(".prepare").exists(),
        "the symlink target was not mutated"
    );
    std::fs::remove_file(&layout.workspace_root).unwrap();

    let root2 = tmp_root("control-symlink");
    let store2 = SqliteStore::in_memory(1).unwrap();
    let (w2, _e2, rid2, _r2) = coding_fixture(&store2, "p-cs", &base, coding_task(vec![]));
    let (sup2, layout2) = supervisor(&root2);
    let target2 = root2.join("elsewhere");
    std::fs::create_dir_all(&target2).unwrap();
    std::os::unix::fs::symlink(&target2, layout2.workspace_root.join(".prepare")).unwrap();
    let err = sup2
        .prepare_workspace(&store2, &rid2, &source(&root2, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(target2.read_dir().unwrap().next().is_none());
    assert!(!ws_path(&root2, &w2).exists());

    let root3 = tmp_root("lock-symlink");
    let store3 = SqliteStore::in_memory(1).unwrap();
    let (w3, _e3, rid3, _r3) = coding_fixture(&store3, "p-ls", &base, coding_task(vec![]));
    let (sup3, layout3) = supervisor(&root3);
    sup3.prepare_workspace(&store3, &rid3, &source(&root3, &src), NOW)
        .unwrap();
    let lock = layout3
        .workspace_root
        .join(".prepare")
        .join(format!("{}.lock", w3.0));
    let victim = root3.join("victim");
    std::fs::write(&victim, "keep").unwrap();
    std::fs::remove_file(&lock).unwrap();
    std::os::unix::fs::symlink(&victim, &lock).unwrap();
    let err = sup3
        .prepare_workspace(&store3, &rid3, &source(&root3, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
}

struct FifoGate {
    opened: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
    fifo: PathBuf,
    _writer: std::thread::JoinHandle<()>,
}

impl Drop for FifoGate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.fifo);
    }
}

fn fifo_config_gate(source_dir: &Path) -> FifoGate {
    let config = source_dir.join(".git/config");
    let original = std::fs::read(&config).unwrap();
    std::fs::remove_file(&config).unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(&config)
        .status()
        .unwrap();
    assert!(st.success());
    let (opened_tx, opened) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let fifo = config.clone();
    let _writer = std::thread::spawn(move || {
        use std::io::Write;
        let mut fd = match std::fs::OpenOptions::new().write(true).open(&fifo) {
            Ok(fd) => fd,
            Err(_) => return,
        };
        let _ = opened_tx.send(());
        let _ = release_rx.recv();
        let _ = fd.write_all(&original);
        drop(fd);
        loop {
            let mut fd = match std::fs::OpenOptions::new().write(true).open(&fifo) {
                Ok(fd) => fd,
                Err(_) => return,
            };
            let _ = fd.write_all(&original);
        }
    });
    FifoGate {
        opened,
        release: release_tx,
        fifo: config,
        _writer,
    }
}

#[test]
fn a_slow_source_read_does_not_hold_the_store_writer_lock() {
    let root = tmp_root("slow-git");
    let db = root.join("store.sqlite");
    let store = Arc::new(SqliteStore::open(&db, 2).unwrap());
    let peer = SqliteStore::open(&db, 1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-slow", &base, coding_task(vec![]));
    let (sup, _layout) = supervisor(&root);
    let gate = fifo_config_gate(&src);
    let store_p = Arc::clone(&store);
    let src_p = src.clone();
    let rid_p = rid.clone();
    let prep = std::thread::spawn(move || {
        sup.prepare_workspace(&*store_p, &rid_p, &source_for(&src_p), NOW)
    });
    gate.opened
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("git opened the fifo config");

    let (probe_tx, probe_rx) = std::sync::mpsc::channel();
    let store_probe = Arc::clone(&store);
    let probe = std::thread::spawn(move || {
        let result = store_probe.transact(|tx| tx.store_id());
        let _ = probe_tx.send(result.is_ok());
    });
    let same_store = probe_rx.recv_timeout(std::time::Duration::from_secs(15));
    let peer_ok = peer.transact(|tx| tx.store_id()).is_ok();

    let _ = gate.release.send(());
    let prepared = prep.join().unwrap();
    let _ = probe.join();

    assert_eq!(
        same_store,
        Ok(true),
        "an unrelated same-store transaction completes while git is blocked"
    );
    assert!(peer_ok, "an independent connection still writes");
    let prepared = prepared.unwrap();
    assert_eq!(prepared.head, base);
    assert_clean_pinned(&ws_path(&root, &w), &format!("work/{}", w.0), &base, &base);
}

#[test]
fn a_reservation_lost_mid_preparation_refuses_at_finalization() {
    let root = tmp_root("slow-res");
    let db = root.join("store.sqlite");
    let store = Arc::new(SqliteStore::open(&db, 2).unwrap());
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-sres", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    let gate = fifo_config_gate(&src);
    let store_p = Arc::clone(&store);
    let src_p = src.clone();
    let rid_p = rid.clone();
    let prep = std::thread::spawn(move || {
        sup.prepare_workspace(&*store_p, &rid_p, &source_for(&src_p), NOW)
    });
    gate.opened
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("git opened the fifo config");

    let ws_res = WriteResource::Workspace {
        workspace_id: format!("ws-{}", w.0),
    };
    let (mtx, mrx) = std::sync::mpsc::channel();
    let store_m = Arc::clone(&store);
    let mutator = std::thread::spawn(move || {
        let result = store_m.transact(|tx| {
            tx.apply(&Effect::DeleteReservations {
                resource_keys: vec![ws_res.key()],
                holder: ReservationHolder::Execution {
                    execution_id: e.clone(),
                },
            })
        });
        let _ = mtx.send(result.is_ok());
    });
    let applied = mrx.recv_timeout(std::time::Duration::from_secs(15));

    let _ = gate.release.send(());
    let err = prep.join().unwrap().unwrap_err();
    let _ = mutator.join();

    assert_eq!(
        applied,
        Ok(true),
        "the mutation landed while git was blocked"
    );
    assert!(
        matches!(err, PreparationError::ReservationConflict { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists(), "no final workspace landed");
    let receipt = layout
        .workspace_root
        .join(".prepare")
        .join(format!("{}.receipt.json", w.0));
    assert!(!receipt.exists(), "no success receipt was written");
    let staging_left = std::fs::read_dir(layout.workspace_root.join(".prepare"))
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().starts_with("staging-"));
    assert!(!staging_left, "failed preparation removed its staging tree");
}

#[test]
fn a_new_writer_mid_preparation_refuses_at_finalization() {
    let root = tmp_root("slow-writer");
    let db = root.join("store.sqlite");
    let store = Arc::new(SqliteStore::open(&db, 2).unwrap());
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _r) = coding_fixture(&store, "p-sw", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    let gate = fifo_config_gate(&src);
    let store_p = Arc::clone(&store);
    let src_p = src.clone();
    let rid_p = rid.clone();
    let prep = std::thread::spawn(move || {
        sup.prepare_workspace(&*store_p, &rid_p, &source_for(&src_p), NOW)
    });
    gate.opened
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("git opened the fifo config");

    let (mtx, mrx) = std::sync::mpsc::channel();
    let store_m = Arc::clone(&store);
    let mutator = std::thread::spawn(move || {
        let result = store_m.transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: Invocation {
                    id: InvocationId("inv-mid".into()),
                    request_id: format!("{}:inv:9", e.0),
                    execution_id: e.clone(),
                    role: InvocationRole::Coding,
                    state: InvocationState::Running,
                    process_identity: None,
                    required_artifacts: vec![],
                    evidence_refs: vec![],
                    descendants: vec![],
                },
            })
        });
        let _ = mtx.send(result.is_ok());
    });
    let applied = mrx.recv_timeout(std::time::Duration::from_secs(15));
    let receipt_path = layout
        .workspace_root
        .join(".prepare")
        .join(format!("{}.receipt.json", w.0));

    assert!(!ws_path(&root, &w).exists());
    assert!(!receipt_path.exists());

    let _ = gate.release.send(());
    let err = prep.join().unwrap().unwrap_err();
    let _ = mutator.join();

    assert_eq!(applied, Ok(true), "the writer landed while git was blocked");
    assert!(
        matches!(err, PreparationError::ActiveWriter { .. }),
        "{err:?}"
    );
    assert!(!ws_path(&root, &w).exists());
    assert!(!receipt_path.exists());
    let staging_left = std::fs::read_dir(layout.workspace_root.join(".prepare"))
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().starts_with("staging-"));
    assert!(!staging_left, "failed preparation removed its staging tree");
}

#[test]
fn a_nonregular_receipt_is_a_prompt_typed_refusal() {
    let root = tmp_root("fifo-receipt");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, _e, rid, _r) = coding_fixture(&store, "p-fifo", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let receipt = layout
        .workspace_root
        .join(".prepare")
        .join(format!("{}.receipt.json", w.0));
    std::fs::remove_file(&receipt).unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(&receipt)
        .status()
        .unwrap();
    assert!(st.success());
    let started = std::time::Instant::now();
    let err = sup
        .prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap_err();
    assert!(
        matches!(err, PreparationError::WorkspaceConflict { .. }),
        "{err:?}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the fifo was never opened for reading"
    );
    assert!(ws_path(&root, &w).exists());
}

/// A displaced producing tree whose archived copy is gone — evicted
/// past the bound or released — leaves the row with no honest
/// source: the rebuilt `ws-<work>` carries a different attempt's
/// commits, so the export must converge on `missing_source` instead
/// of bundling that tree's branch tip as this row's produced commit.
#[test]
fn a_displaced_export_source_gone_marks_missing_source() {
    let root = tmp_root("missing-source");
    let store = SqliteStore::in_memory(1).unwrap();
    let (src, base, _n) = git_source(&root);
    let (w, e, rid, _request1) = coding_fixture(&store, "p-miss", &base, coding_task(vec![]));
    let (sup, layout) = supervisor(&root);
    sup.prepare_workspace(&store, &rid, &source(&root, &src), NOW)
        .unwrap();
    let ws = ws_path(&root, &w);

    git(&ws, &["config", "user.email", "t@t"]);
    git(&ws, &["config", "user.name", "t"]);
    std::fs::write(ws.join("artifact.json"), "{\"ok\":true}").unwrap();
    git(&ws, &["add", "."]);
    git(&ws, &["commit", "-m", "produced"]);
    let invocation = Invocation {
        id: InvocationId("inv-miss".into()),
        request_id: rid.clone(),
        execution_id: e.clone(),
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
    };
    let aid = format!("{}/patch", invocation.id.0);
    store
        .transact(|tx| {
            tx.apply(&Effect::InsertInvocation {
                invocation: invocation.clone(),
            })?;
            let seq = tx.alloc_seq()?;
            tx.apply(&Effect::UpsertHandoff {
                handoff: ArtifactHandoff {
                    artifact_id: aid.clone(),
                    invocation_id: invocation.id.clone(),
                    request_id: rid.clone(),
                    work_id: w.clone(),
                    execution_id: e.clone(),
                    base: base.clone(),
                    produced: None,
                    manifest_digest: None,
                    state: HandoffState::ExportStarted,
                    invalid_reason: None,
                    attempt: 1,
                    verification_placement: None,
                    recorded_seq: seq,
                },
                expected_seq: 0,
            })
        })
        .unwrap();

    // The retried request displaces the producing tree into the
    // archive and re-binds the receipt to its own digest.
    let rid2 = format!("{}:inv:1", e.0);
    insert_request_row(&store, &w, &e, &rid2, InvocationRole::Coding);
    let request2 = v2_request(
        &store,
        &w,
        &e,
        &rid2,
        InvocationRole::Coding,
        &base,
        coding_task(vec![]),
    );
    insert_body(&store, &request2);
    sup.prepare_workspace(&store, &rid2, &source(&root, &src), NOW)
        .unwrap();
    assert_eq!(archive_entries(&root, &w).len(), 1);

    // The archived copy is then gone — the bound evicted it or a
    // release reclaimed it — while the row is still pending export.
    let entry = only_archive_entry(&root, &w);
    std::fs::remove_dir_all(&entry).unwrap();

    let mut clock = || NOW;
    sup.drive_handoffs_scoped(&store, Some(&w), &mut clock, None)
        .unwrap();
    let row = store
        .transact(|tx| tx.artifact_handoff(&aid))
        .unwrap()
        .expect("the handoff row persists");
    assert_eq!(row.state, HandoffState::Invalid);
    assert_eq!(row.invalid_reason.as_deref(), Some("missing_source"));
    assert_eq!(row.produced, None, "no foreign tip is recorded");
    assert!(
        git(
            &layout.repository,
            &["for-each-ref", "--format=%(refname)", &artifact_ref(&aid)]
        )
        .is_empty(),
        "the rebuilt tree's commits were never published as this row's artifact"
    );
}

/// `release_archive` keeps the entries an incomplete handoff still
/// names — the keep-set is the producing rows' request-digest
/// suffixes — while entries no row names are reclaimed with the
/// managed tree. A foreign occupier is evidence, never touched.
#[test]
fn release_archive_keeps_entries_still_named_by_incomplete_handoffs() {
    let root = tmp_root("release-keep");
    let ws_root = root.join("ws");
    let w = "w-keep";
    let dir = ws_root.join(".archive").join(format!("ws-{w}"));
    let kept = dir.join("preserved-00000000000000000001-000000-aaaa1111bbbb2222");
    let dropped = dir.join("preserved-00000000000000000002-000001-cccc3333dddd4444");
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::create_dir_all(&dropped).unwrap();
    std::fs::write(dir.join("foreign.txt"), "occupier").unwrap();

    let keep = BTreeSet::from(["aaaa1111bbbb2222".to_string()]);
    workloop_exec::workspace::release_archive(&ws_root, w, &keep);

    assert!(kept.is_dir(), "a needed entry survives the release");
    assert!(!dropped.exists(), "an unnamed entry is reclaimed");
    assert!(
        dir.join("foreign.txt").is_file(),
        "a foreign occupier stays as evidence"
    );

    // Once no row names anything, the release removes the rest and
    // the (now empty) archive directory itself.
    std::fs::remove_dir_all(&kept).unwrap();
    std::fs::create_dir_all(dir.join("preserved-00000000000000000003-000002-deadbeefdeadbeef"))
        .unwrap();
    workloop_exec::workspace::release_archive(&ws_root, w, &BTreeSet::new());
    assert!(
        !dir.join("preserved-00000000000000000003-000002-deadbeefdeadbeef")
            .exists(),
        "an unneeded entry is reclaimed"
    );
    assert!(
        dir.join("foreign.txt").is_file(),
        "a foreign occupier keeps the directory alive"
    );
}
