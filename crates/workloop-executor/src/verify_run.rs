//! The endpoint-side verifier's run loop (`#383`): one staged
//! `verify-task/1` body drives the declared command set inside the
//! managed workspace, under the task's own per-command bounds. Each
//! command's evidence lands in `verification.json` as it finishes —
//! an interrupted run still yields honest partial evidence, and a
//! provisioned-path refusal is recorded `refused`, never a silent
//! environment change. The verifier installs nothing: toolchain and
//! caches are pre-provisioned endpoint configuration digested into
//! the environment report.

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use workloop_core::executor::{
    MAX_DIAGNOSTIC_CHARS, MAX_VERIFY_RESULT_BYTES, VERIFY_RESULT_V1_FORMAT, VerifyCommandEvidence,
    VerifyEnvironmentReport, VerifyResultV1, VerifyTaskV1, executor_canonical_json,
    item_content_digest, verify_argv_digest, verify_command_set_digest, verify_environment_digest,
    verify_result_set_digest,
};
use workloop_core::ports::WorkerEnv;
use workloop_exec::verify_cmd::{
    VerificationRun, read_log_tail, run_verification_command, verification_path_digest,
};

use crate::state::write_atomic;

/// The verifier's runtime surface — the pieces endpoint
/// configuration supplies per run.
pub struct VerifyRun {
    /// The staged canonical `verify-task/1` body.
    pub task_path: PathBuf,
    /// The managed workspace: a detached checkout of the task's
    /// produced commit.
    pub workspace: PathBuf,
    /// The Invocation-owned output dir — `verification.json` and the
    /// bounded log live here.
    pub out_dir: PathBuf,
    /// `contained` when the launch runs inside the profile's sandbox
    /// primitive, `hygiene` for the recorded no-sandbox baseline.
    pub enforcement: String,
    /// The endpoint's provisioned toolchain path, if any.
    pub toolchain: Option<PathBuf>,
    /// The endpoint's provisioned caches, in configured order.
    pub caches: Vec<PathBuf>,
    /// The declared egress proxy URL, when the task's hosts were
    /// granted — the commands' HTTP(S)_PROXY surface.
    pub egress_proxy: Option<String>,
    /// The endpoint-written per-command containment spec — a JSON
    /// `argv_prefix` each declared argv is appended to. Present only
    /// on a contained launch: the verifier stays host-side so every
    /// evidence write is outside the produced tree's reach.
    pub sandbox: Option<PathBuf>,
}

/// The format tag of the endpoint-written per-command containment
/// spec. `SandboxSpec` is the single (de)serialization seam for the
/// runner↔verifier exchange so a field-name or tag drift refuses
/// loudly on either side instead of silently unwrapping a command.
pub const SANDBOX_SPEC_FORMAT: &str = "taisan.verify-sandbox/1";

/// The `taisan.verify-sandbox/1` spec body. `argv_prefix` is the
/// `<bwrap> <flags> <binds> --chdir <cwd> --` prefix each declared
/// argv is appended to; `relay_exe` is the in-sandbox path of the
/// verifier binary the egress relay re-execs — the launch writes the
/// gate-resolved verifier path and binds it read-only, so a
/// declared-egress spec without it refuses before any command.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SandboxSpec {
    pub format: String,
    pub argv_prefix: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_exe: Option<String>,
}

impl SandboxSpec {
    /// Write the spec — the launch path's serialization seam.
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        std::fs::write(
            path,
            serde_json::to_vec(self).map_err(std::io::Error::other)?,
        )
    }

    /// Read and validate a spec — a malformed body, an unknown format
    /// tag, or an empty prefix is a refusal, never a partial spec.
    pub fn read(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let spec: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("sandbox spec: {e}"))?;
        if spec.format != SANDBOX_SPEC_FORMAT {
            return Err("sandbox spec: unknown format".into());
        }
        if spec.argv_prefix.is_empty() {
            return Err("sandbox spec: argv_prefix missing".into());
        }
        Ok(spec)
    }
}

static INTERRUPT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_interrupt(_signal: libc::c_int) {
    INTERRUPT.store(true, Ordering::SeqCst);
}

/// Run the task and return the process exit code: `0` whenever the
/// evidence body committed — even a `refused` or `interrupted`
/// result is honest evidence — and `2` only when no evidence could be
/// produced at all (the staged task itself unreadable).
pub fn run(params: &VerifyRun) -> i32 {
    let task = match std::fs::read(&params.task_path)
        .map_err(|e| format!("{}: {e}", params.task_path.display()))
        .and_then(|bytes| VerifyTaskV1::parse(&bytes).map_err(|e| e.to_string()))
    {
        Ok(task) => task,
        Err(detail) => {
            eprintln!("taisan-verifier: staged task refused: {detail}");
            return 2;
        }
    };

    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_interrupt as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_interrupt as *const () as libc::sighandler_t,
        );
    }

    let sandbox_spec = match &params.sandbox {
        Some(path) => match SandboxSpec::read(path) {
            Ok(spec) => Some(spec),
            Err(detail) => {
                eprintln!("taisan-verifier: {detail}");
                return 2;
            }
        },
        None => None,
    };

    let command_set_digest = match verify_command_set_digest(&task.argv) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("taisan-verifier: command set digest: {e}");
            return 2;
        }
    };

    // The provisioned environment digests into the report — a
    // configured path that does not exist refuses the run, never a
    // network install.
    let mut refusal: Option<String> = None;
    let toolchain_digest = match &params.toolchain {
        Some(path) => match verification_path_digest(path) {
            Ok(d) => Some(d),
            Err(e) => {
                refusal = Some(format!(
                    "verification.toolchain_unavailable: {}: {e}",
                    path.display()
                ));
                None
            }
        },
        None => None,
    };
    let mut cache_digests = Vec::new();
    if refusal.is_none() {
        for cache in &params.caches {
            match verification_path_digest(cache) {
                Ok(d) => cache_digests.push(d),
                Err(e) => {
                    refusal = Some(format!(
                        "verification.cache_unavailable: {}: {e}",
                        cache.display()
                    ));
                    break;
                }
            }
        }
    }

    let environment = VerifyEnvironmentReport {
        profile_id: task.environment.profile_id.clone(),
        enforcement: params.enforcement.clone(),
        egress_hosts: task.environment.egress_hosts.clone(),
        toolchain_digest,
        cache_digests,
    };

    // The command environment: allowlisted, never inherited — PATH
    // (plus the provisioned toolchain's bin), fresh HOME/TMPDIR under
    // the request's own out dir, git config scrubbed, and the
    // declared egress proxy when one was granted.
    let env_root = params.out_dir.join("verify-env");
    let _ = std::fs::create_dir_all(env_root.join("home"));
    let _ = std::fs::create_dir_all(env_root.join("tmp"));
    let mut path_value = std::env::var("PATH").unwrap_or_default();
    if let Some(toolchain) = &params.toolchain {
        let bin = toolchain.join("bin");
        if bin.is_dir() {
            path_value = format!("{}:{path_value}", bin.display());
        }
    }
    let mut env = WorkerEnv {
        vars: vec![
            ("PATH".to_string(), path_value),
            (
                "HOME".to_string(),
                env_root.join("home").to_string_lossy().into_owned(),
            ),
            (
                "TMPDIR".to_string(),
                env_root.join("tmp").to_string_lossy().into_owned(),
            ),
            ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
            ("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()),
        ],
    };
    if let Some(proxy) = &params.egress_proxy {
        for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
            env.vars.push((name.to_string(), proxy.clone()));
        }
    }

    let mut results: Vec<VerifyCommandEvidence> = Vec::new();
    let mut status = "complete";
    let mut refusal_reason = refusal;
    if refusal_reason.is_some() {
        status = "refused";
    }

    if status == "complete" {
        for (i, argv) in task.argv.iter().enumerate() {
            if INTERRUPT.load(Ordering::SeqCst) {
                status = "interrupted";
                refusal_reason = Some("run interrupted before all commands finished".into());
                break;
            }
            let log_path = params.out_dir.join(format!("verify-cmd-{i}.log"));
            // A contained launch appends the command to the spec's
            // bwrap prefix — the verifier binary relays declared
            // egress inside the sandbox — and hands the rewritten
            // in-sandbox environment. The verifier itself never
            // enters the sandbox: the command's writable mounts are
            // the workspace and a scratch dir, so no produced-tree
            // code can author or block verification.json.
            let (exec_argv, command_env) = match &sandbox_spec {
                Some(spec) => {
                    let inner = match &params.egress_proxy {
                        Some(_) => {
                            // The relay re-execs the verifier binary at the
                            // path the launch bound read-only — the spec
                            // carries that exact spelling, never a
                            // `current_exe` resolution that could land on
                            // an unbound path inside the sandbox.
                            let Some(relay) = spec.relay_exe.as_deref() else {
                                eprintln!(
                                    "taisan-verifier: sandbox spec: relay_exe missing for declared egress"
                                );
                                return 2;
                            };
                            workloop_exec::containment::relay_wrapped(argv, Path::new(relay))
                        }
                        None => argv.clone(),
                    };
                    let mut full = spec.argv_prefix.clone();
                    full.extend(inner);
                    (
                        full,
                        workloop_exec::containment::contained_env(
                            &env,
                            params.egress_proxy.as_deref(),
                        ),
                    )
                }
                None => (argv.clone(), env.clone()),
            };
            let started = Instant::now();
            let run = run_verification_command(
                &exec_argv,
                &params.workspace,
                &log_path,
                &command_env,
                Duration::from_millis(task.bounds.per_command_timeout_ms),
            );
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let output_bytes = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
            // A retained window can never outsize the wire result
            // bound the body answers to, so the capture is capped by
            // it even when the task negotiates a larger output cap.
            let mut output_tail = read_log_tail(
                &log_path,
                task.bounds.output_cap_bytes.min(MAX_VERIFY_RESULT_BYTES),
            );
            // The lossy UTF-8 rendering expands each invalid byte to a
            // three-byte replacement char — the recorded tail must
            // stay inside the declared byte count the wire validator
            // checks, so bound the encoded length to the smaller of
            // the capture cap and the true log size on a char boundary.
            let tail_cap = task.bounds.output_cap_bytes.min(output_bytes) as usize;
            if output_tail.len() > tail_cap {
                let mut end = tail_cap;
                while !output_tail.is_char_boundary(end) {
                    end -= 1;
                }
                output_tail.truncate(end);
            }
            let (outcome, detail, exit_code, signal) = match &run {
                VerificationRun::Finished(status) => (
                    match status.code() {
                        Some(0) => "pass",
                        Some(_) => "fail",
                        None => "inconclusive",
                    },
                    String::new(),
                    status.code().map(|c| c as i64),
                    status.signal().map(|s| s as i64),
                ),
                VerificationRun::TimedOut => (
                    "inconclusive",
                    format!("runner exceeded {}ms", task.bounds.per_command_timeout_ms),
                    None,
                    None,
                ),
                VerificationRun::SpawnFailed(e) => {
                    ("inconclusive", format!("spawn: {e}"), None, None)
                }
                VerificationRun::Refused(reason) => ("inconclusive", reason.clone(), None, None),
            };
            let argv_digest = match verify_argv_digest(argv) {
                Ok(d) => d,
                Err(_) => break,
            };
            results.push(VerifyCommandEvidence {
                argv_digest,
                argv: argv.clone(),
                outcome: outcome.to_string(),
                detail: detail.chars().take(MAX_DIAGNOSTIC_CHARS).collect(),
                exit_code,
                signal,
                elapsed_ms,
                output_bytes,
                output_digest: item_content_digest(output_tail.as_bytes()),
                output_tail,
            });
            // Incremental commit: the evidence written so far is the
            // honest record a killed verifier leaves behind.
            if let Err(code) = commit(
                &params.out_dir,
                &task,
                &command_set_digest,
                &environment,
                if i + 1 == task.argv.len() {
                    status
                } else {
                    "interrupted"
                },
                refusal_reason.clone(),
                &results,
            ) {
                return code;
            }
        }
    }

    match commit(
        &params.out_dir,
        &task,
        &command_set_digest,
        &environment,
        status,
        refusal_reason,
        &results,
    ) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

/// Write `out/verification.json` atomically with every member
/// self-consistent — the self-digests the collection validates are
/// computed here, never trusted from a prior write.
#[allow(clippy::too_many_arguments)]
fn commit(
    out_dir: &Path,
    task: &VerifyTaskV1,
    command_set_digest: &str,
    environment: &VerifyEnvironmentReport,
    status: &str,
    refusal_reason: Option<String>,
    results: &[VerifyCommandEvidence],
) -> Result<(), i32> {
    let bytes = render_body(
        task,
        command_set_digest,
        environment,
        status,
        refusal_reason,
        results,
    )?;
    write_atomic(&out_dir.join("verification.json"), &bytes).map_err(|_| 2)
}

/// Serialize the evidence body under the wire `verify-result/1`
/// bound (`MAX_VERIFY_RESULT_BYTES`). The negotiated `output_cap`
/// bounds each command's *capture*, not the collected body: the
/// retained tails are the slack — the tail-less body is measured
/// first, then every command keeps the largest trailing window its
/// equal share of the remaining budget buys. `output_bytes` stays
/// the honest total and `output_digest` covers the retained window,
/// so a trimmed tail is recorded, never silent, and the incremental
/// commits divide the same declared-command budget rather than
/// drifting with how much has run. A body whose members alone exceed
/// the bound cannot carry per-command evidence at all — the verdict
/// degrades to a bounded `refused` body instead of an unparseable
/// collection member.
#[allow(clippy::too_many_arguments)]
fn render_body(
    task: &VerifyTaskV1,
    command_set_digest: &str,
    environment: &VerifyEnvironmentReport,
    status: &str,
    refusal_reason: Option<String>,
    results: &[VerifyCommandEvidence],
) -> Result<Vec<u8>, i32> {
    let environment_digest = verify_environment_digest(
        environment,
        &task.artifact_id,
        &task.produced_commit,
        command_set_digest,
        &task.verification_id,
    )
    .map_err(|_| 2)?;
    let serialize = |results: &[VerifyCommandEvidence],
                     status: &str,
                     refusal_reason: Option<String>|
     -> Result<Vec<u8>, i32> {
        let result_set_digest = verify_result_set_digest(results).map_err(|_| 2)?;
        let result = VerifyResultV1 {
            format_version: VERIFY_RESULT_V1_FORMAT.to_string(),
            verification_id: task.verification_id.clone(),
            artifact_id: task.artifact_id.clone(),
            repository: task.repository.clone(),
            produced_commit: task.produced_commit.clone(),
            command_set_digest: command_set_digest.to_string(),
            environment: environment.clone(),
            environment_digest: environment_digest.clone(),
            status: status.to_string(),
            refusal_reason,
            results: results.to_vec(),
            result_set_digest,
        };
        result.to_canonical_bytes().map_err(|_| 2)
    };
    let refused = |reason: &str| serialize(&[], "refused", Some(reason.to_string()));

    // First pass: the tail-less members measure the fixed surface the
    // bound must cover — identity, repository, digests, per-command
    // argv echo, and bounded details. If even that exceeds the bound
    // the evidence cannot carry per-command results at all.
    let mut trimmed = results.to_vec();
    for entry in &mut trimmed {
        entry.output_tail.clear();
    }
    let fixed_len = serialize(&trimmed, status, refusal_reason.clone())?.len() as u64;
    if fixed_len > MAX_VERIFY_RESULT_BYTES {
        return refused(
            "verification evidence members exceed the result bound; per-command evidence withheld",
        );
    }
    // Every declared command gets an equal share of the slack —
    // stable across the incremental commits, which re-derive this
    // division identically. The retained window is the largest
    // trailing suffix whose JSON-serialized cost fits the share, so
    // escaped renderings cannot drift the body over the bound.
    let share = (MAX_VERIFY_RESULT_BYTES - fixed_len) / task.argv.len().max(1) as u64;
    for (entry, source) in trimmed.iter_mut().zip(results.iter()) {
        if source.output_tail.is_empty() {
            continue;
        }
        let kept = retained_tail(&source.output_tail, share);
        entry.output_digest = item_content_digest(kept.as_bytes());
        entry.output_tail = kept;
    }
    let body = serialize(&trimmed, status, refusal_reason)?;
    if body.len() as u64 > MAX_VERIFY_RESULT_BYTES {
        return refused(
            "verification evidence members exceed the result bound; per-command evidence withheld",
        );
    }
    Ok(body)
}

/// The largest trailing window of `tail` whose canonical-serialized
/// cost fits `serialized_budget` — contract-canonical escapes expand
/// bytes on the wire (a `\n` renders as `\u000a`), so the budget is
/// measured through the same canonical renderer the body uses, not
/// the raw length.
fn retained_tail(tail: &str, serialized_budget: u64) -> String {
    let cost = |s: &str| {
        executor_canonical_json(&serde_json::json!(s))
            .map(|w| w.len() as u64 - 2)
            .unwrap_or(u64::MAX)
    };
    if cost(tail) <= serialized_budget {
        return tail.to_string();
    }
    // Binary search the longest suffix (fewest leading bytes
    // dropped) whose rendered cost fits: the cost is non-increasing
    // in `start`. Only char-boundary positions are evaluated — a mid
    // inside a multi-byte char says nothing about feasibility, so it
    // rounds to a boundary instead of counting as infeasible (a
    // non-monotone probe would skip the smallest feasible start).
    let mut lo = 0usize; // infeasible: cost(tail[lo..]) > budget
    let mut hi = tail.len(); // feasible: the empty suffix always fits
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        let mut probe = mid;
        while !tail.is_char_boundary(probe) {
            probe -= 1;
        }
        if probe <= lo {
            probe = mid;
            while !tail.is_char_boundary(probe) {
                probe += 1;
            }
            if probe >= hi {
                break;
            }
        }
        if cost(&tail[probe..]) <= serialized_budget {
            hi = probe;
        } else {
            lo = probe;
        }
    }
    tail[hi..].to_string()
}

/// The in-sandbox relay entry point — `taisan-verifier
/// __sandbox-relay <proxy-sock> <listen> -- <command>`. The endpoint
/// mounts the egress proxy's socket at the fixed sandbox path; the
/// relay bridges loopback TCP to it, exactly the shape
/// `workloop-exec`'s relay serves the coordinator-side runner.
pub fn relay(args: &[String]) -> i32 {
    let Some(pos) = args.iter().position(|a| a == "--") else {
        return 2;
    };
    let (relay_args, command) = (&args[..pos], &args[pos + 1..]);
    if relay_args.len() != 2 || command.is_empty() {
        return 2;
    }
    workloop_exec::egress::relay_main(Path::new(&relay_args[0]), &relay_args[1], command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use workloop_core::executor::{VERIFY_TASK_V1_FORMAT, VerifyBounds, VerifyTaskEnvironment};

    fn fixture_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("verify-run-test-{}-{tag}", std::process::id()))
    }

    fn task(argv_set: Vec<Vec<String>>) -> VerifyTaskV1 {
        VerifyTaskV1 {
            format_version: VERIFY_TASK_V1_FORMAT.into(),
            verification_id: "verify/inv-t/patch".into(),
            artifact_id: "inv-t/patch".into(),
            repository: workloop_core::executor::HandoffRepository {
                host: "local".into(),
                repository: "inv-t/patch".into(),
            },
            base_commit: "a".repeat(40),
            produced_commit: "b".repeat(40),
            argv: argv_set,
            environment: VerifyTaskEnvironment {
                profile_id: "fixture-worker-v0.1".into(),
                egress_hosts: vec![],
            },
            bounds: VerifyBounds {
                per_command_timeout_ms: 30_000,
                output_cap_bytes: 64 * 1024,
            },
        }
    }

    fn stage(dir: &Path, task: &VerifyTaskV1) -> VerifyRun {
        let workspace = dir.join("workspace");
        let out_dir = dir.join("out");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let task_path = dir.join("task.json");
        std::fs::write(&task_path, task.to_canonical_bytes().unwrap()).unwrap();
        VerifyRun {
            task_path,
            workspace,
            out_dir,
            enforcement: "hygiene".into(),
            toolchain: None,
            caches: vec![],
            egress_proxy: None,
            sandbox: None,
        }
    }

    fn evidence(dir: &Path) -> VerifyResultV1 {
        let bytes = std::fs::read(dir.join("out").join("verification.json")).unwrap();
        VerifyResultV1::parse(&bytes, 64).expect("the verifier's own evidence validates")
    }

    #[test]
    fn non_utf8_output_records_self_consistent_evidence() {
        // Invalid UTF-8 expands under the lossy rendering — the
        // recorded tail must still fit inside the declared byte count
        // or the wire validator refuses the verifier's own evidence.
        let dir = fixture_dir("nonutf8");
        let task = task(vec![vec![
            "sh".into(),
            "-c".into(),
            "printf '\\377\\376x' ; exit 1".into(),
        ]]);
        let params = stage(&dir, &task);
        assert_eq!(run(&params), 0);
        let result = evidence(&dir);
        assert_eq!(result.status, "complete");
        let entry = &result.results[0];
        assert_eq!(entry.outcome, "fail");
        assert_eq!(entry.output_bytes, 3);
        assert!(
            entry.output_tail.len() as u64 <= entry.output_bytes,
            "tail {} inside declared {} bytes",
            entry.output_tail.len(),
            entry.output_bytes
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sandbox_spec_wraps_every_command_in_the_prefix() {
        // The spec's argv_prefix leads each command — a neutral
        // wrapper proves the wiring end to end without a real bwrap.
        // Writing through `SandboxSpec` doubles as the launch↔verifier
        // round-trip: the runner serializes with the same type.
        let dir = fixture_dir("sandbox");
        let spec_path = dir.join("verify-sandbox.json");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SandboxSpec {
            format: SANDBOX_SPEC_FORMAT.to_string(),
            argv_prefix: vec![
                "/usr/bin/env".into(),
                "-i".into(),
                "PATH=/usr/bin:/bin".into(),
            ],
            relay_exe: None,
        };
        spec.write(&spec_path).unwrap();
        let task = task(vec![vec!["sh".into(), "-c".into(), "exit 0".into()]]);
        let mut params = stage(&dir, &task);
        params.sandbox = Some(spec_path);
        assert_eq!(run(&params), 0);
        let result = evidence(&dir);
        assert_eq!(result.status, "complete");
        assert_eq!(result.results[0].outcome, "pass");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_declared_egress_spec_without_relay_exe_refuses() {
        // The relay re-execs the verifier at the spec's bound path —
        // a spec that names egress but no relay_exe would leave every
        // command spawning an unbound binary, so the run refuses
        // before any command.
        let dir = fixture_dir("norelay");
        let spec_path = dir.join("verify-sandbox.json");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SandboxSpec {
            format: SANDBOX_SPEC_FORMAT.to_string(),
            argv_prefix: vec!["/usr/bin/env".into()],
            relay_exe: None,
        };
        spec.write(&spec_path).unwrap();
        let task = task(vec![vec!["sh".into(), "-c".into(), "exit 0".into()]]);
        let mut params = stage(&dir, &task);
        params.sandbox = Some(spec_path);
        params.egress_proxy = Some("http://127.0.0.1:9".into());
        assert_eq!(run(&params), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_malformed_sandbox_spec_refuses_before_any_command() {
        let dir = fixture_dir("badspec");
        let spec_path = dir.join("verify-sandbox.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&spec_path, b"{\"format\":\"other\"}").unwrap();
        let task = task(vec![vec!["sh".into(), "-c".into(), "exit 0".into()]]);
        let mut params = stage(&dir, &task);
        params.sandbox = Some(spec_path);
        assert_eq!(run(&params), 2);
        assert!(
            !dir.join("out").join("verification.json").exists(),
            "no evidence is authored without a spec"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_verbose_command_set_records_bounded_evidence() {
        // The negotiated output cap bounds each command's capture,
        // not the collected body: commands whose combined tails
        // exceed MAX_VERIFY_RESULT_BYTES still land parseable
        // evidence — the retained windows trim to fit while
        // output_bytes stays the honest total, so collection never
        // sees an over-bound verification.json.
        let dir = fixture_dir("verbose");
        let mut task = task(vec![
            vec!["sh".into(), "-c".into(), "yes a | head -c 800000".into()],
            vec!["sh".into(), "-c".into(), "yes b | head -c 800000".into()],
        ]);
        task.bounds.output_cap_bytes = 8 * 1024 * 1024;
        let params = stage(&dir, &task);
        assert_eq!(run(&params), 0);
        let bytes = std::fs::read(dir.join("out").join("verification.json")).unwrap();
        assert!(
            bytes.len() as u64 <= MAX_VERIFY_RESULT_BYTES,
            "the collected member fits the wire result bound: {} bytes",
            bytes.len()
        );
        let result = VerifyResultV1::parse(&bytes, 64).unwrap();
        assert_eq!(result.status, "complete");
        assert_eq!(result.results.len(), 2);
        for entry in &result.results {
            assert_eq!(entry.outcome, "pass");
            assert_eq!(entry.output_bytes, 800_000);
            assert!(
                (entry.output_tail.len() as u64) < entry.output_bytes,
                "the retained window trims while the true total stays honest"
            );
            assert!(!entry.output_tail.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evidence_members_alone_over_the_bound_refuse_bounded() {
        // The floor: fixed members alone — a maximal argv echo plus
        // bounded details — over the wire bound yields a `refused`
        // verdict with per-command results withheld: bounded,
        // parseable evidence, never an oversized collection member.
        let dir = fixture_dir("floor");
        let argv: Vec<String> = (0..32).map(|i| "x".repeat(1000) + &i.to_string()).collect();
        let mut task = task(vec![argv]);
        task.bounds.output_cap_bytes = 64 * 1024;
        let environment = VerifyEnvironmentReport {
            profile_id: task.environment.profile_id.clone(),
            enforcement: "hygiene".into(),
            egress_hosts: vec![],
            toolchain_digest: None,
            cache_digests: vec![],
        };
        let results: Vec<VerifyCommandEvidence> = (0..64)
            .map(|_| VerifyCommandEvidence {
                argv_digest: verify_argv_digest(&task.argv[0]).unwrap(),
                argv: task.argv[0].clone(),
                outcome: "pass".into(),
                detail: "d".repeat(MAX_DIAGNOSTIC_CHARS),
                exit_code: Some(0),
                signal: None,
                elapsed_ms: 1,
                output_bytes: 4,
                output_digest: item_content_digest(b"tail".as_slice()),
                output_tail: "tail".into(),
            })
            .collect();
        let command_set_digest = verify_command_set_digest(&task.argv).unwrap();
        let body = render_body(
            &task,
            &command_set_digest,
            &environment,
            "complete",
            None,
            &results,
        )
        .unwrap();
        assert!(
            body.len() as u64 <= MAX_VERIFY_RESULT_BYTES,
            "the floor still lands inside the bound: {} bytes",
            body.len()
        );
        let result = VerifyResultV1::parse(&body, 64).unwrap();
        assert_eq!(result.status, "refused");
        assert!(result.results.is_empty());
        assert!(
            result
                .refusal_reason
                .as_deref()
                .unwrap_or_default()
                .contains("result bound")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_multi_byte_tail_keeps_the_largest_fitting_window() {
        // The retained window is the largest suffix whose canonical
        // cost fits the share — a probe landing inside a multi-byte
        // char must not shrink it past a feasible boundary start.
        assert_eq!(retained_tail("ééé", 4), "éé");
        assert_eq!(retained_tail("ééé", 2), "é");
        assert_eq!(retained_tail("ééé", 1), "");
        assert_eq!(retained_tail("ééé", 6), "ééé");
        // A probe rounding *up* to a boundary inside a multi-byte char
        // still lands the smallest feasible start.
        assert_eq!(retained_tail("aéa", 2), "a");
        assert_eq!(retained_tail("ああ", 3), "あ");
        // Escaped members cost their wire rendering: `\n` renders as
        // `\u000a` (6 bytes) under the canonical form.
        assert_eq!(retained_tail("ab\n", 6), "\n");
        assert_eq!(retained_tail("ab\n", 7), "b\n");
        assert_eq!(retained_tail("ab\n", 8), "ab\n");
    }
}
