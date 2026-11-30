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
    VERIFY_RESULT_V1_FORMAT, VerifyCommandEvidence, VerifyEnvironmentReport, VerifyResultV1,
    VerifyTaskV1, item_content_digest, verify_argv_digest, verify_command_set_digest,
    verify_environment_digest, verify_result_set_digest,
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
            let started = Instant::now();
            let run = run_verification_command(
                argv,
                &params.workspace,
                &log_path,
                &env,
                Duration::from_millis(task.bounds.per_command_timeout_ms),
            );
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let output_bytes = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
            let output_tail = read_log_tail(&log_path, task.bounds.output_cap_bytes);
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
                detail: detail.chars().take(4096).collect(),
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
    let environment_digest = verify_environment_digest(
        environment,
        &task.artifact_id,
        &task.produced_commit,
        command_set_digest,
        &task.verification_id,
    )
    .map_err(|_| 2)?;
    let result_set_digest = verify_result_set_digest(results).map_err(|_| 2)?;
    let result = VerifyResultV1 {
        format_version: VERIFY_RESULT_V1_FORMAT.to_string(),
        verification_id: task.verification_id.clone(),
        artifact_id: task.artifact_id.clone(),
        repository: task.repository.clone(),
        produced_commit: task.produced_commit.clone(),
        command_set_digest: command_set_digest.to_string(),
        environment: environment.clone(),
        environment_digest,
        status: status.to_string(),
        refusal_reason,
        results: results.to_vec(),
        result_set_digest,
    };
    let bytes = result.to_canonical_bytes().map_err(|_| 2)?;
    write_atomic(&out_dir.join("verification.json"), &bytes).map_err(|_| 2)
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
