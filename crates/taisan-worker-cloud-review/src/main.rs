//! `taisan-worker-cloud-review` — a `taisan.worker.declaration/1` +
//! `taisan.worker.request/2` + `taisan.worker.report/2` Worker over the
//! argv-v2 transport that executes `review` invocations on the proven
//! Cloud Run review lane (bundle → GCS → Cloud Run job → collected
//! results) instead of a local model runtime.
//!
//! The endpoint's `worker_argv` is a single descriptor for every
//! remote role, so this shim fronts all of them: `task.kind ==
//! "code_review"` goes to the cloud lane; every other role is spawned
//! through the configured `--delegate` argv unchanged (the real local
//! Worker). A review never falls back to a local runtime — every
//! failure is a typed `report.json` with a closed §6.2 reason.
//!
//! Transport (exactly two commands, no shell, no stdin protocol):
//!
//! ```text
//! taisan-worker-cloud-review [flags] describe
//! taisan-worker-cloud-review [flags] run --request <path> --out <dir>
//! ```
//!
//! Flags bound by installation config (`worker_argv`):
//!   --runtime-auth <path>        staged env-style credential file
//!                                (default /taisan/runtime-auth):
//!                                GH_TOKEN=<token>                   — gh api
//!                                GOOGLE_APPLICATION_CREDENTIALS_JSON=<sa json>
//!                                  or GOOGLE_APPLICATION_CREDENTIALS=<path>
//!   --provider-config <path>     JSON bindings/1 doc (default
//!                                /taisan/provider-config); the shim's
//!                                lane config lives in its adapter-owned
//!                                `cloud_review` extension member
//!   --cwctl <argv0>              cwctl executable (default `cwctl`)
//!   --coding-worker <argv0>      coding-worker executable (default
//!                                `coding-worker`; for a node install use
//!                                `--coding-worker node --coding-worker-arg
//!                                <dist/src/cli.js>`)
//!   --coding-worker-arg <arg>    leading argv for --coding-worker
//!   --gh <argv0>                 gh executable (default `gh`)
//!   --delegate <arg>             one element of the delegate Worker
//!                                argv for non-review roles (repeatable,
//!                                in order)
//!   --bind <path>                mount hint only: kept in argv so the
//!                                supervisor's extra-binds mounts it —
//!                                the shim never reads it
//!
//! `describe` is effect-free and bounded: it probes `cwctl --version`
//! under a short deadline, folds in the delegate's declaration when a
//! delegate is configured, and prints one declaration JSON object.

use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::exit,
    time::{Duration, Instant},
};

use serde_json::json;
use workloop_core::worker_v2::{
    TaskBody, WORKER_DECLARATION_V1_FORMAT, WORKER_REPORT_V2_FORMAT, WORKER_REQUEST_V2_FORMAT,
    WorkerRequestV2,
};

mod lane;
mod procutil;
mod report;

use lane::CloudConfig;

const SANDBOX_RUNTIME_AUTH: &str = "/taisan/runtime-auth";
/// The delegate's own credential path — distinct from the cloud
/// lane's staged file. An endpoint binds ONE `credential_ref` for
/// every role (worker-protocol.md §Credential delivery): on a
/// cloud-cred-bound endpoint `/taisan/runtime-auth` holds the lane's
/// KEY=VALUE env file, and a delegate reading it as its model
/// credential would send cloud secrets to the model API. The
/// delegate is therefore pointed at a path the cloud lane never
/// writes; operators serving coding roles stage the delegate's
/// credential there (or name it with --delegate-runtime-auth).
const SANDBOX_DELEGATE_RUNTIME_AUTH: &str = "/taisan/delegate-runtime-auth";
const SANDBOX_PROVIDER_CONFIG: &str = "/taisan/provider-config";
/// Bytes the request body itself may occupy — requests are small; a
/// corrupt giant file fails fast instead of being parsed.
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
/// Tool `--version`/`describe` probe deadline.
const PROBE_SECONDS: u64 = 10;

const USAGE: &str = "taisan-worker-cloud-review [--runtime-auth <path>] \
[--provider-config <path>] [--cwctl <argv0>] [--coding-worker <argv0>] \
[--coding-worker-arg <arg>]... [--gh <argv0>] [--delegate <arg>]... \
[--bind <path>]... [--delegate-runtime-auth <path>] \
<describe | run --request <path> --out <dir> | --version>";

/// The closed, fail-closed invocation flags. Everything not listed is
/// rejected — a mistyped flag must never silently reshape the launch.
/// `--bind` values are pure mount declarations for the supervisor's
/// extra-binds; the shim intentionally never opens them itself.
pub(crate) struct Config {
    pub(crate) runtime_auth: PathBuf,
    /// The delegate's own credential path — never `runtime_auth` (the
    /// cloud lane's staged file); see SANDBOX_DELEGATE_RUNTIME_AUTH.
    pub(crate) delegate_runtime_auth: PathBuf,
    pub(crate) provider_config: PathBuf,
    pub(crate) cwctl: String,
    pub(crate) coding_worker: Vec<String>,
    pub(crate) gh: String,
    pub(crate) delegate: Vec<String>,
    pub(crate) state_root: PathBuf,
}

fn parse_args(args: &[String]) -> Result<(Config, Vec<String>), String> {
    let mut cfg = Config {
        runtime_auth: PathBuf::from(SANDBOX_RUNTIME_AUTH),
        delegate_runtime_auth: PathBuf::from(SANDBOX_DELEGATE_RUNTIME_AUTH),
        provider_config: PathBuf::from(SANDBOX_PROVIDER_CONFIG),
        cwctl: "cwctl".into(),
        coding_worker: vec!["coding-worker".into()],
        gh: "gh".into(),
        delegate: Vec::new(),
        state_root: env::temp_dir().join("cwctl-state"),
    };
    let mut cw_argv_set = false;
    let mut i = 0;
    while i < args.len() {
        let value = |i: usize| -> Result<&String, String> {
            args.get(i + 1)
                .ok_or_else(|| format!("{} needs a value", args[i]))
        };
        match args[i].as_str() {
            "--runtime-auth" => cfg.runtime_auth = PathBuf::from(value(i)?),
            "--delegate-runtime-auth" => cfg.delegate_runtime_auth = PathBuf::from(value(i)?),
            "--provider-config" => cfg.provider_config = PathBuf::from(value(i)?),
            "--cwctl" => cfg.cwctl = value(i)?.clone(),
            "--gh" => cfg.gh = value(i)?.clone(),
            "--coding-worker" => {
                if !cw_argv_set {
                    cfg.coding_worker.clear();
                    cw_argv_set = true;
                }
                cfg.coding_worker.push(value(i)?.clone());
            }
            "--coding-worker-arg" => cfg.coding_worker.push(value(i)?.clone()),
            "--delegate" => cfg.delegate.push(value(i)?.clone()),
            "--bind" => {
                let _ = value(i)?; // mount declaration only
            }
            "--state-root" => cfg.state_root = PathBuf::from(value(i)?),
            _token => break, // first non-flag is the subcommand
        }
        i += 2;
    }
    Ok((cfg, args[i..].to_vec()))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match parse_args(&args) {
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            2
        }
        Ok((cfg, tail)) => match tail.first().map(String::as_str) {
            Some("describe") if tail.len() == 1 => cmd_describe(&cfg),
            Some("--version") if tail.len() == 1 => cmd_version(&cfg),
            Some("run") => cmd_run(&cfg, &tail[1..]),
            _ => {
                eprintln!("{USAGE}");
                2
            }
        },
    };
    exit(code);
}

/// The cloud lane's declared runtime version — `cwctl --version`
/// (clap prints `<name> <semver>`; the tail is the version triple the
/// preflight reads).
fn probe_cwctl_version(cfg: &Config) -> Result<String, String> {
    let out = procutil::run(
        std::slice::from_ref(&cfg.cwctl),
        &["--version".to_string()],
        &[],
        Duration::from_secs(PROBE_SECONDS),
        8 * 1024,
    )?;
    if !out.success {
        return Err(format!("cwctl --version exited {}", out.status_text()));
    }
    let line = out
        .stdout_text()
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    if line.is_empty() {
        return Err("empty cwctl --version output".into());
    }
    Ok(line.chars().take(256).collect())
}

fn cmd_version(cfg: &Config) -> i32 {
    match probe_cwctl_version(cfg) {
        Ok(v) => {
            println!("{v}");
            0
        }
        Err(e) => {
            eprintln!("cwctl probe failed: {e}");
            1
        }
    }
}

/// Bounded probe of the delegate's own `describe` — its declared role
/// set is unioned into ours so the endpoint keeps serving non-review
/// roles through delegation. A failed probe degrades to a review-only
/// declaration: the launch's binding check then fails closed on other
/// roles anyway, which is the honest capability claim.
fn probe_delegate_declaration(cfg: &Config) -> Option<serde_json::Value> {
    if cfg.delegate.is_empty() {
        return None;
    }
    let out = procutil::run(
        &cfg.delegate,
        &["describe".to_string()],
        &[],
        Duration::from_secs(PROBE_SECONDS),
        64 * 1024,
    )
    .ok()?;
    if !out.success {
        return None;
    }
    serde_json::from_str(out.stdout_text().trim()).ok()
}

fn build_declaration(cfg: &Config) -> Result<serde_json::Value, String> {
    let version =
        probe_cwctl_version(cfg).map_err(|e| format!("adapter.declaration_unavailable: {e}"))?;

    let mut roles: Vec<String> = vec!["review".into()];
    let mut capabilities: Vec<String> = [
        "invocation_transport.argv-v2",
        "process_control",
        "report_json",
        "workspace_read_only",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut protocols: Vec<String> = vec![
        WORKER_REQUEST_V2_FORMAT.into(),
        WORKER_REPORT_V2_FORMAT.into(),
    ];
    if let Some(delegate) = probe_delegate_declaration(cfg) {
        let merge = |member: &str, into: &mut Vec<String>| {
            if let Some(arr) = delegate.get(member).and_then(|v| v.as_array()) {
                for v in arr.iter().filter_map(|v| v.as_str()) {
                    if !into.iter().any(|x| x == v) {
                        into.push(v.to_string());
                    }
                }
            }
        };
        merge("roles", &mut roles);
        merge("capabilities", &mut capabilities);
        merge("protocol_versions", &mut protocols);
    }

    Ok(json!({
        "format_version": WORKER_DECLARATION_V1_FORMAT,
        "adapter": "taisan-worker-cloud-review",
        "adapter_version": env!("CARGO_PKG_VERSION"),
        "runtime": {"product": "cwctl-review-pilot", "version": version},
        "protocol_versions": protocols,
        "roles": roles,
        "capabilities": capabilities,
        "resume": "unsupported",
        "checkpoints": "none",
        "runtime_artifact_store": null,
        "local_retries": "none",
    }))
}

fn cmd_describe(cfg: &Config) -> i32 {
    match build_declaration(cfg) {
        Ok(declaration) => {
            println!(
                "{}",
                serde_json::to_string(&declaration).expect("declaration serializes")
            );
            0
        }
        // `adapter.declaration_unavailable` at the probe boundary — a
        // non-zero exit with a stderr note, never a fabricated
        // declaration.
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

// ----------------------------------------------------------------------
// run
// ----------------------------------------------------------------------

fn cmd_run(cfg: &Config, argv: &[String]) -> i32 {
    let (request_path, out_dir) = match parse_run_args(argv) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    match run_invocation(cfg, &request_path, &out_dir) {
        Ok(code) => code,
        // Any failure before `report.json` is durable is the contract's
        // `absent` class — never a silently minted fallback report.
        Err(e) => {
            eprintln!("run failed: {e}");
            1
        }
    }
}

fn parse_run_args(argv: &[String]) -> Result<(PathBuf, PathBuf), String> {
    let mut request = None;
    let mut out = None;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--request" => {
                request = Some(PathBuf::from(
                    argv.get(i + 1).ok_or("--request needs a value")?,
                ));
                i += 2;
            }
            "--out" => {
                out = Some(PathBuf::from(argv.get(i + 1).ok_or("--out needs a value")?));
                i += 2;
            }
            other => return Err(format!("unexpected run argument {other}")),
        }
    }
    Ok((
        request.ok_or("run needs --request <path>")?,
        out.ok_or("run needs --out <dir>")?,
    ))
}

fn run_invocation(cfg: &Config, request_path: &Path, out_dir: &Path) -> Result<i32, String> {
    let request_bytes = read_bounded(request_path, MAX_REQUEST_BYTES)?;
    // Closed-schema parse + digest verification: a request that fails
    // never produces a process or a report — `absent`, by contract.
    let request =
        WorkerRequestV2::parse(&request_bytes).map_err(|e| format!("request rejected: {e:?}"))?;
    fs::create_dir_all(out_dir).map_err(|e| format!("create out dir: {e}"))?;

    match &request.task {
        TaskBody::CodeReview { .. } => {
            let input_dir = request_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("input");
            lane::run_review(cfg, &request, &input_dir, out_dir)
        }
        _ => run_delegate(cfg, &request, request_path, out_dir),
    }
}

/// Non-review roles: spawn the configured delegate Worker with the
/// exact argv-v2 tail and let it own `out/` — the shim only bounds the
/// wait. The delegate's environment is the contained allowlist minus
/// every credential-bearing name the cloud lane mints, so a delegated
/// launch can never observe cloud secrets it does not need.
fn run_delegate(
    cfg: &Config,
    request: &WorkerRequestV2,
    request_path: &Path,
    out_dir: &Path,
) -> Result<i32, String> {
    if cfg.delegate.is_empty() {
        let mut log = report::RuntimeLog::new();
        log.note(format!(
            "role '{}' is not handled by this adapter",
            serde_json::to_value(&request.role)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| format!("{:?}", request.role))
        ));
        let desc = log.finish(out_dir, request.budget.max_log_bytes).ok();
        report::write_typed(request, out_dir, "failed", "unsupported_role", desc)?;
        return Ok(0);
    }
    let env = procutil::ambient_env_sanitized();
    let deadline = request_deadline(
        request.budget.deadline_unix_seconds,
        request.budget.max_runtime_seconds,
        Instant::now(),
    );
    let tail = delegate_tail(cfg, request_path, out_dir);
    let outcome = procutil::run_with_env_deadline(&cfg.delegate, &tail, &env, deadline, 0);
    match outcome {
        Ok(out) if out.timed_out => {
            // The delegate may have written its report in the kill
            // window — only synthesize the deadline report when no
            // complete report/2 body landed (a torn write is not a
            // report), and never overwrite a finished one.
            if !delegate_report_present(out_dir, request) {
                let mut log = report::RuntimeLog::new();
                log.note("delegate exceeded the request deadline; killed");
                let desc = log.finish(out_dir, request.budget.max_log_bytes).ok();
                report::write_typed(request, out_dir, "limit_reached", "deadline_reached", desc)?;
            }
            Ok(1)
        }
        Ok(out) => Ok(if out.success { 0 } else { 1 }),
        Err(e) => Err(format!("delegate spawn: {e}")),
    }
}

// ----------------------------------------------------------------------
// shared helpers
// ----------------------------------------------------------------------

/// The delegate's argv tail — `run` plus the request/out paths, the
/// delegate's own credential path, and `--provider-config` when a
/// launch overrode the /taisan/ default so the delegate does not
/// silently fall back to defaults the supervisor never intended.
/// `cfg.runtime_auth` — the cloud lane's staged file — is NEVER
/// forwarded: the delegate must not consume it as its model
/// credential, so it is pointed at `delegate_runtime_auth` even at
/// the default (its own default would resolve to the cloud file).
fn delegate_tail(cfg: &Config, request_path: &Path, out_dir: &Path) -> Vec<String> {
    let mut tail = vec![
        "run".into(),
        "--request".into(),
        request_path.to_string_lossy().into_owned(),
        "--out".into(),
        out_dir.to_string_lossy().into_owned(),
        "--runtime-auth".into(),
        cfg.delegate_runtime_auth.to_string_lossy().into_owned(),
    ];
    if cfg.provider_config != Path::new(SANDBOX_PROVIDER_CONFIG) {
        tail.push("--provider-config".into());
        tail.push(cfg.provider_config.to_string_lossy().into_owned());
    }
    tail
}

/// `true` when `out/report.json` holds a complete `report/2` body the
/// delegate finished writing — classified against this request's
/// binding so a torn kill-window write or an envelope answering a
/// different invocation is not a report and must not suppress
/// deadline synthesis.
fn delegate_report_present(out_dir: &Path, request: &WorkerRequestV2) -> bool {
    let Ok(bytes) = read_bounded(
        &out_dir.join("report.json"),
        request.budget.max_report_bytes,
    ) else {
        return false;
    };
    let binding = workloop_core::worker_v2::ReportBinding {
        request_id: &request.request_id,
        invocation_id: &request.invocation_id,
        request_digest: &request.request_digest,
        role: request.role.clone(),
        invariant_set: None,
    };
    workloop_core::worker_v2::classify_report(&bytes, &binding, request.budget.max_report_bytes)
        .report
        .is_some()
}

pub(crate) fn read_bounded(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    // Worker- and child-writable paths are read under the repo's
    // never-follow convention: symlink_metadata plus a regular-file
    // gate, so a planted symlink or FIFO is a typed refusal, never a
    // follow or a blocking open.
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{}: exceeds the {cap}-byte bound", path.display()));
    }
    Ok(bytes)
}

pub(crate) fn unix_deadline(deadline_unix_seconds: i64) -> Option<std::time::Instant> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let secs = deadline_unix_seconds - now;
    if secs <= 0 {
        return Some(std::time::Instant::now());
    }
    std::time::Instant::now().checked_add(Duration::from_secs(secs as u64))
}

/// The effective request deadline: the tighter of the absolute
/// `deadline_unix_seconds` and `started + max_runtime_seconds` — the
/// same shape the reference adapter computes, so a runtime-budgeted
/// request never outruns its declared runtime on either lane.
pub(crate) fn request_deadline(
    deadline_unix_seconds: i64,
    max_runtime_seconds: u64,
    started: std::time::Instant,
) -> Option<std::time::Instant> {
    let by_runtime = started.checked_add(Duration::from_secs(max_runtime_seconds));
    match (unix_deadline(deadline_unix_seconds), by_runtime) {
        (Some(abs), Some(rt)) => Some(abs.min(rt)),
        (d, None) | (None, d) => d,
    }
}

/// Provider bindings (`taisan.worker.bindings/1`) plus the adapter-owned
/// `cloud_review` extension member — the shim's lane configuration.
/// An absent file means nothing was staged; a present document must
/// parse or the launch refuses (same discipline as the reference
/// adapter).
pub(crate) fn load_cloud_config(cfg: &Config) -> Result<Option<CloudConfig>, String> {
    lane::load_cloud_config(&cfg.provider_config)
}

// ----------------------------------------------------------------------
// tests
// ----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use workloop_core::{
        domain::canonical_json,
        worker_v2::{WORKER_REQUEST_V2_FORMAT, request_v2_digest},
    };

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// A request/2 body that parses — `request_digest` is computed over
    /// the canonical body minus the member, exactly as the boundary
    /// verifies it.
    pub(crate) fn request_json(role: &str, task: Value) -> Vec<u8> {
        let hex = "a".repeat(64);
        let mut req = json!({
            "format_version": WORKER_REQUEST_V2_FORMAT,
            "request_id": "exec-1:inv-1",
            "invocation_id": "inv-1",
            "store_id": "store-1",
            "work_id": "w-1",
            "execution_id": "exec-1",
            "role": role,
            "repository": {"host": "github.com", "repository": "owner/repo"},
            "base": {
                "repository": {"host": "github.com", "repository": "owner/repo"},
                "object": "b".repeat(40),
            },
            "spec": {"revision": 1, "digest": hex},
            "workspace": {
                "workspace_id": "ws-w-1", "mount": "/workspace",
                "read_only": role == "review" || role == "invariant_check",
            },
            "budget": {
                "deadline_unix_seconds": 4_000_000_000i64,
                "max_runtime_seconds": 600,
                "max_turns": 50,
                "max_report_bytes": 65536,
                "max_log_bytes": 65536,
                "max_verification_commands": 4,
                "max_continuation_refs": 4,
            },
            "required_capabilities": {
                "role": role,
                "protocol_versions": [
                    "taisan.worker.request/2", "taisan.worker.report/2"],
                "capabilities": [],
                "resume": "unsupported",
                "verification_egress_hosts": [],
            },
            "continuation": [],
            "task": task,
        });
        let digest = request_v2_digest(&canonical_json(&req));
        req["request_digest"] = json!(digest);
        canonical_json(&req)
    }

    pub(crate) fn review_task() -> Value {
        json!({
            "kind": "code_review",
            "target": {
                "change": "PR_kwDOABCDEF",
                "base": "c".repeat(40),
                "head": "d".repeat(40),
                "diff_digest": "e".repeat(64),
                "target_revision": "f".repeat(40),
            },
            "review_source": {
                "source": "review-source",
                "bytes": 100,
                "digest": "0".repeat(64),
                "source_revision": "rev-1",
            },
        })
    }

    fn coding_task() -> Value {
        json!({
            "kind": "coding",
            "goal": {"ref": "bodies/goal.md", "media_type": "text/markdown", "bytes": 10, "digest": "0".repeat(64)},
            "issues": [],
            "constraints": [],
            "verification_argv": [],
        })
    }

    fn write_request(dir: &Path, bytes: &[u8]) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let p = dir.join("request.json");
        fs::write(&p, bytes).unwrap();
        p
    }

    pub(crate) fn test_cfg(tmp: &Path) -> Config {
        Config {
            runtime_auth: tmp.join("no-auth"),
            delegate_runtime_auth: tmp.join("no-delegate-auth"),
            provider_config: tmp.join("no-bindings"),
            cwctl: "definitely-not-cwctl".into(),
            coding_worker: vec!["definitely-not-coding-worker".into()],
            gh: "definitely-not-gh".into(),
            delegate: Vec::new(),
            state_root: tmp.join("state"),
        }
    }

    /// Shadow-review R2-F3: worker-writable reads go through
    /// symlink_metadata + a regular-file gate — a planted symlink is a
    /// typed refusal, never a follow.
    #[cfg(unix)]
    #[test]
    fn read_bounded_refuses_a_symlink() {
        let dir = std::env::temp_dir().join(format!("cr-rb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(dir.join("real.json"), dir.join("link.json")).unwrap();
        let err = read_bounded(&dir.join("link.json"), 1024).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(read_bounded(&dir.join("real.json"), 1024).unwrap(), b"{}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_flags_reject_unknown() {
        let (cfg, tail) = parse_args(&args(&[
            "--runtime-auth",
            "/x/auth",
            "--delegate",
            "/bin/w",
            "run",
            "--request",
            "/r",
            "--out",
            "/o",
        ]))
        .unwrap();
        assert_eq!(cfg.runtime_auth, PathBuf::from("/x/auth"));
        assert_eq!(cfg.delegate, vec!["/bin/w"]);
        assert_eq!(tail, args(&["run", "--request", "/r", "--out", "/o"]));
        // An unknown token becomes the tail — `main` then fails it.
        let (_c, tail) = parse_args(&args(&["--bogus", "x", "describe"])).unwrap();
        assert_eq!(tail[0], "--bogus");
    }

    #[test]
    fn review_without_bindings_reports_missing_input() {
        let tmp = env::temp_dir().join(format!("cr-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let req = write_request(&tmp, &request_json("review", review_task()));
        let out = tmp.join("out");
        let code = run_invocation(&test_cfg(&tmp), &req, &out).unwrap();
        assert_eq!(code, 0);
        let report: Value =
            serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "unavailable");
        assert_eq!(report["reason"]["code"], "missing_required_input");
        assert_eq!(report["request_id"], "exec-1:inv-1");
        assert!(report["report_digest"].is_string());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn non_review_without_delegate_reports_unsupported_role() {
        let tmp = env::temp_dir().join(format!("cr-test2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let req = write_request(&tmp, &request_json("coding", coding_task()));
        let out = tmp.join("out");
        let code = run_invocation(&test_cfg(&tmp), &req, &out).unwrap();
        assert_eq!(code, 0);
        let report: Value =
            serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "failed");
        assert_eq!(report["reason"]["code"], "unsupported_role");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn delegate_passthrough_lets_delegate_own_the_out_dir() {
        let tmp = env::temp_dir().join(format!("cr-test3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        // A fixture delegate that writes a minimal report to --out.
        let script = tmp.join("delegate.sh");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(
            &script,
            "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--out\" ]; then out=\"$2\"; fi\n  shift\ndone\nmkdir -p \"$out\"\necho '{\"status\":\"success\",\"reason\":{\"code\":\"completed\"}}' > \"$out/report.json\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = test_cfg(&tmp);
        cfg.delegate = vec!["/bin/sh".into(), script.to_string_lossy().into()];
        let req = write_request(&tmp, &request_json("coding", coding_task()));
        let out = tmp.join("out");
        let code = run_invocation(&cfg, &req, &out).unwrap();
        assert_eq!(code, 0);
        let report: Value =
            serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
        // The delegate's own report passes through verbatim — the shim
        // writes nothing for it.
        assert_eq!(report["status"], "success");
        assert!(report.get("request_id").is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn delegate_deadline_writes_limit_report_only_when_absent() {
        let tmp = env::temp_dir().join(format!("cr-test4-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let script = tmp.join("slow-delegate.sh");
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = test_cfg(&tmp);
        cfg.delegate = vec!["/bin/sh".into(), script.to_string_lossy().into()];
        // Past deadline → the delegate is killed and a typed
        // limit_reached report is synthesized.
        let mut body: Value =
            serde_json::from_slice(&request_json("coding", coding_task())).unwrap();
        body["budget"]["deadline_unix_seconds"] = json!(1);
        body.as_object_mut().unwrap().remove("request_digest");
        let digest = request_v2_digest(&canonical_json(&body));
        body["request_digest"] = json!(digest);
        let req = write_request(&tmp, &canonical_json(&body));
        let out = tmp.join("out");
        let code = run_invocation(&cfg, &req, &out).unwrap();
        assert_eq!(code, 1);
        let report: Value =
            serde_json::from_slice(&fs::read(out.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["status"], "limit_reached");
        assert_eq!(report["reason"]["code"], "deadline_reached");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// INV-010: describe probes cwctl, unions the delegate's declared
    /// surface, degrades to review-only when the delegate fails, and
    /// fails closed when the cwctl probe fails.
    #[cfg(unix)]
    #[test]
    fn describe_unions_delegate_and_fails_closed() {
        let tmp = env::temp_dir().join(format!("cr-desc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let make = |name: &str, body: &str| {
            let p = tmp.join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let cwctl = make("cwctl.sh", "#!/bin/sh\necho 'cwctl 1.2.3'\n");
        let delegate = make(
            "delegate.sh",
            "#!/bin/sh\necho '{\"roles\":[\"review\",\"coding\",\"fix\"],\"capabilities\":[\"report_json\",\"workspace_read_write\"],\"protocol_versions\":[\"taisan.worker.request/2\"]}'\n",
        );
        let dead_delegate = make("dead.sh", "#!/bin/sh\nexit 3\n");

        let mut cfg = test_cfg(&tmp);
        cfg.cwctl = cwctl.to_string_lossy().into();
        cfg.delegate = vec!["/bin/sh".into(), delegate.to_string_lossy().into()];
        let decl = build_declaration(&cfg).unwrap();
        let roles = decl["roles"].as_array().unwrap();
        for r in ["review", "coding", "fix"] {
            assert!(roles.iter().any(|v| v == r), "missing role {r}");
        }
        assert!(
            decl["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "workspace_read_write")
        );
        assert_eq!(decl["runtime"]["product"], "cwctl-review-pilot");
        assert_eq!(decl["format_version"], WORKER_DECLARATION_V1_FORMAT);

        // A failed delegate probe degrades to the review-only surface.
        cfg.delegate = vec!["/bin/sh".into(), dead_delegate.to_string_lossy().into()];
        let decl = build_declaration(&cfg).unwrap();
        assert_eq!(decl["roles"], json!(["review"]));

        // A failed cwctl probe fails closed — no fabricated declaration.
        cfg.cwctl = "definitely-not-cwctl".into();
        assert!(build_declaration(&cfg).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn request_deadline_is_the_tighter_of_absolute_and_runtime() {
        let started = Instant::now();
        // absolute deadline far out, runtime budget small → runtime wins
        let d = request_deadline(4_000_000_000, 60, started).unwrap();
        assert!(d <= started + Duration::from_secs(61));
        assert!(d > started + Duration::from_secs(55));
        // absolute deadline sooner → absolute wins
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let d = request_deadline(now_unix + 10, 3600, started).unwrap();
        assert!(d <= started + Duration::from_secs(11));
        // a spent deadline yields now, never a negative duration
        let d = request_deadline(1, 3600, started).unwrap();
        assert!(d <= Instant::now());
    }

    /// FIND-037: the delegate's credential path is its own — the cloud
    /// lane's staged file (`cfg.runtime_auth`) never reaches the
    /// delegate's `--runtime-auth`, so cloud secrets cannot ride a
    /// coding role into the model API.
    #[test]
    fn delegate_tail_never_forwards_the_cloud_lane_credential() {
        let tmp = env::temp_dir().join(format!("cr-tail-{}", std::process::id()));
        let mut cfg = test_cfg(&tmp);
        cfg.runtime_auth = PathBuf::from(SANDBOX_RUNTIME_AUTH);
        cfg.delegate_runtime_auth = PathBuf::from(SANDBOX_DELEGATE_RUNTIME_AUTH);
        cfg.provider_config = PathBuf::from(SANDBOX_PROVIDER_CONFIG);
        // The delegate always gets its own (default-absent) auth path
        // — left at default it would resolve to the cloud file.
        assert_eq!(
            delegate_tail(&cfg, Path::new("/r"), Path::new("/o")),
            args(&[
                "run",
                "--request",
                "/r",
                "--out",
                "/o",
                "--runtime-auth",
                "/taisan/delegate-runtime-auth",
            ])
        );
        // Even when the lane's own path is overridden, the delegate's
        // credential path is the delegate flag's value, never the
        // lane file; an overridden provider config forwards too.
        cfg.runtime_auth = PathBuf::from("/x/cloud-auth");
        cfg.delegate_runtime_auth = PathBuf::from("/x/delegate-auth");
        cfg.provider_config = PathBuf::from("/x/bindings.json");
        let t = delegate_tail(&cfg, Path::new("/r"), Path::new("/o"));
        assert!(
            t.windows(2)
                .any(|w| w == ["--runtime-auth", "/x/delegate-auth"])
        );
        assert!(!t.iter().any(|a| a == "/x/cloud-auth"));
        assert!(
            t.windows(2)
                .any(|w| w == ["--provider-config", "/x/bindings.json"])
        );
    }

    #[test]
    fn torn_delegate_report_is_not_a_report() {
        let tmp = env::temp_dir().join(format!("cr-test5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let out = tmp.join("out");
        fs::create_dir_all(&out).unwrap();
        let req = WorkerRequestV2::parse(&request_json("coding", coding_task())).unwrap();
        assert!(!delegate_report_present(&out, &req));
        // A torn kill-window write is not a report — deadline
        // synthesis must not be suppressed by mere file existence.
        fs::write(
            out.join("report.json"),
            b"{\"format_version\":\"taisan.worker.rep",
        )
        .unwrap();
        assert!(!delegate_report_present(&out, &req));
        // A complete, well-bound report/2 body stands.
        report::write_typed(&req, &out, "failed", "unsupported_role", None).unwrap();
        assert!(delegate_report_present(&out, &req));
        let _ = fs::remove_dir_all(&tmp);
    }
}
