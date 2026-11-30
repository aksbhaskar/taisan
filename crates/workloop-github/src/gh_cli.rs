//! The `gh` CLI-backed [`GitHubApi`] transport — the live transport for
//! the current stage. Every trait operation maps onto `gh api` REST
//! calls (plus one small GraphQL node lookup for change-request id
//! resolution). A credential the adapter binds is injected as
//! `GH_TOKEN` on each child process — never argv — and `authenticate`
//! proves the actor that credential executes as through `gh api user`;
//! with no bound credential `gh` reads `GH_TOKEN`/`GITHUB_TOKEN` or
//! its own stored login, so no credential value ever appears in this
//! process's argv, logs, or records.
//!
//! Failure classification follows the trait contract:
//! - a spawn failure or a definite HTTP 4xx is [`ApiError::Refused`] —
//!   the host (or the transport itself) refused before any effect;
//! - a 5xx, a lost/garbled response, or an unclassifiable non-zero exit
//!   is [`ApiError::Unknown`] — the effect may have landed;
//! - `write_ref` re-reads the ref and enforces `expected_prior`
//!   before issuing the write, returning `Refused { "stale_head" }` on
//!   mismatch — the reason string the adapter's guarded-write path
//!   matches on.
//!
//! `write_ref` has two shapes. With an `object_source` (the
//! installation-owned handoff repository — see
//! [`GhCliApi::with_git_transport`]) the write is a real `git push`:
//! the produced objects upload in the same server-side ref update and
//! `--force-with-lease` makes the prior-position guard atomic. Without
//! one it falls back to the refs API — which cannot stage objects, so
//! a head the host has never seen fails the write honestly, and which
//! retains a known limitation recorded for the runbook: the API has
//! no compare-and-swap on the prior value, so the guard is
//! read-then-write plus the server-side fast-forward check
//! (`force: false`); a ref moved by a third party in the narrow window
//! between the read and the PATCH can still be overwritten when the
//! new head remains a descendant.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use workloop_core::identity::{
    ChangeRequestId, HostActorId, HostActorRef, HostInstanceId, IssueRef, RepositoryRef,
};
use workloop_core::observation::{CheckConclusion, IssueState};

use crate::api::{
    ApiError, GitHubApi, PullState, RemoteCheckRun, RemoteComment, RemoteIssue, RemotePull,
    RemoteReview, RemoteReviewFinding, RepositoryPermissions,
};
use crate::credential::{CredentialError, ResolvedCredential};

/// Default per-call ceiling for one `gh` subprocess. A hung transport
/// must not stall the adapter loop forever.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Ceiling on one subprocess's captured output. `--paginate --slurp`
/// reads every page into one response; an unbounded read would let a
/// pathological host exhaust memory. Excess is drained but not
/// retained — the overflow flag then fails the completeness gate as
/// `Unknown`, never a fabricated success.
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;

/// Branch names interpolated into request paths or query fields:
/// the conservative allowlist `[A-Za-z0-9._/-]` with git-ref shape
/// rules. Anything else — whitespace, URL-significant characters,
/// `..`, edge slashes — is refused before a subprocess is spawned;
/// over-rejection is a definite `Refused`, never a mangled request.
fn valid_branch(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('/')
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

/// Revision strings interpolated into request paths (check-run heads,
/// compare endpoints, written ref targets): the same allowlist —
/// SHAs are hex and branch-shaped refs fit, while `?`, `#`, `%`, `&`,
/// `=` and whitespace can never reach the endpoint.
fn valid_revision(revision: &str) -> bool {
    !revision.is_empty()
        && revision.len() <= 255
        && revision
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

/// Comment markers embedded in `<!-- -->` envelopes: the marker must
/// never be able to close the envelope early.
fn valid_marker(marker: &str) -> bool {
    !marker.is_empty() && !marker.contains("-->")
}

/// Spawn retries granted on `ETXTBSY`: `execve` refuses a program
/// file whose inode any process still holds open for writing — a
/// just-staged stub shared across the test suite's inherited fd
/// table, or a `gh`/`git` binary mid-deploy. The transient clears in
/// milliseconds, so a short bounded retry inside the call's own
/// deadline clears it rather than classifying a phantom launch
/// refusal; a genuinely busy program still surfaces once the budget
/// is spent. The same bound `workloop-exec`'s bounded exchange
/// already applies.
const ETXTBSY_RETRIES: u32 = 10;
const ETXTBSY_RETRY_DELAY: Duration = Duration::from_millis(25);

/// Whether `error` is `ETXTBSY` — the exec'd inode held open for
/// writing. Unix-only; other platforms never take the retry arm.
#[cfg(unix)]
fn is_etxtbsy(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ETXTBSY)
}

#[cfg(not(unix))]
fn is_etxtbsy(_: &std::io::Error) -> bool {
    false
}

/// `spawn()` with the ETXTBSY retry above, bounded by the call's
/// deadline: a retry fires only while its delay still fits inside
/// it. Every other spawn error — and the error left when the retry
/// budget is spent — returns to the caller immediately.
fn spawn_with_retry(
    mut spawn: impl FnMut() -> std::io::Result<Child>,
    deadline: Instant,
) -> std::io::Result<Child> {
    let mut retries = ETXTBSY_RETRIES;
    loop {
        match spawn() {
            Err(error)
                if is_etxtbsy(&error)
                    && retries > 0
                    && Instant::now() + ETXTBSY_RETRY_DELAY < deadline =>
            {
                retries -= 1;
                std::thread::sleep(ETXTBSY_RETRY_DELAY);
            }
            result => return result,
        }
    }
}

/// The raw result of one `gh` invocation, before trait-level
/// classification. `http_status` is parsed from `gh`'s stderr
/// diagnostic and is `None` for transport-level failures (spawn,
/// DNS, reset, TLS) where no HTTP answer exists.
struct GhOutput {
    success: bool,
    /// The child's exit code — `None` when the process died to a
    /// signal. `merge-base --is-ancestor` distinguishes a verdict
    /// (`1`) from an undeterminable answer (`128`), which `success`
    /// alone cannot.
    code: Option<i32>,
    http_status: Option<u16>,
    stdout: String,
    stderr: String,
}

/// The `gh`-CLI transport. Construct with [`GhCliApi::new`] for the
/// `gh` on `PATH`, or [`GhCliApi::with_gh`] to pin an executable —
/// the test suite uses the latter to drive stub binaries.
#[derive(Debug)]
pub struct GhCliApi {
    gh: PathBuf,
    /// The `git` executable the object transport spawns — only reached
    /// when `object_source` is set. Pinned separately so tests can
    /// drive a stub binary.
    git: PathBuf,
    /// The local object store `write_ref` pushes from — the
    /// installation-owned handoff repository that already holds every
    /// produced commit's objects. When set, the ref write is a real
    /// `git push`: the objects travel in the same server-side ref
    /// update, under `--force-with-lease`, which also makes the
    /// prior-position guard atomic. `None` keeps the refs-API write,
    /// which can only move a ref to an object the host already has.
    object_source: Option<PathBuf>,
    timeout: Duration,
    /// `change_request_id` (node id) → `(pull number, owner/name)`.
    /// Numbers never change for a pull request; the slug is retained
    /// so a node id from another repository can never be read through
    /// this repository's number namespace.
    pull_numbers: HashMap<String, (u64, String)>,
    hostname: Option<String>,
    /// The bound credential the adapter resolved for the current
    /// intent, injected as `GH_TOKEN` on each `gh` child so the call
    /// authenticates under the declared credential rather than `gh`'s
    /// ambient login. `None` keeps the ambient identity.
    credential: Option<ResolvedCredential>,
    read_deadline: Option<Instant>,
}

impl GhCliApi {
    /// The transport driving `gh` from `PATH`.
    pub fn new() -> Self {
        Self {
            gh: PathBuf::from("gh"),
            git: PathBuf::from("git"),
            object_source: None,
            timeout: DEFAULT_TIMEOUT,
            pull_numbers: HashMap::new(),
            hostname: None,
            credential: None,
            read_deadline: None,
        }
    }

    /// The transport driving a specific `gh` executable — the test
    /// seam that lets stub binaries stand in for the CLI.
    pub fn with_gh(gh: impl Into<PathBuf>) -> Self {
        Self {
            gh: gh.into(),
            git: PathBuf::from("git"),
            object_source: None,
            timeout: DEFAULT_TIMEOUT,
            pull_numbers: HashMap::new(),
            hostname: None,
            credential: None,
            read_deadline: None,
        }
    }

    /// Override the per-call subprocess ceiling.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Route `write_ref` through real git transport: `object_source`
    /// is the local repository holding the produced objects (the
    /// installation-owned handoff repository). The push uploads the
    /// object closure and moves the remote ref in one server-side
    /// operation — a ref write can never again point at an object the
    /// host does not have.
    pub fn with_git_transport(mut self, object_source: impl Into<PathBuf>) -> Self {
        self.object_source = Some(object_source.into());
        self
    }

    /// The `git` executable the object transport spawns — the test
    /// seam that lets a stub binary stand in for it.
    pub fn with_git(mut self, git: impl Into<PathBuf>) -> Self {
        self.git = git.into();
        self
    }

    /// `owner/name` for one repository reference. The `RepositoryId`
    /// string is the GitHub slug; the host instance is installation
    /// scope the transport does not need for addressing.
    fn slug(repository: &RepositoryRef) -> Result<String, ApiError> {
        let slug = repository.repository.as_str();
        let valid = slug.split('/').count() == 2
            && slug.split('/').all(|part| {
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            });
        if valid {
            Ok(slug.to_string())
        } else {
            Err(ApiError::Refused {
                reason: format!("repository id is not a GitHub owner/name slug: {slug}"),
            })
        }
    }

    /// Spawn `gh` with the given arguments, pipe `body` as JSON on
    /// stdin when present, and collect the result under the timeout.
    /// Spawn failure is a definite no-effect [`ApiError::Refused`]; a
    /// timeout is [`ApiError::Unknown`] — the request may have been
    /// issued before the ceiling hit.
    fn run(&self, args: &[String], body: Option<&serde_json::Value>) -> Result<GhOutput, ApiError> {
        self.run_as(args, body, None)
    }

    /// `run` under an explicit credential — the authentication probe
    /// passes the candidate it is verifying rather than the bound
    /// credential; `None` defers to the bound one.
    fn run_as(
        &self,
        args: &[String],
        body: Option<&serde_json::Value>,
        token_override: Option<&ResolvedCredential>,
    ) -> Result<GhOutput, ApiError> {
        let label = format!("gh api {}", args.join(" "));
        let effective = self.effective_timeout(&label)?;
        // One deadline for the whole call: spawn retries and the
        // bounded wait spend the same budget, so a retry can consume
        // authorized runtime but never extend it.
        let deadline = Instant::now() + effective;
        let mut command = Command::new(&self.gh);
        command.arg("api").args(args);
        if let Some(hostname) = &self.hostname {
            command.arg("--hostname").arg(hostname);
            command.env_remove("GH_HOST");
        }
        // The bound credential rides as `GH_TOKEN` on this one child —
        // `gh` prefers it over its own stored login, so the call
        // authenticates as the declared credential's actor. The value
        // never enters argv (process lists) and the child's own
        // environment only.
        let credential = token_override.or(self.credential.as_ref());
        if let Some(credential) = credential {
            command.env("GH_TOKEN", credential.expose());
        }
        if body.is_some() {
            command.arg("--input").arg("-");
        }
        command
            .stdin(if body.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child =
            spawn_with_retry(|| command.spawn(), deadline).map_err(|e| ApiError::Refused {
                reason: format!("gh spawn failed: {e}"),
            })?;
        // The stdin payload write runs on its own thread: a child
        // that never reads stdin cannot hold this call open — the
        // timeout path kills it and the write fails with EPIPE.
        let stdin_pipe = child.stdin.take();
        let payload = body.and_then(|b| serde_json::to_vec(b).ok());
        let _stdin_writer = stdin_pipe.map(|mut stdin| {
            std::thread::spawn(move || {
                if let Some(payload) = payload {
                    // A broken pipe means `gh` exited before reading —
                    // the wait below reports the real outcome.
                    let _ = stdin.write_all(&payload);
                }
            })
        });
        self.wait_bounded(child, deadline, &label)
    }

    /// Spawn `program` directly — no `api` prefix — for the calls the
    /// transport makes outside the REST surface (`gh auth token`, the
    /// `git` object transport). `env` `Some` replaces the child's
    /// environment wholesale; `None` inherits this process's.
    fn run_plain(
        &self,
        program: &Path,
        args: &[String],
        env: Option<&[(String, String)]>,
    ) -> Result<GhOutput, ApiError> {
        let label = format!("{} {}", program.display(), args.join(" "));
        let effective = self.effective_timeout(&label)?;
        let deadline = Instant::now() + effective;
        let mut command = Command::new(program);
        command.args(args);
        if let Some(vars) = env {
            command.env_clear();
            for (key, value) in vars {
                command.env(key, value);
            }
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child =
            spawn_with_retry(|| command.spawn(), deadline).map_err(|e| ApiError::Refused {
                reason: format!("{label} spawn failed: {e}"),
            })?;
        self.wait_bounded(child, deadline, &label)
    }

    /// The per-call ceiling: the read window's deadline when one is
    /// set, else the configured timeout.
    fn effective_timeout(&self, label: &str) -> Result<Duration, ApiError> {
        match self.read_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(ApiError::Unknown {
                        reason: format!("{label}: read deadline elapsed"),
                    });
                }
                Ok(remaining.min(self.timeout))
            }
            None => Ok(self.timeout),
        }
    }

    /// Wait for `child` under the call's `deadline` — the same anchor
    /// the spawn retries spent — draining both pipes on reader
    /// threads into shared buffers while it runs: output larger than
    /// the OS pipe buffer would otherwise block the child mid-write.
    /// The call never blocks on join — a descendant surviving the
    /// kill can hold a pipe open, so readers get only a short flush
    /// grace. `label` names the invocation in failure reasons; a
    /// timeout is [`ApiError::Unknown`] — the effect may have landed.
    ///
    /// A returned [`GhOutput`] is the call's answer only when both
    /// drains observed EOF inside the budget. A stream still open
    /// when the deadline lands may yet deliver bytes, so the retained
    /// prefix is unproven — the call reports [`ApiError::Unknown`]
    /// rather than presenting it, and a status observed only after
    /// the deadline classifies the same as a still-running child.
    /// The reap after a kill is detached: a child in uninterruptible
    /// sleep cannot hold the call past its anchor either.
    fn wait_bounded(
        &self,
        child: Child,
        deadline: Instant,
        label: &str,
    ) -> Result<GhOutput, ApiError> {
        self.wait_bounded_with_cap(child, deadline, label, MAX_OUTPUT)
    }

    /// `wait_bounded` with an explicit drain cap — the tests pin the
    /// overflow arm without emitting `MAX_OUTPUT` bytes.
    fn wait_bounded_with_cap(
        &self,
        mut child: Child,
        deadline: Instant,
        label: &str,
        cap: u64,
    ) -> Result<GhOutput, ApiError> {
        let stdout_buf = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::new()));
        let stdout_eof = Arc::new(AtomicBool::new(false));
        let stderr_eof = Arc::new(AtomicBool::new(false));
        let stdout_overflow = Arc::new(AtomicBool::new(false));
        let stderr_overflow = Arc::new(AtomicBool::new(false));
        let stdout_reader = spawn_drain(
            child.stdout.take(),
            cap,
            &stdout_buf,
            &stdout_eof,
            &stdout_overflow,
        );
        let stderr_reader = spawn_drain(
            child.stderr.take(),
            cap,
            &stderr_buf,
            &stderr_eof,
            &stderr_overflow,
        );
        let status = loop {
            match child.try_wait() {
                // The anchor is re-read at acceptance, not only before
                // the poll: a status — like a still-running child —
                // is the deadline's outcome once the budget is spent.
                // The reap is detached: a child in uninterruptible
                // sleep cannot hold this call past its anchor.
                Ok(_) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    flush_readers(&[&stdout_reader, &stderr_reader], deadline);
                    // A failed spawn drops the child unreaped rather
                    // than panicking out of the deadline path.
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _ = child.wait();
                    });
                    return Err(ApiError::Unknown {
                        reason: format!("{label} timed out"),
                    });
                }
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(Duration::from_millis(25).min(remaining));
                }
                Err(e) => {
                    let _ = child.kill();
                    flush_readers(&[&stdout_reader, &stderr_reader], deadline);
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _ = child.wait();
                    });
                    return Err(ApiError::Unknown {
                        reason: format!("{label} wait failed: {e}"),
                    });
                }
            }
        };
        flush_readers(&[&stdout_reader, &stderr_reader], deadline);
        let complete = |eof: &AtomicBool, overflow: &AtomicBool| {
            eof.load(Ordering::SeqCst) && !overflow.load(Ordering::SeqCst)
        };
        if !complete(&stdout_eof, &stdout_overflow) || !complete(&stderr_eof, &stderr_overflow) {
            let reason = if stdout_overflow.load(Ordering::SeqCst)
                || stderr_overflow.load(Ordering::SeqCst)
            {
                format!("{label}: output exceeded the capture cap inside the call deadline")
            } else {
                format!("{label}: output streams did not close inside the call deadline")
            };
            return Err(ApiError::Unknown { reason });
        }
        let stdout = buffer_string(&stdout_buf);
        let stderr = buffer_string(&stderr_buf);
        Ok(GhOutput {
            success: status.success(),
            code: status.code(),
            http_status: http_status(stderr.trim()),
            stdout: stdout.trim().to_string(),
            stderr: stderr.trim().to_string(),
        })
    }

    /// One JSON REST call: `gh api <endpoint> --method <METHOD>`.
    fn api(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ApiError> {
        self.api_as(method, endpoint, body, None)
    }

    /// `api` under an explicit credential — the authentication probe
    /// runs the candidate token rather than the bound one.
    fn api_as(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&serde_json::Value>,
        token_override: Option<&ResolvedCredential>,
    ) -> Result<serde_json::Value, ApiError> {
        let args = vec![
            endpoint.to_string(),
            "--method".to_string(),
            method.to_string(),
        ];
        let output = self.run_as(&args, body, token_override)?;
        if output.success {
            return serde_json::from_str(&output.stdout).map_err(|e| ApiError::Unknown {
                reason: format!("gh api {endpoint}: unparseable response: {e}"),
            });
        }
        Err(self.classify_err(endpoint, &output))
    }

    /// A JSON REST call that surfaces the HTTP status on failure —
    /// `read_branch` maps 404 to `None`. `Ok(Err(status))` carries the
    /// status; transport-level failures stay `Err(ApiError)`.
    fn api_status(
        &self,
        method: &str,
        endpoint: &str,
    ) -> Result<Result<serde_json::Value, u16>, ApiError> {
        let args = vec![
            endpoint.to_string(),
            "--method".to_string(),
            method.to_string(),
        ];
        let output = self.run(&args, None)?;
        if output.success {
            let value = serde_json::from_str(&output.stdout).map_err(|e| ApiError::Unknown {
                reason: format!("gh api {endpoint}: unparseable response: {e}"),
            })?;
            return Ok(Ok(value));
        }
        match output.http_status {
            Some(status) => Ok(Err(status)),
            None => Err(self.classify_err(endpoint, &output)),
        }
    }

    /// A list endpoint's items across all pages. `gh api --paginate
    /// --slurp` wraps each page body in an array, so the payload is an
    /// array of page bodies; each page body is itself the list (or, for
    /// `check-runs`, an object whose `check_runs` member is the list —
    /// callers unwrap that shape). `fields` become `-f key=value`
    /// arguments — `gh` encodes them into the query string, so values
    /// never need hand-rolled escaping.
    fn api_pages(
        &self,
        endpoint: &str,
        fields: &[(&str, &str)],
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        // `--method GET` is mandatory once `-f` fields are present:
        // `gh api` defaults to POST when parameters are added, which
        // would turn a list read into a write.
        let mut args = vec![
            endpoint.to_string(),
            "--method".to_string(),
            "GET".to_string(),
            "--paginate".to_string(),
            "--slurp".to_string(),
        ];
        for (key, value) in fields {
            args.push("-f".to_string());
            args.push(format!("{key}={value}"));
        }
        let output = self.run(&args, None)?;
        if !output.success {
            return Err(self.classify_err(endpoint, &output));
        }
        let value: serde_json::Value =
            serde_json::from_str(&output.stdout).map_err(|e| ApiError::Unknown {
                reason: format!("gh api {endpoint}: unparseable response: {e}"),
            })?;
        let mut items = Vec::new();
        match value {
            serde_json::Value::Array(pages) => {
                for page in pages {
                    match page {
                        serde_json::Value::Array(list) => items.extend(list),
                        other => items.push(other),
                    }
                }
            }
            other => items.push(other),
        }
        Ok(items)
    }

    fn classify_err(&self, endpoint: &str, output: &GhOutput) -> ApiError {
        let detail = if output.stderr.is_empty() {
            output.stdout.clone()
        } else {
            output.stderr.clone()
        };
        match output.http_status {
            Some(status) if (400..500).contains(&status) => ApiError::Refused {
                reason: format!("gh api {endpoint}: {detail}"),
            },
            Some(status) => ApiError::Unknown {
                reason: format!("gh api {endpoint}: HTTP {status}: {detail}"),
            },
            None => ApiError::Unknown {
                reason: format!("gh api {endpoint}: {detail}"),
            },
        }
    }

    /// The credential the git transport authenticates the push as.
    /// A bound credential is used verbatim; the ambient (`default`)
    /// slot resolves through the adapter's own credential surface —
    /// `gh auth token` answers the ambient gh/GitHub token — never an
    /// ambient git credential helper or git config, which this
    /// transport does not trust the operator's HOME to contain.
    fn push_token(&self) -> Option<String> {
        if let Some(credential) = &self.credential {
            return Some(credential.expose().to_string());
        }
        let mut args = vec!["auth".to_string(), "token".to_string()];
        if let Some(hostname) = &self.hostname {
            args.push("--hostname".to_string());
            args.push(hostname.clone());
        }
        let output = self.run_plain(&self.gh.clone(), &args, None).ok()?;
        let token = output.stdout.trim().to_string();
        (output.success && !token.is_empty()).then_some(token)
    }

    /// The scrubbed environment every `git` child runs under — the
    /// object transport's push and the local `merge-base` ancestry
    /// check alike: no ambient config, prompts dead, replacement
    /// objects denied (a `replace` ref could fake ancestry), HTTPS
    /// only. `config` appends env-scoped `GIT_CONFIG_KEY_N`/
    /// `GIT_CONFIG_VALUE_N` pairs — the emptied credential helper
    /// and, for the push, the Authorization extraHeader whose value
    /// never enters argv. Proxy and TLS roots pass through; nothing
    /// else does.
    fn scrubbed_git_env(&self, config: &[(String, String)]) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = vec![
            (
                "PATH".into(),
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
            ),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
            ("GIT_NO_REPLACE_OBJECTS".into(), "1".into()),
            ("GIT_ALLOW_PROTOCOL".into(), "https".into()),
            ("GIT_CONFIG_COUNT".into(), config.len().to_string()),
        ];
        for (i, (key, value)) in config.iter().enumerate() {
            env.push((format!("GIT_CONFIG_KEY_{i}"), key.clone()));
            env.push((format!("GIT_CONFIG_VALUE_{i}"), value.clone()));
        }
        // Proxy and TLS roots the push may legitimately need pass
        // through — nothing else does.
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "GIT_SSL_CAINFO",
            "GIT_SSL_CAPATH",
        ] {
            if let Ok(value) = std::env::var(key) {
                env.push((key.to_string(), value));
            }
        }
        env
    }

    /// Move `branch` to `new_head` by real git transport: `git push`
    /// from `object_source` uploads the produced object closure and
    /// updates the remote ref in one server-side operation —
    /// `--force-with-lease` makes the prior-position guard atomic on
    /// the host, closing the refs-API read-then-write window the
    /// module header records. Two guards, not one: the lease covers
    /// only the ref's *position*, so a `merge-base --is-ancestor`
    /// check first re-states the descendant requirement the refs
    /// API's `force: false` enforced server-side — the push alone
    /// would happily rewrite the branch to a non-descendant history.
    /// An absent `expected_prior` is a new ref: there is no ancestry
    /// to check, only the empty lease's must-not-exist guard. The
    /// child runs under a scrubbed environment: no ambient config,
    /// no credential helper, prompts dead, HTTPS only — the bound
    /// credential (or the ambient gh token for the `default` slot)
    /// reaches it only as an Authorization header value carried in
    /// env-scoped config, never argv. A git-reported rejection is a
    /// definite refusal; a transport-level or unclassifiable failure
    /// is `Unknown` — the ref may or may not have moved.
    fn git_push_ref(
        &self,
        slug: &str,
        branch: &str,
        new_head: &str,
        expected_prior: Option<&str>,
    ) -> Result<String, ApiError> {
        let Some(object_source) = self.object_source.clone() else {
            return Err(ApiError::Refused {
                reason: "git transport has no object source".into(),
            });
        };
        let host = self.hostname.as_deref().unwrap_or("github.com");
        let url = format!("https://{host}/{slug}.git");
        let Some(token) = self.push_token() else {
            return Err(ApiError::Refused {
                reason: "git transport found no usable credential".into(),
            });
        };
        // The header the push authenticates with — built before any
        // git spawn so a credential that cannot form it refuses fast
        // with an explicit reason, never a retry-burning remote 401.
        let authorization = push_authorization(&token)?;
        // The descendant guard the refs API's `force: false` enforced
        // server-side, re-stated locally before any write is issued:
        // `--force-with-lease` guards only the ref's position and
        // would happily rewrite history to a non-descendant head.
        // `merge-base --is-ancestor` distinguishes its verdict (exit
        // 1) from an answer it cannot give (128 — a missing object),
        // which refuses rather than pushing blind. The check runs
        // after credential resolution: a transport that cannot
        // authenticate never spawns git at all.
        if let Some(prior) = expected_prior {
            let output = self.run_plain(
                &self.git.clone(),
                &[
                    "-C".to_string(),
                    object_source.to_string_lossy().into_owned(),
                    "merge-base".to_string(),
                    "--is-ancestor".to_string(),
                    prior.to_string(),
                    new_head.to_string(),
                ],
                Some(&self.scrubbed_git_env(&[])),
            )?;
            match output.code {
                Some(0) => {}
                Some(1) => {
                    return Err(ApiError::Refused {
                        reason: "non_fast_forward".into(),
                    });
                }
                _ => {
                    let detail = if output.stderr.is_empty() {
                        output.stdout
                    } else {
                        output.stderr
                    };
                    return Err(ApiError::Refused {
                        reason: format!("git merge-base --is-ancestor: {detail}"),
                    });
                }
            }
        }
        // The prior-position guard rides in the push itself: the
        // server refuses the update unless the remote ref still
        // holds `expected_prior` — and an empty expectation means
        // "the ref must not exist".
        let lease = format!(
            "--force-with-lease=refs/heads/{branch}:{}",
            expected_prior.unwrap_or("")
        );
        let args = vec![
            "-C".to_string(),
            object_source.to_string_lossy().into_owned(),
            "push".to_string(),
            "--porcelain".to_string(),
            lease,
            url.clone(),
            format!("{new_head}:refs/heads/{branch}"),
        ];
        // env-scoped config entries: the credential helper list is
        // emptied so no ambient helper can answer, and the token
        // rides as an Authorization header scoped to this push URL —
        // the value never enters argv or process listings.
        let mut config = vec![("credential.helper".to_string(), String::new())];
        config.push((format!("http.{url}.extraHeader"), authorization));
        let env = self.scrubbed_git_env(&config);
        let output = self.run_plain(&self.git.clone(), &args, Some(&env))?;
        if output.success {
            return Ok(new_head.to_string());
        }
        Err(classify_push(&output))
    }

    /// `gh api graphql` — the one GraphQL call the REST surface cannot
    /// express: resolving a change-request node id to its pull number
    /// *and* confirming the node lives in this repository.
    fn graphql_node_pull(&self, change_id: &ChangeRequestId, slug: &str) -> Result<u64, ApiError> {
        let query = "query($id: ID!) { node(id: $id) { ... on PullRequest { number repository { owner { login } name } } } }";
        let args = vec![
            "graphql".to_string(),
            "-f".to_string(),
            format!("query={query}"),
            "-F".to_string(),
            format!("id={}", change_id.as_str()),
        ];
        let output = self.run(&args, None)?;
        if !output.success {
            return Err(self.classify_err("graphql", &output));
        }
        let value: serde_json::Value =
            serde_json::from_str(&output.stdout).map_err(|e| ApiError::Unknown {
                reason: format!("gh api graphql: unparseable response: {e}"),
            })?;
        let node = value.pointer("/data/node");
        let Some(node) = node.filter(|n| !n.is_null()) else {
            return Err(ApiError::Refused {
                reason: format!("change request {} not found", change_id.as_str()),
            });
        };
        let owner = node
            .pointer("/repository/owner/login")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let name = node
            .pointer("/repository/name")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if format!("{owner}/{name}") != slug {
            // A node id from another repository must never be read
            // through this repository's number namespace.
            return Err(ApiError::Refused {
                reason: format!(
                    "change request {} belongs to {owner}/{name}, not {slug}",
                    change_id.as_str()
                ),
            });
        }
        node.pointer("/number")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| ApiError::Unknown {
                reason: "pull node missing number".into(),
            })
    }

    /// Resolve a change-request node id to `(pull number, slug)` —
    /// cached, since numbers never change for a pull request.
    fn pull_number(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
    ) -> Result<u64, ApiError> {
        let slug = Self::slug(repository)?;
        if let Some((number, cached_slug)) = self.pull_numbers.get(change_id.as_str())
            && *cached_slug == slug
        {
            return Ok(*number);
        }
        let number = self.graphql_node_pull(change_id, &slug)?;
        self.pull_numbers
            .insert(change_id.as_str().to_string(), (number, slug));
        Ok(number)
    }

    /// Every issue comment on the pull request behind `change_id`,
    /// paginated through the same read `find_comment` uses — a
    /// uniqueness check needs the whole comment stream, not the
    /// first marker hit. Returns the raw comment payloads; callers
    /// read `body`/`id` themselves.
    pub fn issue_comments(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        let slug = Self::slug(repository)?;
        let number = self.pull_number(repository, change_id)?;
        self.api_pages(&format!("repos/{slug}/issues/{number}/comments"), &[])
    }

    fn remote_pull(value: &serde_json::Value) -> Result<RemotePull, ApiError> {
        let str_field = |key: &str| {
            value
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let node_id = str_field("node_id");
        if node_id.is_empty() {
            return Err(ApiError::Unknown {
                reason: "pull response missing node_id".into(),
            });
        }
        let number = value
            .get("number")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| ApiError::Unknown {
                reason: "pull response missing number".into(),
            })?;
        let head = value.get("head").cloned().unwrap_or_default();
        let base = value.get("base").cloned().unwrap_or_default();
        let head_str = |key: &str| {
            head.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let base_str = |key: &str| {
            base.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        Ok(RemotePull {
            id: node_id,
            display_number: number,
            head_sha: head_str("sha"),
            source_branch: head_str("ref"),
            target_branch: base_str("ref"),
            title: str_field("title"),
            body: str_field("body"),
            // Anything but an explicit `open` is not a live change —
            // a missing or unrecognized state is never adopted.
            state: if str_field("state") == "open" {
                PullState::Open
            } else {
                PullState::Closed
            },
            merged: value
                .get("merged")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || value.get("merged_at").is_some_and(|v| v.is_string()),
            mergeable: value.get("mergeable").and_then(|v| v.as_bool()),
            mergeable_state: str_field("mergeable_state"),
            base_sha: base_str("sha"),
            conflicting_paths: value
                .get("conflicting_paths")
                .and_then(|v| v.as_array())
                .map(|paths| {
                    paths
                        .iter()
                        .filter_map(|p| p.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

impl Default for GhCliApi {
    fn default() -> Self {
        Self::new()
    }
}

/// Spawn a reader that drains `pipe` to EOF into `buf`, keeping at
/// most `cap` bytes. The reader never stops consuming — a child
/// writing past the cap cannot block — while the retained prefix
/// stays small enough that an oversized response fails JSON parsing
/// as `Unknown` instead of exhausting memory. `eof` records whether
/// the stream was drained to its end: a clean EOF (or an absent
/// pipe) sets it; a read error leaves it false — `Interrupted`
/// retries, a signal is not stream end. `overflow` records whether
/// bytes were drained past `cap`, so the caller can tell a complete
/// capture from either an unproven prefix or a retained one.
fn spawn_drain(
    pipe: Option<impl Read + Send + 'static>,
    cap: u64,
    buf: &Arc<Mutex<Vec<u8>>>,
    eof: &Arc<AtomicBool>,
    overflow: &Arc<AtomicBool>,
) -> JoinHandle<()> {
    let buf = Arc::clone(buf);
    let eof = Arc::clone(eof);
    let overflow = Arc::clone(overflow);
    std::thread::spawn(move || {
        let Some(mut pipe) = pipe else {
            eof.store(true, Ordering::SeqCst);
            return;
        };
        let mut chunk = [0u8; 16 * 1024];
        let mut kept = 0u64;
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    eof.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
                Ok(n) => {
                    let take = ((cap - kept) as usize).min(n);
                    if take < n {
                        overflow.store(true, Ordering::SeqCst);
                    }
                    if take > 0 {
                        if let Ok(mut guard) = buf.lock() {
                            guard.extend_from_slice(&chunk[..take]);
                        }
                        kept += take as u64;
                    }
                }
            }
        }
    })
}

/// Give pipe readers a short flush window after the child exits —
/// long enough for the final bytes, short enough that a descendant
/// holding a pipe open cannot stall the call past the deadline. The
/// grace spends the same call budget: it ends at `deadline` or after
/// two seconds, whichever lands first, so a straggler never extends
/// the call past its anchor. Unfinished readers are detached;
/// whatever they already drained stays in the shared buffer — a
/// prefix the caller must not present as the response.
fn flush_readers(readers: &[&JoinHandle<()>], deadline: Instant) {
    let grace = (Instant::now() + Duration::from_secs(2)).min(deadline);
    while readers.iter().any(|r| !r.is_finished()) && Instant::now() < grace {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn buffer_string(buf: &Mutex<Vec<u8>>) -> String {
    let guard = buf.lock().unwrap_or_else(|e| e.into_inner());
    String::from_utf8_lossy(&guard).into_owned()
}

/// Extract `HTTP NNN` from `gh`'s stderr diagnostic (`gh: ... (HTTP
/// 422)`). Absent for transport-level failures.
fn http_status(detail: &str) -> Option<u16> {
    let marker = "HTTP ";
    let start = detail.find(marker)? + marker.len();
    let digits: String = detail[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Classify a failed `git push`. A ref update is atomic server-side,
/// so a git-reported rejection — the lease verdict, a non-fast-forward,
/// an auth refusal, or a client-side error that means no request ever
/// left — is a definite no-effect [`ApiError::Refused`]. Anything else
/// (DNS, TLS, a lost connection) is [`ApiError::Unknown`]: the update
/// may have landed before the answer died.
fn classify_push(output: &GhOutput) -> ApiError {
    let detail = if output.stderr.is_empty() {
        output.stdout.clone()
    } else {
        output.stderr.clone()
    };
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    if combined.contains("stale info") {
        return ApiError::Refused {
            reason: "stale_head".into(),
        };
    }
    for marker in [
        "[rejected]",
        "remote rejected",
        "non-fast-forward",
        "fetch first",
        "does not match any",
        "src refspec",
        "not a git repository",
        "could not read Username",
        "terminal prompts disabled",
        "Authentication failed",
        "Permission denied",
        "returned error: 40",
    ] {
        if combined.contains(marker) {
            return ApiError::Refused {
                reason: format!("git push: {detail}"),
            };
        }
    }
    ApiError::Unknown {
        reason: format!("git push: {detail}"),
    }
}

/// The `Authorization` header the git push authenticates with —
/// HTTP Basic with `x-access-token` as the username, GitHub's
/// documented credential shape for token auth on the git smart-HTTP
/// endpoint. The scheme is uniform, not per-class: every token class
/// the credential surface can yield — OAuth (`gho_`), App
/// installation (`ghs_`), user-to-server (`ghu_`), PATs (`ghp_`,
/// `github_pat_`), the ambient `gh auth token` answer — authenticates
/// the same way (the scheme `gh auth setup-git` and actions/checkout
/// configure), and a value that survives the credential boundary is a
/// GitHub HTTP token by construction. `Bearer` is the REST API's
/// convention and the smart-HTTP endpoint rejects it: the post-#413
/// live re-verification (run record
/// `RUN-RECORD-2026-11-23-REVERIFY.md`, issue #420) watched `gho_`
/// pushes die on `www-authenticate: Basic` 401s. Mock transports
/// cannot see that per-scheme requirement — the stub never contacts
/// the real endpoint — so the mapping lives in this one tested
/// function, and the u3.6e live harness carries the scenario that
/// proves it against the host.
///
/// A value that cannot ride one HTTP header line — empty, non-ASCII,
/// or carrying whitespace or control characters — is refused with an
/// explicit reason: it could only produce a malformed request or a
/// bare remote 401. Bound credentials already reject whitespace at
/// resolution, but the ambient `gh auth token` answer does not pass
/// that gate, so the check runs here where both paths converge.
fn push_authorization(token: &str) -> Result<String, ApiError> {
    if token.is_empty()
        || !token.is_ascii()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ApiError::Refused {
            reason: "git transport: resolved credential cannot form an \
                     HTTP auth header"
                .into(),
        });
    }
    Ok(format!(
        "Authorization: Basic {}",
        basic64(format!("x-access-token:{token}").as_bytes())
    ))
}

/// RFC 4648 standard-alphabet base64 with `=` padding — the encoding
/// HTTP Basic requires. The crate carries no base64 dependency; the
/// encoder is a dozen lines, mirroring the evidence protocol's
/// `base64url`.
fn basic64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | ((*b as u32) << (16 - 8 * i)));
        let take = chunk.len() + 1;
        for s in 0..take {
            out.push(ALPHABET[(n >> (18 - 6 * s)) as usize & 0x3f] as char);
        }
        out.extend(std::iter::repeat_n('=', 4 - take));
    }
    out
}

/// The comment body actually posted: the logical body plus the
/// reconciliation marker as an HTML comment — invisible when rendered,
/// exact-matchable as text.
fn comment_body(body: &str, marker: &str) -> String {
    format!("{body}\n\n<!-- {marker} -->")
}

fn marker_envelope(marker: &str) -> String {
    format!("<!-- {marker} -->")
}

impl GitHubApi for GhCliApi {
    fn viewer(&mut self) -> Result<Option<String>, ApiError> {
        let user = self.api("GET", "user", None)?;
        match user.get("login").and_then(|v| v.as_str()) {
            Some(login) => Ok(Some(login.to_string())),
            None => Err(ApiError::Unknown {
                reason: "gh api user: response missing login".into(),
            }),
        }
    }

    fn set_credential(&mut self, credential: Option<ResolvedCredential>) {
        self.credential = credential;
    }

    fn authenticate(
        &mut self,
        credential: &ResolvedCredential,
    ) -> Result<HostActorRef, CredentialError> {
        // `gh api user` under the candidate token — never the bound
        // credential and never `gh`'s ambient login — answers which
        // actor the resolved value acts as.
        let user = self
            .api_as("GET", "user", None, Some(credential))
            .map_err(|_| {
                CredentialError::unresolvable("the host denies or cannot verify the credential")
            })?;
        let login = user
            .get("login")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CredentialError::unresolvable("gh api user: response missing login"))?;
        let actor = HostActorId::new(login)
            .map_err(|_| CredentialError::unresolvable("gh api user: unparseable login"))?;
        Ok(HostActorRef {
            host: HostInstanceId::trusted(self.hostname.as_deref().unwrap_or("github.com")),
            actor,
        })
    }

    fn read_repository(&mut self, repository: &RepositoryRef) -> Result<Option<String>, ApiError> {
        let slug = Self::slug(repository)?;
        let repo = self.api("GET", &format!("repos/{slug}"), None)?;
        let default_branch = repo
            .get("default_branch")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::Unknown {
                reason: "repository response missing default_branch".into(),
            })?;
        self.read_branch(repository, default_branch)
    }

    fn read_permissions(
        &mut self,
        repository: &RepositoryRef,
    ) -> Result<RepositoryPermissions, ApiError> {
        let slug = Self::slug(repository)?;
        let repo = self.api("GET", &format!("repos/{slug}"), None)?;
        // Absent bits are not granted: only an explicit `true` in the
        // host's own permissions object authorizes a capability.
        let bit = |name: &str| {
            repo.pointer(&format!("/permissions/{name}"))
                .and_then(|v| v.as_bool())
                == Some(true)
        };
        Ok(RepositoryPermissions {
            push: bit("push"),
            pull: bit("pull"),
        })
    }

    fn read_branch(
        &mut self,
        repository: &RepositoryRef,
        branch: &str,
    ) -> Result<Option<String>, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_branch(branch) {
            return Err(ApiError::Refused {
                reason: format!("invalid branch name: {branch:?}"),
            });
        }
        let endpoint = format!("repos/{slug}/git/ref/heads/{branch}");
        match self.api_status("GET", &endpoint)? {
            Ok(value) => match value.pointer("/object/sha").and_then(|v| v.as_str()) {
                Some(sha) => Ok(Some(sha.to_string())),
                // A 200 without the ref object is a malformed
                // success, never proof the branch is absent.
                None => Err(ApiError::Unknown {
                    reason: format!("gh api {endpoint}: response missing object.sha"),
                }),
            },
            Err(404) => Ok(None),
            // A definite 4xx is a refusal, same as `classify_err`
            // applies everywhere else — only 404 means "absent".
            Err(status) if (400..500).contains(&status) => Err(ApiError::Refused {
                reason: format!("gh api {endpoint}: HTTP {status}"),
            }),
            Err(status) => Err(ApiError::Unknown {
                reason: format!("gh api {endpoint}: HTTP {status}"),
            }),
        }
    }

    fn write_ref(
        &mut self,
        repository: &RepositoryRef,
        branch: &str,
        new_head: &str,
        expected_prior: Option<&str>,
    ) -> Result<String, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_branch(branch) {
            return Err(ApiError::Refused {
                reason: format!("invalid branch name: {branch:?}"),
            });
        }
        if !valid_revision(new_head) {
            return Err(ApiError::Refused {
                reason: format!("invalid revision: {new_head:?}"),
            });
        }
        // The exact prior-ref guard: the current head must still equal
        // `expected_prior` before any write is issued.
        let actual = self.read_branch(repository, branch)?;
        if actual.as_deref() != expected_prior {
            return Err(ApiError::Refused {
                reason: "stale_head".into(),
            });
        }
        // Real git transport when an object source is configured: the
        // produced objects upload in the same server-side ref update,
        // so the write can never point the remote at an object it
        // lacks — the refs API's "Object does not exist" failure mode.
        if self.object_source.is_some() {
            return self.git_push_ref(&slug, branch, new_head, expected_prior);
        }
        let result = if actual.is_some() {
            self.api(
                "PATCH",
                &format!("repos/{slug}/git/refs/heads/{branch}"),
                Some(&serde_json::json!({
                    "sha": new_head,
                    // Server-side fast-forward enforcement: a head
                    // moved to a non-ancestor refuses here even if it
                    // raced our read.
                    "force": false,
                })),
            )
        } else {
            self.api(
                "POST",
                &format!("repos/{slug}/git/refs"),
                Some(&serde_json::json!({
                    "ref": format!("refs/heads/{branch}"),
                    "sha": new_head,
                })),
            )
        };
        match result {
            Ok(_) => Ok(new_head.to_string()),
            Err(ApiError::Refused { reason }) => {
                // A refused write can still mean the head moved under
                // us — re-read and report `stale_head` when the guard
                // is what actually failed.
                match self.read_branch(repository, branch) {
                    Ok(now) if now.as_deref() != expected_prior => Err(ApiError::Refused {
                        reason: "stale_head".into(),
                    }),
                    _ => Err(ApiError::Refused { reason }),
                }
            }
            Err(other) => Err(other),
        }
    }

    fn read_pull(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
    ) -> Result<RemotePull, ApiError> {
        let slug = Self::slug(repository)?;
        let number = self.pull_number(repository, change_id)?;
        let value = self.api("GET", &format!("repos/{slug}/pulls/{number}"), None)?;
        Self::remote_pull(&value)
    }

    fn open_pull(
        &mut self,
        repository: &RepositoryRef,
        source_branch: &str,
        target_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<RemotePull, ApiError> {
        let slug = Self::slug(repository)?;
        let value = self.api(
            "POST",
            &format!("repos/{slug}/pulls"),
            Some(&serde_json::json!({
                "title": title,
                // Same-repository head: the branch name alone.
                "head": source_branch,
                "base": target_branch,
                "body": body,
            })),
        )?;
        let pull = Self::remote_pull(&value)?;
        self.pull_numbers
            .insert(pull.id.clone(), (pull.display_number, slug));
        Ok(pull)
    }

    fn update_pull(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
        title: Option<&str>,
        body: Option<&str>,
    ) -> Result<RemotePull, ApiError> {
        let slug = Self::slug(repository)?;
        let number = self.pull_number(repository, change_id)?;
        let mut patch = serde_json::Map::new();
        if let Some(title) = title {
            patch.insert("title".into(), serde_json::json!(title));
        }
        if let Some(body) = body {
            patch.insert("body".into(), serde_json::json!(body));
        }
        let value = self.api(
            "PATCH",
            &format!("repos/{slug}/pulls/{number}"),
            Some(&serde_json::Value::Object(patch)),
        )?;
        Self::remote_pull(&value)
    }

    fn comment_on_pull(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
        marker: &str,
        body: &str,
    ) -> Result<RemoteComment, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_marker(marker) {
            return Err(ApiError::Refused {
                reason: format!("invalid comment marker: {marker:?}"),
            });
        }
        let number = self.pull_number(repository, change_id)?;
        let value = self.api(
            "POST",
            &format!("repos/{slug}/issues/{number}/comments"),
            Some(&serde_json::json!({
                "body": comment_body(body, marker),
            })),
        )?;
        let comment_id =
            value
                .get("id")
                .map(|v| v.to_string())
                .ok_or_else(|| ApiError::Unknown {
                    reason: "comment response missing id".into(),
                })?;
        Ok(RemoteComment {
            comment_id,
            body: value
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            marker: marker.to_string(),
        })
    }

    fn find_comment(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
        marker: &str,
    ) -> Result<Option<RemoteComment>, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_marker(marker) {
            return Err(ApiError::Refused {
                reason: format!("invalid comment marker: {marker:?}"),
            });
        }
        let number = self.pull_number(repository, change_id)?;
        let envelope = marker_envelope(marker);
        let comments = self.api_pages(&format!("repos/{slug}/issues/{number}/comments"), &[])?;
        Ok(comments
            .iter()
            .find(|comment| {
                comment
                    .get("body")
                    .and_then(|v| v.as_str())
                    .is_some_and(|body| body.contains(&envelope))
            })
            .map(|comment| RemoteComment {
                comment_id: comment.get("id").map(|v| v.to_string()).unwrap_or_default(),
                body: comment
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                marker: marker.to_string(),
            }))
    }

    fn list_pulls_on_branch(
        &mut self,
        repository: &RepositoryRef,
        source_branch: &str,
        head_sha: Option<&str>,
    ) -> Result<Vec<RemotePull>, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_branch(source_branch) {
            return Err(ApiError::Refused {
                reason: format!("invalid branch name: {source_branch:?}"),
            });
        }
        if let Some(sha) = head_sha
            && !valid_revision(sha)
        {
            return Err(ApiError::Refused {
                reason: format!("invalid revision: {sha:?}"),
            });
        }
        let owner = slug.split('/').next().unwrap_or_default();
        // Query fields ride `-f` so `gh` encodes them — the branch
        // name never hand-joins a query string.
        let head_filter = format!("{owner}:{source_branch}");
        let pulls = self.api_pages(
            &format!("repos/{slug}/pulls"),
            &[
                ("head", head_filter.as_str()),
                ("state", "all"),
                ("per_page", "100"),
            ],
        )?;
        pulls
            .iter()
            .filter(|pull| {
                head_sha.is_none_or(|sha| {
                    pull.pointer("/head/sha")
                        .and_then(|v| v.as_str())
                        .is_some_and(|head| head == sha)
                })
            })
            .map(Self::remote_pull)
            .collect()
    }

    fn list_open_pulls_on_base(
        &mut self,
        repository: &RepositoryRef,
        target_branch: &str,
    ) -> Result<Vec<RemotePull>, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_branch(target_branch) {
            return Err(ApiError::Refused {
                reason: format!("invalid target branch: {target_branch:?}"),
            });
        }
        let pulls = self.api_pages(
            &format!("repos/{slug}/pulls"),
            &[
                ("state", "open"),
                ("base", target_branch),
                ("per_page", "100"),
            ],
        )?;
        pulls
            .iter()
            .filter(|pull| {
                let base = pull.pointer("/base/ref").and_then(|v| v.as_str());
                base.is_none_or(|b| b == target_branch)
            })
            .map(Self::remote_pull)
            .collect()
    }

    fn list_open_pull_requests(
        &mut self,
        repository: &RepositoryRef,
    ) -> Result<Vec<RemotePull>, ApiError> {
        let slug = Self::slug(repository)?;
        let pulls = self.api_pages(
            &format!("repos/{slug}/pulls"),
            &[("state", "open"), ("per_page", "100")],
        )?;
        pulls.iter().map(Self::remote_pull).collect()
    }

    fn check_runs(
        &mut self,
        repository: &RepositoryRef,
        head_sha: &str,
    ) -> Result<Vec<RemoteCheckRun>, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_revision(head_sha) {
            return Err(ApiError::Refused {
                reason: format!("invalid revision: {head_sha:?}"),
            });
        }
        let pages = self.api_pages(
            &format!("repos/{slug}/commits/{head_sha}/check-runs?per_page=100"),
            &[],
        )?;
        // `check-runs` answers `{total_count, check_runs}` per page —
        // collect the member arrays.
        let mut runs = Vec::new();
        for page in &pages {
            if let Some(list) = page.get("check_runs").and_then(|v| v.as_array()) {
                runs.extend(list.iter().cloned());
            }
        }
        runs.iter()
            .map(|run| {
                let conclusion = match run.get("status").and_then(|v| v.as_str()) {
                    Some("completed") => match run.get("conclusion").and_then(|v| v.as_str()) {
                        Some("success" | "neutral" | "skipped") => CheckConclusion::Success,
                        _ => CheckConclusion::Failure,
                    },
                    _ => CheckConclusion::Pending,
                };
                Ok(RemoteCheckRun {
                    check_run_id: run.get("id").map(|v| v.to_string()).unwrap_or_default(),
                    name: run
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    head_sha: run
                        .get("head_sha")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    conclusion,
                    producer: run
                        .pointer("/app/slug")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                })
            })
            .collect()
    }

    fn reviews(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
    ) -> Result<Vec<RemoteReview>, ApiError> {
        let slug = Self::slug(repository)?;
        let number = self.pull_number(repository, change_id)?;
        let reviews = self.api_pages(&format!("repos/{slug}/pulls/{number}/reviews"), &[])?;
        reviews
            .iter()
            .map(|review| {
                Ok(RemoteReview {
                    review_id: review.get("id").map(|v| v.to_string()).unwrap_or_default(),
                    commit_sha: review
                        .get("commit_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    author: review
                        .pointer("/user/login")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    body: review
                        .get("body")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    changes_requested: review
                        .get("state")
                        .and_then(|v| v.as_str())
                        .is_some_and(|state| state == "CHANGES_REQUESTED"),
                })
            })
            .collect()
    }

    fn review_findings(
        &mut self,
        repository: &RepositoryRef,
        change_id: &ChangeRequestId,
    ) -> Result<Vec<RemoteReviewFinding>, ApiError> {
        let slug = Self::slug(repository)?;
        let number = self.pull_number(repository, change_id)?;
        // The commit a finding examined is its review's `commit_id` —
        // join through `pull_request_review_id`, the same binding the
        // in-memory contract double records.
        let reviews = self.api_pages(&format!("repos/{slug}/pulls/{number}/reviews"), &[])?;
        let review_commits: HashMap<String, String> = reviews
            .iter()
            .filter_map(|review| {
                let id = review.get("id")?.to_string();
                let commit = review.get("commit_id")?.as_str()?.to_string();
                Some((id, commit))
            })
            .collect();
        let comments = self.api_pages(&format!("repos/{slug}/pulls/{number}/comments"), &[])?;
        comments
            .iter()
            .map(|comment| {
                let review_id = comment
                    .get("pull_request_review_id")
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                Ok(RemoteReviewFinding {
                    finding_id: comment.get("id").map(|v| v.to_string()).unwrap_or_default(),
                    review_id: review_id.clone(),
                    commit_sha: review_commits
                        .get(&review_id)
                        .cloned()
                        .or_else(|| {
                            comment
                                .get("original_commit_id")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        })
                        .unwrap_or_default(),
                    body: comment
                        .get("body")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                })
            })
            .collect()
    }

    fn contains_revision(
        &mut self,
        repository: &RepositoryRef,
        ancestor: &str,
        descendant: &str,
    ) -> Result<bool, ApiError> {
        let slug = Self::slug(repository)?;
        if !valid_revision(ancestor) {
            return Err(ApiError::Refused {
                reason: format!("invalid revision: {ancestor:?}"),
            });
        }
        if !valid_revision(descendant) {
            return Err(ApiError::Refused {
                reason: format!("invalid revision: {descendant:?}"),
            });
        }
        let endpoint = format!("repos/{slug}/compare/{ancestor}...{descendant}");
        // A 404 is a definite answer, not a failed read: the remote
        // cannot place one of the revisions. For a produced commit
        // that is simply not pushed yet — the case the guarded write
        // exists for — "not an ancestor" is exactly right; the lease
        // on `expected_prior` is what makes the force write safe.
        // Anything else (5xx, a lost response, an unparseable body)
        // stays an error so the caller keeps the read indeterminate.
        let value = match self.api_status("GET", &endpoint)? {
            Ok(value) => value,
            Err(404) => return Ok(false),
            Err(status) if (400..500).contains(&status) => {
                return Err(ApiError::Refused {
                    reason: format!("gh api {endpoint}: HTTP {status}"),
                });
            }
            Err(status) => {
                return Err(ApiError::Unknown {
                    reason: format!("gh api {endpoint}: HTTP {status}"),
                });
            }
        };
        match value.get("status").and_then(|v| v.as_str()) {
            Some("ahead" | "identical") => Ok(true),
            Some("diverged" | "behind") => Ok(false),
            // A 200 without a decidable comparison status is a
            // malformed success, not a "not contained" — never let it
            // authorize the write.
            _ => Err(ApiError::Unknown {
                reason: format!("gh api {endpoint}: response missing comparison status"),
            }),
        }
    }

    fn read_issue(&mut self, issue: &IssueRef) -> Result<RemoteIssue, ApiError> {
        let slug = Self::slug(&issue.repository)?;
        let id = issue.issue.as_str();
        let number = id
            .parse::<u64>()
            .ok()
            .filter(|number| *number > 0 && number.to_string() == id)
            .ok_or_else(|| ApiError::Refused {
                reason: format!("issue id is not a positive decimal number: {id}"),
            })?;
        let endpoint = format!("repos/{slug}/issues/{number}");
        let value = self.api("GET", &endpoint, None)?;
        let malformed = |reason: &str| ApiError::Refused {
            reason: format!("gh api {endpoint}: malformed issue response: {reason}"),
        };
        let reported = value
            .get("number")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| malformed("missing or non-numeric number"))?;
        if reported != number {
            return Err(malformed(
                "response number does not match the requested issue",
            ));
        }
        let state = match value.get("state").and_then(|v| v.as_str()) {
            Some("open") => IssueState::Open,
            Some("closed") => IssueState::Closed,
            _ => return Err(malformed("state is not open or closed")),
        };
        let title = value
            .get("title")
            .and_then(|v| v.as_str())
            .ok_or_else(|| malformed("title is not a string"))?;
        let body = match value.get("body") {
            None | Some(serde_json::Value::Null) => "",
            Some(v) => v
                .as_str()
                .ok_or_else(|| malformed("body is not a string"))?,
        };
        let source_revision = value
            .get("updated_at")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| malformed("missing or empty updated_at"))?;
        Ok(RemoteIssue {
            source_revision: source_revision.to_string(),
            content_digest: workloop_selector::issue_content_digest(title, body),
            state,
            title: title.to_string(),
            body: body.to_string(),
        })
    }

    fn set_read_deadline(&mut self, deadline: Option<Instant>) {
        self.read_deadline = deadline;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header mapping is uniform and literal: every token class
    /// the credential surface can yield produces
    /// `Authorization: Basic <base64 of "x-access-token:<token>">` —
    /// the shape github.com's smart-HTTP endpoint requires (#420).
    /// The expected payloads are reproducible offline:
    /// `printf 'x-access-token:<token>' | base64`.
    #[test]
    fn push_authorization_is_basic_x_access_token_for_every_token_class() {
        for (token, expected) in [
            (
                "gho_test-token",
                "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hvX3Rlc3QtdG9rZW4=",
            ),
            (
                "ghs_installation-token",
                "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hzX2luc3RhbGxhdGlvbi10b2tlbg==",
            ),
            (
                "ghu_user-to-server",
                "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2h1X3VzZXItdG8tc2VydmVy",
            ),
            (
                "ghp_classic-pat",
                "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2hwX2NsYXNzaWMtcGF0",
            ),
            (
                "github_pat_fine-grained",
                "Authorization: Basic eC1hY2Nlc3MtdG9rZW46Z2l0aHViX3BhdF9maW5lLWdyYWluZWQ=",
            ),
        ] {
            assert_eq!(
                push_authorization(token).unwrap(),
                expected,
                "token {token}"
            );
        }
    }

    /// A credential that cannot ride one header line is a definite
    /// refusal before any git spawn — the explicit reason replaces
    /// what would otherwise be a bare remote 401.
    #[test]
    fn push_authorization_refuses_values_that_corrupt_the_header() {
        for token in [
            "",
            "gho_has space",
            "gho_has\ttab",
            "gho_has\nnewline",
            "gho_has\rcarriage",
            "gho_null\0byte",
            "gho_non-ascii-é",
        ] {
            assert!(
                matches!(push_authorization(token), Err(ApiError::Refused { .. })),
                "token {token:?} must refuse"
            );
        }
    }

    /// Standard-alphabet base64 with padding — the RFC 4648 test
    /// vectors, including both remainders.
    #[test]
    fn basic64_matches_the_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(basic64(input.as_bytes()), expected);
        }
    }

    /// #526: `spawn_with_retry` retries only `ETXTBSY` and only while
    /// its delay still fits the deadline. The injected spawn closure
    /// is the production seam — `run_as`/`run_plain` hand it
    /// `|| command.spawn()` — so the fabricated error stream
    /// exercises the loop itself, not a copy of it.
    #[cfg(unix)]
    #[test]
    fn spawn_with_retry_succeeds_after_a_transient_etxtbsy() {
        let mut attempts = 0u32;
        let mut child = spawn_with_retry(
            || {
                attempts += 1;
                if attempts <= 2 {
                    Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
                } else {
                    Command::new("true").spawn()
                }
            },
            Instant::now() + Duration::from_secs(5),
        )
        .expect("a transient ETXTBSY must be retried through to success");
        assert_eq!(attempts, 3, "two failures then the retried spawn");
        assert!(child.wait().unwrap().success());
    }

    /// A non-ETXTBSY spawn error is not retried: it surfaces on the
    /// first attempt, and an ETXTBSY that outlives the retry budget
    /// surfaces as the last spawn error — never swallowed, never
    /// reclassified.
    #[cfg(unix)]
    #[test]
    fn spawn_with_retry_surfaces_other_errors_and_a_spent_budget() {
        let mut attempts = 0u32;
        let err = spawn_with_retry(
            || {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
            },
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(attempts, 1, "ENOENT is not the retried transient");
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));

        let mut attempts = 0u32;
        let err = spawn_with_retry(
            || {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            },
            Instant::now() + Duration::from_secs(60),
        )
        .unwrap_err();
        assert_eq!(
            attempts,
            ETXTBSY_RETRIES + 1,
            "the initial spawn plus every granted retry"
        );
        assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
    }

    /// When the delay would cross the call's deadline no retry
    /// fires — a retry may spend the budget, never extend it.
    #[cfg(unix)]
    #[test]
    fn spawn_with_retry_never_sleeps_past_the_deadline() {
        let mut attempts = 0u32;
        let err = spawn_with_retry(
            || {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
            },
            // A deadline closer than one retry delay.
            Instant::now() + Duration::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(attempts, 1, "no retry fits inside the deadline");
        assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
    }

    /// #526 follow-up: the flush grace spends the call's own budget —
    /// a reader that never reaches EOF is abandoned at the deadline,
    /// not at the two-second cap, and a deadline already spent ends
    /// the grace immediately. The shared anchor across the
    /// spawn-and-wait composition is pinned below by
    /// `spawn_retries_spend_the_wait_budget_under_the_same_deadline`.
    #[test]
    fn flush_readers_never_waits_past_the_call_deadline() {
        let stuck: JoinHandle<()> = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(60));
        });
        let start = Instant::now();
        flush_readers(&[&stuck], Instant::now());
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "a spent deadline ends the grace immediately"
        );

        let stuck: JoinHandle<()> = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(60));
        });
        let start = Instant::now();
        flush_readers(&[&stuck], Instant::now() + Duration::from_millis(100));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "the grace ends at the deadline, not the two-second cap: {elapsed:?}"
        );
    }

    /// INV-002: an exit the deadline already covers is not a
    /// completed call — the spent budget leaves no drain window, so a
    /// status observed after the anchor classifies the same as a
    /// still-running child: `Unknown`, never an answer.
    #[cfg(unix)]
    #[test]
    fn wait_bounded_reports_a_past_deadline_exit_as_unknown() {
        let mut child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let result = GhCliApi::new().wait_bounded(child, Instant::now(), "test");
        let Err(err) = result else {
            panic!("a deadline already spent never presents an exit status")
        };
        assert!(
            matches!(err, ApiError::Unknown { .. }),
            "a deadline already spent never presents an exit status: {err:?}"
        );
    }

    /// INV-001: a returned output is only an answer when both drains
    /// observed EOF inside the budget. A descendant holding the
    /// child's pipe open leaves the tail unproven — the call reports
    /// `Unknown` rather than presenting the retained prefix as the
    /// response, and detaches at the deadline instead of waiting out
    /// the straggler.
    #[cfg(unix)]
    #[test]
    fn wait_bounded_refuses_output_whose_stream_never_reached_eof() {
        let child = Command::new("sh")
            .args(["-c", "echo done; sleep 5 &"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(400);
        let start = Instant::now();
        let result = GhCliApi::new().wait_bounded(child, deadline, "test");
        let Err(ApiError::Unknown { reason }) = result else {
            panic!("an open stream leaves the output unproven")
        };
        assert!(
            reason.contains("streams did not close"),
            "the completeness gate rejects the unproven stream: {reason}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the unproven stream detaches at the deadline, not on EOF"
        );
    }

    /// INV-001: a drained-past-cap stream is a retained prefix, not
    /// the response — the overflow flag keeps the completeness gate
    /// from presenting it as one, while the reader still consumed
    /// the whole stream to EOF.
    #[test]
    fn spawn_drain_flags_bytes_drained_past_the_cap() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let eof = Arc::new(AtomicBool::new(false));
        let overflow = Arc::new(AtomicBool::new(false));
        let reader = spawn_drain(
            Some(std::io::Cursor::new(b"0123456789abcdef".to_vec())),
            4,
            &buf,
            &eof,
            &overflow,
        );
        reader.join().unwrap();
        assert!(eof.load(Ordering::SeqCst), "the stream reached EOF");
        assert!(
            overflow.load(Ordering::SeqCst),
            "bytes drained past the cap mark the capture a prefix"
        );
        assert_eq!(buffer_string(&buf), "0123", "only the cap is retained");
    }

    /// INV-001: the completeness gate rejects a cap-truncated stream
    /// even when it reached EOF inside the deadline — a retained
    /// prefix is never the call's answer. The explicit-cap seam keeps
    /// the test inside the real `wait_bounded` path.
    #[cfg(unix)]
    #[test]
    fn wait_bounded_refuses_output_drained_past_the_cap() {
        let child = Command::new("sh")
            .args(["-c", "echo 0123456789"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let result = GhCliApi::new().wait_bounded_with_cap(
            child,
            Instant::now() + Duration::from_secs(5),
            "test",
            4,
        );
        let Err(ApiError::Unknown { reason }) = result else {
            panic!("a cap-truncated stream is a prefix, not the response")
        };
        assert!(
            reason.contains("exceeded the capture cap"),
            "the completeness gate rejects the truncated stream: {reason}"
        );
    }

    /// INV-003: spawn retries spend the *same* call budget the wait
    /// enforces — the deadline is anchored once, not re-anchored after
    /// spawn success. The injected spawn consumes ~400ms of the call
    /// before a child exists (two refused execves plus a slow
    /// successful spawn — execve itself can take real time, and the
    /// budget it spends is the call's, same as the retry delays); a
    /// wait re-anchored at spawn success would return ~400ms past the
    /// shared deadline. The deterministic counterpart to the
    /// transport-level repro, which needed a held write fd released
    /// mid-call — a scheduling race the injection seam removes.
    #[cfg(unix)]
    #[test]
    fn spawn_retries_spend_the_wait_budget_under_the_same_deadline() {
        const DEADLINE_MS: u64 = 1000;
        let start = Instant::now();
        let deadline = start + Duration::from_millis(DEADLINE_MS);
        let mut attempts = 0u32;
        let child = spawn_with_retry(
            || {
                attempts += 1;
                if attempts <= 2 {
                    Err(std::io::Error::from_raw_os_error(libc::ETXTBSY))
                } else {
                    // A slow successful spawn — the budget execve
                    // spends is the call's, same as the retry delays.
                    std::thread::sleep(Duration::from_millis(350));
                    Command::new("sh")
                        .args(["-c", "sleep 30"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                }
            },
            deadline,
        )
        .expect("the retried spawn succeeds inside the deadline");
        assert_eq!(attempts, 3, "two refused execves then the slow spawn");
        let result = GhCliApi::new().wait_bounded(child, deadline, "test");
        let elapsed = start.elapsed();
        let Err(err) = result else {
            panic!("the child is killed when the shared deadline lands")
        };
        assert!(
            matches!(err, ApiError::Unknown { .. }),
            "the child is killed when the shared deadline lands: {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(DEADLINE_MS - 100),
            "the wait ran to the shared deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(DEADLINE_MS + 200),
            "a re-anchored wait would return ~400ms past the anchor: {elapsed:?}"
        );
    }
}
