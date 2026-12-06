//! Bounded child-process execution: spawn with an explicit env,
//! capture stdout/stderr under byte caps, and kill the child's process
//! group on timeout. No shell, no stdin protocol — mirrors the
//! reference adapter's run discipline.

use std::{
    env,
    io::Read,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(50);
/// Grace between SIGTERM and SIGKILL on the child process group.
const KILL_GRACE: Duration = Duration::from_secs(3);

pub struct Outcome {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

impl Outcome {
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
    /// A bounded tail of stderr+stdout for the runtime log — evidence
    /// text, never echoed into report reason members.
    pub fn tail(&self, max: usize) -> String {
        let text = format!("{}{}", self.stderr_text(), self.stdout_text());
        let text = text.trim();
        if text.len() <= max {
            return text.to_string();
        }
        // Keep the tail — mid-string slicing would panic on a non-ASCII
        // char boundary, so count chars.
        let skip = text.chars().count() - max;
        text.chars().skip(skip).collect()
    }
    pub fn status_text(&self) -> String {
        match self.code {
            Some(c) => format!("exit {c}"),
            None => "signal".into(),
        }
    }
}

/// Run `argv0` + `args` with `extra_env` merged onto the ambient
/// environment, bounded by `timeout`.
pub fn run(
    argv0: &[String],
    args: &[String],
    extra_env: &[(String, String)],
    timeout: Duration,
    out_cap: usize,
) -> Result<Outcome, String> {
    run_inner(
        argv0,
        args,
        extra_env,
        Some(Instant::now() + timeout),
        out_cap,
    )
}

/// Same, bounded by an absolute deadline (request deadline semantics).
pub fn run_with_env_deadline(
    argv0: &[String],
    args: &[String],
    extra_env: &[(String, String)],
    deadline: Option<Instant>,
    out_cap: usize,
) -> Result<Outcome, String> {
    run_inner(argv0, args, extra_env, deadline, out_cap)
}

fn run_inner(
    argv0: &[String],
    args: &[String],
    extra_env: &[(String, String)],
    deadline: Option<Instant>,
    out_cap: usize,
) -> Result<Outcome, String> {
    if argv0.is_empty() {
        return Err("empty argv".into());
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(Outcome {
            success: false,
            code: None,
            stdout: vec![],
            stderr: vec![],
            timed_out: true,
        });
    }
    let mut cmd = Command::new(&argv0[0]);
    cmd.args(&argv0[1..])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    // The child leads its own process group so the kill covers
    // descendants the tool itself spawns.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", argv0[0]))?;

    // Drain both pipes on reader threads: a child flooding past pipe
    // capacity would otherwise deadlock against the wait loop, and a
    // descendant holding a pipe open must not suspend collection.
    let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
    let mut pipes: Vec<(u8, Box<dyn Read + Send>)> = Vec::new();
    if let Some(p) = child.stdout.take() {
        pipes.push((0, Box::new(p)));
    }
    if let Some(p) = child.stderr.take() {
        pipes.push((1, Box::new(p)));
    }
    for (tag, mut pipe) in pipes {
        let tx = tx.clone();
        {
            thread::spawn(move || {
                let mut left = out_cap + 8192;
                let mut chunk = [0u8; 8192];
                while left > 0 {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if tx.send((tag, chunk[..n].to_vec())).is_err() {
                                return;
                            }
                            left = left.saturating_sub(n);
                        }
                    }
                }
            });
        }
    }
    drop(tx);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {}
            Err(e) => return Err(format!("wait: {e}")),
        }
        if let Some(d) = deadline
            && Instant::now() >= d
        {
            timed_out = true;
            kill_tree(&mut child);
            break child.try_wait().ok().flatten();
        }
        match rx.recv_timeout(POLL) {
            Ok((0, b)) => {
                if stdout.len() < out_cap {
                    stdout.extend_from_slice(&b);
                }
            }
            Ok((_, b)) => {
                if stderr.len() < out_cap {
                    stderr.extend_from_slice(&b);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(Some(s)) = child.try_wait() {
                    break Some(s);
                }
            }
        }
    };
    // Drain whatever the readers already buffered (bounded post-exit
    // grace so bytes in flight are not lost).
    let drain_until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < drain_until {
        match rx.try_recv() {
            Ok((0, b)) => {
                if stdout.len() < out_cap {
                    stdout.extend_from_slice(&b);
                }
            }
            Ok((_, b)) => {
                if stderr.len() < out_cap {
                    stderr.extend_from_slice(&b);
                }
            }
            Err(mpsc::TryRecvError::Empty) => thread::sleep(POLL),
            Err(mpsc::TryRecvError::Disconnected) => break,
        }
    }
    stdout.truncate(out_cap);
    stderr.truncate(out_cap);
    let code = status.and_then(|s| s.code());
    Ok(Outcome {
        success: status.map(|s| s.success()).unwrap_or(false),
        code,
        stdout,
        stderr,
        timed_out,
    })
}

fn kill_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        unsafe {
            libc::kill(-pid, libc::SIGTERM);
        }
        let until = Instant::now() + KILL_GRACE;
        while Instant::now() < until {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(POLL);
        }
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let _ = child.wait();
}

/// The ambient contained environment minus every credential-bearing
/// name this shim consumes or mints — the delegate child's env. The
/// staged secrets live only in the runtime-auth file (never env), so
/// this filter is belt on top of the supervisor's allowlist, stripping
/// anything a delegated role must not observe.
pub fn ambient_env_sanitized() -> Vec<(String, String)> {
    const DENY: &[&str] = &[
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_CONFIG_DIR",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_APPLICATION_CREDENTIALS_JSON",
        "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
        "CLOUDSDK_CONFIG",
        "CW_COORD_ROOT",
        "CWCTL_CLOUD_TRANSPORT",
        "CWCTL_CLOUD_FAKE_ROOT",
        "CW_REVIEW_GCP_PROJECT",
        "CW_REVIEW_REGION",
        "CW_REVIEW_JOB",
        "CW_REVIEW_BUNDLE_URI",
        "CW_REVIEW_RESULTS_URI",
        "CW_REVIEW_GH_APP_KEY",
        "CW_REVIEW_GH_APP_ID",
        "CW_REVIEW_GH_SECRET",
        "CW_REVIEW_GH_INSTALLATION_ID",
    ];
    env::vars()
        .filter(|(k, _)| !DENY.contains(&k.as_str()))
        .collect()
}
