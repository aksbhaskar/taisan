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
        // Keep the last `max` bytes — step forward to a UTF-8 char
        // boundary so multi-byte text is never mid-sliced.
        let mut idx = text.len() - max;
        while !text.is_char_boundary(idx) {
            idx += 1;
        }
        text[idx..].to_string()
    }
    pub fn status_text(&self) -> String {
        match self.code {
            Some(c) => format!("exit {c}"),
            None => "signal".into(),
        }
    }
}

/// Run `argv0` + `args` with `extra_env` overlaid on the sanitized
/// ambient environment (never inherited), bounded by `timeout`.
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
    // Never inherit: a deny-listed name in the shim's own environment
    // must not ride into any child (INV-001). The sanitized ambient set
    // is the base; `extra_env` overlays it.
    cmd.env_clear();
    for (k, v) in ambient_env_sanitized() {
        cmd.env(k, v);
    }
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
                // Drain to EOF even past the capture cap: closing the
                // read end early would EPIPE-kill a verbose child.
                let mut left = out_cap + 8192;
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if left > 0 {
                                if tx.send((tag, chunk[..n].to_vec())).is_err() {
                                    return;
                                }
                                left = left.saturating_sub(n);
                            }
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

// ----------------------------------------------------------------------
// tests
// ----------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// FIND-002: a deny-listed name in the shim's own environment must
    /// not reach a spawned child — env_clear + sanitized base, never
    /// inheritance.
    #[cfg(unix)]
    #[test]
    fn child_env_never_inherits_denied_names() {
        unsafe {
            std::env::set_var("GOOGLE_APPLICATION_CREDENTIALS", "/leak/me.json");
            std::env::set_var("GH_TOKEN", "leaktok");
        }
        let out = run(
            &["/usr/bin/env".to_string()],
            &[],
            &[],
            Duration::from_secs(5),
            64 * 1024,
        )
        .unwrap();
        unsafe {
            std::env::remove_var("GOOGLE_APPLICATION_CREDENTIALS");
            std::env::remove_var("GH_TOKEN");
        }
        assert!(out.success);
        let text = out.stdout_text();
        assert!(!text.contains("GOOGLE_APPLICATION_CREDENTIALS"));
        assert!(!text.contains("GH_TOKEN"));
        // And the sanitized base still carries PATH so tools resolve.
        assert!(text.contains("PATH="));
    }

    /// FIND-003: a child writing past out_cap must drain to EOF, never
    /// die on EPIPE.
    #[cfg(unix)]
    #[test]
    fn oversized_child_output_drains_without_killing() {
        let out = run(
            &["/bin/sh".to_string()],
            &[
                "-c".into(),
                "head -c 65536 /dev/zero | tr '\\0' 'x'; exit 0".into(),
            ],
            &[],
            Duration::from_secs(10),
            0,
        )
        .unwrap();
        assert!(out.success);
        assert!(out.stdout.is_empty());
    }

    /// Shadow-review F2: tail bounds bytes, never chars — multi-byte
    /// text trims on a UTF-8 boundary and stays inside `max` bytes.
    #[test]
    fn tail_bounds_bytes_on_char_boundaries() {
        let out = Outcome {
            success: true,
            code: Some(0),
            stdout: "xyz".as_bytes().to_vec(),
            stderr: "マルチバイト".as_bytes().to_vec(), // 18 bytes
            timed_out: false,
        };
        // 21 bytes total; byte 11 lands mid-バ so the boundary steps
        // forward — the tail keeps the newest end inside `max`.
        let tail = out.tail(10);
        assert!(tail.len() <= 10);
        assert_eq!(tail, "イトxyz");
    }
}
