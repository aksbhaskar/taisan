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
/// Bound on the retained end-of-stream diagnostic window.
const TAIL_CAP: usize = 16 * 1024;
/// Grace between SIGTERM and SIGKILL on the child process group.
const KILL_GRACE: Duration = Duration::from_secs(3);

pub struct Outcome {
    pub success: bool,
    pub code: Option<i32>,
    /// The first `out_cap` bytes — the parse surface.
    pub stdout: Vec<u8>,
    /// The actual end of each stream (bounded) — the diagnostic tail
    /// `tail()` reports; for output under `TAIL_CAP` these equal the
    /// full streams.
    pub stdout_tail: Vec<u8>,
    pub stderr_tail: Vec<u8>,
    pub timed_out: bool,
}

impl Outcome {
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    /// A bounded tail of stderr+stdout for the runtime log — the real
    /// end of the child's output (the head-bounded parse buffers
    /// truncate at `out_cap`), evidence text never echoed into report
    /// reason members.
    pub fn tail(&self, max: usize) -> String {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&self.stderr_tail),
            String::from_utf8_lossy(&self.stdout_tail)
        );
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
            stdout_tail: vec![],
            stderr_tail: vec![],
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
                // Forwarded bytes stay bounded (`left`); the tail ring
                // always holds the last TAIL_CAP bytes read so the
                // process can report the real end of the stream.
                let mut left = out_cap + 8192;
                let mut tail: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => {
                            let _ = tx.send((tag | 2, tail));
                            return;
                        }
                        Ok(n) => {
                            let b = &chunk[..n];
                            if b.len() >= TAIL_CAP {
                                tail.clear();
                                tail.extend_from_slice(&b[b.len() - TAIL_CAP..]);
                            } else {
                                let over = (tail.len() + b.len()).saturating_sub(TAIL_CAP);
                                if over > 0 {
                                    tail.drain(..over.min(tail.len()));
                                }
                                tail.extend_from_slice(b);
                            }
                            if left > 0 {
                                if tx.send((tag, b.to_vec())).is_err() {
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
    let mut stdout_tail = Vec::new();
    let mut stderr_tail = Vec::new();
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
            Ok((2, b)) => stdout_tail = b,
            Ok((3, b)) => stderr_tail = b,
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(Some(s)) = child.try_wait() {
                    break Some(s);
                }
                // Both pipes closed but the child still runs —
                // recv_timeout would return Disconnected instantly,
                // so poll on the cadence instead of spinning.
                thread::sleep(POLL);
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
            Ok((2, b)) => stdout_tail = b,
            Ok((3, b)) => stderr_tail = b,
            Ok(_) => {}
            Err(mpsc::TryRecvError::Empty) => thread::sleep(POLL),
            Err(mpsc::TryRecvError::Disconnected) => break,
        }
    }
    stdout.truncate(out_cap);
    let code = status.and_then(|s| s.code());
    Ok(Outcome {
        success: status.map(|s| s.success()).unwrap_or(false),
        code,
        stdout,
        stdout_tail,
        stderr_tail,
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
                break;
            }
            thread::sleep(POLL);
        }
        // Escalate on the process GROUP unconditionally: a descendant
        // that ignored SIGTERM outlives the direct child's exit and
        // would keep writing out/ — ESRCH on an already-gone group is
        // fine (the command-provider group-kill rule).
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
    // Prefix classes match the documented deny surface — an
    // enumerated list leaks every new name in a class (e.g.
    // `CLOUDSDK_AUTH_ACCESS_TOKEN`, future `CW_REVIEW_GH_*` names).
    // Explicit child env is overlaid after this baseline, so denying
    // a class here never blocks the shim's own forwarding channels.
    const DENY_PREFIX: &[&str] = &["GH_", "GITHUB_", "CLOUDSDK_", "CW_", "CWCTL_"];
    const DENY: &[&str] = &[
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_APPLICATION_CREDENTIALS_JSON",
    ];
    env::vars()
        .filter(|(k, _)| {
            !DENY.contains(&k.as_str()) && !DENY_PREFIX.iter().any(|p| k.starts_with(p))
        })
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
            // Prefix-class members not on any enumerated list must be
            // denied too — the documented deny classes are prefix-wide.
            std::env::set_var("CLOUDSDK_AUTH_ACCESS_TOKEN", "leaktok2");
            std::env::set_var("GH_HOST", "evil.example");
            std::env::set_var("CW_REVIEW_GH_FUTURE", "x");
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
            std::env::remove_var("CLOUDSDK_AUTH_ACCESS_TOKEN");
            std::env::remove_var("GH_HOST");
            std::env::remove_var("CW_REVIEW_GH_FUTURE");
        }
        assert!(out.success);
        let text = out.stdout_text();
        assert!(!text.contains("GOOGLE_APPLICATION_CREDENTIALS"));
        assert!(!text.contains("GH_TOKEN"));
        assert!(!text.contains("CLOUDSDK_AUTH_ACCESS_TOKEN"));
        assert!(!text.contains("GH_HOST"));
        assert!(!text.contains("CW_REVIEW_GH_FUTURE"));
        // And the sanitized base still carries PATH so tools resolve.
        assert!(text.contains("PATH="));
    }

    /// FIND-040: a process-group member that ignores SIGTERM is
    /// SIGKILLed even when the direct child reaps early — otherwise it
    /// outlives the shim and keeps writing.
    #[cfg(unix)]
    #[test]
    fn kill_escalates_to_the_whole_process_group() {
        let dir = std::env::temp_dir().join(format!("proc-grp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pidfile = dir.join("grandchild.pid");
        // inner: ignores TERM, records its pid, sleeps forever
        let inner = dir.join("inner.sh");
        std::fs::write(
            &inner,
            format!(
                "trap '' TERM\necho $$ > {}\nexec sleep 30\n",
                pidfile.display()
            ),
        )
        .unwrap();
        // outer: spawns the inner in the same group and waits on TERM
        let outer = dir.join("outer.sh");
        std::fs::write(&outer, format!("sh {} &\nwait\n", inner.display())).unwrap();
        let out = run(
            &["sh".to_string(), outer.to_string_lossy().into_owned()],
            &[],
            &[],
            Duration::from_secs(1),
            64 * 1024,
        )
        .unwrap();
        assert!(out.timed_out);
        // The grandchild ignored TERM but the group escalated to KILL.
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("grandchild wrote its pid before the deadline")
            .trim()
            .parse()
            .unwrap();
        let alive = unsafe { libc::kill(pid, 0) };
        assert_eq!(alive, -1, "grandchild {pid} must not survive");
        let _ = std::fs::remove_dir_all(&dir);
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
            stdout_tail: "xyz".as_bytes().to_vec(),
            stderr_tail: "マルチバイト".as_bytes().to_vec(),
            timed_out: false,
        };
        // 21 bytes total; byte 11 lands mid-バ so the boundary steps
        // forward — the tail keeps the newest end inside `max`.
        let tail = out.tail(10);
        assert!(tail.len() <= 10);
        assert_eq!(tail, "イトxyz");
    }

    /// R5-F3: `tail()` reports the real end of the stream — the
    /// head-bounded parse buffer truncates at out_cap, the tail
    /// window holds the actual last bytes.
    #[cfg(unix)]
    #[test]
    fn tail_reports_the_end_of_oversized_output() {
        let out = run(
            &["/bin/sh".to_string()],
            &[
                "-c".into(),
                "head -c 65536 /dev/zero | tr '\\0' 'x'; printf 'FINAL-MARKER'".into(),
            ],
            &[],
            Duration::from_secs(10),
            1024,
        )
        .unwrap();
        assert!(out.success);
        assert_eq!(out.stdout.len(), 1024); // head-bounded parse surface
        assert!(out.tail(64).ends_with("FINAL-MARKER"));
    }
}
