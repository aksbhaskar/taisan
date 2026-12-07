//! Shared bounded verification-command mechanics (`docs/v0.3.md`
//! §14.5). The coordinator-side `handoff::verify` path and the
//! endpoint-side verifier binary (`#383`) run the same primitive: an
//! argv under a bounded wall clock, output to a log file rather than
//! a pipe, a process-group kill on timeout, and a bounded tail read
//! back. Both sides derive the same honest evidence vocabulary —
//! `Pass`/`Fail` from an exit code, `Inconclusive` for everything
//! else; an invented exit code is never evidence.

use std::io::{Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use workloop_core::domain::{VerificationOutcome, canonical_json, sha256_hex};
use workloop_core::ports::WorkerEnv;

use crate::spawn_retry::spawn_with_retry;

pub enum VerificationRun {
    Finished(std::process::ExitStatus),
    TimedOut,
    SpawnFailed(std::io::Error),
    /// A typed pre-launch refusal — missing toolchain/cache, a
    /// containment-gate refusal, an unavailable proxy, or a failed
    /// toolchain preflight. Recorded `Inconclusive` like every other
    /// non-run outcome; the reason is the durable evidence.
    Refused(String),
}

/// Run `argv` with a bounded wall clock under the caller-built
/// environment. Output goes to `log_path`, not a pipe — a runner that
/// writes more than the pipe buffer would block on write and never
/// finish (the captured tail is read back after the child settles). A
/// timed-out runner is killed and recorded `Inconclusive`; a
/// signal-killed runner is `Inconclusive` too — an invented exit code
/// is not evidence.
pub fn run_verification_command(
    argv: &[String],
    cwd: &Path,
    log_path: &Path,
    env: &WorkerEnv,
    timeout: Duration,
) -> VerificationRun {
    let Some(program) = argv.first() else {
        return VerificationRun::SpawnFailed(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty verification argv",
        ));
    };
    let log = match std::fs::File::create(log_path) {
        Ok(f) => f,
        Err(e) => return VerificationRun::SpawnFailed(e),
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(e) => return VerificationRun::SpawnFailed(e),
    };
    // Anchored before the spawn: a retried `ETXTBSY` spends the
    // runner's own wall clock.
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(program);
    command
        .args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env.vars.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        // Own process group so a timeout kill reaches grandchildren
        // the runner spawned — the same containment the supervisor's
        // own spawn applies.
        .process_group(0);
    let mut child = match spawn_with_retry(&mut command, Some(deadline)) {
        Ok(child) => child,
        Err(e) => return VerificationRun::SpawnFailed(e),
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return VerificationRun::Finished(status),
            Ok(None) if Instant::now() >= deadline => {
                // The runner is its group leader: a group SIGKILL
                // reaps every descendant it spawned, then the leader
                // itself is reaped through the handle.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                return VerificationRun::TimedOut;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return VerificationRun::SpawnFailed(e),
        }
    }
}

/// Read back only the bounded tail of a verification log — never the
/// whole file: a large writer must not size the caller's memory.
pub fn read_log_tail(log_path: &Path, output_cap: u64) -> String {
    match std::fs::File::open(log_path) {
        Ok(f) => {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let mut r = std::io::BufReader::new(f);
            let _ = r.seek(SeekFrom::Start(len.saturating_sub(output_cap)));
            let mut bytes = Vec::new();
            let _ = r.take(output_cap).read_to_end(&mut bytes);
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Err(_) => String::new(),
    }
}

/// The honest `(outcome, output)` a settled [`VerificationRun`]
/// yields: `Pass`/`Fail` from a real exit code, `Inconclusive` for a
/// signal kill, timeout, spawn failure, or typed refusal — each with
/// the bounded captured tail as evidence.
pub fn settle_outcome(
    run: VerificationRun,
    captured: &str,
    timeout: Duration,
) -> (VerificationOutcome, String) {
    match run {
        VerificationRun::Finished(status) => (
            match status.code() {
                Some(0) => VerificationOutcome::Pass,
                Some(_) => VerificationOutcome::Fail,
                // A signal-killed runner is incomplete, never a
                // fabricated exit code.
                None => VerificationOutcome::Inconclusive,
            },
            captured.to_string(),
        ),
        VerificationRun::TimedOut => (
            VerificationOutcome::Inconclusive,
            format!("runner exceeded {}s\n{captured}", timeout.as_secs()),
        ),
        VerificationRun::SpawnFailed(e) => {
            (VerificationOutcome::Inconclusive, format!("spawn: {e}"))
        }
        VerificationRun::Refused(reason) => (VerificationOutcome::Inconclusive, reason),
    }
}

/// Bounded content digest of one toolchain/cache path for the
/// environment identity: a file hashes its bytes (capped); a
/// directory hashes a sorted manifest of member names, kinds, sizes,
/// and mtimes — enough that an edit re-identifies the environment
/// without hashing unbounded trees.
pub fn verification_path_digest(path: &Path) -> Result<String, std::io::Error> {
    const MAX_FILE: u64 = 1024 * 1024;
    const MAX_ENTRIES: usize = 4096;
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.is_file() {
        let file = std::fs::File::open(path)?;
        let mut buf = Vec::new();
        file.take(MAX_FILE).read_to_end(&mut buf)?;
        return Ok(sha256_hex("verification-path-file-v1", &buf));
    }
    if !metadata.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a file or directory",
        ));
    }
    let mut manifest = Vec::new();
    collect_path_manifest(path, path, &mut manifest, MAX_ENTRIES)?;
    manifest.sort();
    Ok(sha256_hex(
        "verification-path-dir-v1",
        &canonical_json(&serde_json::json!(manifest)),
    ))
}

fn collect_path_manifest(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    budget: usize,
) -> Result<(), std::io::Error> {
    if out.len() >= budget {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        if out.len() >= budget {
            break;
        }
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let metadata = entry.metadata()?;
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if metadata.is_dir() {
            out.push(format!("dir:{rel}:{mtime}"));
            collect_path_manifest(root, &path, out, budget)?;
        } else if metadata.is_file() {
            out.push(format!("file:{rel}:{}:{mtime}", metadata.len()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::spawn_retry::{ETXTBSY_RETRIES, ETXTBSY_RETRY_DELAY, hold_program_busy};

    /// #530: the runner's retry gate reads the runner's own wall
    /// clock. Without the deadline a permanently busy program would
    /// spend the whole retry count (250 ms); under a 60 ms timeout the
    /// refusal has to arrive well inside that.
    #[test]
    fn a_busy_verification_program_is_refused_inside_the_timeout() {
        let dir = std::env::temp_dir().join(format!("verify-cmd-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("verify.sh");
        std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(_hold) = hold_program_busy(&program) else {
            return;
        };
        let started = Instant::now();
        let run = run_verification_command(
            &[program.display().to_string()],
            &dir,
            &dir.join("verify.log"),
            &WorkerEnv::default(),
            Duration::from_millis(60),
        );
        let refused = started.elapsed();
        match run {
            VerificationRun::SpawnFailed(e) => {
                assert_eq!(e.raw_os_error(), Some(libc::ETXTBSY));
            }
            _ => panic!("a program held open for writing cannot start"),
        }
        assert!(
            refused < ETXTBSY_RETRIES * ETXTBSY_RETRY_DELAY,
            "the retry stopped at the runner's timeout, not at the retry count: {refused:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
