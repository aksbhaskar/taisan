//! The one bounded `ETXTBSY` spawn retry every direct `Command::spawn`
//! in this crate goes through (#530).
//!
//! `execve` refuses `ETXTBSY` while any process holds the program
//! file open for writing — a just-written script whose fd a sibling
//! fork inherited, or a binary mid-deploy. The transient clears in
//! milliseconds, so a short bounded retry clears it in place rather
//! than classifying a phantom launch failure; a genuinely busy
//! program still surfaces once the budget is spent.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// Spawn retries granted on `ETXTBSY`, and the pause before each one:
/// at most `ETXTBSY_RETRIES * ETXTBSY_RETRY_DELAY` (250ms) of waiting
/// per spawn, with or without a caller deadline.
pub(crate) const ETXTBSY_RETRIES: u32 = 10;
pub(crate) const ETXTBSY_RETRY_DELAY: Duration = Duration::from_millis(25);

/// `cmd.spawn()` with the retry above. With a `deadline` a retry
/// fires only while its delay still fits inside it, so the retry
/// spends the call's own bound and never extends it; `None` is for a
/// spawn with no wall-clock bound of its own, which the retry count
/// alone bounds. Every other spawn error — and the `ETXTBSY` left
/// when the budget is spent — returns to the caller unchanged, on the
/// attempt that produced it.
pub(crate) fn spawn_with_retry(
    cmd: &mut Command,
    deadline: Option<Instant>,
) -> std::io::Result<Child> {
    retry_etxtbsy(|| cmd.spawn(), deadline)
}

fn retry_etxtbsy<T>(
    mut spawn: impl FnMut() -> std::io::Result<T>,
    deadline: Option<Instant>,
) -> std::io::Result<T> {
    let mut retries = ETXTBSY_RETRIES;
    loop {
        match spawn() {
            Err(error)
                if error.raw_os_error() == Some(libc::ETXTBSY)
                    && retries > 0
                    && deadline.is_none_or(|d| Instant::now() + ETXTBSY_RETRY_DELAY < d) =>
            {
                retries -= 1;
                std::thread::sleep(ETXTBSY_RETRY_DELAY);
            }
            result => return result,
        }
    }
}

/// Hold `path` open for writing so every `execve` of its inode fails
/// `ETXTBSY` until the returned fd is dropped. `None` means this
/// platform does not refuse the exec (macOS runs a script through its
/// interpreter), so there is nothing for a test to retry through.
#[cfg(test)]
pub(crate) fn hold_program_busy(path: &std::path::Path) -> Option<std::fs::File> {
    let hold = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    let probe = Command::new(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    match probe {
        Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => Some(hold),
        Err(_) => None,
        Ok(mut child) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn etxtbsy() -> std::io::Error {
        std::io::Error::from_raw_os_error(libc::ETXTBSY)
    }

    #[test]
    fn a_transient_etxtbsy_is_retried_through_to_success() {
        for deadline in [None, Some(Instant::now() + Duration::from_secs(30))] {
            let mut attempts = 0;
            let value = retry_etxtbsy(
                || {
                    attempts += 1;
                    if attempts <= 3 {
                        Err(etxtbsy())
                    } else {
                        Ok(attempts)
                    }
                },
                deadline,
            )
            .expect("a transient ETXTBSY must be retried through to success");
            assert_eq!(value, 4, "three refusals, then the spawn that succeeded");
        }
    }

    #[test]
    fn other_errors_surface_on_the_first_attempt() {
        let mut attempts = 0;
        let err = retry_etxtbsy(
            || -> std::io::Result<()> {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::ENOENT))
            },
            None,
        )
        .unwrap_err();
        assert_eq!(attempts, 1, "a non-ETXTBSY error is never retried");
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn a_spent_budget_surfaces_the_etxtbsy() {
        for deadline in [None, Some(Instant::now() + Duration::from_secs(30))] {
            let mut attempts = 0;
            let started = Instant::now();
            let err = retry_etxtbsy(
                || -> std::io::Result<()> {
                    attempts += 1;
                    Err(etxtbsy())
                },
                deadline,
            )
            .unwrap_err();
            assert_eq!(attempts, ETXTBSY_RETRIES + 1);
            assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
            assert!(started.elapsed() >= ETXTBSY_RETRIES * ETXTBSY_RETRY_DELAY);
        }
    }

    #[test]
    fn a_retry_never_sleeps_past_the_deadline() {
        let mut attempts = 0;
        let err = retry_etxtbsy(
            || -> std::io::Result<()> {
                attempts += 1;
                Err(etxtbsy())
            },
            Some(Instant::now() + ETXTBSY_RETRY_DELAY / 2),
        )
        .unwrap_err();
        assert_eq!(
            attempts, 1,
            "a delay that does not fit the deadline is not taken"
        );
        assert_eq!(err.raw_os_error(), Some(libc::ETXTBSY));
    }
}
