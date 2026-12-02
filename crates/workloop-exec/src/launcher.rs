//! One durable thread performs every supervised `spawn`
//! (`ProcessControlPort::spawn`).
//!
//! A contained launch's bwrap argv carries `--die-with-parent`, which
//! the kernel implements as `PR_SET_PDEATHSIG` — and the parent-death
//! signal is *thread*-scoped: it fires when the thread that created
//! the child exits, not when the parent process dies. The callers of
//! `spawn` are threads that end right after dispatch (an executor
//! session handler, a dispatch pass), so a fork on the calling thread
//! SIGKILLs every contained worker that outlives its op (#569). All
//! launches therefore run on a single thread that lives for the
//! supervising process's own lifetime: the flag binds the sandbox to
//! the process — "the sandbox does not survive the supervisor-spawned
//! leader" (`docs/worker-protocol.md`) — never to an op thread.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, Sender, channel};

/// Why a job could not produce its result. Split by what the caller
/// may conclude: `NotRun` proves the job never executed; `Panicked`
/// means it ran and died partway through — any side effects are
/// unknown.
#[derive(Debug)]
pub(crate) enum RunError {
    /// The launcher thread could not be created or the job channel is
    /// broken — the job definitely never ran.
    NotRun(String),
    /// The job panicked on the launcher thread.
    Panicked,
}

/// The reply payload for a panicking job: the launcher thread must
/// survive — its death would SIGKILL every contained launch at once —
/// so a panic is caught and reported, never propagated.
struct Panicked;

struct Job {
    work: Box<dyn FnOnce() -> Box<dyn Any + Send> + Send>,
    reply: Sender<Box<dyn Any + Send>>,
}

fn launcher() -> Result<&'static Sender<Job>, &'static str> {
    static LAUNCHER: OnceLock<Result<Sender<Job>, String>> = OnceLock::new();
    LAUNCHER
        .get_or_init(|| {
            let (tx, rx) = channel::<Job>();
            std::thread::Builder::new()
                .name("workloop-launcher".into())
                .spawn(move || serve(rx))
                .map(|_| tx)
                .map_err(|e| format!("spawn the launcher thread: {e}"))
        })
        .as_ref()
        .map_err(String::as_str)
}

fn serve(rx: Receiver<Job>) {
    // `recv` fails only when every sender is gone — the sender lives
    // in the `OnceLock` above for the process's whole life, so this
    // thread exits only when the process does. That is the lifetime
    // `--die-with-parent` needs: children it forks die with the
    // supervising process, never with an op thread.
    while let Ok(job) = rx.recv() {
        let payload = match catch_unwind(AssertUnwindSafe(job.work)) {
            Ok(payload) => payload,
            Err(_) => Box::new(Panicked) as Box<dyn Any + Send>,
        };
        let _ = job.reply.send(payload);
    }
}

/// Run `work` on the durable launcher thread and return its result.
/// `NotRun` means the job never executed; `Panicked` means it did and
/// failed partway — the caller turns each into the honest arm of its
/// own `Refused`/`Unknown` vocabulary.
pub(crate) fn run<T, F>(work: F) -> Result<T, RunError>
where
    T: Any + Send,
    F: FnOnce() -> T + Send + 'static,
{
    let tx = launcher().map_err(|reason| RunError::NotRun(reason.to_string()))?;
    let (reply, wait) = channel::<Box<dyn Any + Send>>();
    tx.send(Job {
        work: Box::new(move || Box::new(work()) as Box<dyn Any + Send>),
        reply,
    })
    .map_err(|_| RunError::NotRun("the launcher thread is gone".into()))?;
    let payload = wait
        .recv()
        .map_err(|_| RunError::NotRun("the launcher thread is gone".into()))?;
    payload
        .downcast::<T>()
        .map(|boxed| *boxed)
        .map_err(|_| RunError::Panicked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// The thread that runs spawn jobs is neither the caller's thread
    /// nor a per-call thread: it is one durable thread that outlives
    /// every caller — the lifetime `--die-with-parent` must bind to
    /// for a sandbox to survive past its op (#569).
    #[test]
    fn jobs_run_on_one_thread_that_outlives_callers() {
        let caller = thread::current().id();
        let on_launcher = run(|| thread::current().id()).unwrap();
        assert_ne!(on_launcher, caller);
        // A job submitted from a thread that then exits still ran on
        // the same durable thread — the fork site survives the op.
        let from_dead_caller = thread::spawn(|| run(|| thread::current().id()).unwrap())
            .join()
            .unwrap();
        assert_eq!(from_dead_caller, on_launcher);
        let again = run(|| thread::current().id()).unwrap();
        assert_eq!(again, on_launcher);
    }

    /// Concurrent callers each get their own job's reply — replies are
    /// never crossed or lost.
    #[test]
    fn concurrent_jobs_each_get_their_own_reply() {
        let mut handles = Vec::new();
        for i in 0..8u32 {
            handles.push(thread::spawn(move || run(move || i * 10).unwrap()));
        }
        for (i, handle) in handles.into_iter().enumerate() {
            assert_eq!(handle.join().unwrap(), (i as u32) * 10);
        }
    }

    /// A panicking job reports `Panicked` and the launcher keeps
    /// serving — its death would SIGKILL every contained launch at
    /// once.
    #[test]
    fn a_panicking_job_faults_the_reply_and_the_thread_survives() {
        let err = run(|| -> u8 { panic!("boom") }).unwrap_err();
        assert!(matches!(err, RunError::Panicked));
        assert_eq!(run(|| 7u8).unwrap(), 7);
    }
}
