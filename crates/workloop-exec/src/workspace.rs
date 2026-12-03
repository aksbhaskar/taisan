use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use workloop_core::domain::*;
use workloop_core::identity::RepositoryRef;
use workloop_core::ports::WorkerEnv;
use workloop_core::store::{Store, StoreError, TxView};
use workloop_core::worker_v2::{FixOrigin, TaskBody, WorkerRequestV2};

use crate::bounded::{self, ExchangeBounds, ExchangeError};
use crate::handoff::{self, HandoffLayout};
use crate::isolation;
use crate::self_effect::{self, SELF_EFFECT_DIR};

#[derive(Debug, Clone)]
pub struct RepositorySource {
    pub repository: RepositoryRef,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedWorkspace {
    pub path: PathBuf,
    pub branch: String,
    pub base: String,
    pub head: String,
    pub request_digest: String,
}

#[derive(Debug)]
pub enum PreparationError {
    Store(StoreError),
    InvalidRequest { detail: String },
    RepositoryMismatch { detail: String },
    MissingBase { detail: String },
    InvalidPredecessor { detail: String },
    ReservationConflict { detail: String },
    ActiveWriter { detail: String },
    WorkspaceConflict { detail: String },
    Io(std::io::Error),
    Git { detail: String },
}

impl std::fmt::Display for PreparationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::InvalidRequest { detail } => write!(f, "invalid request: {detail}"),
            Self::RepositoryMismatch { detail } => {
                write!(f, "repository mismatch: {detail}")
            }
            Self::MissingBase { detail } => write!(f, "missing base: {detail}"),
            Self::InvalidPredecessor { detail } => {
                write!(f, "invalid predecessor: {detail}")
            }
            Self::ReservationConflict { detail } => {
                write!(f, "reservation conflict: {detail}")
            }
            Self::ActiveWriter { detail } => write!(f, "active writer: {detail}"),
            Self::WorkspaceConflict { detail } => {
                write!(f, "workspace conflict: {detail}")
            }
            Self::Io(e) => write!(f, "{e}"),
            Self::Git { detail } => write!(f, "git failure: {detail}"),
        }
    }
}

impl std::error::Error for PreparationError {}

impl From<StoreError> for PreparationError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<std::io::Error> for PreparationError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

const GIT_TIMEOUT: Duration = Duration::from_secs(120);

const GIT_BOUNDS: ExchangeBounds = ExchangeBounds {
    max_stdin: 0,
    max_stdout: 4 * 1024 * 1024,
    max_stderr: 16 * 1024,
};

fn git_env() -> WorkerEnv {
    WorkerEnv {
        vars: vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
            ("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()),
            ("GIT_TERMINAL_PROMPT".into(), "0".into()),
            ("GIT_ALLOW_PROTOCOL".into(), "file".into()),
            ("GIT_NO_REPLACE_OBJECTS".into(), "1".into()),
            ("GIT_CONFIG_COUNT".into(), "2".into()),
            ("GIT_CONFIG_KEY_0".into(), "credential.helper".into()),
            ("GIT_CONFIG_VALUE_0".into(), String::new()),
            (
                "GIT_CONFIG_KEY_1".into(),
                "uploadpack.allowAnySHA1InWant".into(),
            ),
            ("GIT_CONFIG_VALUE_1".into(), "true".into()),
        ],
    }
}

const GIT_CONFIG_ARGS: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "credential.helper=",
    "protocol.allow=never",
    "protocol.file.allow=always",
    "core.alternateRefsCommand=/bin/false",
];

fn bounded_run(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<(String, Option<i32>), PreparationError> {
    let detail = |reason: &str| PreparationError::Git {
        detail: format!("git invocation: {reason}"),
    };
    match bounded::exchange(argv, cwd, &git_env(), &[], &GIT_BOUNDS, timeout) {
        Ok(out) => Ok((
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            out.exit_code,
        )),
        Err(ExchangeError::Exit { exit_code }) => Ok((String::new(), exit_code)),
        Err(ExchangeError::Launch { .. }) => Err(detail("could not launch")),
        Err(ExchangeError::Deadline { .. }) => Err(detail("timed out")),
        Err(ExchangeError::OutputOverflow) => Err(detail("output overflow")),
        Err(ExchangeError::StderrOverflow) => Err(detail("stderr overflow")),
        Err(ExchangeError::Unknown { .. }) => Err(detail("uncertain outcome")),
    }
}

fn git_run(dir: &Path, args: &[&str]) -> Result<(String, Option<i32>), PreparationError> {
    let mut argv: Vec<String> = vec![
        "git".into(),
        "-C".into(),
        dir.to_string_lossy().into_owned(),
    ];
    for kv in GIT_CONFIG_ARGS {
        argv.push("-c".into());
        argv.push((*kv).into());
    }
    argv.extend(args.iter().map(|a| (*a).to_string()));
    bounded_run(&argv, dir, GIT_TIMEOUT)
}

pub(crate) fn git(dir: &Path, args: &[&str]) -> Result<String, PreparationError> {
    let (stdout, code) = git_run(dir, args)?;
    if code != Some(0) {
        return Err(PreparationError::Git {
            detail: format!("git {} failed", args.first().copied().unwrap_or("")),
        });
    }
    Ok(stdout)
}

fn is_ancestor(dir: &Path, base: &str, produced: &str) -> Result<bool, PreparationError> {
    let (_, code) = git_run(dir, &["merge-base", "--is-ancestor", base, produced])?;
    match code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(PreparationError::Git {
            detail: "merge-base --is-ancestor failed".into(),
        }),
    }
}

/// The source repository's current `HEAD` commit — the base a fresh
/// Coding workspace pins at dispatch-materialization time. Read under
/// the same scrubbed git environment every other supervisor-side git
/// call uses; the result is a commit id the durable request body then
/// freezes, never a live re-read at launch.
pub(crate) fn git_head(dir: &Path) -> Result<String, PreparationError> {
    git(dir, &["rev-parse", "HEAD"])
}

fn is_hex_sha1(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_component(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('.')
        && !s.ends_with(".lock")
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn valid_ref_components(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.split('/').all(valid_component)
}

fn check_ref(dir: &Path, reference: &str) -> Result<(), PreparationError> {
    let (_, code) = git_run(dir, &["check-ref-format", reference])?;
    if code == Some(0) {
        Ok(())
    } else {
        Err(PreparationError::InvalidRequest {
            detail: "identifier does not form a valid git ref".into(),
        })
    }
}

fn control_area(workspace_root: &Path) -> PathBuf {
    workspace_root.join(".prepare")
}

fn lock_path(control: &Path, work_id: &str) -> PathBuf {
    control.join(format!("{}.lock", isolation::sanitize_key(work_id)))
}

fn receipt_path(control: &Path, work_id: &str) -> PathBuf {
    control.join(format!("{}.receipt.json", isolation::sanitize_key(work_id)))
}

#[derive(Clone)]
struct Receipt {
    request_digest: String,
    work_id: String,
    host: String,
    repository: String,
    branch: String,
    base: String,
    head: String,
}

impl Receipt {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "request_digest": self.request_digest,
            "work_id": self.work_id,
            "repository": {"host": self.host, "repository": self.repository},
            "branch": self.branch,
            "base": self.base,
            "head": self.head,
        })
    }

    fn parse(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        let get = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let repo = |k: &str| {
            v.get("repository")
                .and_then(|r| r.get(k))
                .and_then(|x| x.as_str())
                .map(str::to_string)
        };
        Some(Self {
            request_digest: get("request_digest")?,
            work_id: get("work_id")?,
            host: repo("host")?,
            repository: repo("repository")?,
            branch: get("branch")?,
            base: get("base")?,
            head: get("head")?,
        })
    }
}

#[derive(Clone, Copy)]
struct ReceiptStamp<'a> {
    authority: &'a workloop_core::provenance::SelfEffectAuthority,
    execution_id: &'a ExecutionId,
    invocation_id: &'a InvocationId,
}

fn write_receipt(
    control: &Path,
    work_id: &str,
    receipt: &Receipt,
    stamp: Option<ReceiptStamp<'_>>,
) -> Result<(), PreparationError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = control.join(format!(
        ".receipt-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let bytes = receipt.to_json().to_string().into_bytes();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(PreparationError::Io)?;
        f.write_all(&bytes).map_err(PreparationError::Io)?;
        f.sync_all().map_err(PreparationError::Io)?;
    }
    // A stamp only ever binds the receipt bytes durable at the receipt
    // path: drop any stamp naming earlier bytes before the new receipt
    // lands, commit the receipt, then stamp what is on disk. A crash
    // anywhere in this sequence leaves an honest unverifiable hold —
    // never a stamp asserting bytes the disk does not hold.
    let stamp_dir = control.join(SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{work_id}/receipt");
    self_effect::remove_stamp(&stamp_dir, &subject);
    if let Err(error) = std::fs::rename(&tmp, receipt_path(control, work_id)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PreparationError::Io(error));
    }
    fsync_dir(control)?;
    if let Some(stamp) = stamp {
        let digest = sha256_hex("self-effect-workspace-receipt-v1", &bytes);
        self_effect::stamp_effect(
            &stamp_dir,
            stamp.authority,
            stamp.execution_id,
            stamp.invocation_id,
            &subject,
            &digest,
        )
        .map_err(|error| PreparationError::Io(std::io::Error::other(error.to_string())))?;
    }
    Ok(())
}

/// Re-stamp a reused receipt whose self-effect marker never landed,
/// does not verify, or binds different bytes — the convergence the
/// commit-then-stamp order cannot reach on a no-write path. A stamp
/// already *verifiably* binding the durable receipt bytes stays — the
/// reuse path only serves this request's own pin, so re-minting what
/// already binds would just churn the same attribution. A stamp that
/// fails verification — wrong key, bad MAC, or an embedded
/// subject/digest that does not name this receipt — is never kept on
/// the strength of a coincidental field match; it is re-stamped under
/// the lane authority.
fn ensure_receipt_stamp(
    control: &Path,
    work_id: &str,
    receipt_bytes: &[u8],
    stamp: Option<ReceiptStamp<'_>>,
) -> Result<(), PreparationError> {
    let Some(stamp) = stamp else { return Ok(()) };
    let stamp_dir = control.join(SELF_EFFECT_DIR);
    let subject = format!("workspace:ws-{work_id}/receipt");
    let digest = sha256_hex("self-effect-workspace-receipt-v1", receipt_bytes);
    let io = |error: self_effect::SelfEffectError| {
        PreparationError::Io(std::io::Error::other(error.to_string()))
    };
    match self_effect::read_stamp(&stamp_dir, &subject).map_err(io)? {
        Some(existing)
            if existing.subject == subject
                && existing.effect_digest == digest
                && stamp.authority.verify_mac(&existing).is_ok() =>
        {
            Ok(())
        }
        _ => self_effect::stamp_effect(
            &stamp_dir,
            stamp.authority,
            stamp.execution_id,
            stamp.invocation_id,
            &subject,
            &digest,
        )
        .map(|_| ())
        .map_err(io),
    }
}

fn rename_noreplace(from: &Path, to: &Path) -> Result<(), PreparationError> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let src = std::ffi::CString::new(from.as_os_str().as_bytes())
            .map_err(|_| PreparationError::Io(std::io::Error::other("invalid path")))?;
        let dst = std::ffi::CString::new(to.as_os_str().as_bytes())
            .map_err(|_| PreparationError::Io(std::io::Error::other("invalid path")))?;
        let rc = unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), libc::RENAME_EXCL) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || e.raw_os_error() == Some(libc::EEXIST)
                {
                    PreparationError::WorkspaceConflict {
                        detail: "workspace path appeared during preparation".into(),
                    }
                } else {
                    PreparationError::Io(e)
                },
            );
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let src = std::ffi::CString::new(from.as_os_str().as_bytes())
            .map_err(|_| PreparationError::Io(std::io::Error::other("invalid path")))?;
        let dst = std::ffi::CString::new(to.as_os_str().as_bytes())
            .map_err(|_| PreparationError::Io(std::io::Error::other("invalid path")))?;
        let rc = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                src.as_ptr(),
                libc::AT_FDCWD,
                dst.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(libc::EEXIST) {
                PreparationError::WorkspaceConflict {
                    detail: "workspace path appeared during preparation".into(),
                }
            } else {
                PreparationError::Io(e)
            });
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        if to.symlink_metadata().is_ok() {
            return Err(PreparationError::WorkspaceConflict {
                detail: "workspace path appeared during preparation".into(),
            });
        }
        std::fs::rename(from, to).map_err(PreparationError::Io)
    }
}

fn fsync_dir(path: &Path) -> Result<(), PreparationError> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(PreparationError::Io)
}

/// Preserved-workspace bound: each Work keeps at most this many
/// archived trees — enough history to inspect the last few failures,
/// bounded so repeated dirty retries cannot grow `.archive` without
/// limit. The newest entries always win; eviction removes the oldest.
const MAX_PRESERVED_WORKSPACES: usize = 4;

/// The bounded preserved-tree archive for one managed workspace:
/// `<workspace_root>/.archive/ws-<work_id>`. The single derivation
/// the writer (`archive_preserved_tree`), the handoff export reader,
/// and `release_archive` share — a naming change must not strand one
/// side of the contract.
pub fn work_archive_dir(workspace_root: &Path, work_id: &str) -> PathBuf {
    workspace_root
        .join(".archive")
        .join(format!("ws-{work_id}"))
}

/// Move the preserved tree at `<workspace_root>/<workspace_id>` aside
/// as evidence under `.archive/<workspace_id>/`, retaining at most the
/// newest `MAX_PRESERVED_WORKSPACES` entries per Work. A successor
/// request calls this when the live tree no longer matches its pins —
/// the expected state `artifact_recovery` leaves behind — so the retry
/// lane rebuilds at a clean pin instead of refusing. The rename is
/// atomic and same-filesystem (the archive lives under the same
/// workspace root); `rename_noreplace` never clobbers an earlier
/// archive, so a name collision retries a fresh name rather than
/// overwriting evidence. Eviction runs before the rename so the new
/// entry always fits the bound; an eviction failure is a typed fault,
/// never a silent cap violation.
fn archive_preserved_tree(
    workspace_root: &Path,
    work_id: &str,
    request_digest: &str,
) -> Result<(), PreparationError> {
    let archive_root = workspace_root.join(".archive");
    match std::fs::symlink_metadata(&archive_root) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(PreparationError::WorkspaceConflict {
                    detail: "archive area is not a plain directory".into(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PreparationError::Io(e)),
    }
    let work_archive = work_archive_dir(workspace_root, work_id);
    match std::fs::symlink_metadata(&work_archive) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(PreparationError::WorkspaceConflict {
                    detail: "work archive area is not a plain directory".into(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&work_archive).map_err(PreparationError::Io)?;
        }
        Err(e) => return Err(PreparationError::Io(e)),
    }
    // The bound governs our own preserved trees only: a foreign
    // occupier — an unknown writer's file or a planted symlink — is
    // evidence, never something eviction may remove or trip on.
    let mut entries: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&work_archive).map_err(PreparationError::Io)? {
        let entry = entry.map_err(PreparationError::Io)?;
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("preserved-") && file_type.is_dir() {
            entries.push(name);
        }
    }
    // `preserved-<nanos>-*` names sort chronologically, so eviction
    // always removes the oldest retained evidence first.
    entries.sort();
    while entries.len() >= MAX_PRESERVED_WORKSPACES {
        let oldest = entries.remove(0);
        std::fs::remove_dir_all(work_archive.join(&oldest)).map_err(PreparationError::Io)?;
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let short_digest: String = request_digest.chars().take(16).collect();
    let final_path = workspace_root.join(format!("ws-{work_id}"));
    for _ in 0..MAX_PRESERVED_WORKSPACES {
        let name = format!(
            "preserved-{nanos:020}-{:06}-{short_digest}",
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        match rename_noreplace(&final_path, &work_archive.join(&name)) {
            Ok(()) => return fsync_dir(&work_archive),
            Err(PreparationError::WorkspaceConflict { .. }) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(PreparationError::WorkspaceConflict {
        detail: "archive name collision".into(),
    })
}

/// The generated-residue set preparation owns in `.git/info/exclude`:
/// interpreter caches a worker runtime drops into the tree it ran in
/// (`python3 -m unittest` leaves `__pycache__/` and `*.pyc`/`*.pyo` at
/// every tested package). They are by-products of the toolchain, never
/// declared worker output and never real WIP, so the cleanliness gate
/// excludes them by name — the bytes stay on disk, nothing is deleted.
const RESIDUE_EXCLUDE_PATTERNS: &[&str] = &["__pycache__/", "*.pyc", "*.pyo"];

/// Append any missing residue patterns to `.git/info/exclude`.
/// Idempotent, non-destructive, and committed the same way a receipt
/// is: O_NOFOLLOW read of the existing list, O_NOFOLLOW create of a
/// tmp file, rename, dir fsync. Callers run it only where the `.git`
/// tree is known safe — after `verify_git_dir_safe` on a reused tree,
/// or on a staging tree `git init` just produced.
pub fn seed_residue_excludes(git_dir: &Path) -> std::io::Result<()> {
    use std::io::{Read, Write};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let info = git_dir.join("info");
    std::fs::create_dir_all(&info)?;
    let exclude = info.join("exclude");
    // Bytes, not text: an existing exclude with non-UTF-8 content stays
    // byte-preserved — refusing a reusable tree over its encoding would
    // be a new failure mode preparation never had before.
    let mut content = Vec::new();
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&exclude)
    {
        Ok(mut f) => {
            f.read_to_end(&mut content)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let missing: Vec<&str> = RESIDUE_EXCLUDE_PATTERNS
        .iter()
        .copied()
        .filter(|pattern| {
            !content
                .split(|byte| *byte == b'\n')
                .any(|line| line == pattern.as_bytes())
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    if !content.is_empty() && !content.ends_with(b"\n") {
        content.push(b'\n');
    }
    for pattern in missing {
        content.extend_from_slice(pattern.as_bytes());
        content.push(b'\n');
    }
    let tmp = info.join(format!(
        ".exclude-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(&content)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &exclude)?;
    std::fs::File::open(&info).and_then(|f| f.sync_all())
}

fn read_receipt(control: &Path, work_id: &str) -> Result<Option<Receipt>, PreparationError> {
    let path = receipt_path(control, work_id);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PreparationError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(PreparationError::WorkspaceConflict {
            detail: "receipt path is a symlink".into(),
        });
    }
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return Err(PreparationError::WorkspaceConflict {
            detail: "receipt is not a bounded regular file".into(),
        });
    }
    let raw = std::fs::read_to_string(&path).map_err(PreparationError::Io)?;
    Receipt::parse(&raw)
        .map(Some)
        .ok_or_else(|| PreparationError::WorkspaceConflict {
            detail: "receipt is unreadable".into(),
        })
}

fn acquire_flock(path: &Path) -> Result<std::fs::File, PreparationError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(PreparationError::WorkspaceConflict {
                detail: "lock path is a symlink".into(),
            });
        }
        _ => {}
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                PreparationError::WorkspaceConflict {
                    detail: "lock path is a symlink".into(),
                }
            } else {
                PreparationError::Io(e)
            }
        })?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            PreparationError::WorkspaceConflict {
                detail: "another preparer holds the workspace lock".into(),
            }
        } else {
            PreparationError::Io(e)
        });
    }
    Ok(file)
}

const GIT_CONFIG_ALLOWLIST: &[&str] = &[
    "core.repositoryformatversion",
    "core.filemode",
    "core.bare",
    "core.logallrefupdates",
    "core.ignorecase",
    "core.precomposeunicode",
    "user.name",
    "user.email",
];

fn no_symlink_tree(dir: &Path, depth: u32) -> Result<bool, PreparationError> {
    if depth > 32 {
        return Ok(false);
    }
    for entry in std::fs::read_dir(dir).map_err(PreparationError::Io)? {
        let entry = entry.map_err(PreparationError::Io)?;
        let ft = std::fs::symlink_metadata(entry.path())
            .map_err(PreparationError::Io)?
            .file_type();
        if ft.is_symlink() || !(ft.is_dir() || ft.is_file()) {
            return Ok(false);
        }
        if ft.is_dir() && !no_symlink_tree(&entry.path(), depth + 1)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn verify_git_dir_safe(git_dir: &Path) -> Result<(), PreparationError> {
    let conflict = |detail: &str| PreparationError::WorkspaceConflict {
        detail: detail.to_string(),
    };
    if !no_symlink_tree(git_dir, 0)? {
        return Err(conflict(".git contains a symlink"));
    }
    for name in ["commondir", "gitdir"] {
        if git_dir.join(name).exists() {
            return Err(conflict(".git carries control redirection"));
        }
    }
    if git_dir.join("objects/info/alternates").exists() {
        return Err(conflict("object alternates present"));
    }
    let config = git_dir.join("config");
    match std::fs::symlink_metadata(&config) {
        Ok(m) => {
            if !m.is_file() || m.len() > 64 * 1024 {
                return Err(conflict(".git config is not a bounded regular file"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(PreparationError::Io(e)),
    }
    let listed = git(
        git_dir.parent().unwrap_or(git_dir),
        &[
            "config",
            "--file",
            &config.to_string_lossy(),
            "--no-includes",
            "--null",
            "--list",
        ],
    )
    .map_err(|_| conflict(".git config could not be parsed safely"))?;
    for entry in listed.split('\0') {
        if entry.is_empty() {
            continue;
        }
        let key = entry.split('\n').next().unwrap_or("").to_lowercase();
        if !GIT_CONFIG_ALLOWLIST.contains(&key.as_str()) {
            return Err(conflict(
                ".git config carries keys outside the inert allowlist",
            ));
        }
    }
    Ok(())
}

/// A declared artifact path rendered in `status --porcelain` form —
/// plain `/`-joined components. `.` segments normalize away (git
/// reports the same canonical name), while an absolute or
/// parent-traversing declaration produces `None`: a path porcelain can
/// never report inside the repo is never tolerated.
pub(crate) fn declared_porcelain_path(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(part) => parts.push(part.to_str()?.to_owned()),
            // A leading `./` survives component normalization; it still
            // names the same in-tree path `workspace.join` resolves.
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// The reused-tree invariant: branch, HEAD pin, base anchor, and a
/// porcelain-clean tree — with two exceptions. A writer's durable
/// Invocation declares the artifacts it must produce (`artifact.json`
/// at the workspace root by default); an untracked file at exactly a
/// declared workspace-relative path is expected output the previous
/// round left behind, not WIP, and is tolerated. And interpreter
/// caches the toolchain dropped (`__pycache__/`, `*.pyc`, `*.pyo`)
/// are normalized into `.git/info/exclude` — preserved, never deleted —
/// so residue alone never presents as dirt. Anything else — a
/// modified, staged, or deleted tracked file, or an untracked path the
/// Invocation never declared — refuses exactly as before.
fn verify_existing(
    final_path: &Path,
    branch: &str,
    base: &str,
    head: &str,
    declared: &[RequiredArtifact],
) -> Result<(), PreparationError> {
    let conflict = |detail: &str| PreparationError::WorkspaceConflict {
        detail: detail.to_string(),
    };
    let meta = std::fs::symlink_metadata(final_path).map_err(PreparationError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(conflict("workspace path is a symlink"));
    }
    if !meta.is_dir() {
        return Err(conflict("workspace path is not a directory"));
    }
    let git_dir = final_path.join(".git");
    let gmeta = std::fs::symlink_metadata(&git_dir).map_err(PreparationError::Io)?;
    if gmeta.file_type().is_symlink() {
        return Err(conflict(".git is a symlink"));
    }
    if !gmeta.is_dir() {
        return Err(conflict(".git is not a standalone directory"));
    }
    verify_git_dir_safe(&git_dir)?;
    if git(final_path, &["symbolic-ref", "--short", "HEAD"])? != branch {
        return Err(conflict("checked-out branch differs"));
    }
    if git(final_path, &["rev-parse", "--verify", "HEAD"])? != head {
        return Err(conflict("HEAD differs from the recorded pin"));
    }
    if git(
        final_path,
        &["rev-parse", "--verify", "refs/heads/taisan-base"],
    )? != base
    {
        return Err(conflict("base anchor differs"));
    }
    // Normalize generated toolchain residue into the exclude file only
    // after the pin checks proved this is this request's workspace —
    // a wrong tree refuses before it is ever written to.
    seed_residue_excludes(&git_dir).map_err(PreparationError::Io)?;
    // `-z` gives unquoted NUL-terminated v1 records and
    // `--untracked-files=all` lists every untracked file rather than a
    // collapsed `dir/` entry, so a declared artifact nested in a
    // fresh directory is checked on its own name.
    let status = git(
        final_path,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    for record in status.split_terminator('\0') {
        let Some(path) = record.strip_prefix("?? ") else {
            return Err(conflict("workspace is not clean"));
        };
        if !declared
            .iter()
            .any(|a| declared_porcelain_path(&a.path).as_deref() == Some(path))
        {
            return Err(conflict("workspace is not clean"));
        }
    }
    Ok(())
}

/// How the request's produced-artifact pin resolves its objects: an
/// acknowledged handoff ref in the installation's artifact
/// repository, or — for an adopted Work (#382) — the raw head commit
/// already in the configured source mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PredecessorGate {
    Handoff {
        artifact_id: String,
        repo: PathBuf,
    },
    /// The `adopted/` provenance row's produced commit is fetched by
    /// object id from `source`, never by artifact ref.
    SourceObject,
}

struct Gate {
    request: WorkerRequestV2,
    work: Work,
    branch: String,
    workspace_id: String,
    base: String,
    head: String,
    predecessor: Option<PredecessorGate>,
    /// A conflict-repair Fix binds the post-merge target revision the
    /// worker must merge; it exists only in the configured source
    /// repo, never in the handoff bare.
    conflict_target: Option<String>,
    /// The required-artifact set the durable Invocation declared at
    /// consume time — the same record the artifact-evidence path
    /// digests, so the names `verify_existing` tolerates have exactly
    /// one source of truth. A request with no Invocation row declares
    /// nothing and the tree must be strictly clean.
    declared_artifacts: Vec<RequiredArtifact>,
}

fn gates(
    tx: &mut dyn TxView,
    request_id: &str,
    source: &RepositorySource,
    handoff: Option<&HandoffLayout>,
    now_unix_seconds: i64,
) -> Result<Gate, PreparationError> {
    let invalid = |detail: String| PreparationError::InvalidRequest { detail };
    let row = tx
        .request(request_id)?
        .ok_or_else(|| invalid("no durable request row".into()))?;
    let body = tx
        .worker_request_body(request_id)?
        .ok_or_else(|| invalid("no durable v2 request body".into()))?;
    if !body.verifies() {
        return Err(invalid("durable request body fails verification".into()));
    }
    let request =
        WorkerRequestV2::parse(&body.canonical_body).map_err(|e| invalid(e.to_string()))?;
    if request.request_id != request_id {
        return Err(invalid("body request_id disagrees with the row key".into()));
    }
    let store_id = tx.store_id()?;
    if request.store_id != store_id.as_str() {
        return Err(PreparationError::RepositoryMismatch {
            detail: "request store_id names another installation".into(),
        });
    }
    if request.work_id != row.work_id.0 || request.execution_id != row.execution_id.0 {
        return Err(invalid(
            "wire identity disagrees with the durable request".into(),
        ));
    }
    if request.role != row.role {
        return Err(invalid(
            "wire role disagrees with the durable request".into(),
        ));
    }
    if request.spec.revision != row.spec_revision {
        return Err(invalid(
            "wire spec revision disagrees with the durable request".into(),
        ));
    }
    let work = tx
        .work(&row.work_id)?
        .ok_or_else(|| invalid("request names no work".into()))?;
    let execution = tx
        .execution(&row.execution_id)?
        .ok_or_else(|| invalid("request names no execution".into()))?;
    if execution.work_id != work.id {
        return Err(invalid("execution belongs to another work".into()));
    }
    if execution.state != ExecutionState::Ready {
        return Err(invalid("execution is not ready".into()));
    }
    if request.budget.deadline_unix_seconds <= now_unix_seconds {
        return Err(invalid("request deadline has elapsed".into()));
    }
    let spec = tx
        .spec(&work.id, Some(row.spec_revision))?
        .ok_or_else(|| invalid("request spec revision is not recorded".into()))?;
    if request.spec.digest != spec.digest {
        return Err(invalid(
            "wire spec digest disagrees with the recorded revision".into(),
        ));
    }
    let wire_repo = RepositoryRef {
        host: workloop_core::identity::HostInstanceId::trusted(request.repository.host.clone()),
        repository: workloop_core::identity::RepositoryId::trusted(
            request.repository.repository.clone(),
        ),
    };
    if wire_repo != work.binding.repository {
        return Err(PreparationError::RepositoryMismatch {
            detail: "wire repository names a repository the work is not bound to".into(),
        });
    }
    if source.repository != work.binding.repository {
        return Err(PreparationError::RepositoryMismatch {
            detail: "source identity disagrees with the work binding".into(),
        });
    }
    if request.base.repository != request.repository {
        return Err(PreparationError::RepositoryMismatch {
            detail: "base names a foreign repository".into(),
        });
    }
    if !is_hex_sha1(&request.base.object) {
        return Err(invalid("base object is not a 40-lowerhex object id".into()));
    }
    let workspace_id = format!("ws-{}", work.id.0);
    if request.workspace.workspace_id != workspace_id {
        return Err(invalid(
            "wire workspace_id disagrees with the managed id".into(),
        ));
    }
    let branch = format!("work/{}", work.id.0);
    if !valid_component(&work.id.0) {
        return Err(invalid("work id is not a safe path/ref component".into()));
    }
    for res in workloop_core::work::work_resources(&work) {
        let held = match tx.reservation(&res.key())? {
            Some(r) => {
                matches!(
                    &r.holder,
                    ReservationHolder::Execution { execution_id } if *execution_id == execution.id
                ) && !r
                    .expires_at_unix_seconds
                    .is_some_and(|e| e <= now_unix_seconds)
            }
            None => false,
        };
        if !held {
            return Err(PreparationError::ReservationConflict {
                detail: format!("{} is not held by this execution", res.key()),
            });
        }
    }
    for inv in tx.unresolved_invocations()? {
        // The Invocation this preparation exists to launch was recorded
        // by the same consume commit that stored the durable request
        // body these gates validate — it is the expected writer, not a
        // competing one. Any OTHER unresolved writer for the work
        // still refuses.
        if inv.request_id == request_id {
            continue;
        }
        if let Some(owner) = tx.execution(&inv.execution_id)?
            && owner.work_id == work.id
        {
            return Err(PreparationError::ActiveWriter {
                detail: "an unresolved writer exists for this work".into(),
            });
        }
    }
    let (head, predecessor, conflict_target) = match &request.task {
        TaskBody::Coding { .. } => (request.base.object.clone(), None, None),
        TaskBody::Fix {
            predecessor,
            origin,
            ..
        } => {
            if !is_hex_sha1(&predecessor.produced) {
                return Err(invalid(
                    "predecessor produced is not a 40-lowerhex object id".into(),
                ));
            }
            let conflict_target = match origin.as_ref() {
                FixOrigin::Conflict {
                    target_revision, ..
                } => {
                    if !is_hex_sha1(target_revision) {
                        return Err(invalid(
                            "conflict target is not a 40-lowerhex object id".into(),
                        ));
                    }
                    Some(target_revision.clone())
                }
                _ => None,
            };
            let gate = if predecessor.artifact_id.starts_with(ADOPTED_ARTIFACT_PREFIX) {
                // Adopted provenance (#382): the same four bindings a
                // handoff row proves — work, produced, manifest, and
                // base — read from the coordinator-recorded row; the
                // objects come from the source mirror, so no handoff
                // layout is required.
                let row = tx
                    .adopted_artifact(&predecessor.artifact_id)?
                    .ok_or_else(|| PreparationError::InvalidPredecessor {
                        detail: "no adopted artifact row".into(),
                    })?;
                if row.work_id != work.id {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "adopted artifact belongs to another work".into(),
                    });
                }
                if row.produced != predecessor.produced {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "adopted artifact produced disagrees".into(),
                    });
                }
                if row.manifest_digest != predecessor.manifest_digest {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "adopted artifact manifest digest disagrees".into(),
                    });
                }
                if row.base != request.base.object {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "adopted artifact base disagrees".into(),
                    });
                }
                Some(PredecessorGate::SourceObject)
            } else {
                let layout = handoff.ok_or_else(|| PreparationError::InvalidPredecessor {
                    detail: "no handoff layout is configured".into(),
                })?;
                if !valid_ref_components(&predecessor.artifact_id) {
                    return Err(invalid("artifact id is not a safe ref name".into()));
                }
                let row = tx
                    .artifact_handoff(&predecessor.artifact_id)?
                    .ok_or_else(|| PreparationError::InvalidPredecessor {
                        detail: "no artifact handoff row".into(),
                    })?;
                if row.state != HandoffState::Acknowledged {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "handoff is not acknowledged".into(),
                    });
                }
                if row.work_id != work.id {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "handoff belongs to another work".into(),
                    });
                }
                if row.produced.as_deref() != Some(predecessor.produced.as_str()) {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "handoff produced disagrees".into(),
                    });
                }
                if row.manifest_digest.as_deref() != Some(predecessor.manifest_digest.as_str()) {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "handoff manifest digest disagrees".into(),
                    });
                }
                if row.base != request.base.object {
                    return Err(PreparationError::InvalidPredecessor {
                        detail: "handoff base disagrees".into(),
                    });
                }
                Some(PredecessorGate::Handoff {
                    artifact_id: predecessor.artifact_id.clone(),
                    repo: layout.repository.clone(),
                })
            };
            (predecessor.produced.clone(), gate, conflict_target)
        }
        _ => {
            return Err(invalid(
                "task kind is not a preparable workspace write role".into(),
            ));
        }
    };
    // The Invocation row carries the declared set verbatim — the
    // durable body and the Invocation land in one consume commit, so a
    // preparable request always has the row; the empty fallback keeps
    // any other caller on the strict contract.
    let declared_artifacts = tx
        .invocation_for_request(request_id)?
        .map(|inv| inv.required_artifacts)
        .unwrap_or_default();
    Ok(Gate {
        base: request.base.object.clone(),
        request,
        work,
        branch,
        workspace_id,
        head,
        predecessor,
        conflict_target,
        declared_artifacts,
    })
}

fn validate_git_gate(gate: &Gate, source: &RepositorySource) -> Result<(), PreparationError> {
    if !source.path.is_dir() {
        return Err(PreparationError::MissingBase {
            detail: "repository source path is unavailable".into(),
        });
    }
    if git(&source.path, &["rev-parse", "--git-dir"]).is_err() {
        return Err(PreparationError::MissingBase {
            detail: "repository source is not a git repository".into(),
        });
    }
    check_ref(&source.path, &gate.branch)?;
    match &gate.predecessor {
        None => {
            let object = git(&source.path, &["cat-file", "-t", &gate.base]).unwrap_or_default();
            if object != "commit" {
                return Err(PreparationError::MissingBase {
                    detail: "base object is not present in the source".into(),
                });
            }
        }
        Some(PredecessorGate::Handoff {
            artifact_id,
            repo: handoff_repo,
        }) => {
            let reference = handoff::artifact_ref(artifact_id);
            check_ref(&source.path, &reference)?;
            let resolved =
                git(handoff_repo, &["rev-parse", "--verify", &reference]).map_err(|_| {
                    PreparationError::InvalidPredecessor {
                        detail: "artifact ref does not resolve".into(),
                    }
                })?;
            if resolved != gate.head {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "artifact ref does not resolve to produced".into(),
                });
            }
            if !is_ancestor(handoff_repo, &gate.base, &gate.head)? {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "produced does not descend from the request base".into(),
                });
            }
            if let Some(target) = &gate.conflict_target {
                // The bound target is a raw source revision the worker
                // must merge; a bound-but-absent revision would stage a
                // workspace that can never resolve it, so refuse before
                // any tree exists.
                let object = git(&source.path, &["cat-file", "-t", target]).unwrap_or_default();
                if object != "commit" {
                    return Err(PreparationError::MissingBase {
                        detail: "conflict target is not present in the source".into(),
                    });
                }
            }
        }
        Some(PredecessorGate::SourceObject) => {
            // The adopted head is a commit in the source mirror (#382)
            // — the same presence and ancestry checks the handoff arm
            // applies, read against the mirror instead of the bare.
            let object = git(&source.path, &["cat-file", "-t", &gate.head]).unwrap_or_default();
            if object != "commit" {
                return Err(PreparationError::MissingBase {
                    detail: "produced object is not present in the source".into(),
                });
            }
            if !is_ancestor(&source.path, &gate.base, &gate.head)? {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "produced does not descend from the request base".into(),
                });
            }
            if let Some(target) = &gate.conflict_target {
                let object = git(&source.path, &["cat-file", "-t", target]).unwrap_or_default();
                if object != "commit" {
                    return Err(PreparationError::MissingBase {
                        detail: "conflict target is not present in the source".into(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn same_gate(a: &Gate, b: &Gate) -> bool {
    a.request.request_digest == b.request.request_digest
        && a.work.id.0 == b.work.id.0
        && a.branch == b.branch
        && a.workspace_id == b.workspace_id
        && a.base == b.base
        && a.head == b.head
        && a.predecessor == b.predecessor
        && a.conflict_target == b.conflict_target
        && a.declared_artifacts == b.declared_artifacts
}

fn revalidate(
    store: &impl Store,
    request_id: &str,
    source: &RepositorySource,
    handoff: Option<&HandoffLayout>,
    now_unix_seconds: i64,
    snapshot: &Gate,
    finalize: impl FnOnce() -> Result<(), PreparationError>,
) -> Result<(), PreparationError> {
    let inner: Result<Result<(), PreparationError>, StoreError> = store.transact(|tx| {
        Ok(
            gates(tx, request_id, source, handoff, now_unix_seconds).and_then(|fresh| {
                if !same_gate(&fresh, snapshot) {
                    return Err(PreparationError::InvalidRequest {
                        detail: "the durable request changed during preparation".into(),
                    });
                }
                finalize()
            }),
        )
    });
    match inner {
        Ok(result) => result,
        Err(e) => Err(PreparationError::Store(e)),
    }
}

fn unique_staging(control: &Path, work_id: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    control.join(format!(
        "staging-{}-{}-{}-{}",
        isolation::sanitize_key(work_id),
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Import the bound conflict target into `repo_dir` from the
/// configured source — the object exists only there, never in the
/// handoff bare, and a remote-less workspace must resolve it to merge.
/// The fresh-build and the workspace-reuse paths run the same import.
fn import_conflict_target(
    repo_dir: &Path,
    source: &RepositorySource,
    target: &str,
) -> Result<(), PreparationError> {
    let src = source.path.to_string_lossy().into_owned();
    git(
        repo_dir,
        &[
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            "--",
            &src,
            &format!("+{target}"),
        ],
    )
    .map_err(|_| PreparationError::MissingBase {
        detail: "conflict target could not be imported".into(),
    })?;
    if git(repo_dir, &["cat-file", "-t", target])? != "commit" {
        return Err(PreparationError::MissingBase {
            detail: "conflict target is not present in the source".into(),
        });
    }
    Ok(())
}

fn build_staging(
    staging: &Path,
    base: &str,
    head: &str,
    branch: &str,
    predecessor: &Option<PredecessorGate>,
    conflict_target: Option<&str>,
    source: &RepositorySource,
) -> Result<(), PreparationError> {
    git(staging, &["init"])?;
    // A workspace is born with the residue excludes in place so
    // interpreter caches the first writer drops never dirty it.
    seed_residue_excludes(&staging.join(".git")).map_err(PreparationError::Io)?;
    match predecessor {
        None => {
            // Trust boundary: `source.path` is the operator-configured
            // local mirror (the dispatch profile's `source_path`), never
            // a worker workspace, so fetching from it is inside the
            // trust boundary. `git fetch <path>` spawns `git-upload-pack`
            // in that source; git strips `GIT_CONFIG_PARAMETERS` (the
            // `-c` scope) and `GIT_CONFIG_COUNT` (the environment scope)
            // from the spawned server's environment, so
            // `GIT_CONFIG_ARGS`/`git_env` cannot unset its repo-local
            // config. What the server does read is the trusted source's
            // own configuration, exec-capable keys included; that is
            // trusted input because the mirror is installation-owned,
            // and the untrusted worker workspace is never a fetch
            // source.
            let src = source.path.to_string_lossy().into_owned();
            git(
                staging,
                &[
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    &src,
                    base,
                ],
            )
            .map_err(|_| PreparationError::MissingBase {
                detail: "base object could not be imported".into(),
            })?;
            if git(staging, &["cat-file", "-t", base])? != "commit" {
                return Err(PreparationError::MissingBase {
                    detail: "base object is not present in the source".into(),
                });
            }
        }
        Some(PredecessorGate::Handoff {
            artifact_id,
            repo: handoff_repo,
        }) => {
            // Trust boundary: the handoff repository is
            // installation-owned and holds only verified imported
            // objects, so it is inside the trust boundary just like the
            // operator-configured source mirror. `git fetch <path>`
            // still spawns `git-upload-pack` in it and that server keeps
            // its own repo-local config, because git strips the client
            // `-c`/environment config from the spawned server; that
            // config is installation-owned, and the untrusted workspace
            // is never a fetch source.
            let src = handoff_repo.to_string_lossy().into_owned();
            let reference = handoff::artifact_ref(artifact_id);
            git(
                staging,
                &[
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    &src,
                    &format!("+{reference}"),
                ],
            )
            .map_err(|_| PreparationError::InvalidPredecessor {
                detail: "predecessor objects could not be imported".into(),
            })?;
            if git(staging, &["cat-file", "-t", head])? != "commit" {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "produced object is not present after import".into(),
                });
            }
            if git(staging, &["cat-file", "-t", base])? != "commit" {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "request base is not reachable from the predecessor".into(),
                });
            }
            if let Some(target) = conflict_target {
                // A conflict-repair Fix binds a post-merge target
                // revision the worker must merge into the produced
                // head; the handoff bare does not carry it, so import
                // the raw object from the configured source repo the
                // same way the Coding arm imports the base.
                import_conflict_target(staging, source, target)?;
            }
        }
        Some(PredecessorGate::SourceObject) => {
            // The adopted head is a commit in the operator-configured
            // source mirror (#382) — fetched by object id under the
            // same upload-pack allowance the Coding arm's base fetch
            // relies on.
            let src = source.path.to_string_lossy().into_owned();
            git(
                staging,
                &[
                    "fetch",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--",
                    &src,
                    &format!("+{head}"),
                ],
            )
            .map_err(|_| PreparationError::InvalidPredecessor {
                detail: "predecessor objects could not be imported".into(),
            })?;
            if git(staging, &["cat-file", "-t", head])? != "commit" {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "produced object is not present after import".into(),
                });
            }
            if git(staging, &["cat-file", "-t", base])? != "commit" {
                return Err(PreparationError::InvalidPredecessor {
                    detail: "request base is not reachable from the predecessor".into(),
                });
            }
            if let Some(target) = conflict_target {
                import_conflict_target(staging, source, target)?;
            }
        }
    }
    git(staging, &["branch", "taisan-base", base])?;
    git(staging, &["checkout", "-b", branch, head])?;
    if git(staging, &["rev-parse", "--verify", "HEAD"])? != head {
        return Err(PreparationError::Git {
            detail: "checkout did not land on the pinned head".into(),
        });
    }
    if !git(staging, &["status", "--porcelain"])?.is_empty() {
        return Err(PreparationError::Git {
            detail: "staging is not clean after checkout".into(),
        });
    }
    if staging.join(".git/objects/info/alternates").exists() {
        return Err(PreparationError::Git {
            detail: "staging carries object alternates".into(),
        });
    }
    if !git(staging, &["remote"])?.is_empty() {
        return Err(PreparationError::Git {
            detail: "staging carries remotes".into(),
        });
    }
    Ok(())
}

fn prepare_locked(
    store: &impl Store,
    workspace_root: &Path,
    handoff: Option<&HandoffLayout>,
    request_id: &str,
    source: &RepositorySource,
    now_unix_seconds: i64,
    gate: Gate,
) -> Result<PreparedWorkspace, PreparationError> {
    match std::fs::symlink_metadata(workspace_root) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(PreparationError::WorkspaceConflict {
                detail: "workspace root is a symlink".into(),
            });
        }
        Ok(m) if !m.is_dir() => {
            return Err(PreparationError::WorkspaceConflict {
                detail: "workspace root is not a directory".into(),
            });
        }
        Ok(_) => {}
        Err(e) => return Err(PreparationError::Io(e)),
    }
    let workspace_root = workspace_root
        .canonicalize()
        .map_err(PreparationError::Io)?;
    let final_path = workspace_root.join(&gate.workspace_id);
    let control = control_area(&workspace_root);
    match std::fs::symlink_metadata(&control) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() {
                return Err(PreparationError::WorkspaceConflict {
                    detail: "control area is a symlink".into(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A racing prepare may create the control area between the
            // check and the create — AlreadyExists is not a conflict,
            // but the winner's entry still has to be a real directory.
            if let Err(e) = std::fs::create_dir(&control) {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    let m = std::fs::symlink_metadata(&control).map_err(PreparationError::Io)?;
                    if m.file_type().is_symlink() || !m.is_dir() {
                        return Err(PreparationError::WorkspaceConflict {
                            detail: "control area is a symlink".into(),
                        });
                    }
                } else {
                    return Err(PreparationError::Io(e));
                }
            }
        }
        Err(e) => return Err(PreparationError::Io(e)),
    }
    let stamp_authority = self_effect::load_or_create_authority(&control)
        .map_err(|error| PreparationError::Io(std::io::Error::other(error.to_string())))?;
    let stamp_execution = ExecutionId(gate.request.execution_id.clone());
    let stamp_invocation = InvocationId(gate.request.invocation_id.clone());
    let receipt_stamp = ReceiptStamp {
        authority: &stamp_authority,
        execution_id: &stamp_execution,
        invocation_id: &stamp_invocation,
    };
    let _flock = acquire_flock(&lock_path(&control, &gate.work.id.0))?;
    let receipt = read_receipt(&control, &gate.work.id.0)?;
    let same_pin = |r: &Receipt| {
        r.work_id == gate.work.id.0
            && r.host == gate.request.repository.host
            && r.repository == gate.request.repository.repository
            && r.branch == gate.branch
            && r.base == gate.base
    };
    match std::fs::symlink_metadata(&final_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PreparationError::WorkspaceConflict {
                    detail: "workspace path is a symlink".into(),
                });
            }
            let receipt = receipt
                .as_ref()
                .ok_or_else(|| PreparationError::WorkspaceConflict {
                    detail: "workspace exists without a receipt".into(),
                })?;
            if !same_pin(receipt) {
                return Err(PreparationError::WorkspaceConflict {
                    detail: "workspace exists under a different pin".into(),
                });
            }
            let reused = if receipt.request_digest == gate.request.request_digest {
                if receipt.head != gate.head {
                    return Err(PreparationError::WorkspaceConflict {
                        detail: "receipt head disagrees with the request pin".into(),
                    });
                }
                verify_existing(
                    &final_path,
                    &gate.branch,
                    &gate.base,
                    &gate.head,
                    &gate.declared_artifacts,
                )?;
                // The reused receipt may carry no stamp — or a stale
                // one — after a crash in a previous commit-then-stamp
                // window; converge it under the same flock.
                let control = control.clone();
                let work_id = gate.work.id.0.clone();
                // The stamp binds the receipt bytes durable at the
                // receipt path — read them back rather than trusting a
                // re-serialization to reproduce the same encoding.
                let receipt_bytes = std::fs::read(receipt_path(&control, &gate.work.id.0))
                    .map_err(PreparationError::Io)?;
                revalidate(
                    store,
                    request_id,
                    source,
                    handoff,
                    now_unix_seconds,
                    &gate,
                    move || {
                        ensure_receipt_stamp(
                            &control,
                            &work_id,
                            &receipt_bytes,
                            Some(receipt_stamp),
                        )
                    },
                )?;
                true
            } else {
                match verify_existing(
                    &final_path,
                    &gate.branch,
                    &gate.base,
                    &gate.head,
                    &gate.declared_artifacts,
                ) {
                    Ok(()) => {
                        // A different durable request of the same Work may
                        // take over the managed workspace — a retried
                        // Execution's fresh Coding request or a Fix
                        // continuing from an acknowledged predecessor —
                        // only after the live tree proves it still matches
                        // this request's pins; the receipt is then
                        // re-bound to the new digest. A tree whose only
                        // delta is untracked files at this request's
                        // declared artifact paths verifies too: that is
                        // the previous round's expected output, not dirt.
                        let control = control.clone();
                        let work_id = gate.work.id.0.clone();
                        let request_digest = gate.request.request_digest.clone();
                        let head = gate.head.clone();
                        revalidate(
                            store,
                            request_id,
                            source,
                            handoff,
                            now_unix_seconds,
                            &gate,
                            move || {
                                write_receipt(
                                    &control,
                                    &work_id,
                                    &Receipt {
                                        request_digest,
                                        head,
                                        ..receipt.clone()
                                    },
                                    Some(receipt_stamp),
                                )
                            },
                        )?;
                        true
                    }
                    // A tree that does not verify under this request's
                    // pins — dirty, advanced, or otherwise off-pin — is
                    // the preserved evidence a failed run left behind
                    // (the expected post-`artifact_recovery` state), not
                    // a refusal. Move it aside under the bounded archive
                    // and fall through to the fresh-build path below:
                    // the retried lane gets a clean tree at its own
                    // pins and the WIP is kept as evidence instead of
                    // blocking the retry on operator cleanup. Only a
                    // conflict verdict archives: an I/O failure still
                    // refuses so a transient error never moves the
                    // preserved tree.
                    Err(PreparationError::WorkspaceConflict { .. }) => {
                        archive_preserved_tree(
                            &workspace_root,
                            &gate.work.id.0,
                            &receipt.request_digest,
                        )?;
                        false
                    }
                    Err(e) => return Err(e),
                }
            };
            if reused {
                if let Some(target) = &gate.conflict_target {
                    // The reused tree pins the produced head but was built
                    // before this request bound the conflict target — the
                    // object the remote-less worker must merge. Import it
                    // from the configured source exactly as a fresh build
                    // does; the pin checks above already proved the tree.
                    import_conflict_target(&final_path, source, target)?;
                }
                return Ok(PreparedWorkspace {
                    path: final_path,
                    branch: gate.branch,
                    base: gate.base,
                    head: gate.head,
                    request_digest: gate.request.request_digest,
                });
            }
            // Otherwise the preserved tree was just archived and
            // `final_path` is free; the shared build below lands a
            // clean tree at this request's pins and re-binds the
            // receipt.
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PreparationError::Io(e)),
    }
    if let Some(receipt) = &receipt {
        if !same_pin(receipt) {
            return Err(PreparationError::WorkspaceConflict {
                detail: "receipt belongs to a different pin".into(),
            });
        }
        if receipt.request_digest == gate.request.request_digest && receipt.head != gate.head {
            return Err(PreparationError::WorkspaceConflict {
                detail: "receipt head disagrees with the request pin".into(),
            });
        }
        // A different digest under the same pin rebuilds at this
        // request's pins: the tree is gone — missing, or moved aside
        // under the bounded archive above as preserved evidence — so
        // `build_staging` lands exactly on the gate.
    }
    let staging = unique_staging(&control, &gate.work.id.0);
    std::fs::create_dir(&staging).map_err(PreparationError::Io)?;
    let staged: Result<(), PreparationError> = (|| {
        build_staging(
            &staging,
            &gate.base,
            &gate.head,
            &gate.branch,
            &gate.predecessor,
            gate.conflict_target.as_deref(),
            source,
        )?;
        verify_git_dir_safe(&staging.join(".git"))?;
        revalidate(
            store,
            request_id,
            source,
            handoff,
            now_unix_seconds,
            &gate,
            || {
                write_receipt(
                    &control,
                    &gate.work.id.0,
                    &Receipt {
                        request_digest: gate.request.request_digest.clone(),
                        work_id: gate.work.id.0.clone(),
                        host: gate.request.repository.host.clone(),
                        repository: gate.request.repository.repository.clone(),
                        branch: gate.branch.clone(),
                        base: gate.base.clone(),
                        head: gate.head.clone(),
                    },
                    Some(receipt_stamp),
                )?;
                rename_noreplace(&staging, &final_path)?;
                fsync_dir(&workspace_root)
            },
        )
    })();
    if staged.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    staged?;
    Ok(PreparedWorkspace {
        path: final_path,
        branch: gate.branch,
        base: gate.base,
        head: gate.head,
        request_digest: gate.request.request_digest,
    })
}

/// Remove the prepare receipt one Work holds — the
/// launch-abandonment counterpart of reclaiming the workspace tree:
/// the receipt lives in the sibling `.prepare` control area, not
/// inside `ws-<work>`, so a deleted workspace still leaves the
/// receipt a retry would refuse on ("receipt belongs to another
/// request"). A missing receipt is a no-op; a symlink at the path is
/// removed as a link, never followed.
pub fn release_receipt(workspace_root: &Path, work_id: &str) {
    let control = control_area(workspace_root);
    let _ = std::fs::remove_file(receipt_path(&control, work_id));
    self_effect::remove_stamp(
        &control.join(SELF_EFFECT_DIR),
        &format!("workspace:ws-{work_id}/receipt"),
    );
}

/// The request digest the live `ws-<work>` receipt binds — the
/// durable proof of which request owns the managed tree. The handoff
/// export reader uses it to tell "the tree still belongs to the
/// producing request" (the live tree is the export source) from "a
/// successor re-bound the tree" (the row's source must be its
/// archived copy). A missing, unreadable, or corrupt receipt proves
/// no ownership — the caller treats that as absent evidence, never
/// as "the live tree is safe to read".
pub fn live_request_digest(workspace_root: &Path, work_id: &str) -> Option<String> {
    let control = control_area(workspace_root);
    read_receipt(&control, work_id)
        .ok()
        .flatten()
        .map(|r| r.request_digest)
}

/// Reclaim archived preserved trees no incomplete handoff row still
/// names — `keep` holds the 16-char request-digest suffixes of
/// entries `drive_handoffs` may still read as export sources, so a
/// refused launch's release never destroys a producing tree whose
/// row has not exported. Entries no row names travel with `ws-<work>`
/// instead of accumulating for the installation's lifetime, and the
/// directory itself is removed only once nothing it held survives.
/// `release_receipt`'s discipline: a missing archive is a no-op, a
/// symlinked entry is unlinked, never followed, and a foreign
/// non-directory occupier stays as evidence of an unknown writer.
pub fn release_archive(
    workspace_root: &Path,
    work_id: &str,
    keep: &std::collections::BTreeSet<String>,
) {
    let dir = work_archive_dir(workspace_root, work_id);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() => {
            let _ = std::fs::remove_file(&dir);
        }
        Ok(m) if m.is_dir() => {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let Ok(file_type) = entry.file_type() else {
                        continue;
                    };
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else {
                        continue;
                    };
                    if !file_type.is_dir() || !name.starts_with("preserved-") {
                        continue;
                    }
                    let suffix = name.rsplit('-').next().unwrap_or_default();
                    if !suffix.is_empty() && keep.contains(suffix) {
                        continue;
                    }
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
            let empty = std::fs::read_dir(&dir)
                .map(|mut d| d.next().is_none())
                .unwrap_or(false);
            if empty {
                let _ = std::fs::remove_dir(&dir);
            }
        }
        _ => {}
    }
}

pub fn prepare(
    store: &impl Store,
    workspace_root: &Path,
    handoff: Option<&HandoffLayout>,
    request_id: &str,
    source: &RepositorySource,
    now_unix_seconds: i64,
) -> Result<PreparedWorkspace, PreparationError> {
    let gated: Result<Result<Gate, PreparationError>, StoreError> =
        store.transact_deferred(|tx| Ok(gates(tx, request_id, source, handoff, now_unix_seconds)));
    let gate = match gated {
        Ok(result) => result?,
        Err(e) => return Err(PreparationError::Store(e)),
    };
    validate_git_gate(&gate, source)?;
    prepare_locked(
        store,
        workspace_root,
        handoff,
        request_id,
        source,
        now_unix_seconds,
        gate,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(command: &str) -> Vec<String> {
        vec!["/bin/sh".into(), "-c".into(), command.into()]
    }

    #[test]
    fn oversized_output_is_a_bounded_typed_error_not_a_deadlock() {
        let dir = std::env::temp_dir();
        let err = bounded_run(
            &argv("head -c 6000000 /dev/zero"),
            &dir,
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(matches!(err, PreparationError::Git { .. }), "{err:?}");
    }

    #[test]
    fn rename_noreplace_refuses_an_existing_destination() {
        let dir = std::env::temp_dir().join(format!("rename-noreplace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("stage")).unwrap();
        std::fs::create_dir_all(dir.join("final")).unwrap();
        std::fs::write(dir.join("stage/x"), "s").unwrap();
        let err = rename_noreplace(&dir.join("stage"), &dir.join("final")).unwrap_err();
        assert!(
            matches!(err, PreparationError::WorkspaceConflict { .. }),
            "{err:?}"
        );
        assert!(dir.join("stage/x").exists());
        assert!(dir.join("final").is_dir());
        assert!(!dir.join("final/x").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_overrun_deadline_is_a_typed_error() {
        let dir = std::env::temp_dir();
        let err = bounded_run(&argv("sleep 30"), &dir, Duration::from_millis(200)).unwrap_err();
        assert!(matches!(err, PreparationError::Git { .. }), "{err:?}");
    }

    #[test]
    fn declared_paths_render_in_porcelain_form_or_nothing() {
        assert_eq!(
            declared_porcelain_path("artifact.json").as_deref(),
            Some("artifact.json")
        );
        assert_eq!(
            declared_porcelain_path("./artifact.json").as_deref(),
            Some("artifact.json")
        );
        assert_eq!(
            declared_porcelain_path("store//out.json").as_deref(),
            Some("store/out.json")
        );
        assert_eq!(
            declared_porcelain_path("a/./b/c.json").as_deref(),
            Some("a/b/c.json")
        );
        assert_eq!(declared_porcelain_path(""), None);
        assert_eq!(declared_porcelain_path("/abs.json"), None);
        assert_eq!(declared_porcelain_path("../escape.json"), None);
        assert_eq!(declared_porcelain_path("a/../../escape"), None);
    }
}
