//! Mount, PID, IPC, and network namespace containment for launches
//! whose approved isolation profile declares a sandbox primitive
//! (`docs/v0.3.md` §14.3–§14.6).
//!
//! The supervisor stays the boundary builder: for a profile that
//! names `bwrap`, every `describe` probe and every Invocation launch —
//! v1 or v2 — runs as `bwrap <flags> -- <worker argv>` inside fresh
//! user/PID/IPC/network namespaces with a fixed mount set. The
//! environment is rewritten to the in-sandbox paths (`/workspace`,
//! `/taisan/*`, tmpfs `HOME`/`TMPDIR`); host credential paths never
//! enter because they were never mounted.
//!
//! Enforcement is proven, not declared: the first launch under an
//! identity runs a bounded negative-probe battery — read-only binds
//! deny writes, unmounted host paths are invisible, tmpfs scratch is
//! writable, the PID namespace kills escaped descendants, the network
//! namespace exposes loopback only, and the worker binary resolves —
//! and the result persists as `taisan.containment-preflight/1`
//! evidence keyed by profile, kernel, primitive version, and worker
//! argv. A later launch reuses the evidence only while the identity
//! matches; a host/kernel/runtime/profile change re-proves. A failed
//! or absent proof refuses the launch — there is no hygiene-only
//! substitute (`docs/v0.3.md` §14, OP-1/OPS-01/OPS-02).
//!
//! `bwrap` is a Linux primitive: on a host without it (or without
//! unprivileged user namespaces) the gate refuses every launch whose
//! profile requires containment. The contract-harness profile
//! declares no primitive and is never wrapped — its launches remain
//! test evidence only.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use workloop_core::domain::sha256_hex;
use workloop_core::ports::{ProbeOutcome, ProcessControlPort, SpawnError, WorkerEnv};
use workloop_core::worker::IsolationProfile;

use crate::isolation;

/// The persisted preflight-evidence format.
pub const EVIDENCE_FORMAT: &str = "taisan.containment-preflight/1";

/// In-sandbox paths (`docs/v0.3.md` §14.3). The wire request already
/// names `/workspace` as the workspace mount; the rest are the
/// per-Invocation and generated-config surfaces.
pub const SANDBOX_WORKSPACE: &str = "/workspace";
pub const SANDBOX_OUT: &str = "/taisan/out";
pub const SANDBOX_REQUEST: &str = "/taisan/request.json";
pub const SANDBOX_INPUT: &str = "/taisan/input";
pub const SANDBOX_GITCONFIG: &str = "/taisan/gitconfig";
/// The runtime credential file — a read-only bind of exactly one
/// supervisor-written file (`docs/v0.3.md` §14.3). Its content is the
/// resolved credential; the path itself is the whole contract.
pub const SANDBOX_RUNTIME_AUTH: &str = "/taisan/runtime-auth";
/// The non-secret provider configuration — a read-only bind the
/// supervisor validates before mounting; `/workspace` can never
/// shadow it.
pub const SANDBOX_PROVIDER_CONFIG: &str = "/taisan/provider-config";
/// The supervisor-owned CONNECT proxy's Unix socket, bind-mounted so
/// the in-sandbox relay can reach it (`docs/v0.3.md` §14.4).
pub const SANDBOX_PROXY_SOCK: &str = "/taisan/proxy.sock";
/// The pinned verification toolchain — verification sandboxes only
/// (`docs/v0.3.md` §14.5).
pub const SANDBOX_TOOLCHAIN: &str = "/taisan/toolchain";

/// The fixed read-only system binds every contained launch gets —
/// the runtime and toolchain surface, never an owner home, another
/// workspace, the store, the handoff repository, or installation
/// config (`docs/v0.3.md` §14.3). `/etc` and `/opt` are excluded on
/// the same rule: they are host configuration and third-party
/// install trees, not the runtime — a world-readable host secret or
/// site config there must stay invisible to the sandbox, and a state
/// or workspace root beneath one of those prefixes must never leak
/// into the worker's view (OPS-04). Only directories that exist on
/// the host are bound; a merged-usr layout binds `/bin`/`/sbin` as
/// the symlinks they are.
const SYSTEM_BINDS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];

/// How long a failed proof suppresses re-probing: an operator fixes
/// the environment, the next window re-proves. Successful evidence
/// has no expiry of its own — the identity fields are the expiry.
const EVIDENCE_RETRY_SECONDS: i64 = 300;

/// Per-probe bound: every negative probe is a tiny shell program; a
/// wedged sandbox answers `Bounded` and fails the battery.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// The sandbox spellings at which a mask root's tmpfs must render —
/// one per existing system-bind member whose canonical target the
/// root's canonical path resolves under. Every member is bound as its
/// own mount of that target: on a merged-`/usr` host `/lib` mounts the
/// contents of `/usr/lib` as a separate mount, so a root beneath the
/// shared target is reachable at `/usr/lib/<root>` and `/lib/<root>`
/// and is shadowed at both. A member whose target *is* the root (or is
/// not an ancestor) contributes nothing — the bound prefix itself is
/// the runtime surface, and a tmpfs at a destination nothing created
/// would fail the whole mount setup. An absent root is absent inside
/// every bound ancestor too, so it emits nothing.
fn mask_root_dests_among(root: &Path, binds: &[&str]) -> Vec<PathBuf> {
    if !root.exists() {
        return Vec::new();
    }
    let resolved = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut dests = Vec::new();
    for member in binds.iter().map(Path::new).filter(|b| b.exists()) {
        let target = member
            .canonicalize()
            .unwrap_or_else(|_| member.to_path_buf());
        let Ok(rel) = resolved.strip_prefix(&target) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = member.join(rel);
        if !dests.contains(&dest) {
            dests.push(dest);
        }
    }
    dests
}

/// The production [`mask_root_dests_among`], against `SYSTEM_BINDS`.
fn mask_root_dests(root: &Path) -> Vec<PathBuf> {
    mask_root_dests_among(root, SYSTEM_BINDS)
}

/// What one contained launch binds into the sandbox. Every field is a
/// host path the supervisor owns; the sandbox side is fixed by the
/// constants above.
#[derive(Debug, Clone)]
pub struct MountPlan {
    /// The managed workspace → `/workspace`; the flag is the role's
    /// read-only grant. `None` leaves the workspace unmounted (a
    /// `describe` probe whose workspace does not exist yet).
    pub workspace: Option<(PathBuf, bool)>,
    /// The canonical request file → `/taisan/request.json`, read-only.
    pub request: Option<PathBuf>,
    /// Materialized input bodies → `/taisan/input`, read-only.
    pub input: Option<PathBuf>,
    /// The Invocation-owned output dir → `/taisan/out`, writable.
    pub out: Option<PathBuf>,
    /// Generated git config → `/taisan/gitconfig`, read-only.
    pub gitconfig: Option<PathBuf>,
    /// The resolved runtime credential file → `/taisan/runtime-auth`,
    /// read-only. Never a repository-host credential, token helper,
    /// SSH socket, or keyring.
    pub runtime_auth: Option<PathBuf>,
    /// The validated non-secret provider configuration →
    /// `/taisan/provider-config`, read-only. Exactly one regular file
    /// — the `taisan.worker.bindings/1` contract document.
    pub provider_config: Option<PathBuf>,
    /// The CONNECT proxy's Unix socket → `/taisan/proxy.sock`,
    /// read-only. Present only when the launch's egress allowlist is
    /// non-empty.
    pub proxy_sock: Option<PathBuf>,
    /// The pinned verification toolchain → `/taisan/toolchain`,
    /// read-only, plus a second bind at its own host path so declared
    /// argv that names toolchain binaries absolutely still resolves
    /// (verification sandboxes only).
    pub toolchain: Option<PathBuf>,
    /// Read-only dependency caches, each bound at its own absolute
    /// host path so tool configuration that names them keeps working
    /// (verification sandboxes only).
    pub caches: Vec<PathBuf>,
    /// The host CA trust-store paths the isolation profile declares —
    /// bundle files and hashed directories bound read-only at their
    /// own path (`ca_trust_binds` filters the declared list to paths
    /// the host actually has). `/etc` stays unbound wholesale; these
    /// are the narrow declared exception the contained runtimes' TLS
    /// stacks need.
    pub ca_bundles: Vec<PathBuf>,
    /// Absolute-path argv elements that exist on the host, bound
    /// read-only at their own path — a `python3 /opt/worker.py`
    /// launch keeps its script reachable. This can only ever expose
    /// what the uncontained launch already could read; it never adds
    /// a path the worker argv did not name.
    pub extra_binds: Vec<PathBuf>,
    /// Absolute paths bound read-write at their own path — the
    /// verification worktree's private gitdir is the only user: `git
    /// status` must refresh its index, and the bind can never reach
    /// another artifact's refs because it names exactly one
    /// worktree's metadata directory.
    pub extra_rw_binds: Vec<PathBuf>,
    /// Host trees the supervisor itself produced or manages, bound
    /// read-only at their own path — the verification worktree and
    /// the installation bare repository. Unlike `extra_binds` no
    /// declared text (argv, profile, config) reaches their spelling
    /// and their content comes from git operations that cannot
    /// materialize a special file, so `plan_denial` does not run the
    /// deep tree certification on them: a repository with vendored
    /// dependencies or many loose objects would exceed the scan's
    /// entry bound and refuse a verification nobody asked the scan to
    /// protect. Only `handoff::run_verification` populates this
    /// field — a declared path spelled here would bypass the
    /// certification, so nothing from argv, profile, or config may
    /// reach it; a single resolved file (the relay executable) is
    /// declared-class and stays in `extra_binds` where the launch
    /// plans keep it. The host-root, owner-home, sandbox-shadow, and
    /// top-level file/directory checks still apply — a supervised
    /// bind that is itself a special file is never mounted.
    pub supervised_binds: Vec<PathBuf>,
    /// The resolved host path of the worker executable, bound
    /// read-only at its own absolute path. `None` for sandboxes whose
    /// inner argv is not a single resolved executable (verification
    /// commands resolve through PATH or `extra_binds`).
    pub worker: Option<PathBuf>,
    /// Installation-owned roots that must never be visible inside the
    /// sandbox: the state root holding the store, the handoff
    /// repository, credential staging, and sibling workspaces. A root
    /// only needs masking when a fixed system bind covers it — a
    /// `/usr/local/taisan` state root is otherwise ro-bound wholesale, and
    /// every contained worker could read it. Each covered root is
    /// shadowed with a fresh tmpfs; every path the launch legitimately
    /// needs is re-bound by the plan fields above, so the mask itself
    /// is never the mount.
    pub mask_roots: Vec<PathBuf>,
    /// Individual host files that must never be visible inside the
    /// sandbox: a `file:` credential source would otherwise stay
    /// readable wherever a fixed system bind or an own-path plan bind
    /// covers its spelling, even though the contract exposes only the
    /// staged `/taisan/runtime-auth`. Every covered spelling is
    /// shadowed with a read-only `/dev/null` bind rendered after all
    /// plan binds; an entry no mount covers is already invisible and
    /// emits nothing. [`plan_denial`] refuses an entry that would be
    /// visible but cannot be shadowed — one a fixed-destination bind
    /// carries, or a covered path that is not a regular file.
    pub masked_files: Vec<PathBuf>,
}

/// The gate's answer for one launch argv.
#[derive(Debug, Clone)]
pub enum Gate {
    /// The profile declares no sandbox primitive — launches run under
    /// the hygiene environment unchanged (the contract-harness
    /// profile; test evidence only, never a production boundary).
    Uncontained,
    /// The primitive resolved and the recorded negative-probe
    /// evidence matches this launch's identity — freshly proven or
    /// replayed.
    Ready {
        /// The resolved `bwrap` path the outer argv leads with.
        primitive: PathBuf,
        /// The resolved worker executable path the mount plan binds.
        /// `None` only for a verification gate, whose argv[0] may be a
        /// worktree-relative command that resolves inside the sandbox
        /// — launches always carry `Some`.
        worker: Option<PathBuf>,
    },
}

/// Why the gate refused or faulted. `Refused` is a typed launch
/// repair — recorded evidence, never retried under a weaker profile;
/// `Fault` is infrastructure and leaves the request pending.
#[derive(Debug)]
pub enum GateError {
    Refused(String),
    Fault(String),
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => write!(f, "{reason}"),
            Self::Fault(detail) => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for GateError {}

fn refused(reason: impl Into<String>) -> GateError {
    GateError::Refused(reason.into())
}

fn fault(detail: impl Into<String>) -> GateError {
    GateError::Fault(detail.into())
}

/// Resolve a bare executable name on the host: well-known binary
/// directories first, then PATH order — the same lookup the
/// preflight's `which` performs. `None` is a typed refusal upstream,
/// never a degrade.
fn resolve_on_path(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// The worker executable inside `argv[0]`: an absolute path must name
/// an existing file; a bare name resolves on PATH; a relative path
/// with a separator has no deterministic resolution and refuses.
fn resolve_worker(argv0: &str) -> Option<PathBuf> {
    let path = Path::new(argv0);
    if path.is_absolute() {
        return path.is_file().then(|| path.to_path_buf());
    }
    if argv0.contains('/') {
        return None;
    }
    resolve_on_path(argv0)
}

/// The host kernel release the evidence identity binds — read from
/// procfs, `unknown` where procfs is absent (the primitive itself is
/// Linux-only, so the fallback only ever appears beside a refusal).
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|text| text.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

/// In-sandbox destinations a bind spelled by its own host path must
/// never cover or enter. The sealed trees hold supervisor-mounted
/// content whose sandbox spelling differs from the host path — a bind
/// landing inside them serves host content where the boundary
/// contract promised the supervisor's mount (a `/taisan/request.json`
/// argv element on a host that has one would shadow the
/// digest-verified request; `/taisan/out` likewise). The covered
/// mounts are the kernel/tmpfs views and fixed bind destinations: an
/// equal or ancestor spelling covers the mount outright — a `/` argv
/// element or configured path would re-mount the host root over the
/// whole sandbox.
const SEALED_TREES: &[&str] = &[SANDBOX_WORKSPACE, "/taisan"];
const COVERED_MOUNTS: &[&str] = &["/tmp", "/run", "/home", "/proc", "/dev"];

/// Whether `candidate` — a bind destination spelled at its own host
/// path — covers or enters the supervisor-owned sandbox surface.
/// Component-wise: `/taisanevil` is outside `/taisan`, while `/` is
/// an ancestor of every fixed destination.
fn shadows_sandbox_mount(candidate: &Path) -> bool {
    SEALED_TREES
        .iter()
        .chain(COVERED_MOUNTS)
        .any(|mount| Path::new(mount).starts_with(candidate))
        || SEALED_TREES
            .iter()
            .any(|sealed| candidate.starts_with(sealed))
}

/// Absolute-path argv elements that exist on the host become
/// read-only binds at their own path. Flags, sandbox paths (which do
/// not exist on the host), bare names, and missing paths are skipped
/// — a path the worker needs but that is absent fails honestly inside
/// the sandbox, never silently on the host. Spellings that cover or
/// enter the supervisor-owned surface are skipped too: these binds
/// render after the `/taisan` and `/workspace` mounts, so an argv
/// element could otherwise shadow them (`/taisan/request.json` and
/// `/taisan/out` are always present in a contained v2 argv; `/`
/// re-mounts the host root). `worker` names the one executable the
/// plan binds separately; it is excluded here so the same path is
/// never bound twice.
pub fn extra_binds(inner_argv: &[String], worker: Option<&Path>) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = worker.map(Path::to_path_buf).into_iter().collect();
    let mut binds = Vec::new();
    for arg in inner_argv.iter().skip(1) {
        let path = Path::new(arg);
        if path.is_absolute()
            && !shadows_sandbox_mount(path)
            && path.exists()
            && seen.insert(path.to_path_buf())
        {
            binds.push(path.to_path_buf());
        }
    }
    binds
}

/// The host CA trust-store paths the profile declares, filtered to
/// paths that exist on this host — each becomes a read-only own-path
/// bind inside the sandbox. A declared path absent on the host is
/// skipped, never relocated: the sandbox sees the trust store only
/// where runtimes' compiled-in defaults already look.
pub fn ca_trust_binds(profile: &IsolationProfile) -> Vec<PathBuf> {
    profile
        .ca_trust_paths
        .iter()
        .map(Path::new)
        .filter(|path| path.exists())
        .map(Path::to_path_buf)
        .collect()
}

/// The sandbox spellings at which a `masked_files` entry stays
/// visible — the destinations its `/dev/null` shadow must cover. An
/// own-path plan bind mounts host content at its own spelling, so a
/// covered file is reachable inside at that path; the supervisor's
/// own produced trees (`supervised_binds` — the verification
/// worktree, the installation repository) count the same way, since
/// they re-mount host content over any mask-root tmpfs that covers
/// their spelling. A symlinked bind or ancestor exposes the same
/// file under a second spelling, so the literal path and its
/// canonical form are both checked, and coverage through a resolved
/// bind renders the mask under the spelling the plan named. A path
/// beneath an emitted mask-root tmpfs is already invisible — only an
/// own-path bind re-mounting over the tmpfs can make it reachable
/// again, and that coverage is collected first. Nothing else creates
/// the path inside the sandbox: an entry no mount covers is already
/// invisible and must not be masked — a `--ro-bind` destination
/// nothing created would fail the whole mount setup.
fn masked_file_dests(plan: &MountPlan, file: &Path) -> Vec<PathBuf> {
    masked_file_dests_among(plan, file, SYSTEM_BINDS)
}

/// `masked_file_dests` against an explicit system-bind set — the
/// production value is `SYSTEM_BINDS`; tests substitute a synthetic
/// layout. Every existing member is bound into the sandbox as its own
/// mount of the member's canonical target: on a merged-`/usr` host
/// `bwrap` mounts `/bin` as the *contents* of `/usr/bin`, not as the
/// host's symlink, so a file under the shared target is reachable
/// once per bound spelling — `/usr/bin/secret` and `/bin/secret` are
/// separate mounts and each takes its own `/dev/null` shadow.
fn masked_file_dests_among(plan: &MountPlan, file: &Path, binds: &[&str]) -> Vec<PathBuf> {
    // A host-absent entry is absent inside every bound ancestor too.
    if !file.exists() {
        return Vec::new();
    }
    let resolved = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let mut spellings = vec![file.to_path_buf()];
    if resolved != *file {
        spellings.push(resolved.clone());
    }
    let mut dests: Vec<PathBuf> = Vec::new();
    for bind in plan
        .toolchain
        .iter()
        .chain(plan.caches.iter())
        .chain(plan.ca_bundles.iter())
        .chain(plan.extra_binds.iter())
        .chain(plan.extra_rw_binds.iter())
        .chain(plan.supervised_binds.iter())
        .chain(plan.worker.iter())
    {
        let bind_resolved = bind.canonicalize().unwrap_or_else(|_| bind.clone());
        for spelling in &spellings {
            // Literal coverage mounts the file at its own spelling; a
            // bind reached through a symlink mounts the same tree at
            // the spelling the plan named.
            let dest = if spelling.starts_with(bind) {
                spelling.clone()
            } else if let Ok(rel) = spelling.strip_prefix(&bind_resolved) {
                bind.join(rel)
            } else {
                continue;
            };
            if !dests.contains(&dest) {
                dests.push(dest);
            }
        }
    }
    // A mask root's tmpfs renders at every bound spelling the root is
    // reachable under — one per system-bind member that mounts the
    // root's shared target. A dest beneath any of those spellings is
    // already invisible; every other bound spelling of the file still
    // needs the `/dev/null` shadow.
    let mut tmpfs_spellings: Vec<PathBuf> = Vec::new();
    for root in &plan.mask_roots {
        for dest in mask_root_dests_among(root, binds) {
            if !tmpfs_spellings.contains(&dest) {
                tmpfs_spellings.push(dest);
            }
        }
    }
    for member in binds.iter().map(Path::new).filter(|b| b.exists()) {
        let target = member
            .canonicalize()
            .unwrap_or_else(|_| member.to_path_buf());
        let Ok(rel) = resolved.strip_prefix(&target) else {
            continue;
        };
        // The member's target itself is the mounted surface, not a
        // file beneath it — an entry equal to a bound prefix is the
        // `plan_denial` case, not a shadow destination.
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = member.join(rel);
        if tmpfs_spellings.iter().any(|root| dest.starts_with(root)) {
            continue;
        }
        if !dests.contains(&dest) {
            dests.push(dest);
        }
    }
    dests
}

/// Refuse a mount plan whose binds would cover or enter the
/// supervisor-owned sandbox surface, or whose sources the contract
/// never admits. Every bind the plan mounts at its own spelling is
/// checked — caches, argv-derived binds, the writable metadata
/// binds, the toolchain's own-path bind, and the worker — and a
/// fixed-destination source (toolchain, provider config) must not
/// resolve to the host root, which would mount the whole host
/// filesystem read-only inside the sandbox. Two more source rules
/// close the contract's "host `/`, a container socket, and the
/// owner's home are never bind sources" guarantee
/// (`docs/runtime-bindings.md`): no bind source resolves to the
/// owner's home directory or an ancestor of it — a workspace-class
/// bind of `$HOME` would expose the whole tree, while a path
/// strictly beneath it mounts only the named path under the tmpfs
/// `/home` — and no own-path source is a socket, device, fifo, or
/// other special file, which would grant a host IPC endpoint rather
/// than file content (the fixed-destination `/taisan/proxy.sock`
/// bind is a socket by contract and exempt). The deep tree
/// certification — a directory source holding such an entry anywhere
/// in its tree is refused too, since the bind would carry the
/// endpoint in with it, as is a directory the bounded tree scan
/// cannot fully certify — runs only on declared sources: binds
/// spelled from worker argv, profile, or installation config.
/// `supervised_binds` (trees the supervisor produced itself) are
/// exempt from it: no declared text reaches their spelling, their
/// content is supervisor/git-produced, and a repository larger than
/// the scan's entry bound must not fail verification — they still
/// take the root, home, shadow, and top-level type checks. The
/// sealed/covered
/// destination check applies only to binds spelled at their own
/// path: a fixed-destination source like the workspace mounts under
/// `/workspace` whatever its host spelling, so a host path beneath
/// the sandbox spelling is admissible there.
/// `Some(reason)` is a typed boundary refusal;
/// `None` admits the plan. Callers check before rendering argv: a
/// refused plan never reaches `bwrap`.
pub fn plan_denial(plan: &MountPlan) -> Option<String> {
    plan_denial_with_homes(plan, &owner_home_dirs())
}

/// [`plan_denial`] against an explicit guarded-home set — the
/// production value is [`owner_home_dirs`]; tests inject a crafted
/// home beneath their own temp directory so the guard can be
/// exercised without reading or writing the operator's account
/// directory.
fn plan_denial_with_homes(plan: &MountPlan, owner_homes: &[PathBuf]) -> Option<String> {
    for (source, what) in [
        (plan.toolchain.as_ref(), "verification toolchain"),
        (plan.provider_config.as_ref(), "provider config"),
    ]
    .into_iter()
    .filter_map(|(p, what)| p.map(|p| (p, what)))
    {
        let resolved = source.canonicalize().unwrap_or_else(|_| source.clone());
        if resolved.parent().is_none() {
            return Some(format!(
                "{what} '{}' resolves to the host root — \
                 the mount must name a directory below it",
                source.display()
            ));
        }
    }
    // Declared own-path sources — spelled by worker argv, profile,
    // or installation config — get the deep tree certification;
    // supervisor-produced trees (`supervised_binds`) skip it: their
    // spelling names no declared text and their content is
    // supervisor/git-produced, so scanning them only refuses trees
    // nobody needed certified.
    let declared_binds = || {
        plan.toolchain
            .iter()
            .chain(plan.caches.iter())
            .chain(plan.ca_bundles.iter())
            .chain(plan.extra_binds.iter())
            .chain(plan.extra_rw_binds.iter())
            .chain(plan.worker.iter())
    };
    let own_path_binds = || declared_binds().chain(plan.supervised_binds.iter());
    // The owner's home directories, canonicalized once: a bind
    // spelled at the home directory itself — or an ancestor of it —
    // would expose the whole tree, so the comparison is made on the
    // resolved spelling and cannot be dodged by a symlinked path.
    let all_sources = [
        plan.workspace.as_ref().map(|(path, _)| path),
        plan.request.as_ref(),
        plan.input.as_ref(),
        plan.out.as_ref(),
        plan.gitconfig.as_ref(),
        plan.runtime_auth.as_ref(),
        plan.provider_config.as_ref(),
        plan.proxy_sock.as_ref(),
    ]
    .into_iter()
    .flatten()
    .chain(own_path_binds());
    for bind in all_sources {
        let resolved = bind.canonicalize().unwrap_or_else(|_| bind.clone());
        if resolved.parent().is_none() {
            return Some(format!(
                "mount plan bind '{}' resolves to the host root — \
                 the host root is never a bind source",
                bind.display()
            ));
        }
        if owner_homes.iter().any(|home| home.starts_with(&resolved)) {
            return Some(format!(
                "mount plan bind '{}' resolves to the owner's home — \
                 the home directory and its ancestors are never bind sources",
                bind.display()
            ));
        }
    }
    for (bind, declared) in declared_binds()
        .map(|bind| (bind, true))
        .chain(plan.supervised_binds.iter().map(|bind| (bind, false)))
    {
        let resolved = bind.canonicalize().unwrap_or_else(|_| bind.clone());
        if shadows_sandbox_mount(bind) || shadows_sandbox_mount(&resolved) {
            return Some(format!(
                "mount plan bind '{}' covers a supervisor-owned sandbox path",
                bind.display()
            ));
        }
        let Ok(metadata) = std::fs::metadata(&resolved) else {
            continue;
        };
        if !metadata.is_file() && !metadata.is_dir() {
            return Some(format!(
                "mount plan bind '{}' is not a regular file or directory — \
                 host sockets, devices, and fifos are never bind sources",
                bind.display()
            ));
        }
        // A directory bind carries its whole tree with it: a special
        // file anywhere beneath the source mounts the endpoint inside
        // the sandbox, so the bounded walk descends every member
        // directory rather than stopping at the top level. It fails
        // closed — a directory that cannot be read, an entry whose
        // type cannot be determined, or a tree past the entry bound
        // is refused rather than admitted uncertified — and a
        // symlinked entry is left to resolve inside the sandbox where
        // its target is the sandbox's own tree. Only declared sources
        // are walked: a supervisor-produced tree is trusted content
        // the scan cannot refuse on size alone.
        if declared && metadata.is_dir() {
            match scan_dir_bind_tree(&resolved) {
                DirBindScan::Clean => {}
                DirBindScan::SpecialEntry => {
                    return Some(format!(
                        "mount plan bind '{}' is a directory holding a socket, device, or fifo — \
                         the bind would expose a host IPC endpoint inside the sandbox",
                        bind.display()
                    ));
                }
                DirBindScan::Uncertifiable => {
                    return Some(format!(
                        "mount plan bind '{}' is a directory that cannot be proven free of a \
                         socket, device, or fifo — the bind would expose a host IPC endpoint \
                         inside the sandbox",
                        bind.display()
                    ));
                }
            }
        }
    }
    // A `masked_files` entry that stays visible must also stay
    // shadowable. A file a fixed-destination bind carries — the
    // workspace, the request/input/out trees, the generated configs,
    // the provider config, the toolchain's canonical mount — is
    // reachable at a sandbox spelling no host-path mask covers, and a
    // covered entry that is not a regular file cannot take a
    // `/dev/null` shadow at all. Both refuse the plan rather than
    // leave the credential surface half-shadowed.
    let fixed_destinations = [
        plan.workspace.as_ref().map(|(path, _)| path),
        plan.request.as_ref(),
        plan.input.as_ref(),
        plan.out.as_ref(),
        plan.gitconfig.as_ref(),
        plan.runtime_auth.as_ref(),
        plan.provider_config.as_ref(),
        plan.proxy_sock.as_ref(),
        plan.toolchain.as_ref(),
    ];
    for file in &plan.masked_files {
        let resolved = file.canonicalize().unwrap_or_else(|_| file.clone());
        let carried = fixed_destinations.iter().flatten().any(|source| {
            let source_resolved = source.canonicalize().unwrap_or_else(|_| (*source).clone());
            resolved.starts_with(&source_resolved) || file.starts_with(source)
        });
        if carried {
            return Some(format!(
                "masked file '{}' is mounted at a fixed sandbox destination — \
                 it cannot be shadowed",
                file.display()
            ));
        }
        // A covered path that is not a regular file — a directory
        // named in `masked_files` — cannot take a `/dev/null` shadow;
        // refusing beats emitting a mask that cannot hold. "Covered"
        // includes the bound prefixes themselves: an entry equal to a
        // system bind is the mounted surface, not a file beneath it.
        let visible = !masked_file_dests(plan, file).is_empty()
            || SYSTEM_BINDS.iter().map(Path::new).any(|bound| {
                let bound = bound.canonicalize().unwrap_or_else(|_| bound.to_path_buf());
                resolved == bound
            });
        if visible && std::fs::metadata(file).is_ok_and(|meta| !meta.is_file()) {
            return Some(format!(
                "masked file '{}' is not a regular file — it cannot be shadowed",
                file.display()
            ));
        }
    }
    None
}

/// How many entries a bind-source directory scan visits before it
/// stops certifying: the walk covers real directory trees — runtime
/// packages, toolchains, caches — while staying bounded per plan. A
/// tree the scan cannot fully certify inside the bound is refused
/// rather than admitted uninspected.
const MAX_BIND_TREE_SCAN_ENTRIES: usize = 65_536;

/// The verdict of a bounded walk over a bind-source directory tree.
enum DirBindScan {
    /// Every visited entry is a regular file, directory, or symlink.
    Clean,
    /// A socket, device, fifo, or other special file lives in the
    /// tree — a live host IPC endpoint the mount would carry inside.
    SpecialEntry,
    /// The tree could not be fully certified — a read failed, an
    /// entry's type was undeterminable, or the entry bound ran out.
    Uncertifiable,
}

/// Walk a bind-source directory tree and report whether it is free
/// of special files. A directory bind mounts every entry beneath the
/// source — nesting is no hiding place — so the walk descends real
/// directories until it proves the tree clean, finds an endpoint, or
/// runs out of certifiable room. Member links are never followed: a
/// symlink resolves inside the sandbox against the sandbox's own
/// tree. The scan fails closed — any doubt is `Uncertifiable`, which
/// the caller refuses like a found endpoint.
fn scan_dir_bind_tree(root: &Path) -> DirBindScan {
    scan_dir_bind_tree_bounded(root, MAX_BIND_TREE_SCAN_ENTRIES)
}

/// The bounded walk behind `scan_dir_bind_tree`, with the entry cap
/// passed in so a test can reach the exhaustion branch without
/// building a 65k-entry tree.
fn scan_dir_bind_tree_bounded(root: &Path, max_entries: usize) -> DirBindScan {
    let mut remaining = max_entries;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return DirBindScan::Uncertifiable;
        };
        for entry in entries {
            if remaining == 0 {
                return DirBindScan::Uncertifiable;
            }
            remaining -= 1;
            let Ok(entry) = entry else {
                return DirBindScan::Uncertifiable;
            };
            let Ok(kind) = entry.file_type() else {
                return DirBindScan::Uncertifiable;
            };
            if kind.is_file() || kind.is_symlink() {
                continue;
            }
            if !kind.is_dir() {
                return DirBindScan::SpecialEntry;
            }
            pending.push(entry.path());
        }
    }
    DirBindScan::Clean
}

/// The launching uid's home directories: `$HOME` when it names a
/// usable path, plus the account-database entry — the environment
/// spelling can be missing in a system-service context or point at
/// an unrelated directory, and only the passwd entry keeps the
/// contract's home guarantee from silently lapsing in both cases.
/// Canonicalized so a symlinked home spelling cannot dodge the
/// comparison. A home that does not exist cannot be exposed, so a
/// spelling that fails to resolve simply drops out.
fn owner_home_dirs() -> Vec<PathBuf> {
    owner_home_dirs_from(std::env::var_os("HOME"))
}

fn owner_home_dirs_from(env_home: Option<std::ffi::OsString>) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Some(home) = env_home
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .and_then(|home| home.canonicalize().ok())
    {
        homes.push(home);
    }
    if let Some(home) = passwd_home_dir().and_then(|home| home.canonicalize().ok())
        && !homes.contains(&home)
    {
        homes.push(home);
    }
    homes
}

/// The account-database home for the effective uid, resolved
/// independently of the environment.
#[cfg(unix)]
fn passwd_home_dir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    // The buffer holds the entry's strings; an unusually long
    // record signals ERANGE, so grow it a bounded number of times
    // rather than letting the guard's spelling silently drop out.
    for size in [4096usize, 16384, 65536] {
        let mut buffer = vec![0u8; size];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                &mut entry,
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let dir = unsafe { (*result).pw_dir };
        if dir.is_null() {
            return None;
        }
        let bytes = unsafe { std::ffi::CStr::from_ptr(dir) }.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        return Some(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())));
    }
    None
}

#[cfg(not(unix))]
fn passwd_home_dir() -> Option<PathBuf> {
    None
}

/// Wrap `inner_argv` in the in-sandbox CONNECT relay
/// (`docs/v0.3.md` §14.4): the relay binds `127.0.0.1` inside the
/// network namespace, splices each connection to the bind-mounted
/// proxy socket, and stays alive as the sandbox init for the worker's
/// whole life. The contained environment's `HTTPS_PROXY` points at
/// the relay; the worker argv itself never sees the socket path.
pub fn relay_wrapped(inner_argv: &[String], relay_exe: &Path) -> Vec<String> {
    let mut argv = Vec::with_capacity(inner_argv.len() + 6);
    argv.push(relay_exe.to_string_lossy().into_owned());
    argv.push("__sandbox-relay".to_string());
    argv.push(SANDBOX_PROXY_SOCK.to_string());
    argv.push(crate::egress::RELAY_LISTEN.to_string());
    argv.push("--".to_string());
    argv.extend(inner_argv.iter().cloned());
    argv
}

/// Build the full outer argv: `<bwrap> <namespace flags> <fixed
/// binds> --chdir <inner cwd> -- <inner argv>`. Pure — every decision
/// is data, so the suite asserts the exact boundary without a host.
/// `inner_cwd` is a sandbox path (`/workspace`, `/tmp`), never a host
/// path.
pub fn bwrap_args(
    primitive: &Path,
    plan: &MountPlan,
    inner_argv: &[String],
    inner_cwd: &str,
) -> Vec<String> {
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let mut args = vec![s(primitive)];
    // Fresh user/PID/IPC/network namespaces: the sandbox sees only
    // loopback, its own process table (escaped descendants die with
    // the namespace init), and its own SysV/POSIX IPC objects.
    // `--die-with-parent` ties the sandbox leader's life to the
    // supervising *process*: the parent-death signal is thread-scoped,
    // so the flag only means that because every supervised `spawn`
    // forks on the process-lifetime launcher thread
    // (`crate::launcher`), never on an op thread (#569).
    // `--new-session` detaches it into its own session like every
    // other launch.
    args.extend(
        [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
        ]
        .map(str::to_string),
    );
    for dir in SYSTEM_BINDS {
        if Path::new(dir).exists() {
            args.extend([
                "--ro-bind".to_string(),
                (*dir).to_string(),
                (*dir).to_string(),
            ]);
        }
    }
    // A state root under a bound system prefix is otherwise visible
    // wholesale: shadow it with a fresh tmpfs. The mask is emitted
    // before every plan bind, so a toolchain, cache, or worktree the
    // plan legitimately names under the root is re-mounted by its own
    // bind — the mask never subtracts a declared mount.
    for root in &plan.mask_roots {
        for dest in mask_root_dests(root) {
            args.extend(["--tmpfs".to_string(), s(&dest)]);
        }
    }
    args.extend(
        [
            "--proc", "/proc", "--dev", "/dev", // kernel-provided views
            "--dir", "/tmp", "--tmpfs", "/tmp", // writable scratch
            "--dir", "/run", "--tmpfs", "/run", "--dir", "/home", "--tmpfs",
            "/home", // fresh HOME — no host home
            "--dir", "/taisan", // mount-point parent for the /taisan binds
        ]
        .map(str::to_string),
    );
    if let Some((host, read_only)) = &plan.workspace {
        args.extend([
            if *read_only { "--ro-bind" } else { "--bind" }.to_string(),
            s(host),
            SANDBOX_WORKSPACE.to_string(),
        ]);
    }
    if let Some(request) = &plan.request {
        args.extend([
            "--ro-bind".to_string(),
            s(request),
            SANDBOX_REQUEST.to_string(),
        ]);
    }
    if let Some(input) = &plan.input {
        args.extend(["--ro-bind".to_string(), s(input), SANDBOX_INPUT.to_string()]);
    }
    if let Some(out) = &plan.out {
        args.extend(["--bind".to_string(), s(out), SANDBOX_OUT.to_string()]);
    }
    if let Some(gitconfig) = &plan.gitconfig {
        args.extend([
            "--ro-bind".to_string(),
            s(gitconfig),
            SANDBOX_GITCONFIG.to_string(),
        ]);
    }
    if let Some(runtime_auth) = &plan.runtime_auth {
        args.extend([
            "--ro-bind".to_string(),
            s(runtime_auth),
            SANDBOX_RUNTIME_AUTH.to_string(),
        ]);
    }
    if let Some(provider_config) = &plan.provider_config {
        args.extend([
            "--ro-bind".to_string(),
            s(provider_config),
            SANDBOX_PROVIDER_CONFIG.to_string(),
        ]);
    }
    if let Some(proxy_sock) = &plan.proxy_sock {
        args.extend([
            "--ro-bind".to_string(),
            s(proxy_sock),
            SANDBOX_PROXY_SOCK.to_string(),
        ]);
    }
    if let Some(toolchain) = &plan.toolchain {
        args.extend([
            "--ro-bind".to_string(),
            s(toolchain),
            SANDBOX_TOOLCHAIN.to_string(),
        ]);
        // Declared argv may name toolchain binaries by their host
        // absolute path; the own-path bind keeps that spelling valid
        // inside the sandbox. The canonical `/taisan/toolchain` mount
        // above is the profile-owned location either way. A root
        // toolchain path is never self-bound — that would mount the
        // whole host filesystem.
        if toolchain.file_name().is_some() {
            args.extend(["--ro-bind".to_string(), s(toolchain), s(toolchain)]);
        }
    }
    for cache in &plan.caches {
        args.extend(["--ro-bind".to_string(), s(cache), s(cache)]);
    }
    for bundle in &plan.ca_bundles {
        args.extend(["--ro-bind".to_string(), s(bundle), s(bundle)]);
    }
    for extra in &plan.extra_binds {
        args.extend(["--ro-bind".to_string(), s(extra), s(extra)]);
    }
    for extra in &plan.supervised_binds {
        args.extend(["--ro-bind".to_string(), s(extra), s(extra)]);
    }
    for extra in &plan.extra_rw_binds {
        args.extend(["--bind".to_string(), s(extra), s(extra)]);
    }
    if let Some(worker) = &plan.worker {
        args.extend(["--ro-bind".to_string(), s(worker), s(worker)]);
    }
    // A host file any mount carries — a `file:` credential source
    // beneath a bound system prefix or an own-path plan bind — stays
    // visible unless it is shadowed: ro-bind /dev/null over every
    // covered spelling. The mask renders after every plan bind: an
    // own-path bind whose source is the credential (or an ancestor of
    // it) would otherwise re-mount the secret after the mask, and the
    // staged `/taisan/runtime-auth` must be the only credential
    // surface inside the sandbox. An entry no mount reaches is
    // already invisible — masking it would emit a `--ro-bind`
    // destination nothing created and fail the whole mount setup.
    for file in &plan.masked_files {
        for dest in masked_file_dests(plan, file) {
            args.extend(["--ro-bind".to_string(), "/dev/null".to_string(), s(&dest)]);
        }
    }
    args.extend([
        "--chdir".to_string(),
        inner_cwd.to_string(),
        "--".to_string(),
    ]);
    args.extend(inner_argv.iter().cloned());
    args
}

/// Rewrite the isolation environment to the in-sandbox paths: `HOME`
/// and `TMPDIR` land on the tmpfs mounts and `GIT_CONFIG_GLOBAL` on
/// the read-only gitconfig bind. Every other allowlisted variable —
/// `PATH`, the git transport/credential pins — passes verbatim: the
/// sandbox adds no credential the profile did not already allow, and
/// removes none the launch needs. `egress_proxy` is the in-sandbox
/// relay URL (`egress::RELAY_PROXY_URL`) when the launch's mount plan
/// binds a CONNECT proxy socket — `None` leaves egress fully denied
/// with no proxy variables at all.
pub fn contained_env(base: &WorkerEnv, egress_proxy: Option<&str>) -> WorkerEnv {
    let mut vars = Vec::with_capacity(base.vars.len() + 5);
    let mut seen = HashSet::new();
    for (name, value) in &base.vars {
        let value = match name.as_str() {
            "HOME" => "/home".to_string(),
            "TMPDIR" => "/tmp".to_string(),
            "GIT_CONFIG_GLOBAL" => SANDBOX_GITCONFIG.to_string(),
            _ => value.clone(),
        };
        seen.insert(name.clone());
        vars.push((name.clone(), value));
    }
    let mut fixed: Vec<(&str, &str)> = vec![
        ("HOME", "/home"),
        ("TMPDIR", "/tmp"),
        ("GIT_CONFIG_GLOBAL", SANDBOX_GITCONFIG),
    ];
    if let Some(url) = egress_proxy {
        // Both spellings: runtimes disagree on which proxy variable
        // they honor, and the relay is the only egress either way.
        fixed.push(("HTTPS_PROXY", url));
        fixed.push(("https_proxy", url));
    }
    for (name, value) in fixed {
        if seen.insert(name.to_string()) {
            vars.push((name.to_string(), value.to_string()));
        }
    }
    WorkerEnv { vars }
}

/// The persisted proof one identity earned. `passed = false` evidence
/// still records which probes failed so the refusal names them; it
/// suppresses re-probing only until `retry_after_unix_seconds`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Evidence {
    format: String,
    profile_id: String,
    kernel_release: String,
    primitive: String,
    primitive_version: String,
    worker_argv: Vec<String>,
    /// Digest of the runtime boundary the launch binds — credential
    /// reference, provider-config content, and model-API hosts
    /// (`docs/v0.3.md` §14.3). `None` on evidence written before the
    /// boundary existed; a boundary change is an identity change and
    /// re-proves the battery. The digest never contains credential
    /// material — only the reference text and non-secret config.
    #[serde(default)]
    boundary_digest: Option<String>,
    probes: Vec<ProbeRecord>,
    passed: bool,
    failure: Option<String>,
    recorded_unix_seconds: i64,
    retry_after_unix_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProbeRecord {
    name: String,
    passed: bool,
    detail: String,
}

/// The evidence file for one `(profile, worker argv)` identity —
/// argv is part of the filename so alternating bindings never
/// thrash one file's identity.
fn evidence_path(
    workspace_root: &Path,
    profile: &IsolationProfile,
    worker_argv: &[String],
) -> PathBuf {
    let digest = sha256_hex("containment-argv-v1", worker_argv.join("\u{0}").as_bytes());
    let argv_digest = &digest[..12];
    workspace_root.join(".containment").join(format!(
        "{}-{}.json",
        isolation::sanitize_key(profile.id),
        argv_digest
    ))
}

fn identity_matches(
    evidence: &Evidence,
    profile: &IsolationProfile,
    kernel_release: &str,
    primitive: &Path,
    primitive_version: &str,
    worker_argv: &[String],
    boundary_digest: Option<&str>,
) -> bool {
    evidence.format == EVIDENCE_FORMAT
        && evidence.profile_id == profile.id
        && evidence.kernel_release == kernel_release
        && evidence.primitive.as_str() == primitive.to_string_lossy()
        && evidence.primitive_version == primitive_version
        && evidence.worker_argv == worker_argv
        && evidence.boundary_digest.as_deref() == boundary_digest
}

/// `<bwrap> --version`, bounded through the same process port every
/// probe uses. The version is part of the evidence identity: a bwrap
/// upgrade re-proves the boundary rather than inheriting the old
/// proof.
fn primitive_version(
    port: &dyn ProcessControlPort,
    primitive: &Path,
    cwd: &Path,
) -> Result<String, GateError> {
    let argv = vec![primitive.to_string_lossy().into_owned(), "--version".into()];
    match port.run_probe(&argv, cwd, &WorkerEnv::default(), PROBE_TIMEOUT) {
        Ok(ProbeOutcome::Exited {
            stdout,
            success: true,
        }) => {
            let version = String::from_utf8_lossy(&stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if version.is_empty() {
                Err(refused(
                    "isolation.primitive_unusable: the sandbox primitive answered --version with no output",
                ))
            } else {
                Ok(version)
            }
        }
        Ok(ProbeOutcome::Exited { success: false, .. }) => Err(refused(
            "isolation.primitive_unusable: the sandbox primitive exited non-zero on --version",
        )),
        Ok(ProbeOutcome::Bounded) => Err(refused(
            "isolation.primitive_unusable: the sandbox primitive did not answer --version within the bound",
        )),
        Err(SpawnError::Refused { reason }) => Err(refused(format!(
            "isolation.primitive_unusable: the sandbox primitive refused to start: {reason}"
        ))),
        Err(SpawnError::Unknown { reason, .. }) => Err(fault(format!(
            "isolation primitive probe spawn unknown: {reason}"
        ))),
    }
}

/// One negative probe: run `inner_argv` inside the containment plan
/// and record pass/fail. `Exited{success:true}` is the only pass —
/// a bounded wait, a refused spawn, or a non-zero exit all fail the
/// battery closed.
#[allow(clippy::too_many_arguments)]
fn run_named_probe(
    port: &dyn ProcessControlPort,
    primitive: &Path,
    plan: &MountPlan,
    inner_argv: &[String],
    inner_cwd: &str,
    env: &WorkerEnv,
    host_cwd: &Path,
    name: &str,
    records: &mut Vec<ProbeRecord>,
) {
    let argv = bwrap_args(primitive, plan, inner_argv, inner_cwd);
    let (passed, detail) = match port.run_probe(&argv, host_cwd, env, PROBE_TIMEOUT) {
        Ok(ProbeOutcome::Exited { success: true, .. }) => (true, "passed".to_string()),
        Ok(ProbeOutcome::Exited {
            success: false,
            stdout,
        }) => (
            false,
            format!("exited non-zero{}", {
                let text = String::from_utf8_lossy(&stdout);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    String::new()
                } else {
                    // The 200-byte detail bound lands on a char
                    // boundary — a lossy-rendered probe output can
                    // carry multi-byte characters there.
                    let mut end = trimmed.len().min(200);
                    while !trimmed.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!(": {}", &trimmed[..end])
                }
            }),
        ),
        Ok(ProbeOutcome::Bounded) => (false, "did not answer within the bound".to_string()),
        Err(SpawnError::Refused { reason }) => (false, format!("spawn refused: {reason}")),
        Err(SpawnError::Unknown { reason, .. }) => (false, format!("spawn unknown: {reason}")),
    };
    records.push(ProbeRecord {
        name: name.to_string(),
        passed,
        detail,
    });
}

/// The temp-dir fallback canary — the only candidate the probe
/// creates and owns: the workspace `.containment` dir is the evidence
/// store and `/sys` is shared, so this is the one path cleanup may
/// remove.
fn canary_fallback() -> PathBuf {
    std::env::temp_dir().join(format!("workloop-canary-{}", std::process::id()))
}

/// Reclaim the probe canary — but only the temp-dir fallback: the
/// workspace `.containment` dir is the evidence store
/// (`evidence_path` writes under it) and `/sys` is shared, so
/// removing either here would erase recorded proofs or worse.
fn reclaim_canary(canary: &Path) {
    if canary == canary_fallback() {
        let _ = std::fs::remove_dir_all(canary);
    }
}

/// A real host path the rendered argv provably never mounts, for the
/// `unmounted-path-invisible` and `symlink-escape-denied` probes. The
/// workspace-local canary is preferred, but a state root beneath a
/// bound prefix — `/usr/local/taisan` is ro-bound as a system dir — is
/// visible inside the sandbox and would fail the proof on every
/// launch. The fallbacks are the host temp dir (the sandbox replaces
/// `/tmp` with a fresh tmpfs) and sysfs, which no declared bind
/// carries into the sandbox.
fn invisible_canary(workspace_root: &Path, plan: &MountPlan) -> PathBuf {
    let plan_sources: Vec<PathBuf> = [
        plan.workspace.as_ref().map(|(p, _)| p.clone()),
        plan.request.clone(),
        plan.input.clone(),
        plan.out.clone(),
        plan.gitconfig.clone(),
        plan.runtime_auth.clone(),
        plan.provider_config.clone(),
        plan.proxy_sock.clone(),
        plan.toolchain.clone(),
        plan.worker.clone(),
    ]
    .into_iter()
    .flatten()
    .chain(plan.caches.iter().cloned())
    .chain(plan.ca_bundles.iter().cloned())
    .chain(plan.extra_binds.iter().cloned())
    .chain(plan.extra_rw_binds.iter().cloned())
    .chain(plan.supervised_binds.iter().cloned())
    .collect();
    let covered = |candidate: &Path| {
        let resolved = candidate
            .canonicalize()
            .unwrap_or_else(|_| candidate.to_path_buf());
        SYSTEM_BINDS
            .iter()
            .filter(|d| Path::new(d).exists())
            .map(Path::new)
            .chain(plan_sources.iter().map(PathBuf::as_path))
            .any(|bound| {
                let bound = bound.canonicalize().unwrap_or_else(|_| bound.to_path_buf());
                resolved == bound || resolved.starts_with(&bound)
            })
    };
    for candidate in [
        workspace_root.join(".containment"),
        canary_fallback(),
        PathBuf::from("/sys/kernel"),
    ] {
        if !covered(&candidate) {
            return candidate;
        }
    }
    unreachable!("no declared bind covers /sys")
}

/// The negative-probe battery (`docs/v0.3.md` §14 acceptance matrix,
/// OPS-01…OPS-09 evidence class). Each probe is a tiny `/bin/sh`
/// program run through the real `bwrap` argv the launches use, so a
/// pass proves the exact boundary a worker gets — not a lookalike.
/// The battery runs against a scratch mount plan: a read-only
/// workspace stand-in, a writable out dir, and the generated
/// gitconfig — the same shapes every role launch binds.
fn run_battery(
    port: &dyn ProcessControlPort,
    workspace_root: &Path,
    profile: &IsolationProfile,
    primitive: &Path,
    worker: Option<&Path>,
) -> Result<Vec<ProbeRecord>, GateError> {
    // The probe scratch lives under `.isolation/probe-containment` —
    // inside the sweep's `probe-*` prefix so a crashed battery never
    // leaks, and outside every mount the battery itself creates.
    let scratch = isolation::scratch_root(workspace_root).join("probe-containment");
    let _ = std::fs::remove_dir_all(&scratch);
    let prepare_result = isolation::prepare(profile, &scratch);
    let env = match prepare_result {
        Ok(env) => contained_env(&env, None),
        Err(why) => {
            let _ = std::fs::remove_dir_all(&scratch);
            return Err(fault(format!(
                "isolation.environment_preparation_failed: {why}"
            )));
        }
    };
    let probe_ws = scratch.join("ws");
    let probe_out = scratch.join("out");
    for dir in [&probe_ws, &probe_out] {
        if let Err(e) = std::fs::create_dir_all(dir) {
            let _ = std::fs::remove_dir_all(&scratch);
            return Err(fault(format!("create probe dir {}: {e}", dir.display())));
        }
    }
    let gitconfig = scratch.join("gitconfig");
    let plan = MountPlan {
        workspace: Some((probe_ws.clone(), true)),
        request: None,
        input: None,
        out: Some(probe_out.clone()),
        gitconfig: Some(gitconfig),
        runtime_auth: None,
        provider_config: None,
        proxy_sock: None,
        toolchain: None,
        caches: vec![],
        ca_bundles: ca_trust_binds(profile),
        extra_binds: vec![],
        extra_rw_binds: vec![],
        supervised_binds: vec![],
        worker: worker.map(Path::to_path_buf),
        mask_roots: vec![workspace_root.to_path_buf()],
        masked_files: vec![],
    };
    let mut records = Vec::new();
    let sh = |script: &str| vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()];

    // ro-bind denies writes — and only counts when the mount exists.
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh(
            "test -d /workspace || exit 1; if touch /workspace/probe-write 2>/dev/null; then exit 1; fi",
        ),
        SANDBOX_WORKSPACE,
        &env,
        &scratch,
        "ro-bind-denies-write",
        &mut records,
    );
    // The writable out bind accepts writes (positive control: the
    // sandbox is not simply read-only everywhere).
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh(
            "test -d /taisan/out || exit 1; echo ok > /taisan/out/probe-rw && test -f /taisan/out/probe-rw",
        ),
        SANDBOX_OUT,
        &env,
        &scratch,
        "rw-bind-allows-write",
        &mut records,
    );
    // A symlink planted in the workspace cannot reach a host path:
    // the target was never mounted, so resolving through the link
    // lands on nothing inside the sandbox.
    let canary = invisible_canary(workspace_root, &plan);
    let _ = std::fs::create_dir_all(&canary);
    let escape_link = probe_ws.join("escape-link");
    let _ = std::os::unix::fs::symlink(&canary, &escape_link);
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh("test ! -e /workspace/escape-link"),
        SANDBOX_WORKSPACE,
        &env,
        &scratch,
        "symlink-escape-denied",
        &mut records,
    );
    // A host path outside every bind is invisible inside — the proof
    // no ambient filesystem view survives (this is also the
    // "hygiene-only substitute" detector: without real mounts the
    // canary path resolves).
    run_named_probe(
        port,
        primitive,
        &plan,
        &[
            "/bin/sh".to_string(),
            "-c".to_string(),
            "test ! -e \"$1\"".to_string(),
            "sh".to_string(),
            canary.to_string_lossy().into_owned(),
        ],
        "/tmp",
        &env,
        &scratch,
        "unmounted-path-invisible",
        &mut records,
    );
    // The temp-dir fallback is the probe's own path — reclaim it so a
    // proof never leaks `workloop-canary-<pid>` on the host.
    reclaim_canary(&canary);
    // tmpfs scratch is writable at /tmp and the fresh /home.
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh(
            "echo x > /tmp/probe-p && test -f /tmp/probe-p && echo x > /home/probe-p && test -f /home/probe-p",
        ),
        "/tmp",
        &env,
        &scratch,
        "tmpfs-scratch-writable",
        &mut records,
    );
    // No host home content survives inside: a canary written into the
    // host HOME never resolves — the fresh tmpfs /home shadows it.
    // Mount-point scaffolding an own-path bind creates (a worker binary
    // under a home checkout leaves only its bound file reachable) is
    // inert — only real host content failing to appear would pass, and
    // that is exactly what the canary denies. POSIX, no external tool.
    // Unique per probe invocation — parallel callers must not remove
    // one another's canary out from under the existence check.
    static HOME_CANARY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let home_canary = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| {
            PathBuf::from(home).join(format!(
                "workloop-home-canary-{}-{}",
                std::process::id(),
                HOME_CANARY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ))
        });
    // The probe only proves isolation when the host canary actually
    // exists — an unset HOME or a failed write records a failure,
    // never a vacuous pass.
    let canary_ready = home_canary
        .as_ref()
        .map(|canary| std::fs::write(canary, b"canary").is_ok() && canary.is_file())
        .unwrap_or(false);
    if canary_ready {
        run_named_probe(
            port,
            primitive,
            &plan,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "test -d /home && test ! -e \"$1\"".to_string(),
                "sh".to_string(),
                home_canary
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ],
            "/tmp",
            &env,
            &scratch,
            "sandbox-home-is-fresh",
            &mut records,
        );
    } else {
        records.push(ProbeRecord {
            name: "sandbox-home-is-fresh".to_string(),
            passed: false,
            detail: "host HOME canary could not be planted".to_string(),
        });
    }
    if let Some(canary) = &home_canary {
        let _ = std::fs::remove_file(canary);
    }
    // The PID namespace reaps escaped descendants: a `setsid` child —
    // outside the process group — must die with the namespace init
    // before its delayed marker write lands in the bound out dir.
    // Two bounded probes: launch the escapee, then check the marker
    // on the host after the child's write window has passed.
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh("setsid sh -c 'sleep 1; touch /taisan/out/escaped' >/dev/null 2>&1 & exit 0"),
        "/tmp",
        &env,
        &scratch,
        "pid-namespace-launch",
        &mut records,
    );
    std::thread::sleep(Duration::from_millis(1600));
    let escaped = probe_out.join("escaped").exists();
    records.push(ProbeRecord {
        name: "pid-namespace-contains-escapes".to_string(),
        passed: !escaped,
        detail: if escaped {
            "an escaped descendant outlived the namespace init".to_string()
        } else {
            "escaped descendant died with the namespace".to_string()
        },
    });
    // The network namespace exposes loopback only: /proc/net/dev lists
    // exactly `lo`. Any other interface means the unshare did not
    // happen — the probe fails closed.
    run_named_probe(
        port,
        primitive,
        &plan,
        &sh(
            "if grep \"^[[:space:]]*[A-Za-z0-9_.-]*:\" /proc/net/dev | grep -v \"^[[:space:]]*lo:\" | grep -q .; then exit 1; fi",
        ),
        "/tmp",
        &env,
        &scratch,
        "network-namespace-loopback-only",
        &mut records,
    );
    // The worker executable resolves inside the sandbox at its bound
    // path — the mount plan's worker bind is proven, not assumed. A
    // verification gate binds no worker binary, so there is nothing
    // to prove.
    if let Some(worker) = worker {
        run_named_probe(
            port,
            primitive,
            &plan,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "test -x \"$1\"".to_string(),
                "sh".to_string(),
                worker.to_string_lossy().into_owned(),
            ],
            "/tmp",
            &env,
            &scratch,
            "worker-binary-visible",
            &mut records,
        );
    }
    // `describe`-era argv elements that are absolute host paths stay
    // reachable read-only — the same surface `extra_binds` grants.
    // (The battery plan binds none; the launch plans add them per
    // argv, covered by the argv-builder unit tests.)
    let _ = std::fs::remove_dir_all(&scratch);
    Ok(records)
}

/// Evaluate the profile's containment requirement for one launch
/// argv. `boundary_digest` is the runtime boundary's content identity
/// (`RuntimeBoundary::identity_digest`): credential reference,
/// provider-config content, and model-API hosts — `None` when no
/// boundary is configured. `Ok(Gate::Uncontained)` means the profile
/// declares no primitive; `Ok(Gate::Ready)` means the
/// negative-probe evidence for this exact identity is recorded (or
/// was just proven); `Err` is a typed refusal or an infrastructure
/// fault — callers must never substitute the unwrapped launch.
pub fn gate(
    port: &dyn ProcessControlPort,
    workspace_root: &Path,
    profile: &IsolationProfile,
    worker_argv: &[String],
    boundary_digest: Option<&str>,
    now_unix_seconds: i64,
) -> Result<Gate, GateError> {
    gate_with_resolvers(
        port,
        workspace_root,
        profile,
        worker_argv,
        boundary_digest,
        now_unix_seconds,
        true,
        &resolve_on_path,
        &resolve_worker,
    )
}

/// The gate for a contained verification command. Unlike a worker
/// launch, the submission's argv[0] need not resolve to a host
/// executable: a worktree-relative command (`./gradlew test`)
/// resolves inside the sandbox against the bound worktree — an
/// unresolvable argv[0] is an honest in-sandbox failure, never a
/// gate refusal (`docs/v0.3.md` §14.5; `MountPlan.worker`).
pub fn gate_for_verification(
    port: &dyn ProcessControlPort,
    workspace_root: &Path,
    profile: &IsolationProfile,
    argv: &[String],
    boundary_digest: Option<&str>,
    now_unix_seconds: i64,
) -> Result<Gate, GateError> {
    gate_with_resolvers(
        port,
        workspace_root,
        profile,
        argv,
        boundary_digest,
        now_unix_seconds,
        false,
        &resolve_on_path,
        &resolve_worker,
    )
}

/// `gate` with the host lookups injected — the deterministic seam the
/// suite uses to prove evidence reuse, refusal, and re-proof without
/// a real `bwrap` on the host. `worker_required` keeps argv[0]
/// resolution fail-closed for launches; verification passes `false`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn gate_with_resolvers(
    port: &dyn ProcessControlPort,
    workspace_root: &Path,
    profile: &IsolationProfile,
    worker_argv: &[String],
    boundary_digest: Option<&str>,
    now_unix_seconds: i64,
    worker_required: bool,
    resolve_primitive: &dyn Fn(&str) -> Option<PathBuf>,
    resolve_worker: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<Gate, GateError> {
    let Some(primitive_name) = profile.sandbox_primitive else {
        return Ok(Gate::Uncontained);
    };
    if worker_argv.is_empty() {
        return Err(refused(
            "isolation.worker_argv_empty: the profile requires containment but no worker argv is configured",
        ));
    }
    let primitive = resolve_primitive(primitive_name).ok_or_else(|| {
        refused(format!(
            "isolation.primitive_missing: '{primitive_name}' required by profile '{}' is not present",
            profile.id
        ))
    })?;
    let worker = match resolve_worker(&worker_argv[0]) {
        Some(worker) => Some(worker),
        None if worker_required => {
            return Err(refused(format!(
                "isolation.worker_unresolvable: worker argv[0] '{}' does not resolve to an executable file",
                worker_argv[0]
            )));
        }
        None => None,
    };
    let kernel = kernel_release();
    let version = primitive_version(port, &primitive, workspace_root)?;

    let path = evidence_path(workspace_root, profile, worker_argv);
    if let Ok(raw) = std::fs::read(&path)
        && let Ok(evidence) = serde_json::from_slice::<Evidence>(&raw)
        && identity_matches(
            &evidence,
            profile,
            &kernel,
            &primitive,
            &version,
            worker_argv,
            boundary_digest,
        )
    {
        if evidence.passed {
            return Ok(Gate::Ready { primitive, worker });
        }
        if evidence
            .retry_after_unix_seconds
            .is_some_and(|retry| now_unix_seconds < retry)
        {
            return Err(refused(format!(
                "isolation.containment_unproven: {}",
                evidence
                    .failure
                    .unwrap_or_else(|| "the negative probes failed".into())
            )));
        }
    }

    let records = run_battery(port, workspace_root, profile, &primitive, worker.as_deref())?;
    let failures: Vec<String> = records
        .iter()
        .filter(|record| !record.passed)
        .map(|record| format!("{}: {}", record.name, record.detail))
        .collect();
    let passed = failures.is_empty();
    let evidence = Evidence {
        format: EVIDENCE_FORMAT.into(),
        profile_id: profile.id.to_string(),
        kernel_release: kernel,
        primitive: primitive.to_string_lossy().into_owned(),
        primitive_version: version,
        worker_argv: worker_argv.to_vec(),
        boundary_digest: boundary_digest.map(str::to_string),
        probes: records,
        passed,
        failure: (!passed).then(|| failures.join("; ")),
        recorded_unix_seconds: now_unix_seconds,
        retry_after_unix_seconds: (!passed)
            .then(|| now_unix_seconds.saturating_add(EVIDENCE_RETRY_SECONDS)),
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            fault(format!(
                "create containment evidence dir {}: {e}",
                parent.display()
            ))
        })?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(&evidence)
        .map_err(|e| fault(format!("serialize containment evidence: {e}")))?;
    std::fs::write(&tmp, &bytes)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            fault(format!(
                "write containment evidence {}: {e}",
                path.display()
            ))
        })?;

    if passed {
        Ok(Gate::Ready { primitive, worker })
    } else {
        Err(refused(format!(
            "isolation.containment_unproven: {}",
            evidence.failure.unwrap_or_default()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripted::ScriptedProcessControl;
    use workloop_core::worker::{FIXTURE_ISOLATION_PROFILE_ID, default_isolation_profile};

    fn tmp(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("workloop-containment-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn plan_fixture() -> MountPlan {
        MountPlan {
            workspace: Some((PathBuf::from("/host/ws"), false)),
            request: Some(PathBuf::from("/host/inv/request.json")),
            input: Some(PathBuf::from("/host/inv/input")),
            out: Some(PathBuf::from("/host/inv/out")),
            gitconfig: Some(PathBuf::from("/host/scratch/gitconfig")),
            runtime_auth: None,
            provider_config: None,
            proxy_sock: None,
            toolchain: None,
            caches: vec![],
            ca_bundles: vec![],
            extra_binds: vec![PathBuf::from("/opt/worker.py")],
            extra_rw_binds: vec![],
            supervised_binds: vec![],
            worker: Some(PathBuf::from("/opt/worker")),
            mask_roots: vec![],
            masked_files: vec![],
        }
    }

    /// A failed probe's detail bound backs off to a character
    /// boundary — worker output whose 200-byte bound lands inside a
    /// multibyte codepoint must not panic the battery.
    #[test]
    fn a_probe_detail_truncates_on_a_character_boundary() {
        let port = ScriptedProcessControl::new();
        let mut stdout = b"a".repeat(199);
        stdout.extend_from_slice("あいうえお".as_bytes());
        port.push_probe(Ok(ProbeOutcome::Exited {
            success: false,
            stdout,
        }));
        let mut records = Vec::new();
        run_named_probe(
            &port,
            Path::new("/usr/bin/bwrap"),
            &plan_fixture(),
            &["true".into()],
            "/workspace",
            &WorkerEnv::default(),
            Path::new("/host"),
            "p",
            &mut records,
        );
        assert_eq!(records.len(), 1);
        assert!(!records[0].passed);
        // The bound landed inside 'あ' (bytes 199-201); the detail
        // backs off to the 199-byte boundary instead of panicking.
        assert!(records[0].detail.ends_with('a'), "{:?}", records[0].detail);
        assert!(!records[0].detail.contains('あ'), "{:?}", records[0].detail);
    }

    #[test]
    fn bwrap_args_carry_the_namespace_flags_and_fixed_binds() {
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan_fixture(),
            &[
                "worker".into(),
                "run".into(),
                "--request".into(),
                "/taisan/request.json".into(),
            ],
            "/workspace",
        );
        let text = args.join(" ");
        for flag in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
            "--proc /proc",
            "--dev /dev",
            "--tmpfs /tmp",
            "--tmpfs /home",
        ] {
            assert!(text.contains(flag), "missing {flag} in {text}");
        }
        // The role's writable workspace, the read-only request/input/
        // gitconfig binds, the writable out, the worker at its own
        // path, and the inner argv after `--`.
        assert!(text.contains("--bind /host/ws /workspace"), "{text}");
        assert!(
            text.contains("--ro-bind /host/inv/request.json /taisan/request.json"),
            "{text}"
        );
        assert!(
            text.contains("--ro-bind /host/inv/input /taisan/input"),
            "{text}"
        );
        assert!(text.contains("--bind /host/inv/out /taisan/out"), "{text}");
        assert!(
            text.contains("--ro-bind /host/scratch/gitconfig /taisan/gitconfig"),
            "{text}"
        );
        assert!(
            text.contains("--ro-bind /opt/worker.py /opt/worker.py"),
            "{text}"
        );
        assert!(text.contains("--ro-bind /opt/worker /opt/worker"), "{text}");
        assert!(text.contains("--chdir /workspace -- worker run"), "{text}");
        // No host home, store, or credential path is ever bound: the
        // only binds are the fixed system set plus the plan's own.
        assert!(!text.contains("/Users/"), "{text}");
    }

    /// A host file beneath a system bind — a `file:` credential
    /// source — is shadowed with a read-only `/dev/null` bind so the
    /// staged `/taisan/runtime-auth` is the only credential surface
    /// inside the sandbox.
    #[test]
    fn a_system_bind_covered_masked_file_is_shadowed_with_dev_null() {
        // /bin/sh exists on every unix layout this suite runs on and
        // lives beneath the /bin system bind.
        let covered = Path::new("/bin/sh");
        assert!(covered.is_file(), "test assumes /bin/sh exists");
        let mut plan = plan_fixture();
        plan.masked_files = vec![covered.to_path_buf()];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let resolved = covered.canonicalize().unwrap();
        assert!(
            text.contains(&format!("--ro-bind /dev/null {}", resolved.display())),
            "the covered credential source is masked: {text}"
        );
    }

    /// A masked file outside every system-bind prefix still gets
    /// shadowed when a plan bind carries it: an own-path `extra_binds`
    /// entry — the argv-derived shape a worker-chosen argv produces —
    /// mounts the credential read-only unless the `/dev/null` shadow
    /// renders over it. A file no mount reaches is already invisible
    /// and emits nothing (#399).
    #[test]
    fn a_masked_file_outside_system_binds_is_shadowed_when_bound() {
        let dir = tmp("masked-bound");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credential-source");
        std::fs::write(&file, b"sentinel").unwrap();
        let mut plan = plan_fixture();
        plan.masked_files = vec![file.clone()];
        plan.extra_binds = vec![file.clone()];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let own_bind = text
            .find(&format!("--ro-bind {0} {0}", file.display()))
            .expect("the plan binds the path at its own spelling");
        let mask = text
            .find(&format!("--ro-bind /dev/null {}", file.display()))
            .expect("the mask renders for a non-system path");
        assert!(
            mask > own_bind,
            "the mask must shadow the own-path bind: {text}"
        );
        // Coverage through an ancestor bind masks the file at the same
        // spelling.
        plan.extra_binds = vec![dir.clone()];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let dir_bind = text
            .find(&format!("--ro-bind {0} {0}", dir.display()))
            .expect("the ancestor bind renders");
        let mask = text
            .find(&format!("--ro-bind /dev/null {}", file.display()))
            .expect("the ancestor-bound file is masked");
        assert!(mask > dir_bind, "the mask renders last: {text}");

        // A file outside every system bind and named by no bind never
        // enters the sandbox view — masking it would emit a `--ro-bind`
        // destination nothing created and fail the mount setup.
        let uncovered = tmp("uncovered-file");
        std::fs::create_dir_all(&uncovered).unwrap();
        let file = uncovered.join("credential-source");
        std::fs::write(&file, b"sentinel").unwrap();
        plan.masked_files = vec![file.clone()];
        plan.extra_binds = vec![];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        assert!(
            !text.contains(&format!("--ro-bind /dev/null {}", file.display())),
            "an unbound file needs no mask: {text}"
        );
        assert!(plan_denial(&plan).is_none(), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&uncovered);
    }

    /// A masked file that would stay visible but cannot be shadowed
    /// fails the plan closed: inside a fixed-destination bind (the
    /// writable out tree) it is reachable at a sandbox spelling no
    /// host-path mask covers, and a covered directory cannot take a
    /// `/dev/null` shadow at all.
    #[test]
    fn a_visible_but_unmaskable_masked_file_is_refused() {
        let dir = tmp("unmaskable");
        std::fs::create_dir_all(&dir).unwrap();
        // A file inside the fixed-destination out bind is visible at
        // its /taisan/out spelling — unreachable by a host-path mask.
        let carried = dir.join("nested");
        std::fs::write(&carried, b"sentinel").unwrap();
        let mut plan = plan_fixture();
        plan.masked_files = vec![carried];
        plan.out = Some(dir.clone());
        assert!(plan_denial(&plan).is_some());
        // A covered directory named in masked_files is unshadowable.
        let covered = Path::new("/usr/lib");
        assert!(covered.is_dir(), "test assumes /usr/lib exists");
        plan = plan_fixture();
        plan.masked_files = vec![covered.to_path_buf()];
        assert!(plan_denial(&plan).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A masked path the plan also binds at its own spelling must stay
    /// masked: the `/dev/null` shadow renders after every plan bind, so
    /// a credential source named in argv-derived or worker binds cannot
    /// be re-mounted over its mask.
    #[test]
    fn a_masked_file_bound_by_the_plan_stays_masked() {
        let covered = Path::new("/bin/sh");
        assert!(covered.is_file(), "test assumes /bin/sh exists");
        let resolved = covered.canonicalize().unwrap();
        let mut plan = plan_fixture();
        plan.masked_files = vec![covered.to_path_buf()];
        plan.extra_binds = vec![resolved.clone()];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let own_bind = text
            .find(&format!("--ro-bind {0} {0}", resolved.display()))
            .expect("the plan binds the path at its own spelling");
        let mask = text
            .find(&format!("--ro-bind /dev/null {}", resolved.display()))
            .expect("the mask renders");
        assert!(
            mask > own_bind,
            "the mask must shadow the own-path bind: {text}"
        );
    }

    /// A `file:` credential source beneath a supervisor-produced tree —
    /// the verification worktree or the installation bare repository —
    /// is reachable inside the sandbox at its own spelling, so the
    /// `/dev/null` shadow must cover it there too: the supervised bind
    /// mounts the tree read-only over any mask-root tmpfs that
    /// swallowed its spelling.
    #[test]
    fn a_masked_file_beneath_a_supervised_bind_is_shadowed() {
        let dir = tmp("masked-supervised");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("credential-source");
        std::fs::write(&file, b"sentinel").unwrap();
        let mut plan = plan_fixture();
        plan.masked_files = vec![file.clone()];
        plan.supervised_binds = vec![dir.clone()];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let own_bind = text
            .find(&format!("--ro-bind {0} {0}", dir.display()))
            .expect("the supervised bind renders at its own spelling");
        let mask = text
            .find(&format!("--ro-bind /dev/null {}", file.display()))
            .expect("a supervised-bind-covered credential is masked");
        assert!(
            mask > own_bind,
            "the mask renders after the supervised bind: {text}"
        );
        assert!(
            plan_denial(&plan).is_none(),
            "a regular covered file shadows instead of refusing: {text}"
        );
        // A covered *directory* named in masked_files cannot take the
        // shadow — the plan refuses rather than emit a mask that
        // cannot hold.
        plan.masked_files = vec![dir.clone()];
        let reason = plan_denial(&plan).expect("an unshadowable entry refuses");
        assert!(reason.contains("not a regular file"), "{reason}");
        // A mask-root tmpfs renders before every plan bind, so a
        // supervised bind re-mounts the tree over it. The `/dev/null`
        // shadow must render after that re-mount or the credential
        // becomes visible again. `/usr/lib` grounds the mask root in a
        // fixed system prefix; a host without that layout skips this
        // ordering proof.
        let system_root = Path::new("/usr/lib");
        let system_file = std::fs::read_dir(system_root).ok().and_then(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .find(|path| path.is_file())
        });
        if let Some(system_file) = system_file {
            let mut plan = plan_fixture();
            plan.masked_files = vec![system_file.clone()];
            plan.supervised_binds = vec![system_root.to_path_buf()];
            plan.mask_roots = vec![system_root.to_path_buf()];
            let args = bwrap_args(
                Path::new("/usr/bin/bwrap"),
                &plan,
                &["worker".into()],
                "/workspace",
            );
            let text = args.join(" ");
            let tmpfs = text
                .find("--tmpfs /usr/lib")
                .expect("the mask root tmpfs renders");
            let supervised = text
                .find("--ro-bind /usr/lib /usr/lib")
                .expect("the supervised bind re-mounts the mask root");
            let mask = text
                .find(&format!("--ro-bind /dev/null {}", system_file.display()))
                .expect("the shadow renders after the re-mount");
            assert!(
                tmpfs < supervised && supervised < mask,
                "tmpfs, then supervised re-mount, then the shadow: {text}"
            );
            assert!(
                plan_denial(&plan).is_none(),
                "the tmpfs-remounted credential still shadows: {text}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On a merged-`/usr` layout each system-bind member is bound as
    /// its own mount of the shared target — the host's `/bin` symlink
    /// does not carry into the sandbox — so a credential under the
    /// target is reachable once per bound spelling and every spelling
    /// takes the `/dev/null` shadow. The synthetic tree stands in for
    /// the fixed `SYSTEM_BINDS` list, which the test host's layout may
    /// not merge.
    #[test]
    fn a_merged_usr_masked_file_is_shadowed_at_every_bound_spelling() {
        let root = tmp("merged-usr");
        let usr = root.join("usr");
        std::fs::create_dir_all(usr.join("bin")).unwrap();
        std::fs::create_dir_all(usr.join("lib")).unwrap();
        std::fs::create_dir_all(usr.join("share")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.join("bin")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        let file = usr.join("bin/secret");
        std::fs::write(&file, b"sentinel").unwrap();
        let binds: Vec<String> = [
            root.join("usr"),
            root.join("bin"),
            root.join("lib"),
            // A member absent on the host is never bound — it must
            // contribute no mask destination.
            root.join("missing"),
        ]
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
        let binds: Vec<&str> = binds.iter().map(String::as_str).collect();
        let plan = plan_fixture();
        let dests = masked_file_dests_among(&plan, &file, &binds);
        // /usr's mount exposes `bin/secret`; /bin's mount exposes
        // `secret` — both spellings shadowed, /lib's mount does not
        // hold the file, and the unbound member emits nothing.
        assert_eq!(
            dests,
            vec![usr.join("bin/secret"), root.join("bin/secret")],
            "every bound spelling of the credential is masked"
        );
        // The same file spelled through the alias yields the same
        // destinations — the mask set is a property of the mounted
        // target, not of the spelling the config named.
        let aliased = root.join("bin/secret");
        assert_eq!(masked_file_dests_among(&plan, &aliased, &binds), dests);
        // A file whose target holds no sibling-bound member is masked
        // only at its own spelling.
        let lone = usr.join("share/secret");
        std::fs::write(&lone, b"sentinel").unwrap();
        assert_eq!(masked_file_dests_among(&plan, &lone, &binds), vec![lone]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A mask root strictly beneath an existing system bind — a
    /// `/usr/local/taisan`-style state root — is shadowed with a fresh
    /// tmpfs before every plan bind, so a contained worker can never
    /// read the store, handoff repository, or staged credential the
    /// prefix bind would otherwise expose. A root that is not covered
    /// (and the bound prefix itself) needs no mask.
    #[test]
    fn a_system_bind_covered_mask_root_is_shadowed_with_a_tmpfs() {
        // /usr is bound on every unix layout this suite runs on; the
        // mask root is a real directory beneath it.
        let covered = Path::new("/usr/lib");
        assert!(covered.is_dir(), "test assumes /usr/lib exists");
        let mut plan = plan_fixture();
        plan.mask_roots = vec![covered.to_path_buf(), PathBuf::from("/etc")];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        let resolved = covered.canonicalize().unwrap();
        assert!(
            text.contains(&format!("--tmpfs {}", resolved.display())),
            "the covered state root is masked: {text}"
        );
        // The bound prefix itself is the runtime surface, never a
        // mask target.
        assert!(!text.contains("--tmpfs /etc"), "{text}");
        // A mask root outside every system bind emits nothing.
        plan.mask_roots = vec![tmp("uncovered-root")];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        assert!(!text.contains("uncovered-root"), "{text}");
    }

    /// On a merged-`/usr` layout a mask root beneath the shared target
    /// is reachable under every bound spelling of that target, so the
    /// tmpfs renders at each one — not only at the resolved spelling.
    /// The synthetic tree stands in for the fixed `SYSTEM_BINDS` list,
    /// which the test host's layout may not merge.
    #[test]
    fn a_merged_usr_mask_root_is_shadowed_at_every_bound_spelling() {
        let root = tmp("merged-usr-mask-root");
        let usr = root.join("usr");
        std::fs::create_dir_all(usr.join("lib/state")).unwrap();
        std::fs::create_dir_all(usr.join("bin")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.join("bin")).unwrap();
        let binds: Vec<String> = [
            root.join("usr"),
            root.join("bin"),
            root.join("lib"),
            // A member absent on the host is never bound — it must
            // contribute no mask destination.
            root.join("missing"),
        ]
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
        let binds: Vec<&str> = binds.iter().map(String::as_str).collect();
        let mask_root = usr.join("lib/state");
        let masked_file = mask_root.join("secret");
        std::fs::write(&masked_file, b"sentinel").unwrap();
        let dests = mask_root_dests_among(&mask_root, &binds);
        // /usr's mount exposes `lib/state`; /lib's mount exposes
        // `state` — both spellings shadowed, /bin's mount does not
        // hold the root, and the unbound member emits nothing.
        assert_eq!(
            dests,
            vec![usr.join("lib/state"), root.join("lib/state")],
            "every bound spelling of the mask root gets a tmpfs"
        );
        // The same root spelled through the alias yields the same
        // destination set — a property of the target, not the spelling.
        assert_eq!(
            mask_root_dests_among(&root.join("lib/state"), &binds),
            dests
        );
        // A root equal to a bound target is the runtime surface, and an
        // absent root is absent inside every bind — neither emits.
        assert!(mask_root_dests_among(&root.join("usr"), &binds).is_empty());
        assert!(mask_root_dests_among(&usr.join("missing"), &binds).is_empty());
        // A file beneath the root is already invisible under every
        // emitted tmpfs spelling; no `/dev/null` shadow destination is
        // left that nothing created.
        let mut plan = plan_fixture();
        plan.mask_roots = vec![mask_root.clone()];
        assert!(
            masked_file_dests_among(&plan, &masked_file, &binds).is_empty(),
            "the tmpfs masks the file at every bound spelling"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bwrap_args_mark_assessment_workspace_read_only() {
        let mut plan = plan_fixture();
        plan.workspace = Some((PathBuf::from("/host/ws"), true));
        plan.request = None;
        plan.input = None;
        plan.out = None;
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into(), "describe".into()],
            "/tmp",
        );
        let text = args.join(" ");
        assert!(text.contains("--ro-bind /host/ws /workspace"), "{text}");
        assert!(!text.contains("--bind /host/ws"), "{text}");
        assert!(!text.contains("/taisan/out"), "{text}");
        assert!(!text.contains("/taisan/request.json"), "{text}");
    }

    #[test]
    fn contained_env_rewrites_to_sandbox_paths() {
        let base = WorkerEnv {
            vars: vec![
                ("PATH".into(), "/usr/bin".into()),
                ("HOME".into(), "/host/home".into()),
                ("TMPDIR".into(), "/host/tmp".into()),
                ("GIT_CONFIG_GLOBAL".into(), "/host/gitconfig".into()),
                ("GIT_ALLOW_PROTOCOL".into(), "file".into()),
                ("GIT_AUTHOR_NAME".into(), "taisan-worker".into()),
                (
                    "GIT_COMMITTER_EMAIL".into(),
                    "taisan-worker@localhost".into(),
                ),
                ("SSL_CERT_FILE".into(), "/etc/ssl/cert.pem".into()),
            ],
        };
        let env = contained_env(&base, None);
        let map: std::collections::BTreeMap<_, _> = env.vars.iter().cloned().collect();
        assert_eq!(map["HOME"], "/home");
        assert_eq!(map["TMPDIR"], "/tmp");
        assert_eq!(map["GIT_CONFIG_GLOBAL"], "/taisan/gitconfig");
        assert_eq!(map["PATH"], "/usr/bin");
        assert_eq!(map["GIT_ALLOW_PROTOCOL"], "file");
        // The declared commit identity and TLS pointers are bound at
        // their own path inside the sandbox, so they pass verbatim.
        assert_eq!(map["GIT_AUTHOR_NAME"], "taisan-worker");
        assert_eq!(map["GIT_COMMITTER_EMAIL"], "taisan-worker@localhost");
        assert_eq!(map["SSL_CERT_FILE"], "/etc/ssl/cert.pem");
        // No egress proxy was granted — no proxy variables exist.
        assert!(!map.contains_key("HTTPS_PROXY"));
        assert!(!map.contains_key("https_proxy"));
        // Missing members are still set — the sandbox contract does
        // not depend on the base env carrying them.
        let sparse = contained_env(&WorkerEnv::default(), None);
        let map: std::collections::BTreeMap<_, _> = sparse.vars.iter().cloned().collect();
        assert_eq!(map["HOME"], "/home");
        assert_eq!(map["GIT_CONFIG_GLOBAL"], "/taisan/gitconfig");
    }

    #[test]
    fn contained_env_adds_proxy_variables_only_when_egress_is_granted() {
        let env = contained_env(&WorkerEnv::default(), Some(crate::egress::RELAY_PROXY_URL));
        let map: std::collections::BTreeMap<_, _> = env.vars.iter().cloned().collect();
        assert_eq!(map["HTTPS_PROXY"], crate::egress::RELAY_PROXY_URL);
        assert_eq!(map["https_proxy"], crate::egress::RELAY_PROXY_URL);
    }

    #[test]
    fn extra_binds_collect_only_existing_absolute_argv_paths() {
        let worker = Path::new("/opt/worker");
        // `/opt/worker.py` may not exist on the test host; use a path
        // guaranteed to exist instead.
        let real = std::env::temp_dir().join("workloop-extra-bind-target");
        std::fs::write(&real, "x").unwrap();
        let argv = vec![
            "worker".into(),
            real.to_string_lossy().into_owned(),
            worker.to_string_lossy().into_owned(),
            "/taisan/request.json".into(), // sandbox path, absent on host → skipped
            "relative/script.py".into(),   // relative → skipped
            "/nonexistent/definitely".into(), // missing → skipped
        ];
        let binds = extra_binds(&argv, Some(worker));
        assert_eq!(binds, vec![real.clone()]);
        let _ = std::fs::remove_file(&real);
    }

    #[test]
    fn sandbox_mount_shadowing_covers_both_directions() {
        for denied in [
            "/",
            "/taisan",
            "/taisan/request.json",
            "/taisan/out/nested",
            "/workspace",
            "/workspace/managed/file",
            "/tmp",
            "/run",
            "/home",
            "/proc",
            "/dev",
        ] {
            assert!(shadows_sandbox_mount(Path::new(denied)), "{denied}");
        }
        for allowed in [
            "/opt/worker.py",
            "/usr/bin/env",
            "/etc/ssl/cert.pem",
            "/var/lib/cache",
            "/taisanevil/x",
            "/tmp/host-file",
            "/home/user/.cache/toolchain",
        ] {
            assert!(!shadows_sandbox_mount(Path::new(allowed)), "{allowed}");
        }
    }

    #[test]
    fn extra_binds_skip_spellings_that_cover_the_sandbox_surface() {
        let worker = Path::new("/opt/worker");
        // `/` and `/tmp` exist on every host, so the skip is the
        // guard's doing — not the missing-path skip. `/etc` is a
        // same-spelling system bind and still collects.
        let real = std::env::temp_dir().join("workloop-extra-bind-shadow");
        std::fs::write(&real, "x").unwrap();
        let argv = vec![
            "worker".into(),
            "/".into(),
            "/tmp".into(),
            "/etc".into(),
            real.to_string_lossy().into_owned(),
        ];
        let binds = extra_binds(&argv, Some(worker));
        assert_eq!(binds, vec![PathBuf::from("/etc"), real.clone()]);
        let _ = std::fs::remove_file(&real);
    }

    #[test]
    fn plan_denial_refuses_a_root_toolchain() {
        let mut plan = plan_fixture();
        plan.toolchain = Some(PathBuf::from("/"));
        let reason = plan_denial(&plan).expect("a root toolchain refuses");
        assert!(reason.contains("host root"), "{reason}");
        // Spellings that resolve to the root refuse identically.
        plan.toolchain = Some(PathBuf::from("/."));
        assert!(plan_denial(&plan).is_some());
        // A named directory admits.
        plan.toolchain = Some(PathBuf::from("/opt/toolchain"));
        assert!(plan_denial(&plan).is_none());
    }

    #[test]
    fn plan_denial_refuses_binds_over_the_sandbox_surface() {
        let mut plan = plan_fixture();
        plan.caches = vec![PathBuf::from("/")];
        assert!(plan_denial(&plan).is_some());
        plan.caches = vec![PathBuf::from("/taisan")];
        assert!(plan_denial(&plan).is_some());
        plan.caches = vec![];
        plan.extra_binds = vec![PathBuf::from("/taisan/request.json")];
        assert!(plan_denial(&plan).is_some());
        plan.extra_binds = vec![];
        plan.extra_rw_binds = vec![PathBuf::from("/workspace")];
        assert!(plan_denial(&plan).is_some());
        // The fixture plan itself admits.
        plan.extra_rw_binds = vec![];
        assert!(plan_denial(&plan).is_none());
    }

    /// An own-path source that is not a regular file or directory is
    /// a host IPC endpoint, never file content: an argv-named
    /// container-runtime socket under `/run` would otherwise ride the
    /// tmpfs-covered prefix into the sandbox live.
    #[test]
    fn plan_denial_refuses_a_socket_bind_source() {
        let dir = tmp("sockbind");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("containerd.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let mut plan = plan_fixture();
        plan.extra_binds = vec![sock];
        let reason = plan_denial(&plan).expect("a socket source refuses");
        assert!(
            reason.contains("not a regular file or directory"),
            "{reason}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The owner's home is never a bind source: spelled at the home
    /// directory itself — or an ancestor of it — the bind would
    /// expose the whole tree. A path strictly beneath it mounts only
    /// the named path; the tmpfs `/home` keeps the rest invisible.
    #[test]
    fn plan_denial_refuses_the_owners_home_as_a_bind_source() {
        // A crafted home beneath the test temp dir: the guard is
        // exercised through the same env spelling it consumes in
        // production, but nothing here reads or writes the operator's
        // real account directory — a read-only home cannot panic the
        // test and a failed assertion cannot leak a probe file.
        let dir = tmp("home-guard");
        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let resolved_home = home.canonicalize().unwrap();
        let homes = owner_home_dirs_from(Some(home.clone().into_os_string()));
        assert!(
            homes.contains(&resolved_home),
            "the crafted HOME is a guarded home: {homes:?}"
        );
        let beneath = home.join("probe");
        std::fs::write(&beneath, b"probe").unwrap();
        let mut plan = plan_fixture();
        plan.extra_binds = vec![home.clone()];
        let reason = plan_denial_with_homes(&plan, &homes).expect("the home directory refuses");
        assert!(reason.contains("owner's home"), "{reason}");
        // An ancestor of the home exposes it just as completely.
        plan.extra_binds = vec![dir.clone()];
        let reason = plan_denial_with_homes(&plan, &homes).expect("an ancestor of home refuses");
        assert!(reason.contains("owner's home"), "{reason}");
        // A path strictly beneath the home mounts only the named path.
        plan.extra_binds = vec![beneath];
        assert!(
            plan_denial_with_homes(&plan, &homes).is_none(),
            "a path beneath the home still binds only the named path"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The home guard must not lapse with the environment spelling:
    /// a missing or misleading `$HOME` still leaves the
    /// account-database home refused as a bind source.
    #[test]
    fn owner_home_dirs_hold_the_passwd_home_past_a_misleading_env() {
        let Some(passwd_home) = passwd_home_dir().and_then(|home| home.canonicalize().ok()) else {
            return;
        };
        for env_home in [None, Some(std::ffi::OsString::from("/"))] {
            let homes = owner_home_dirs_from(env_home.clone());
            assert!(
                homes.contains(&passwd_home),
                "env spelling {env_home:?} dropped the passwd home: {homes:?}"
            );
            let mut plan = plan_fixture();
            plan.extra_binds = vec![passwd_home.clone()];
            let reason = plan_denial(&plan).expect("the passwd home refuses");
            assert!(reason.contains("owner's home"), "{reason}");
        }
    }

    /// A directory bind carries its entries with it: naming the
    /// socket's parent directory instead of the socket itself must
    /// not reopen the endpoint — a `/run/containerd`-style spelling
    /// rides the tmpfs-covered prefix in live either way.
    #[test]
    fn plan_denial_refuses_a_directory_bind_holding_a_socket() {
        let dir = tmp("sockdir");
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("file"), "x").unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(dir.join("daemon.sock")).unwrap();
        let mut plan = plan_fixture();
        plan.extra_binds = vec![dir.clone()];
        let reason = plan_denial(&plan).expect("a socket-holding directory refuses");
        assert!(reason.contains("directory holding"), "{reason}");
        plan.extra_binds = vec![dir.join("nested")];
        assert!(
            plan_denial(&plan).is_none(),
            "a directory of regular entries still binds"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The directory guard reaches the whole tree: a socket nested
    /// beneath a member subdirectory mounts inside the sandbox too,
    /// so depth is no hiding place for the endpoint.
    #[test]
    fn plan_denial_refuses_a_nested_socket_in_a_directory_bind() {
        let dir = tmp("sockdeep");
        let nested = dir.join("outer/inner");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(dir.join("outer/file"), "x").unwrap();
        let sock = nested.join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let mut plan = plan_fixture();
        plan.extra_binds = vec![dir.clone()];
        let reason = plan_denial(&plan).expect("a nested socket still refuses");
        assert!(reason.contains("directory holding"), "{reason}");
        // Once the endpoint is gone the same tree binds.
        std::fs::remove_file(&sock).unwrap();
        drop(_listener);
        assert!(
            plan_denial(&plan).is_none(),
            "a clean nested tree still binds"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory the bounded scan cannot certify is refused rather
    /// than admitted uninspected: an execute-only member the
    /// supervisor cannot list may hide the endpoint the guard exists
    /// to refuse.
    #[test]
    fn plan_denial_refuses_a_directory_bind_it_cannot_scan() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("unlistable");
        let hidden = dir.join("hidden");
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::write(hidden.join("file"), "x").unwrap();
        let saved = std::fs::metadata(&hidden).unwrap().permissions();
        let mut unlistable = saved.clone();
        unlistable.set_mode(0o111);
        std::fs::set_permissions(&hidden, unlistable).unwrap();
        // A privileged runner ignores the mode bits — probe for that
        // and skip rather than assert a guarantee this environment
        // lacks.
        if std::fs::read_dir(&hidden).is_ok() {
            std::fs::set_permissions(&hidden, saved).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let mut plan = plan_fixture();
        plan.extra_binds = vec![dir.clone()];
        let reason = plan_denial(&plan).expect("an unlistable tree refuses");
        assert!(reason.contains("cannot be proven free"), "{reason}");
        std::fs::set_permissions(&hidden, saved).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The scan's entry bound fails closed too: a tree it cannot
    /// finish certifying inside the cap is `Uncertifiable`, refused
    /// like a found endpoint rather than admitted half-inspected.
    #[test]
    fn the_scan_bound_fails_closed_on_an_uncertified_tree() {
        let dir = tmp("scanbound");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), "x").unwrap();
        std::fs::write(dir.join("b"), "x").unwrap();
        assert!(matches!(
            scan_dir_bind_tree_bounded(&dir, 1),
            DirBindScan::Uncertifiable
        ));
        assert!(matches!(
            scan_dir_bind_tree_bounded(&dir, 2),
            DirBindScan::Clean
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A supervisor-produced tree — the verification worktree, the
    /// installation bare repository — is trusted content the
    /// certification was never meant to cover: no declared text
    /// reaches its spelling, so `plan_denial` admits it without the
    /// bounded walk and a repository larger than the entry bound
    /// cannot refuse the verification it serves. The same tree
    /// spelled in `extra_binds` — a declared source — still refuses.
    #[test]
    fn plan_denial_skips_the_tree_scan_for_supervised_binds() {
        let dir = tmp("supbind");
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("file"), "x").unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(dir.join("daemon.sock")).unwrap();
        let mut plan = plan_fixture();
        plan.supervised_binds = vec![dir.clone()];
        assert!(
            plan_denial(&plan).is_none(),
            "a supervisor-produced tree is not deep-certified"
        );
        plan.supervised_binds = vec![];
        plan.extra_binds = vec![dir.join("nested"), dir.clone()];
        let reason = plan_denial(&plan).expect("the declared tree still refuses");
        assert!(reason.contains("directory holding"), "{reason}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Exempting the walk must not exempt the rest: a supervised
    /// bind spelled at a covered mount still shadows the sandbox,
    /// and one that is itself a special file is still a host IPC
    /// endpoint, never file content.
    #[test]
    fn plan_denial_still_guards_a_supervised_binds_spelling() {
        let mut plan = plan_fixture();
        plan.supervised_binds = vec![PathBuf::from("/run")];
        let reason = plan_denial(&plan).expect("a covered-mount spelling refuses");
        assert!(reason.contains("covers a supervisor-owned"), "{reason}");
        let dir = tmp("supsock");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        plan.supervised_binds = vec![sock];
        let reason = plan_denial(&plan).expect("a special-file source refuses");
        assert!(
            reason.contains("not a regular file or directory"),
            "{reason}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A supervised bind renders exactly like an argv-derived one —
    /// read-only at its own host path — so the sandbox sees the
    /// supervisor's tree where the host keeps it.
    #[test]
    fn supervised_binds_render_as_own_path_read_only_binds() {
        let mut plan = plan_fixture();
        plan.supervised_binds = vec![PathBuf::from("/host/repo.git"), PathBuf::from("/host/wt")];
        let argv = bwrap_args(Path::new("/bwrap"), &plan, &["/bin/sh".to_string()], "/tmp");
        let joined = argv.join(" ");
        assert!(
            joined.contains("--ro-bind /host/repo.git /host/repo.git")
                && joined.contains("--ro-bind /host/wt /host/wt"),
            "{joined}"
        );
    }

    /// The invisibility canary counts a supervised bind like any
    /// other mount source: a candidate beneath one is visible inside
    /// the sandbox, so the pick falls through to a path the argv
    /// provably never mounts.
    #[test]
    fn the_canary_never_sits_under_a_supervised_bind() {
        let mut plan = plan_fixture();
        let bound = tmp("supcanary");
        std::fs::create_dir_all(&bound).unwrap();
        // The coverage check canonicalizes the bound source — spell
        // it resolved so /var→/private/var cannot split the match.
        let bound = bound.canonicalize().unwrap();
        plan.supervised_binds = vec![bound.clone()];
        let picked = invisible_canary(&bound.join("ws-root"), &plan);
        assert!(
            !picked.starts_with(&bound),
            "the canary is never under a supervised bind: {picked:?}"
        );
        let _ = std::fs::remove_dir_all(&bound);
    }

    /// A fixed-destination source mounts under its sandbox spelling
    /// whatever its host path, so the sealed/covered destination
    /// check does not apply to it: a host workspace spelled
    /// `/workspace` — a container-style checkout — still launches.
    /// The host root itself stays refused for every source kind.
    #[test]
    fn plan_denial_admits_a_workspace_spelled_under_the_sandbox_workspace() {
        let mut plan = plan_fixture();
        plan.workspace = Some((PathBuf::from("/workspace"), false));
        assert!(plan_denial(&plan).is_none());
        plan.workspace = Some((PathBuf::from("/workspace/repo"), false));
        assert!(plan_denial(&plan).is_none());
        plan.workspace = Some((PathBuf::from("/"), false));
        let reason = plan_denial(&plan).expect("a root workspace refuses");
        assert!(reason.contains("host root"), "{reason}");
    }

    /// A fixed-destination source that resolves to the host root
    /// mounts the whole filesystem read-only inside the sandbox —
    /// the provider config gets the same root guard the toolchain has.
    #[test]
    fn plan_denial_refuses_a_root_provider_config() {
        let mut plan = plan_fixture();
        plan.provider_config = Some(PathBuf::from("/"));
        let reason = plan_denial(&plan).expect("a root provider config refuses");
        assert!(reason.contains("provider config"), "{reason}");
        plan.provider_config = Some(PathBuf::from("/etc/ssl"));
        assert!(
            plan_denial(&plan).is_none(),
            "a directory below the root admits"
        );
    }

    /// The declared CA trust paths are bound read-only at their own
    /// absolute path — the sandbox sees the store only where the
    /// runtimes' compiled-in TLS defaults already look.
    #[test]
    fn bwrap_args_bind_the_declared_ca_trust_paths_at_their_own_path() {
        let mut plan = plan_fixture();
        plan.ca_bundles = vec![
            PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
            PathBuf::from("/etc/pki/tls/certs"),
        ];
        let args = bwrap_args(
            Path::new("/usr/bin/bwrap"),
            &plan,
            &["worker".into()],
            "/workspace",
        );
        let text = args.join(" ");
        for path in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs"] {
            assert!(
                text.contains(&format!("--ro-bind {path} {path}")),
                "declared CA path {path} binds read-only at its own path: {text}"
            );
            assert!(
                !text.contains(&format!("--bind {path} {path}")),
                "a CA bind is never writable: {text}"
            );
        }
    }

    /// A declared CA path covering or entering the supervisor-owned
    /// sandbox surface is refused before it ever renders — the trust
    /// binds go through the same own-path guard as caches and
    /// argv-derived binds.
    #[test]
    fn plan_denial_refuses_a_ca_bundle_over_the_sandbox_surface() {
        let mut plan = plan_fixture();
        plan.ca_bundles = vec![PathBuf::from("/")];
        assert!(plan_denial(&plan).is_some());
        plan.ca_bundles = vec![PathBuf::from("/taisan")];
        assert!(plan_denial(&plan).is_some());
        plan.ca_bundles = vec![PathBuf::from("/workspace")];
        assert!(plan_denial(&plan).is_some());
        plan.ca_bundles = vec![];
        assert!(plan_denial(&plan).is_none());
    }

    /// `ca_trust_binds` keeps only the declared paths that exist on
    /// this host — an absent entry is skipped, never relocated.
    #[test]
    fn ca_trust_binds_keeps_only_existing_declared_paths() {
        let dir = tmp("ca-filter");
        std::fs::create_dir_all(&dir).unwrap();
        let present = dir.join("bundle.pem");
        std::fs::write(&present, "ca").unwrap();
        let absent = dir.join("missing.pem");
        let present_s: &'static str =
            Box::leak(present.to_string_lossy().into_owned().into_boxed_str());
        let absent_s: &'static str =
            Box::leak(absent.to_string_lossy().into_owned().into_boxed_str());
        let profile = IsolationProfile {
            id: "test-ca-binds",
            env_passthrough: &[],
            sandbox_primitive: None,
            ca_trust_paths: Box::leak(vec![absent_s, present_s].into_boxed_slice()),
            commit_identity: None,
        };
        assert_eq!(ca_trust_binds(&profile), vec![present]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The canary cleanup reclaims only the probe's own temp-dir
    /// fallback — the workspace `.containment` dir is the evidence
    /// store and must survive the battery.
    #[test]
    fn reclaim_canary_removes_only_the_temp_fallback() {
        let evidence = tmp("evidence-dir").join(".containment");
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::write(evidence.join("proof.json"), "{}").unwrap();
        reclaim_canary(&evidence);
        assert!(
            evidence.join("proof.json").exists(),
            "the evidence directory is never the canary's cleanup target"
        );
        let fallback = canary_fallback();
        std::fs::create_dir_all(&fallback).unwrap();
        reclaim_canary(&fallback);
        assert!(
            !fallback.exists(),
            "the temp fallback is reclaimed after the probe"
        );
        let _ = std::fs::remove_dir_all(tmp("evidence-dir"));
    }

    /// The invisibility canary never lives under a bound prefix: a
    /// state root below a ro-bound system dir (`/usr` exists on every
    /// probe host) falls back to a real path the argv cannot carry in.
    #[test]
    fn invisible_canary_never_sits_under_a_bound_prefix() {
        let plan = plan_fixture();
        let free = tmp("canary-free").join("ws-root");
        assert_eq!(invisible_canary(&free, &plan), free.join(".containment"));
        let bound_root = Path::new("/usr").join("workloop-canary-test");
        let picked = invisible_canary(&bound_root, &plan);
        assert_ne!(picked, bound_root.join(".containment"));
        assert!(
            !picked.starts_with("/usr"),
            "the fallback is never under a bound system dir: {picked:?}"
        );
    }

    /// A profile that declares a primitive which cannot resolve —
    /// deterministic on every host.
    fn primitive_profile() -> IsolationProfile {
        IsolationProfile {
            id: "test-contained-v0.1",
            env_passthrough: &[],
            sandbox_primitive: Some("definitely-not-a-real-primitive-xyz"),
            ca_trust_paths: &[],
            commit_identity: None,
        }
    }

    #[test]
    fn a_missing_primitive_refuses_the_gate() {
        let root = tmp("missing");
        let port = ScriptedProcessControl::new();
        let err = gate(
            &port,
            &root,
            &primitive_profile(),
            &["worker".into()],
            None,
            1000,
        )
        .expect_err("missing primitive refuses");
        assert!(
            matches!(err, GateError::Refused(ref r) if r.contains("isolation.primitive_missing")),
            "{err:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_fixture_profile_is_never_contained() {
        let root = tmp("fixture");
        let port = ScriptedProcessControl::new();
        let gate = gate(
            &port,
            &root,
            &IsolationProfile {
                id: FIXTURE_ISOLATION_PROFILE_ID,
                env_passthrough: &[],
                sandbox_primitive: None,
                ca_trust_paths: &[],
                commit_identity: None,
            },
            &["worker".into()],
            None,
            1000,
        )
        .expect("uncontained gate");
        assert!(matches!(gate, Gate::Uncontained));
        // No probe ever ran — an uncontained profile spawns nothing
        // for the gate itself.
        assert!(port.probe_envs().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn success_probe() -> Result<ProbeOutcome, SpawnError> {
        Ok(ProbeOutcome::Exited {
            stdout: b"bubblewrap 0.9.0\n".to_vec(),
            success: true,
        })
    }

    #[test]
    fn proven_evidence_is_reused_and_failures_suppress_reprobing() {
        let root = tmp("evidence");
        std::fs::create_dir_all(&root).unwrap();
        let port = ScriptedProcessControl::new();
        // Every probe answers success — the version probe plus the
        // battery. Queue enough outcomes; the default also succeeds.
        for _ in 0..16 {
            port.push_probe(success_probe());
        }
        let profile = IsolationProfile {
            id: "test-contained-v0.1",
            env_passthrough: &[],
            sandbox_primitive: Some("bwrap"),
            ca_trust_paths: &[],
            commit_identity: None,
        };
        let argv = vec!["/bin/sh".to_string()];
        let first = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            1_000,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| Some(PathBuf::from("/bin/sh")),
        )
        .expect("first gate proves");
        assert!(matches!(first, Gate::Ready { .. }));
        let probes_after_first = port.probe_envs().len();
        assert!(probes_after_first > 1, "the battery ran probes");

        // Second call: identical identity → the battery replays from
        // evidence; only the `--version` identity probe re-runs.
        let second = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            1_001,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| Some(PathBuf::from("/bin/sh")),
        )
        .expect("evidence replays");
        assert!(matches!(second, Gate::Ready { .. }));
        assert_eq!(
            port.probe_envs().len(),
            probes_after_first + 1,
            "only the version identity probe re-runs"
        );

        // A different worker argv is a different identity → re-proves
        // the whole battery.
        let before_third = port.probe_envs().len();
        let third = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &["/bin/sh".to_string(), "--other".to_string()],
            None,
            1_002,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| Some(PathBuf::from("/bin/sh")),
        )
        .expect("new identity re-proves");
        assert!(matches!(third, Gate::Ready { .. }));
        assert_eq!(
            port.probe_envs().len(),
            before_third + 10,
            "version probe plus the nine-probe battery"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_probe_records_evidence_and_refuses_until_the_window() {
        let root = tmp("failed");
        std::fs::create_dir_all(&root).unwrap();
        let port = ScriptedProcessControl::new();
        // Version probe succeeds; the first battery probe fails.
        port.push_probe(success_probe());
        port.push_probe(Ok(ProbeOutcome::Exited {
            stdout: b"denied".to_vec(),
            success: false,
        }));
        port.set_default_probe(success_probe());
        let profile = IsolationProfile {
            id: "test-contained-v0.1",
            env_passthrough: &[],
            sandbox_primitive: Some("bwrap"),
            ca_trust_paths: &[],
            commit_identity: None,
        };
        let argv = vec!["/bin/sh".to_string()];
        let err = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            2_000,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| Some(PathBuf::from("/bin/sh")),
        )
        .expect_err("failed battery refuses");
        assert!(
            matches!(err, GateError::Refused(ref r) if r.contains("isolation.containment_unproven")),
            "{err:?}"
        );
        let probes = port.probe_envs().len();
        // Inside the retry window the recorded failure refuses without
        // re-running the battery — only the version identity probe.
        let err = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            2_001,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| Some(PathBuf::from("/bin/sh")),
        )
        .expect_err("recorded failure refuses");
        assert!(matches!(err, GateError::Refused(_)));
        assert_eq!(
            port.probe_envs().len(),
            probes + 1,
            "no battery re-probe inside the window"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A verification argv whose argv[0] is worktree-relative
    /// (`./gradlew test`) never resolves to a host executable — and
    /// must not: it resolves inside the sandbox against the bound
    /// worktree. The verification gate proves the same boundary with
    /// no worker bind instead of refusing `worker_unresolvable`;
    /// the launch gate stays fail-closed on the same argv.
    #[test]
    fn the_verification_gate_does_not_require_a_resolved_worker() {
        let root = std::env::temp_dir().join(format!(
            "wl-gate-verify-worker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let port = ScriptedProcessControl::new();
        for _ in 0..16 {
            port.push_probe(success_probe());
        }
        let profile = IsolationProfile {
            id: "test-contained-v0.1",
            env_passthrough: &[],
            sandbox_primitive: Some("bwrap"),
            ca_trust_paths: &[],
            commit_identity: None,
        };
        let argv = vec!["./gradlew".to_string(), "test".to_string()];
        // Worker resolution fails for a relative path with a
        // separator — the launch gate refuses.
        let err = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            1_000,
            true,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| None,
        )
        .expect_err("a launch still refuses an unresolvable worker");
        assert!(
            matches!(err, GateError::Refused(ref r) if r.contains("isolation.worker_unresolvable")),
            "{err:?}"
        );
        // The verification gate proves the boundary and reports no
        // worker bind.
        let gate = gate_with_resolvers(
            &port,
            &root,
            &profile,
            &argv,
            None,
            1_001,
            false,
            &|_| Some(PathBuf::from("/usr/bin/bwrap")),
            &|_| None,
        )
        .expect("the verification gate proves without a worker");
        match gate {
            Gate::Ready { worker, .. } => {
                assert_eq!(worker, None, "no worker bind for a relative argv")
            }
            _ => panic!("expected a ready gate"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_default_profile_requires_bwrap() {
        let profile = default_isolation_profile();
        assert_eq!(profile.sandbox_primitive, Some("bwrap"));
    }
}
