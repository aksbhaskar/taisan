//! Durable artifact handoff and verification (docs/worker-protocol.md):
//! `export_started → bundle → quarantine import → ref → acknowledged`.
//! Every stage boundary is a store commit, so a crash resumes from the
//! last committed row — the bundle file and quarantine objects are
//! transient transport, never the durable body. Workspace and out
//! directory stay retained until `acknowledged` (row *and* ref).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use workloop_core::domain::*;
use workloop_core::placement::PlacementTarget;
use workloop_core::ports::{ProcessControlPort, WorkerEnv};
use workloop_core::store::{Effect, Store, StoreError};
use workloop_core::worker::IsolationProfile;
use workloop_core::worker_v2::WorkerRequestV2;

use crate::containment::{self, Gate, MountPlan};
use crate::egress::ConnectProxy;
use crate::isolation;
use crate::verify_cmd::{
    VerificationRun, read_log_tail, run_verification_command, settle_outcome,
    verification_path_digest,
};

/// The contained verification boundary (`docs/v0.3.md` §14.5). When
/// present, every declared verification command runs inside the same
/// enforced profile Worker launches use: the produced tree and the
/// handoff repository are read-only, toolchain and dependency caches
/// are supervisor-mounted read-only, per-command scratch is separate,
/// and egress is a CONNECT proxy limited to the installation
/// allowlist plus the request's declared hosts. Verification carries
/// no runtime credential and no Worker model-API proxy; `None` keeps
/// the recorded v1 hygiene-only runner.
#[derive(Clone)]
pub struct VerificationSandbox {
    /// The process-control port the containment gate's negative
    /// probes run through — the same port Worker launches use.
    pub port: Arc<dyn ProcessControlPort + Send + Sync>,
    /// The approved isolation profile verification binds.
    pub profile: IsolationProfile,
    /// Pinned toolchain → `/taisan/toolchain` read-only, plus an
    /// own-path bind so declared argv naming it absolutely resolves.
    pub toolchain: Option<PathBuf>,
    /// Read-only dependency caches, bound at their own paths.
    pub caches: Vec<PathBuf>,
    /// Installation-default verification egress hosts (bare names).
    pub egress_allowlist: Vec<String>,
    /// Worker model-API hosts — an effective verification host that
    /// names one is refused, never granted (§14.5 disjointness).
    pub model_api_hosts: Vec<String>,
    /// Supervisor-owned directory holding bounded egress evidence —
    /// never inside a worktree. Proxy sockets land here when the path
    /// fits `sun_path`, else in the digest-derived owner-only
    /// fallback `egress::socket_dir` picks.
    pub egress_dir: PathBuf,
    /// The binary the in-sandbox relay runs as.
    pub relay_exe: PathBuf,
}

impl std::fmt::Debug for VerificationSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationSandbox")
            .field("profile", &self.profile.id)
            .field("toolchain", &self.toolchain)
            .field("caches", &self.caches)
            .field("egress_allowlist", &self.egress_allowlist)
            .field("model_api_hosts", &self.model_api_hosts)
            .field("egress_dir", &self.egress_dir)
            .field("relay_exe", &self.relay_exe)
            .finish_non_exhaustive()
    }
}

/// On-disk anchors for handoff transport.
#[derive(Debug, Clone)]
pub struct HandoffLayout {
    /// Installation-owned bare repository holding `refs/taisan/*`.
    pub repository: PathBuf,
    /// Root containing per-Work workspaces (`ws-<work_id>`).
    pub workspace_root: PathBuf,
    /// Root containing per-Invocation out directories.
    pub out_root: PathBuf,
    /// The installation state root holding the store — masked inside
    /// a contained verification sandbox beside `workspace_root` when
    /// a fixed system bind covers it. `None` names no separate root.
    pub state_root: Option<PathBuf>,
    /// The §14.5 verification sandbox; `None` is the recorded
    /// hygiene-only runner.
    pub verification: Option<VerificationSandbox>,
    /// The separate verification placement (#379,
    /// `docs/remote-executor.md` §2.2). `Local` is the recorded v0.3
    /// runner; `Remote` never runs the local runner. For a row pinned
    /// remote, each declared requirement without terminal evidence
    /// records one bounded `Inconclusive` naming the bound executor and
    /// stays unproven until remote verification machinery (#383)
    /// dispatches it. The sole exception is a pre-pin row bound remote
    /// on upgrade: a local `Pass`/`Fail` already recorded for the same
    /// argv and produced commit is retained as valid evidence rather
    /// than rewritten as a remote-pending marker.
    pub verification_placement: PlacementTarget,
    /// The bound remote executor identity deferred verification
    /// evidence names — `Some` exactly when
    /// `verification_placement == Remote`.
    pub remote_verification_executor: Option<String>,
    /// The wired remote-verification drive (#383): `Some` when a
    /// remote dispatch port and verification endpoint are configured.
    /// `None` under a remote pin keeps the recorded deferral —
    /// remote-pending markers stand with no drive behind them.
    pub remote_verify: Option<crate::remote_verify::RemoteVerifyDrive>,
}

impl HandoffLayout {
    fn workspace_of(&self, work_id: &WorkId) -> PathBuf {
        self.workspace_root.join(format!("ws-{}", work_id.0))
    }

    /// The installation-owned roots a contained verification sandbox
    /// masks when a fixed system bind would otherwise expose them.
    pub(crate) fn mask_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::with_capacity(2);
        if let Some(state) = &self.state_root {
            roots.push(state.clone());
        }
        if !roots.contains(&self.workspace_root) {
            roots.push(self.workspace_root.clone());
        }
        roots
    }

    fn out_dir_of(&self, handoff: &ArtifactHandoff) -> PathBuf {
        self.out_root
            .join(&handoff.execution_id.0)
            .join(&handoff.invocation_id.0)
    }

    /// The verification placement this layout currently resolves. It is
    /// copied onto a new handoff row and never consulted again for that
    /// artifact — the durable pin decides every later run (#506).
    fn pin_verification_placement(&self) -> Result<VerificationPlacement, HandoffError> {
        pinned_verification_placement(
            self.verification_placement,
            self.remote_verification_executor.as_deref(),
        )
        .ok_or_else(|| {
            HandoffError::PlacementConflict(
                "remote verification placement requires a bound executor".to_string(),
            )
        })
    }
}

/// Resolve the placement + bound executor a new handoff row pins. The
/// same rule serves every collection path: a remote placement names the
/// configured executor, a local one is the recorded local runner.
///
/// A remote placement with no executor yields `None`: callers fail
/// closed rather than fabricate an identity whose marker could never
/// match a real endpoint.
pub(crate) fn pinned_verification_placement(
    target: PlacementTarget,
    remote_executor: Option<&str>,
) -> Option<VerificationPlacement> {
    match target {
        PlacementTarget::Remote => remote_executor.map(|executor| VerificationPlacement {
            target: PlacementTarget::Remote,
            executor: executor.to_string(),
        }),
        PlacementTarget::Local => Some(VerificationPlacement {
            target: PlacementTarget::Local,
            executor: "local".to_string(),
        }),
    }
}

/// The durable ref one acknowledged artifact occupies.
pub fn artifact_ref(artifact_id: &str) -> String {
    format!("refs/taisan/artifacts/{artifact_id}")
}

/// The quarantine ref an in-flight import occupies.
pub fn quarantine_ref(artifact_id: &str) -> String {
    format!("refs/taisan/quarantine/{artifact_id}")
}

#[derive(Debug)]
pub enum HandoffError {
    Store(StoreError),
    /// A transport step could not be completed; the row is unchanged
    /// and the sweep retries within the recovery bound.
    Transport(String),
    /// A permanent placement conflict: the row's pinned placement and
    /// its recorded remote-pending markers disagree, or a remote
    /// placement names no bound executor. Retrying cannot heal it, so
    /// it must surface instead of being swallowed as a retryable
    /// transport hiccup.
    PlacementConflict(String),
    Io(std::io::Error),
}

impl std::fmt::Display for HandoffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::Transport(d) => write!(f, "handoff transport: {d}"),
            Self::PlacementConflict(d) => write!(f, "handoff placement conflict: {d}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HandoffError {}

impl From<StoreError> for HandoffError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<std::io::Error> for HandoffError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// The export-side git profile (docs/worker-protocol.md): hooks and
/// fsmonitor disabled, no credential helpers, file protocol only — the
/// workspace's own config, hooks, and attributes never run trusted code.
/// Every git invocation in this module goes through here.
pub(crate) fn git_output(dir: &Path, args: &[&str]) -> Result<std::process::Output, HandoffError> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("credential.helper=")
        .arg("-c")
        .arg("protocol.allow=never")
        .arg("-c")
        .arg("protocol.file.allow=always")
        .args(args)
        .output()?)
}

pub(crate) fn git(dir: &Path, args: &[&str]) -> Result<String, HandoffError> {
    let output = git_output(dir, args)?;
    if !output.status.success() {
        return Err(HandoffError::Transport(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// `git merge-base --is-ancestor` distinguishes a real descendant (0)
/// from a non-descendant (1); any other exit is a transport failure,
/// never a quiet "no".
pub(crate) fn is_ancestor(dir: &Path, base: &str, produced: &str) -> Result<bool, HandoffError> {
    let out = git_output(dir, &["merge-base", "--is-ancestor", base, produced])?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(HandoffError::Transport(format!(
            "merge-base --is-ancestor: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

/// Recover the handoff `base`: the fork point of the managed `branch`
/// against the workspace's non-work local branch (the checkout the
/// writer started from). A spec's `source_revision` is a host
/// issue-version token — never a commit — so it cannot bound git
/// ancestry; the durable record lives in `artifact_handoffs.base`.
/// Empty means the workspace records no base branch to bound against —
/// a git failure is an error, never a silent empty (an empty base
/// skips both the stale-base and nothing-produced checks). When
/// `branch` shares no history with the base branch, the base ref
/// itself is returned — it can never be an ancestor of `branch`, so
/// the export's stale check classifies the foreign history
/// `stale_base`.
pub fn derive_base(workspace: &Path, branch: &str) -> Result<String, HandoffError> {
    let refs = git(
        workspace,
        &["for-each-ref", "--format=%(refname:short)", "refs/heads/"],
    )?;
    let Some(base_ref) = refs
        .lines()
        .find(|r| !r.is_empty() && *r != branch && !r.starts_with("work/"))
    else {
        return Ok(String::new());
    };
    match git_output(workspace, &["merge-base", base_ref, branch]) {
        Ok(out) if out.status.success() => {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        Ok(out) if out.status.code() == Some(1) => Ok(base_ref.to_string()),
        Ok(out) => Err(HandoffError::Transport(format!(
            "merge-base {base_ref} {branch}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
        Err(e) => Err(e),
    }
}

/// `git bundle verify` must pass *and* list the produced commit — a
/// verified bundle for the wrong tip is corrupt for this artifact.
/// Runs inside the installation-owned repository with the same
/// hardened profile as every other git call.
fn verify_bundle(repo: &Path, bundle: &Path, produced: &str) -> bool {
    let Ok(out) = git_output(
        repo,
        &["bundle", "verify", bundle.to_str().unwrap_or_default()],
    ) else {
        return false;
    };
    out.status.success()
        && (String::from_utf8_lossy(&out.stderr).contains(produced)
            || String::from_utf8_lossy(&out.stdout).contains(produced))
}

/// Start or resume the handoff for one finished Invocation's required
/// artifact. `seed.base` is the workspace-derived fork point `produced`
/// must descend from; `artifact_id` is the required-artifact identity.
/// `max_attempts` bounds export/import transport attempts — counting
/// here is separate from `max_invocations`. `credential_source` is the
/// runtime boundary's mask answer (see [`CredentialMaskSource`]): the
/// contained verification mount plans shadow a resolved `file:`
/// source, and a boundary refusal fails the verification closed —
/// it never touches the transport stages.
pub fn drive(
    store: &impl Store,
    layout: &HandoffLayout,
    artifact_id: &str,
    seed: &HandoffSeed,
    max_attempts: u32,
    credential_source: &CredentialMaskSource,
    clock: &mut dyn FnMut() -> i64,
) -> Result<ArtifactHandoff, HandoffError> {
    let existing = store.transact(|tx| tx.artifact_handoff(artifact_id))?;
    let mut handoff = match existing {
        Some(h) => h,
        None => {
            let mut h = ArtifactHandoff {
                artifact_id: artifact_id.to_string(),
                invocation_id: seed.invocation.id.clone(),
                request_id: seed.invocation.request_id.clone(),
                work_id: seed.work_id.clone(),
                execution_id: seed.invocation.execution_id.clone(),
                base: seed.base.clone(),
                produced: None,
                manifest_digest: None,
                state: HandoffState::ExportStarted,
                invalid_reason: None,
                attempt: 0,
                verification_placement: Some(layout.pin_verification_placement()?),
                recorded_seq: 0,
            };
            match store.transact(|tx| {
                h.recorded_seq = tx.alloc_seq()?;
                tx.apply(&Effect::UpsertHandoff {
                    handoff: h.clone(),
                    expected_seq: 0,
                })
            }) {
                Ok(()) => h,
                // A concurrent supervisor created the row first —
                // continue from their committed row, never overwrite.
                Err(StoreError::ConstraintConflict { .. }) => store
                    .transact(|tx| tx.artifact_handoff(artifact_id))?
                    .unwrap_or(h),
                Err(e) => return Err(e.into()),
            }
        }
    };
    if let Err(e) = advance(store, layout, &mut handoff, seed, max_attempts) {
        // A compare-and-set conflict means another supervisor
        // advanced the row — the sweep re-reads it next pass instead
        // of aborting this one.
        if matches!(
            e,
            HandoffError::Store(StoreError::ConstraintConflict { .. })
        ) {
            return Ok(handoff);
        }
        return Err(e);
    }
    if handoff.state == HandoffState::Acknowledged
        && let Err(e) =
            run_verifications(store, layout, &mut handoff, seed, credential_source, clock)
    {
        // Binding a pre-pin row and recording a verification result
        // both write with the same compare-and-set as `advance`. A
        // concurrent supervisor winning that write is retryable:
        // the sweep re-reads the row next pass instead of aborting
        // this one.
        if matches!(
            e,
            HandoffError::Store(StoreError::ConstraintConflict { .. })
        ) {
            return Ok(handoff);
        }
        return Err(e);
    }
    Ok(handoff)
}

/// Resolve the handoff row's pinned verification placement, binding a
/// pre-pin row exactly once. A row that already carries remote-pending
/// markers must resolve to the same remote placement and executor — a
/// changed config is refused rather than reinterpret the recorded
/// marker under a new placement (and never silently run local).
fn resolve_verification_placement(
    store: &impl Store,
    handoff: &mut ArtifactHandoff,
    layout: &HandoffLayout,
    recorded: &std::collections::HashMap<String, VerificationResult>,
) -> Result<VerificationPlacement, HandoffError> {
    let resolved = match &handoff.verification_placement {
        Some(pinned) => pinned.clone(),
        None => layout.pin_verification_placement()?,
    };
    let pending: Vec<&VerificationResult> = recorded
        .values()
        .filter(|r| is_placement_bound_marker(&r.environment_digest))
        .collect();
    if !pending.is_empty() {
        let expected = (resolved.target == PlacementTarget::Remote)
            .then(|| placement_bound_marker(&resolved.executor));
        if expected.as_deref().is_none()
            || pending
                .iter()
                .any(|r| Some(r.environment_digest.as_str()) != expected.as_deref())
        {
            return Err(HandoffError::PlacementConflict(format!(
                "verification placement changed for artifact {}: recorded remote-pending markers do not match the {:?} placement (executor '{}')",
                handoff.artifact_id, resolved.target, resolved.executor
            )));
        }
    }
    if handoff.verification_placement.is_none() {
        handoff.verification_placement = Some(resolved.clone());
        persist_pin(store, handoff)?;
    }
    Ok(resolved)
}

/// Backfill the verification pin without advancing the row's recency.
/// `recorded_seq` orders a Work's acknowledged handoffs — the newest
/// produced commit a follow-on role binds — so re-writing a legacy row
/// must not promote its older produced commit above a newer artifact.
///
/// Because the seq is deliberately not bumped, the compare-and-set alone
/// cannot stop two supervisors from both backfilling the same legacy
/// row. The write is therefore also guarded on `verification_placement`
/// still being absent: the read and the conditional write share one
/// transaction, so whichever supervisor pins first wins and the loser
/// gets a retryable conflict (re-reading the winner's pin next pass)
/// instead of overwriting it with a stale placement. Without that
/// second guard a stale `Local` resolution could erase a concurrent
/// remote pin and silently run local verification.
fn persist_pin(store: &impl Store, handoff: &mut ArtifactHandoff) -> Result<(), StoreError> {
    let expected_seq = handoff.recorded_seq;
    store.transact(|tx| {
        let still_unpinned = tx
            .artifact_handoff(&handoff.artifact_id)?
            .is_some_and(|row| row.verification_placement.is_none());
        if !still_unpinned {
            return Err(StoreError::ConstraintConflict {
                detail: format!(
                    "artifact_handoffs {} was pinned or advanced concurrently",
                    handoff.artifact_id
                ),
            });
        }
        tx.apply(&Effect::UpsertHandoff {
            handoff: handoff.clone(),
            expected_seq,
        })
    })
}

/// Each declared verification argv runs once per artifact on the exact
/// produced commit. Recorded terminal results are final, so a crash
/// between runs resumes without duplicating evidence; an inconclusive
/// run is retried; an empty argv has nothing to spawn.
fn run_verifications(
    store: &impl Store,
    layout: &HandoffLayout,
    handoff: &mut ArtifactHandoff,
    seed: &HandoffSeed,
    credential_source: &CredentialMaskSource,
    clock: &mut dyn FnMut() -> i64,
) -> Result<(), HandoffError> {
    if seed.verification_argv.is_empty() {
        return Ok(());
    }
    // Recorded terminal results are final *for the same argv and
    // produced commit* — the requirement slot is an index, and a new
    // spec revision can change the argv behind it, so argv (and
    // produced) must match before a Pass/Fail covers the requirement.
    // `Inconclusive` is retried — an inconclusive run (spawn, worktree,
    // or timeout failure) never satisfies or exhausts a requirement.
    let recorded: std::collections::HashMap<String, VerificationResult> = store
        .transact(|tx| tx.verification_results(&handoff.artifact_id))?
        .into_iter()
        .map(|r| (r.requirement.clone(), r))
        .collect();
    // The placement is the one pinned on the handoff row, never the live
    // layout (#506): a config reload after the row exists cannot flip a
    // pending run or retarget its executor. A pre-pin row is bound once
    // here — and refused outright when it already carries remote-pending
    // markers under a different placement.
    let placement = resolve_verification_placement(store, handoff, layout, &recorded)?;
    // The separate verification placement (#379): remote-placed
    // verification never runs the local runner — the one remote
    // executor is owed the run, and local verification under a remote
    // placement would read as proof it never was. Each requirement
    // without terminal evidence records one bounded `Inconclusive`
    // whose marker names the bound executor — written exactly once per
    // (artifact, requirement, produced, executor), retried by
    // nothing, unproven until #383 dispatches the remote run. A
    // pre-pin row bound remote on upgrade keeps any local `Pass`/`Fail`
    // already recorded for the same argv and produced commit (below).
    if placement.target == PlacementTarget::Remote {
        let executor = placement.executor.as_str();
        let marker = placement_bound_marker(executor);
        let produced = handoff.produced.clone().unwrap_or_default();
        for (i, argv) in seed.verification_argv.iter().enumerate() {
            if argv.is_empty() {
                continue;
            }
            let requirement = format!("verification_argv[{i}]");
            // A pre-pin row may already carry a *local* terminal result
            // from before this artifact was bound to remote placement.
            // That Pass/Fail is valid evidence for the same argv and
            // produced commit, so it is preserved instead of being
            // overwritten by a remote-pending marker.
            let already_settled = recorded.get(&requirement).is_some_and(|r| {
                r.argv == *argv
                    && r.produced == produced
                    && (r.environment_digest == marker
                        || matches!(
                            r.result,
                            VerificationOutcome::Pass | VerificationOutcome::Fail
                        ))
            });
            if already_settled {
                continue;
            }
            let mut result = VerificationResult {
                id: String::new(),
                artifact_id: handoff.artifact_id.clone(),
                requirement,
                argv: argv.clone(),
                produced: produced.clone(),
                environment_digest: marker.clone(),
                result: VerificationOutcome::Inconclusive,
                output: format!(
                    "verification is remote-placed on executor '{executor}' — \
                     the run is deferred to remote verification machinery, \
                     never silently local"
                ),
                recorded_seq: 0,
            };
            store.transact(|tx| {
                result.recorded_seq = tx.alloc_seq()?;
                result.id = tx.alloc_id("verify")?;
                tx.apply(&Effect::InsertVerificationResult {
                    result: result.clone(),
                })
            })?;
        }
        // The wired drive (#383): markers stand for whatever is still
        // unsettled; the drive resumes or mints the bounded remote run
        // and lands real evidence over them as it completes. The map
        // is re-read so the drive's dedup sees the markers this pass
        // just wrote, not the pre-marker snapshot.
        if let Some(remote) = &layout.remote_verify {
            let recorded: std::collections::HashMap<String, VerificationResult> = store
                .transact(|tx| tx.verification_results(&handoff.artifact_id))?
                .into_iter()
                .map(|r| (r.requirement.clone(), r))
                .collect();
            crate::remote_verify::drive(store, layout, remote, handoff, seed, &recorded, clock())?;
        }
        return Ok(());
    }
    let scratch = layout.out_dir_of(handoff);
    for (i, argv) in seed.verification_argv.iter().enumerate() {
        if argv.is_empty() {
            continue;
        }
        let requirement = format!("verification_argv[{i}]");
        if let Some(r) = recorded.get(&requirement)
            && matches!(
                r.result,
                VerificationOutcome::Pass | VerificationOutcome::Fail
            )
            && r.argv == *argv
            && Some(&r.produced) == handoff.produced.as_ref()
        {
            continue;
        }
        verify(
            store,
            layout,
            &handoff.artifact_id,
            &requirement,
            argv,
            &scratch,
            &seed.verification_egress_hosts,
            credential_source,
            clock,
        )?;
    }
    Ok(())
}

/// What `drive` needs beyond the durable row: the launch context that
/// is *not* re-readable after a crash (workspace path, out dir, base).
#[derive(Debug, Clone)]
pub struct HandoffSeed {
    pub invocation: Invocation,
    /// Fork point of the managed branch in the workspace repo (see
    /// [`derive_base`]) — the revision `produced` must descend from.
    /// Empty when the workspace records no base branch.
    pub base: String,
    /// The revision the managed branch was started at — `base` for a
    /// fresh Coding workspace, the predecessor's produced commit for
    /// a Fix (the workspace branches at produced, not the fork
    /// point). Empty for a v1 dispatch, where `base` is the only
    /// recorded start. `produced == branch_start` means the writer
    /// committed nothing.
    pub branch_start: String,
    /// Work branch the worker committed on (`work/<work_id>`).
    pub branch: String,
    pub work_id: WorkId,
    /// The producing request's durable digest. A retried request's
    /// preparation can displace this Invocation's tree into the
    /// bounded `.archive/ws-<work>/preserved-*-<digest16>` area; the
    /// digest names that request's own receipt binding, so the export
    /// source can still be resolved after the rebuild. Empty for a v1
    /// dispatch — its workspace never passes through v2 preparation.
    pub request_digest: String,
    /// `verification_argv` entries declared for the artifact.
    pub verification_argv: Vec<Vec<String>>,
    /// The request's immutable `required_capabilities
    /// .verification_egress_hosts` — the Work-declared half of the
    /// §14.5 effective egress set. Empty for v1 dispatches, which
    /// carry no declared hosts.
    pub verification_egress_hosts: Vec<String>,
}

/// Advance `handoff` by at least one stage, recovering whatever partial
/// transport state the last crash left. Idempotent: calling `advance`
/// on a terminal row is a no-op.
fn advance(
    store: &impl Store,
    layout: &HandoffLayout,
    handoff: &mut ArtifactHandoff,
    seed: &HandoffSeed,
    max_attempts: u32,
) -> Result<(), HandoffError> {
    loop {
        // `attempt` counts *failed* transport attempts, so a bound of N
        // performs exactly N: the entry check refuses attempt N+1 and
        // settles the row instead of silently consuming it.
        if !matches!(
            handoff.state,
            HandoffState::Acknowledged | HandoffState::Invalid
        ) && handoff.attempt >= max_attempts
        {
            return mark_invalid(store, handoff, "recovery_exhausted");
        }
        let step = match handoff.state {
            HandoffState::ExportStarted => export_stage(store, layout, handoff, seed, max_attempts),
            HandoffState::BundleWritten => import_stage(store, layout, handoff, seed),
            HandoffState::Imported => acknowledge_stage(store, layout, handoff),
            HandoffState::Acknowledged | HandoffState::Invalid => return Ok(()),
        };
        match step {
            // A transport failure is charged against the recovery bound:
            // the row either retries on the next sweep or settles
            // invalid — it never wedges non-terminal forever while the
            // workspace stays retained.
            Err(HandoffError::Transport(_)) => {
                handoff.attempt += 1;
                persist(store, handoff)?;
                return Ok(());
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        if matches!(
            handoff.state,
            HandoffState::Invalid | HandoffState::Acknowledged
        ) {
            return Ok(());
        }
        // The loop re-reads the match arms each pass; each arm commits
        // exactly one transition, so progress is guaranteed per pass.
        if handoff.state == HandoffState::ExportStarted {
            // export_stage either transitions or returns; reaching here
            // with the same state means a transport refusal — stop and
            // let the next sweep retry.
            return Ok(());
        }
    }
}

fn persist(store: &impl Store, handoff: &mut ArtifactHandoff) -> Result<(), StoreError> {
    store.transact(|tx| {
        // The write is a compare-and-set on the seq this row was read
        // at — a concurrent supervisor's write lands first, and this
        // becomes a conflict instead of regressing the row.
        let expected_seq = handoff.recorded_seq;
        handoff.recorded_seq = tx.alloc_seq()?;
        tx.apply(&Effect::UpsertHandoff {
            handoff: handoff.clone(),
            expected_seq,
        })
    })
}

fn mark_invalid(
    store: &impl Store,
    handoff: &mut ArtifactHandoff,
    reason: &str,
) -> Result<(), HandoffError> {
    handoff.state = HandoffState::Invalid;
    handoff.invalid_reason = Some(reason.to_string());
    persist(store, handoff)?;
    Ok(())
}

/// The tree this row's Invocation produced into. While the managed
/// `ws-<work>` still belongs to the producing request it is the
/// export source; once a retried request's preparation displaces it,
/// the source is the archived copy — a rebuilt `ws-<work>` carries a
/// different attempt's commits, so it is never this row's source
/// even when it satisfies the surface checks. `Ok(None)` is the
/// honest "the evidence is gone" answer: the digest-matched archive
/// entry is absent and the live receipt no longer names this
/// request, so bundling `ws-<work>` would record another attempt's
/// branch tip as this row's produced commit.
fn export_source(
    layout: &HandoffLayout,
    handoff: &ArtifactHandoff,
    seed: &HandoffSeed,
) -> Result<Option<PathBuf>, HandoffError> {
    if let Some(archived) = archived_source(
        &layout.workspace_root,
        &handoff.work_id,
        &seed.request_digest,
    )? {
        return Ok(Some(archived));
    }
    // A v1 dispatch declares no request digest and its workspace
    // never passed through v2 preparation — `ws-<work>` is the only
    // source it can have.
    if seed.request_digest.is_empty() {
        return Ok(Some(layout.workspace_of(&handoff.work_id)));
    }
    // The live tree is this row's source only while the workspace
    // receipt still names the producing request — the same durable
    // digest the archive entry carries. A receipt bound to a
    // successor's digest means the tree was displaced or re-bound,
    // and no receipt means the tree was released; either way the
    // producing tree is gone when no archived copy names the row.
    if crate::workspace::live_request_digest(&layout.workspace_root, &handoff.work_id.0)
        .is_some_and(|d| d == seed.request_digest)
    {
        Ok(Some(layout.workspace_of(&handoff.work_id)))
    } else {
        Ok(None)
    }
}

/// The newest `.archive/ws-<work>/preserved-*-<digest16>` entry the
/// producing request's receipt-bound digest names — `None` when the
/// tree was never archived (or the row predates the archive
/// machinery). The archive area is untrusted-shaped input like every
/// managed path: a symlink at either level is never followed. An
/// area that *exists* but is not a plain directory is corrupt
/// managed state — the writer side refuses the same shape outright —
/// so it is a transport failure the bound charges, never a silent
/// fallback to a different attempt's tree.
fn archived_source(
    workspace_root: &Path,
    work_id: &WorkId,
    request_digest: &str,
) -> Result<Option<PathBuf>, HandoffError> {
    if request_digest.is_empty() {
        return Ok(None);
    }
    let short: String = request_digest.chars().take(16).collect();
    let archive_root = workspace_root.join(".archive");
    let work_archive = crate::workspace::work_archive_dir(workspace_root, &work_id.0);
    for dir in [&archive_root, &work_archive] {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(HandoffError::Transport(format!(
                    "archive area is not a plain directory: {}",
                    dir.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(HandoffError::Transport(e.to_string())),
        }
    }
    let suffix = format!("-{short}");
    let mut newest: Option<PathBuf> = None;
    for entry in std::fs::read_dir(&work_archive)
        .map_err(|e| HandoffError::Transport(e.to_string()))?
        .flatten()
    {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // `preserved-<nanos>-*` names sort chronologically, so the
        // greatest match is the newest retained copy.
        if name.starts_with("preserved-")
            && name.ends_with(&suffix)
            && newest.as_ref().is_none_or(|p| entry.path() > *p)
        {
            newest = Some(entry.path());
        }
    }
    Ok(newest)
}

/// `export_started`: produce (or re-validate) the bundle. A crashed
/// export leaves an absent or truncated bundle — both re-export, never
/// trusted. A bundle that verifies is reused. Transport failures
/// propagate to the driver, which charges them against the bound.
fn export_stage(
    store: &impl Store,
    layout: &HandoffLayout,
    handoff: &mut ArtifactHandoff,
    seed: &HandoffSeed,
    max_attempts: u32,
) -> Result<(), HandoffError> {
    let out_dir = layout.out_dir_of(handoff);
    let bundle = out_dir.join("export.bundle");
    let Some(workspace) = export_source(layout, handoff, seed)? else {
        // The producing tree was displaced and its archived copy is
        // gone — evicted past the bound or released. Bundling the
        // rebuilt `ws-<work>` would record a different attempt's
        // branch tip as this row's produced commit, so the row
        // converges on absent evidence instead.
        return mark_invalid(store, handoff, "missing_source");
    };

    let produced = git(&workspace, &["rev-parse", "--verify", &seed.branch])?;

    // The durable base is derived here, inside the bounded stage —
    // never from a host token, and never silently empty: a derivation
    // failure is a transport failure charged to the bound, so a lost
    // or unreadable workspace converges on `recovery_exhausted` like
    // every other transport loss. An empty result is the honest
    // "no base branch" case only.
    if handoff.base.is_empty() {
        handoff.base = derive_base(&workspace, &seed.branch)?;
    }

    // Stale check: produced must descend from the recorded base. A spec
    // without source pins records no base — the export covers the whole
    // produced history and the stale check does not apply.
    if !handoff.base.is_empty() && !is_ancestor(&workspace, &handoff.base, &produced)? {
        return mark_invalid(store, handoff, "stale_base");
    }

    // A branch that never moved past the revision it was started at
    // produced nothing — for a Coding/Fix writer that is an absent
    // artifact, not a handoff. A Fix branch starts at its
    // predecessor's produced commit, not the fork point, so the
    // no-op check reads `branch_start` whenever the launch recorded
    // one.
    let branch_start = if seed.branch_start.is_empty() {
        handoff.base.as_str()
    } else {
        seed.branch_start.as_str()
    };
    if matches!(
        seed.invocation.role,
        InvocationRole::Coding | InvocationRole::Fix
    ) && !branch_start.is_empty()
        && produced == branch_start
    {
        return mark_invalid(store, handoff, "nothing_produced");
    }

    if !(bundle.exists() && verify_bundle(&layout.repository, &bundle, &produced)) {
        if bundle.exists() {
            // Truncated/corrupt partial: not evidence — remove and
            // re-export within the bound.
            std::fs::remove_file(&bundle)?;
        }
        std::fs::create_dir_all(&out_dir)?;
        // The bundle carries the work branch's full object closure so it
        // verifies and imports into a handoff repository without
        // prerequisites; `base..produced` remains the manifest's object
        // list, not the transport.
        git(
            &workspace,
            &[
                "bundle",
                "create",
                bundle.to_str().unwrap_or_default(),
                &seed.branch,
            ],
        )
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&bundle);
        })?;
        if !verify_bundle(&layout.repository, &bundle, &produced) {
            let _ = std::fs::remove_file(&bundle);
            // A created bundle that does not verify is corrupt evidence,
            // not transport: exhaust under its own reason.
            handoff.attempt += 1;
            if handoff.attempt >= max_attempts {
                return mark_invalid(store, handoff, "corrupt_bundle");
            }
            persist(store, handoff)?;
            return Ok(());
        }
    }

    handoff.produced = Some(produced);
    handoff.state = HandoffState::BundleWritten;
    persist(store, handoff)?;
    Ok(())
}

/// `bundle_written`: import the verified bundle into quarantine and
/// commit the `imported` row with the manifest digest. A crashed import
/// may leave quarantine objects; the sweep discards and re-imports.
fn import_stage(
    store: &impl Store,
    layout: &HandoffLayout,
    handoff: &mut ArtifactHandoff,
    seed: &HandoffSeed,
) -> Result<(), HandoffError> {
    let Some(produced) = handoff.produced.clone() else {
        return mark_invalid(store, handoff, "missing_produced");
    };
    let bundle = layout.out_dir_of(handoff).join("export.bundle");
    if !bundle.exists() || !verify_bundle(&layout.repository, &bundle, &produced) {
        // The transport body is gone/corrupt after commit — re-export
        // from the still-retained workspace rather than trusting
        // anything else.
        handoff.state = HandoffState::ExportStarted;
        persist(store, handoff)?;
        return Ok(());
    }

    // Discard any quarantine a crashed import left, then re-import the
    // bundle's work-branch ref under the artifact's quarantine name.
    let quarantine = quarantine_ref(&handoff.artifact_id);
    let _ = git(&layout.repository, &["update-ref", "-d", &quarantine]);
    git(
        &layout.repository,
        &[
            "fetch",
            bundle.to_str().unwrap_or_default(),
            &format!("+refs/heads/{}:{quarantine}", seed.branch),
        ],
    )?;
    git(&layout.repository, &["fsck", "--connectivity-only"])
        .map_err(|_| HandoffError::Transport("fsck connectivity failed".into()))?;

    let manifest = canonical_manifest(store, handoff, &produced, layout)?;
    handoff.manifest_digest = Some(sha256_hex(
        "artifact-manifest-v1",
        &canonical_json(&manifest),
    ));
    handoff.state = HandoffState::Imported;
    persist(store, handoff)?;
    Ok(())
}

/// `imported`: establish `refs/taisan/artifacts/<id>` under the
/// expected-absent guard, then commit `acknowledged` only after the ref
/// reads back as `produced`. Crash windows: ref present + row imported
/// → verify ref == produced and acknowledge; row without ref →
/// re-derive from quarantine after re-verifying the manifest.
fn acknowledge_stage(
    store: &impl Store,
    layout: &HandoffLayout,
    handoff: &mut ArtifactHandoff,
) -> Result<(), HandoffError> {
    let Some(produced) = handoff.produced.clone() else {
        return mark_invalid(store, handoff, "missing_produced");
    };
    let reference = artifact_ref(&handoff.artifact_id);

    // Ref present from a crashed earlier pass: commit `acknowledged`
    // only when ref *and* manifest digest match — a stale digest under
    // the right ref is retained as invalid, never acknowledged.
    match git(&layout.repository, &["rev-parse", "--verify", &reference]) {
        Ok(current) if current == produced => {
            let manifest = canonical_manifest(store, handoff, &produced, layout)?;
            let digest = sha256_hex("artifact-manifest-v1", &canonical_json(&manifest));
            if handoff.manifest_digest.as_deref() != Some(digest.as_str()) {
                return mark_invalid(store, handoff, "digest_mismatch");
            }
            handoff.state = HandoffState::Acknowledged;
            persist(store, handoff)?;
            return Ok(());
        }
        Ok(_) => {
            // A ref we did not write occupying the name is a conflict —
            // never overwrite another artifact's acknowledgement.
            return mark_invalid(store, handoff, "ref_conflict");
        }
        Err(_) => {}
    }

    // Recreate the ref only after the stored manifest still verifies
    // against the imported objects.
    let manifest = canonical_manifest(store, handoff, &produced, layout)?;
    let digest = sha256_hex("artifact-manifest-v1", &canonical_json(&manifest));
    if handoff.manifest_digest.as_deref() != Some(digest.as_str()) {
        return mark_invalid(store, handoff, "digest_mismatch");
    }
    if git(
        &layout.repository,
        &[
            "update-ref",
            &reference,
            &produced,
            "", // expected absent
        ],
    )
    .is_err()
    {
        // Lost a create race: re-read rather than overwrite.
        match git(&layout.repository, &["rev-parse", "--verify", &reference]) {
            Ok(current) if current == produced => {}
            _ => return mark_invalid(store, handoff, "ref_conflict"),
        }
    }
    handoff.state = HandoffState::Acknowledged;
    persist(store, handoff)?;
    Ok(())
}

/// Canonical manifest (docs/worker-protocol.md): `{format_version,
/// repository, base, produced, tree, sorted object ids of base..
/// produced}` — computed over the objects in `repo`.
fn canonical_manifest_at(
    repo: &Path,
    repository: &str,
    base: &str,
    produced: &str,
) -> Result<serde_json::Value, HandoffError> {
    let tree = git(repo, &["rev-parse", &format!("{produced}^{{tree}}")])?;
    let range = if base.is_empty() {
        produced.to_string()
    } else {
        format!("{base}..{produced}")
    };
    let objects_out = git(repo, &["rev-list", "--objects", &range])?;
    let mut objects: Vec<String> = objects_out
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(String::from))
        .collect();
    objects.sort();
    objects.dedup();
    Ok(serde_json::json!({
        "format_version": 1,
        "repository": repository,
        "base": base,
        "produced": produced,
        "tree": tree,
        "objects": objects,
    }))
}

/// The `manifest_digest` recorded for a `(base, produced)` pair whose
/// objects live in `repo` — the coordinator-derived value handoff
/// rows and adopted-head provenance rows (#382) both carry.
pub(crate) fn canonical_manifest_digest(
    repo: &Path,
    repository: &str,
    base: &str,
    produced: &str,
) -> Result<String, HandoffError> {
    let manifest = canonical_manifest_at(repo, repository, base, produced)?;
    Ok(sha256_hex(
        "artifact-manifest-v1",
        &canonical_json(&manifest),
    ))
}

/// The handoff-row caller: reads the repository identity the recorded
/// row binds and computes the manifest over the handoff bare.
fn canonical_manifest(
    store: &impl Store,
    handoff: &ArtifactHandoff,
    produced: &str,
    layout: &HandoffLayout,
) -> Result<serde_json::Value, HandoffError> {
    let repository = store
        .transact(|tx| tx.work(&handoff.work_id))?
        .map(|w| w.binding.repository.repository.as_str().to_string())
        .unwrap_or_default();
    canonical_manifest_at(&layout.repository, &repository, &handoff.base, produced)
}

/// Whether the workspace and the out-directory bundle may be reclaimed:
/// only an `acknowledged` row *and* a ref resolving to `produced`.
pub fn reclaimable(layout: &HandoffLayout, handoff: &ArtifactHandoff) -> bool {
    if handoff.state != HandoffState::Acknowledged {
        return false;
    }
    let Some(produced) = &handoff.produced else {
        return false;
    };
    git(
        &layout.repository,
        &["rev-parse", "--verify", &artifact_ref(&handoff.artifact_id)],
    )
    .map(|r| r == *produced)
    .unwrap_or(false)
}

/// Wall-clock bound for one verification command under the recorded
/// v1 hygiene-only profile (docs/worker-protocol: the runner is
/// bounded by its own per-command timeout). A dispatch carrying a
/// verified `taisan.worker.request/2` body selects the approved §14.5
/// profile instead — the bound follows the durable request record,
/// never the ambient configuration.
const VERIFICATION_TIMEOUT_V1: Duration = Duration::from_secs(300);
/// Captured-output bound under the recorded v1 profile: the 64 KiB
/// tail read back after the runner settles.
const VERIFICATION_OUTPUT_V1: u64 = 64 * 1024;
/// The approved v2 verification profile (`docs/v0.3.md` §14.5): 30
/// minutes per command — never silently inherited from v1.
const VERIFICATION_TIMEOUT_V2: Duration = Duration::from_secs(30 * 60);
/// The approved v2 captured-output bound: an 8 MiB tail.
const VERIFICATION_OUTPUT_V2: u64 = 8 * 1024 * 1024;

/// The prefix every bound marker carries. A real `environment_digest`
/// is exactly 64 lowercase hex characters (`docs/v0.3.md` §3.1); the
/// prefix makes a marker structurally distinguishable, so recorded
/// evidence can never present it as a digest of an environment that
/// never ran.
pub const BOUND_MARKER_PREFIX: &str = "bound-marker-v1:";

/// The marker digest recorded when the Execution deadline is already
/// spent. No enforcement hashing or worktree maintenance ran, so the
/// evidence identifies the checked bound instead: SHA-256 over the
/// canonical `{"kind":"deadline"}` structure under the
/// `verification-bound-marker-v1` tag. The shape is
/// `bound-marker-v1:deadline:<64 lowercase hex>` — never an
/// `environment_digest` and never a refused/contained identity.
pub fn deadline_bound_marker() -> String {
    format!(
        "{BOUND_MARKER_PREFIX}deadline:{}",
        sha256_hex(
            "verification-bound-marker-v1",
            &canonical_json(&serde_json::json!({"kind": "deadline"})),
        )
    )
}

/// Whether a recorded digest is a bound marker rather than a real
/// `environment_digest`. Evidence presentation must use this to avoid
/// mislabelling a marker as an environment identity.
pub fn is_bound_marker(digest: &str) -> bool {
    digest.starts_with(BOUND_MARKER_PREFIX)
}

/// Whether a recorded digest is a remote-placement deferral marker
/// rather than an environment identity or another bound marker.
pub fn is_placement_bound_marker(digest: &str) -> bool {
    digest.starts_with(&format!("{BOUND_MARKER_PREFIX}placement:"))
}

/// The marker recorded when verification is remote-placed but the
/// remote verification machinery (#383) has not run it. No command
/// ran, so the evidence identifies the deferred executor instead of a
/// fabricated environment: SHA-256 over the canonical
/// `{"kind":"placement","executor":…}` structure under the
/// `verification-bound-marker-v1` tag. The executor identity binds the
/// deferral to *which* endpoint was owed the run.
pub fn placement_bound_marker(executor: &str) -> String {
    format!(
        "{BOUND_MARKER_PREFIX}placement:{}",
        sha256_hex(
            "verification-bound-marker-v1",
            &canonical_json(&serde_json::json!({
                "kind": "placement",
                "executor": executor,
            })),
        )
    )
}

/// The resolved §14.5 enforcement for one verification command:
/// either the recorded hygiene-only runner or the contained sandbox
/// context. `identity` is the `environment_digest` fragment — the
/// effective host set and toolchain/cache digests are part of the
/// recorded environment identity, never recomputed later.
enum Enforcement {
    Hygiene,
    Contained(Box<ContainedVerification>),
}

struct ContainedVerification {
    profile: IsolationProfile,
    port: Arc<dyn ProcessControlPort + Send + Sync>,
    toolchain: Option<PathBuf>,
    caches: Vec<PathBuf>,
    /// Effective egress hosts: installation allowlist ∪ the request's
    /// declared hosts, normalized and deduplicated.
    egress_hosts: Vec<String>,
    egress_dir: PathBuf,
    relay_exe: PathBuf,
    /// The host path a `file:` runtime credential was read from,
    /// masked inside every verification mount plan — a source beneath
    /// a covered bind would otherwise stay readable at its own
    /// spelling even though the contract exposes only the staged
    /// `/taisan/runtime-auth`. `None` for `env:`/`command:` providers
    /// and for a boundary that grants no credential.
    credential_source: Option<PathBuf>,
    /// The gate's boundary identity — toolchain/cache digests plus
    /// the effective host set. Any change re-proves the battery.
    boundary_digest: String,
    identity: serde_json::Value,
}

/// The runtime boundary's answer for the credential mask a contained
/// verification needs: `Ok` carries the resolved `file:` credential
/// source path (`None` for providers with no host path and for no
/// boundary at all); `Err` is the boundary resolution refusal — a
/// contained verification records it `Inconclusive` rather than mask
/// nothing.
pub type CredentialMaskSource = Result<Option<PathBuf>, String>;

/// Resolve the §14.5 enforcement for one command. `Err` is a typed
/// refusal reason recorded `Inconclusive` — a missing toolchain or
/// cache, an egress host that names a model-API destination, an
/// unreadable boundary path, or an unresolvable credential mask
/// source is repairable configuration evidence, never an open-network
/// fallback.
fn prepare_enforcement(
    layout: &HandoffLayout,
    declared_egress_hosts: &[String],
    credential_source: &CredentialMaskSource,
) -> Result<Enforcement, String> {
    let Some(sandbox) = &layout.verification else {
        // A request declaring verification egress hosts asks for a
        // bounded proxy; a hygiene-only runner cannot grant one, so
        // it refuses rather than degrade to the host's unrestricted
        // network (§14.5: never an open-network fallback).
        if declared_egress_hosts.iter().any(|h| !h.trim().is_empty()) {
            return Err(
                "verification.egress_declared_without_sandbox: the request declares \
                 verification egress hosts but the installation configures no \
                 verification sandbox to grant them through"
                    .into(),
            );
        }
        return Ok(Enforcement::Hygiene);
    };
    // The credential mask follows the resolved boundary grant: a
    // boundary that cannot produce one refuses the verification closed
    // rather than leave a `file:` source readable inside the sandbox
    // at its own spelling.
    let credential_source = credential_source.clone()?;
    // Configured paths must exist before the first dispatch — a
    // missing toolchain or cache is a preflight failure, never a
    // download at verification time.
    if let Some(toolchain) = &sandbox.toolchain
        && !toolchain.exists()
    {
        return Err(format!(
            "verification.toolchain_missing: {}",
            toolchain.display()
        ));
    }
    // A declared boundary path that is a symlink resolves on the host
    // — `exists()` follows it — but the sandbox bind mounts the
    // declared path, never the link target, so the path dangles
    // inside. Name the shape explicitly rather than reporting the
    // unreadable-path refusal the boundary digest would emit.
    if let Some(toolchain) = &sandbox.toolchain
        && toolchain.is_symlink()
    {
        return Err(format!(
            "verification.toolchain_symlink: {}",
            toolchain.display()
        ));
    }
    for cache in &sandbox.caches {
        if !cache.exists() {
            return Err(format!("verification.cache_missing: {}", cache.display()));
        }
        if cache.is_symlink() {
            return Err(format!("verification.cache_symlink: {}", cache.display()));
        }
    }
    let mut hosts = sandbox.egress_allowlist.clone();
    for declared in declared_egress_hosts {
        let host = declared.trim().to_lowercase();
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts.sort();
    hosts.dedup();
    // Verification egress never contains a model-API host — an
    // effective host that names one is an admission gap, refused
    // rather than silently granted (§14.5).
    for host in &hosts {
        if sandbox
            .model_api_hosts
            .iter()
            .any(|model| model.eq_ignore_ascii_case(host))
        {
            return Err(format!(
                "verification.egress_denied: '{host}' is a model-API host"
            ));
        }
    }
    let toolchain_digest = match &sandbox.toolchain {
        None => serde_json::Value::Null,
        Some(path) => serde_json::Value::String(
            verification_path_digest(path)
                .map_err(|e| format!("verification.toolchain_unreadable: {e}"))?,
        ),
    };
    let cache_digests = sandbox
        .caches
        .iter()
        .map(|path| {
            verification_path_digest(path)
                .map_err(|e| format!("verification.cache_unreadable: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let boundary_digest = sha256_hex(
        "verification-boundary-v1",
        &canonical_json(&serde_json::json!({
            "toolchain": toolchain_digest,
            "caches": cache_digests,
            "egress_hosts": hosts,
        })),
    );
    Ok(Enforcement::Contained(Box::new(ContainedVerification {
        profile: sandbox.profile.clone(),
        port: sandbox.port.clone(),
        toolchain: sandbox.toolchain.clone(),
        caches: sandbox.caches.clone(),
        egress_hosts: hosts.clone(),
        egress_dir: sandbox.egress_dir.clone(),
        relay_exe: sandbox.relay_exe.clone(),
        credential_source,
        identity: serde_json::json!({
            "kind": "contained",
            "profile": sandbox.profile.id,
            "boundary": boundary_digest,
            "egress_hosts": hosts,
        }),
        boundary_digest,
    })))
}

/// The §14.5 setup preflight: a trivial command inside the enforced
/// profile with the toolchain and caches mounted — proves the mounts
/// exist and are read-only before the declared argv runs. `Ok(())`
/// only on a clean exit; every other outcome is a typed refusal.
fn prove_verification_mounts(
    ctx: &ContainedVerification,
    layout: &HandoffLayout,
    primitive: &Path,
    env: &WorkerEnv,
) -> Result<(), String> {
    let mut checks = Vec::new();
    if ctx.toolchain.is_some() {
        checks.push("test -d /taisan/toolchain".to_string());
    }
    // Cache paths reach the probe through the environment, never
    // spliced into the shell text — a path containing a quote or
    // space cannot rewrite the check.
    let mut probe_env = env.clone();
    for (i, cache) in ctx.caches.iter().enumerate() {
        let var = format!("TISAAN_VERIFY_CACHE_{i}");
        probe_env
            .vars
            .push((var.clone(), cache.to_string_lossy().into_owned()));
        checks.push(format!("test -d \"${var}\" && ! test -w \"${var}\""));
    }
    if checks.is_empty() {
        return Ok(());
    }
    let plan = MountPlan {
        workspace: None,
        request: None,
        input: None,
        out: None,
        gitconfig: None,
        runtime_auth: None,
        provider_config: None,
        proxy_sock: None,
        toolchain: ctx.toolchain.clone(),
        caches: ctx.caches.clone(),
        ca_bundles: containment::ca_trust_binds(&ctx.profile),
        extra_binds: vec![],
        extra_rw_binds: vec![],
        supervised_binds: vec![],
        worker: None,
        mask_roots: layout.mask_roots(),
        masked_files: ctx.credential_source.iter().cloned().collect(),
    };
    let argv = vec!["/bin/sh".to_string(), "-c".to_string(), checks.join(" && ")];
    if let Some(reason) = containment::plan_denial(&plan) {
        return Err(format!("verification.toolchain_preflight_failed: {reason}"));
    }
    let outer = containment::bwrap_args(primitive, &plan, &argv, "/tmp");
    match ctx.port.run_probe(
        &outer,
        Path::new("/"),
        &probe_env,
        containment::PROBE_TIMEOUT,
    ) {
        Ok(workloop_core::ports::ProbeOutcome::Exited { success: true, .. }) => Ok(()),
        Ok(workloop_core::ports::ProbeOutcome::Exited { .. }) => {
            Err("verification.toolchain_preflight_failed: the mounted toolchain/cache check did not pass inside the profile".into())
        }
        Ok(workloop_core::ports::ProbeOutcome::Bounded) => Err(
            "verification.toolchain_preflight_failed: the mounted toolchain/cache check did not answer within the bound".into(),
        ),
        Err(workloop_core::ports::SpawnError::Refused { reason }) => Err(format!(
            "verification.toolchain_preflight_failed: spawn refused: {reason}"
        )),
        Err(workloop_core::ports::SpawnError::Unknown { reason, .. }) => Err(format!(
            "verification.toolchain_preflight_failed: spawn unknown: {reason}"
        )),
    }
}

/// Run one declared argv inside the §14.5 sandbox: the containment
/// gate proves the negative-probe battery for this exact argv and
/// boundary identity, the toolchain/cache mounts are preflighted,
/// egress is the separate declared-host CONNECT proxy (never the
/// Worker model-API proxy, never a runtime credential), and the
/// produced tree plus handoff repository stay read-only while the
/// worktree's own gitdir is the single writable metadata bind.
#[allow(clippy::too_many_arguments)]
fn run_verification_contained(
    ctx: &ContainedVerification,
    layout: &HandoffLayout,
    argv: &[String],
    worktree: &Path,
    gitdir: &Path,
    log_path: &Path,
    env_root: &Path,
    scratch_out: &Path,
    tag: &str,
    timeout: Duration,
) -> VerificationRun {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let gate = match containment::gate_for_verification(
        ctx.port.as_ref(),
        &layout.workspace_root,
        &ctx.profile,
        argv,
        Some(&ctx.boundary_digest),
        now,
    ) {
        Ok(gate) => gate,
        Err(containment::GateError::Refused(reason)) => {
            return VerificationRun::Refused(format!("verification.containment_refused: {reason}"));
        }
        Err(containment::GateError::Fault(detail)) => {
            return VerificationRun::Refused(format!("verification.containment_fault: {detail}"));
        }
    };
    let Gate::Ready { primitive, worker } = gate else {
        return VerificationRun::Refused(
            "verification.profile_uncontained: the isolation profile declares no sandbox primitive"
                .into(),
        );
    };
    let env = match isolation::prepare(&ctx.profile, env_root) {
        Ok(env) => env,
        Err(why) => {
            return VerificationRun::Refused(format!(
                "isolation.environment_preparation_failed: {why}"
            ));
        }
    };
    let contained = containment::contained_env(&env, None);
    if let Err(reason) = prove_verification_mounts(ctx, layout, &primitive, &contained) {
        return VerificationRun::Refused(reason);
    }
    // The separate declared dependency-host policy: a per-command
    // CONNECT proxy on its own socket and evidence log. Empty hosts
    // start no proxy and leave egress fully denied.
    let proxy = if ctx.egress_hosts.is_empty() {
        None
    } else {
        // The socket name is digest-bounded and the directory
        // sun_path-safe: `tag` carries the artifact id and requirement
        // verbatim and a deep state root must not turn egress into an
        // unavailable-proxy refusal.
        let sock_tag = &sha256_hex("verify-egress", tag.as_bytes())[..16];
        let sock_dir = match crate::egress::socket_dir(&ctx.egress_dir) {
            Ok(dir) => dir,
            Err(e) => {
                return VerificationRun::Refused(format!("verification.egress_unavailable: {e}"));
            }
        };
        let sock = sock_dir.join(format!("verify-{sock_tag}.sock"));
        let evidence = ctx
            .egress_dir
            .join(format!("verify-{sock_tag}-egress.jsonl"));
        match ConnectProxy::start(&sock, ctx.egress_hosts.clone(), &evidence) {
            Ok(proxy) => Some(proxy),
            Err(e) => {
                return VerificationRun::Refused(format!("verification.egress_unavailable: {e}"));
            }
        }
    };
    let inner = argv.to_vec();
    let (exec_argv, proxy_url) = if proxy.is_some() {
        (
            containment::relay_wrapped(&inner, &ctx.relay_exe),
            Some(crate::egress::RELAY_PROXY_URL),
        )
    } else {
        (inner, None)
    };
    // The worktree binds read-only at its own path so the `.git`
    // pointer and the gitdir back-link resolve unchanged; the bare
    // repository binds read-only for objects and refs; the worktree's
    // own gitdir is the single writable metadata bind so `git status`
    // can refresh its index — it can never reach another artifact's
    // refs or objects. The submission's argv is not a mount
    // declaration: unlike the operator-configured worker argv, an
    // absolute-path element here names a host file the submission
    // cannot be allowed to read — nothing is derived from it, so a
    // missing path fails honestly inside the sandbox and the captured
    // output can never carry host bytes. The worktree and repository
    // binds go in `supervised_binds`, not `extra_binds`: the
    // supervisor produced the trees (a clean worktree, git-managed
    // objects and refs), so the deep tree certification `plan_denial`
    // runs on declared sources does not apply — a repository larger
    // than the scan's entry bound must still verify. The relay is a
    // single resolved file, not a supervisor-produced tree: it stays
    // a declared-class bind like the launch plans keep it.
    let mut extra_binds = Vec::new();
    if proxy.is_some() {
        let relay = ctx.relay_exe.clone();
        if relay.is_absolute() && relay.exists() && !extra_binds.contains(&relay) {
            extra_binds.push(relay);
        }
    }
    let plan = MountPlan {
        workspace: None,
        request: None,
        input: None,
        out: Some(scratch_out.to_path_buf()),
        gitconfig: Some(env_root.join("gitconfig")),
        runtime_auth: None,
        provider_config: None,
        proxy_sock: proxy.as_ref().map(|p| p.sock_path().to_path_buf()),
        toolchain: ctx.toolchain.clone(),
        caches: ctx.caches.clone(),
        ca_bundles: containment::ca_trust_binds(&ctx.profile),
        extra_binds,
        extra_rw_binds: vec![gitdir.to_path_buf()],
        supervised_binds: vec![worktree.to_path_buf(), layout.repository.clone()],
        worker: worker.clone(),
        mask_roots: layout.mask_roots(),
        masked_files: ctx.credential_source.iter().cloned().collect(),
    };
    let _ = std::fs::create_dir_all(scratch_out);
    if let Some(reason) = containment::plan_denial(&plan) {
        return VerificationRun::Refused(format!("verification.containment_refused: {reason}"));
    }
    let inner_cwd = worktree.to_string_lossy().into_owned();
    let outer = containment::bwrap_args(&primitive, &plan, &exec_argv, &inner_cwd);
    let env = containment::contained_env(&env, proxy_url);
    let run = run_verification_command(&outer, worktree, log_path, &env, timeout);
    if let Some(proxy) = proxy {
        proxy.shutdown();
    }
    run
}

/// Run one declared verification argv on an independent clean worktree
/// of the exact produced commit and record the result. Runs only on an
/// acknowledged handoff — never on a claim or an unverified tree.
/// `declared_egress_hosts` is the request's immutable
/// `verification_egress_hosts` — the Work-declared half of the §14.5
/// effective egress set.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    store: &impl Store,
    layout: &HandoffLayout,
    artifact_id: &str,
    requirement: &str,
    argv: &[String],
    scratch: &Path,
    declared_egress_hosts: &[String],
    credential_source: &CredentialMaskSource,
    clock: &mut dyn FnMut() -> i64,
) -> Result<VerificationResult, HandoffError> {
    let (timeout, output_cap) = verification_bounds(store, artifact_id, clock())?;
    verify_with_timeout(
        store,
        layout,
        artifact_id,
        requirement,
        argv,
        scratch,
        timeout,
        output_cap,
        declared_egress_hosts,
        credential_source,
    )
}

/// The per-command bounds the durable dispatch record selects: a
/// verified `taisan.worker.request/2` body means the approved §14.5
/// 30 min / 8 MiB profile; a v1 dispatch or an absent body keeps the
/// recorded 300 s / 64 KiB values. Selection reads durable state
/// only — the handoff row's own request id decides, so a later
/// configuration change cannot silently re-bound an in-flight
/// artifact. §14.5 bounds the profile timeout by the Execution
/// deadline: the immutable wire `deadline_unix_seconds` clamps it,
/// so one command can never overrun the budget the request granted.
#[doc(hidden)]
pub fn verification_bounds(
    store: &impl Store,
    artifact_id: &str,
    now_unix_seconds: i64,
) -> Result<(Duration, u64), HandoffError> {
    let (v2, deadline) = store.transact(|tx| {
        Ok(match tx.artifact_handoff(artifact_id)? {
            Some(handoff) => match tx.worker_request_body(&handoff.request_id)? {
                Some(body) if body.verifies() => {
                    let req = WorkerRequestV2::parse(&body.canonical_body).map_err(|e| {
                        StoreError::Internal {
                            detail: format!("worker request body unreadable: {e}"),
                        }
                    })?;
                    (true, Some(req.budget.deadline_unix_seconds))
                }
                // A body row that fails integrity is corrupt durable
                // state — a fault, never a silent downgrade to the
                // recorded v1 bounds and profile.
                Some(_) => {
                    return Err(StoreError::Internal {
                        detail: format!(
                            "worker request body for {} is corrupt",
                            handoff.request_id
                        ),
                    });
                }
                None => (false, None),
            },
            None => (false, None),
        })
    })?;
    let (timeout, output_cap) = if v2 {
        (VERIFICATION_TIMEOUT_V2, VERIFICATION_OUTPUT_V2)
    } else {
        (VERIFICATION_TIMEOUT_V1, VERIFICATION_OUTPUT_V1)
    };
    let timeout = match deadline {
        // A deadline that already passed bounds the run to zero: the
        // command times out immediately and records `Inconclusive`,
        // the same honest evidence a spent timeout reports.
        Some(deadline) => {
            let remaining = deadline.saturating_sub(now_unix_seconds).max(0) as u64;
            timeout.min(Duration::from_secs(remaining))
        }
        None => timeout,
    };
    Ok((timeout, output_cap))
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn verify_with_timeout(
    store: &impl Store,
    layout: &HandoffLayout,
    artifact_id: &str,
    requirement: &str,
    argv: &[String],
    scratch: &Path,
    timeout: Duration,
    output_cap: u64,
    declared_egress_hosts: &[String],
    credential_source: &CredentialMaskSource,
) -> Result<VerificationResult, HandoffError> {
    let handoff = store
        .transact(|tx| tx.artifact_handoff(artifact_id))?
        .ok_or_else(|| HandoffError::Transport("no handoff row".into()))?;
    if handoff.state != HandoffState::Acknowledged {
        return Err(HandoffError::Transport(format!(
            "handoff {artifact_id} not acknowledged ({:?})",
            handoff.state
        )));
    }
    let produced = handoff
        .produced
        .clone()
        .ok_or_else(|| HandoffError::Transport("acknowledged without produced".into()))?;
    let reference = artifact_ref(artifact_id);
    let resolved = git(&layout.repository, &["rev-parse", "--verify", &reference])?;
    if resolved != produced {
        return Err(HandoffError::Transport(format!(
            "ref {reference} resolves {resolved}, not {produced}"
        )));
    }

    // A spent bound permits no run at all, and the bound is known
    // before any cost is paid (`docs/v0.3.md` §14.5: bounds are checked
    // before the cost is paid). Return before enforcement resolution,
    // toolchain/cache hashing, and worktree maintenance. Enforcement
    // never ran, so the evidence carries the dedicated bound marker —
    // never a fabricated `environment_digest`.
    if timeout.is_zero() {
        let mut result = VerificationResult {
            id: String::new(),
            artifact_id: artifact_id.to_string(),
            requirement: requirement.to_string(),
            argv: argv.to_vec(),
            produced,
            environment_digest: deadline_bound_marker(),
            result: VerificationOutcome::Inconclusive,
            output: "execution deadline elapsed before verification started".to_string(),
            recorded_seq: 0,
        };
        store.transact(|tx| {
            result.recorded_seq = tx.alloc_seq()?;
            result.id = tx.alloc_id("verify")?;
            tx.apply(&Effect::InsertVerificationResult {
                result: result.clone(),
            })
        })?;
        return Ok(result);
    }

    // The §14.5 enforcement resolves before the worktree: a missing
    // toolchain/cache or a denied egress host records the same bounded
    // Inconclusive evidence a failed command would — never an
    // open-network fallback.
    let enforcement = prepare_enforcement(layout, declared_egress_hosts, credential_source);
    let environment_digest = enforcement.as_ref().ok().map(|e| match e {
        Enforcement::Hygiene => sha256_hex(
            "verification-env-v1",
            &canonical_json(&serde_json::json!({
                "argv": argv,
                "produced": produced,
                "ref": reference,
                "enforcement": {"kind": "hygiene-only"},
            })),
        ),
        Enforcement::Contained(ctx) => sha256_hex(
            "verification-env-v1",
            &canonical_json(&serde_json::json!({
                "argv": argv,
                "produced": produced,
                "ref": reference,
                "enforcement": ctx.identity,
            })),
        ),
    });
    let environment_digest = environment_digest.unwrap_or_else(|| {
        // An enforcement refusal still records an honest digest over
        // what was attempted — the refusal reason is the evidence.
        sha256_hex(
            "verification-env-v1",
            &canonical_json(&serde_json::json!({
                "argv": argv,
                "produced": produced,
                "ref": reference,
                "enforcement": {"kind": "refused"},
            })),
        )
    });

    // Independent worktree of the exact commit; nothing inherits from
    // another command's checkout.
    let tag = format!(
        "{}-{}",
        artifact_id.replace('/', "-"),
        requirement.replace(['/', '[', ']'], "-")
    );
    let worktree = scratch.join(format!("verify-{tag}"));
    let log_path = scratch.join(format!("verify-out-{tag}.log"));
    let _ = std::fs::create_dir_all(scratch);
    // A crashed earlier run can leave a registered worktree whose
    // directory was swept: prune stale registrations, clear the path,
    // then add fresh — `worktree add` refuses a registered path.
    let _ = git(&layout.repository, &["worktree", "prune"]);
    let _ = std::fs::remove_dir_all(&worktree);
    // A refused enforcement boundary never registers a worktree —
    // mutating the handoff repository is part of the cost the
    // refusal exists to avoid, and cleanup below is only
    // best-effort.
    let (result, output) = match &enforcement {
        Err(reason) => (VerificationOutcome::Inconclusive, reason.clone()),
        Ok(enforcement) => match git(
            &layout.repository,
            &[
                "worktree",
                "add",
                "--detach",
                worktree.to_str().unwrap_or_default(),
                &produced,
            ],
        ) {
            Err(e) => (VerificationOutcome::Inconclusive, format!("worktree: {e}")),
            Ok(_) => {
                let env_root = scratch.join(format!("verify-env-{tag}"));
                // The worktree's own gitdir is the single writable
                // metadata bind: `git status` can refresh its index
                // without ever reaching another artifact's refs.
                let gitdir = git(&worktree, &["rev-parse", "--absolute-git-dir"])
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| {
                        layout
                            .repository
                            .join("worktrees")
                            .join(format!("verify-{tag}"))
                    });
                let run = match enforcement {
                    Enforcement::Hygiene => {
                        // The recorded v1 hygiene-only environment:
                        // allowlisted env, fresh HOME/TMPDIR, git config
                        // scrubbed of credential helpers — required, not
                        // sufficient; the namespace slice is the
                        // contained path below.
                        let _ = std::fs::create_dir_all(env_root.join("home"));
                        let _ = std::fs::create_dir_all(env_root.join("tmp"));
                        let env = WorkerEnv {
                            vars: vec![
                                (
                                    "PATH".to_string(),
                                    std::env::var("PATH").unwrap_or_default(),
                                ),
                                (
                                    "HOME".to_string(),
                                    env_root.join("home").to_string_lossy().into_owned(),
                                ),
                                (
                                    "TMPDIR".to_string(),
                                    env_root.join("tmp").to_string_lossy().into_owned(),
                                ),
                                ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
                                ("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()),
                            ],
                        };
                        run_verification_command(argv, &worktree, &log_path, &env, timeout)
                    }
                    Enforcement::Contained(ctx) => run_verification_contained(
                        ctx,
                        layout,
                        argv,
                        &worktree,
                        &gitdir,
                        &log_path,
                        &env_root,
                        &scratch.join(format!("verify-scratch-{tag}")),
                        &tag,
                        timeout,
                    ),
                };
                // Read back only the bounded tail — never the whole file:
                // a large writer must not size the supervisor's memory.
                // The cap is the dispatch profile's: 64 KiB recorded v1,
                // 8 MiB approved v2.
                let captured = read_log_tail(&log_path, output_cap);
                settle_outcome(run, &captured, timeout)
            }
        },
    };
    let _ = git(
        &layout.repository,
        &[
            "worktree",
            "remove",
            "--force",
            worktree.to_str().unwrap_or_default(),
        ],
    );

    let mut result = VerificationResult {
        id: String::new(),
        artifact_id: artifact_id.to_string(),
        requirement: requirement.to_string(),
        argv: argv.to_vec(),
        produced,
        environment_digest,
        result,
        output,
        recorded_seq: 0,
    };
    store.transact(|tx| {
        result.recorded_seq = tx.alloc_seq()?;
        result.id = tx.alloc_id("verify")?;
        tx.apply(&Effect::InsertVerificationResult {
            result: result.clone(),
        })
    })?;
    Ok(result)
}
