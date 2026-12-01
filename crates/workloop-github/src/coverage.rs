//! The coverage reconciler's driver side (`docs/review-arming.md`
//! §6): one bounded pass over the configured repository scope. The
//! enumeration is host-specific — each adapter supplies a closure —
//! while the repository ordering, the per-repository transaction, and
//! the classification/arming decisions all live in Core
//! (`workloop_core::coverage`). The scan is read-only toward the
//! host: it observes open pulls and emits arm requests; nothing
//! writes to the PR or the remote.

use workloop_core::coverage::{
    CoverageReport, ObservedPull, ScanBounds, order_repositories_by_service,
    scan_repository_coverage,
};
use workloop_core::identity::CommitRevision;
use workloop_core::identity::{ChangeRequestId, ChangeRequestRef, RepositoryRef};
use workloop_core::store::{Store, StoreError};
use workloop_core::work::WorkloopConfig;

use crate::api::{PullState, RemotePull};

/// One bounded coverage pass over `repositories`. Repositories are
/// serviced least-recently-serviced first (the durable
/// `review_repository_service` stamp — written inside each scanned
/// repository's own transaction — is the cursor) so a bounded pass
/// rotates through the whole scope. `enumerate` is the adapter's open-pull
/// listing for one repository; an enumeration failure does not fail
/// the pass — the repository is held for a later pass with the
/// recorded reason, its service position untouched. Each scanned
/// repository's classification and arming commits in one transaction.
///
/// The bounds cap *servicing* — repositories visited, pulls
/// classified, and arm rows minted per pass — never the enumeration
/// itself. The listing must stay complete: the least-recently-
/// serviced cursor can only defer and later rotate pulls it can name,
/// so a truncated listing would strand the tail permanently. The
/// enumeration is one bounded read-only listing per repository
/// (paged under the transport's call bound and the pass's read
/// deadline); the per-pull bound and the tick deadline stop
/// classification mid-list and leave the tail named in `deferred`.
pub fn reconcile_review_coverage(
    store: &impl Store,
    config: &WorkloopConfig,
    repositories: &[RepositoryRef],
    bounds: &ScanBounds,
    clock: &mut dyn FnMut() -> i64,
    deadline: Option<i64>,
    enumerate: &mut dyn FnMut(&RepositoryRef) -> Result<Vec<ObservedPull>, StoreError>,
) -> Result<CoverageReport, StoreError> {
    let ordered = store.transact(|tx| order_repositories_by_service(tx, repositories))?;
    let mut report = CoverageReport::default();
    for repository in &ordered {
        if report.repositories_scanned >= bounds.max_repositories_per_tick {
            report.deferred.push(format!("repo:{repository}"));
            continue;
        }
        if deadline.is_some_and(|d| clock() >= d) {
            report.deferred.push(format!("repo:{repository}"));
            continue;
        }
        let pulls = match enumerate(repository) {
            Ok(pulls) => pulls,
            Err(reason) => {
                // The listing was unavailable: no coverage is invented
                // and the repository keeps its service position — the
                // hold is recorded so the phase report shows why.
                report.held.push(format!("repo:{repository} ({reason})"));
                continue;
            }
        };
        let now = clock();
        let scan = store.transact(|tx| {
            scan_repository_coverage(tx, config, repository, &pulls, bounds, now, deadline, clock)
        })?;
        report.repositories_scanned += 1;
        report.scanned += scan.scanned;
        report.armed += scan.armed;
        report.dropped_bound += scan.dropped_bound;
        report.deferred.extend(scan.deferred);
    }
    Ok(report)
}

/// One enumerated open pull as the scan consumes it. Pulls that are
/// merged, listed closed, or carry no usable head are excluded — a
/// change whose live head cannot be named cannot be classified.
pub fn observed_pull(repository: &RepositoryRef, pull: &RemotePull) -> Option<ObservedPull> {
    if pull.state != PullState::Open || pull.merged || pull.head_sha.is_empty() {
        return None;
    }
    let head = CommitRevision::new(repository.clone(), pull.head_sha.clone()).ok()?;
    Some(ObservedPull {
        change: ChangeRequestRef {
            repository: repository.clone(),
            change_request: ChangeRequestId::trusted(pull.id.clone()),
            display_number: Some(pull.display_number),
        },
        head,
    })
}
