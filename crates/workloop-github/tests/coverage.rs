//! The coverage reconciler's driver side (`docs/review-arming.md`
//! §6): one bounded pass enumerates open change requests per
//! configured repository, Core classifies and arms each `(change,
//! head)`, and the whole pass stays read-only toward the host — an
//! enumeration failure holds the repository for a later pass without
//! recording invented coverage.

use std::collections::BTreeSet;

use workloop_core::arm::*;
use workloop_core::coverage::*;
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::store::*;
use workloop_core::work::{HostTemplate, WorkloopConfig};
use workloop_github::adapter::GitHubAdapter;
use workloop_github::api::{GitHubApi, PullState, RemotePull};
use workloop_github::coverage::{observed_pull, reconcile_review_coverage};
use workloop_store::sqlite::SqliteStore;

mod support;

use support::InMemoryGitHub;

const NOW: i64 = 1_700_000_000;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("local-repo"))
}

fn other_repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("other-repo"))
}

fn pull(repository: &RepositoryRef, id: &str, display: u64, object: &str) -> ObservedPull {
    ObservedPull {
        change: ChangeRequestRef {
            repository: repository.clone(),
            change_request: ChangeRequestId::trusted(id),
            display_number: Some(display),
        },
        head: CommitRevision::new(repository.clone(), object).unwrap(),
    }
}

fn remote_pull(id: &str, display: u64, object: &str) -> RemotePull {
    RemotePull {
        id: id.into(),
        display_number: display,
        head_sha: object.into(),
        source_branch: "work".into(),
        target_branch: "main".into(),
        title: String::new(),
        body: String::new(),
        state: PullState::Open,
        merged: false,
        mergeable: None,
        mergeable_state: String::new(),
        base_sha: String::new(),
        conflicting_paths: vec![],
    }
}

fn bounds() -> ScanBounds {
    ScanBounds {
        max_repositories_per_tick: 4,
        max_pulls_per_repository: 16,
    }
}

fn config() -> WorkloopConfig {
    WorkloopConfig {
        placement: Ok(workloop_core::placement::PlacementPolicy::default()),
        host: HostTemplate {
            adapter: AdapterId::trusted("github"),
            repository: repo(),
            contract_version: 1,
            actors: vec![],
        },
        declared_capabilities: BTreeSet::new(),
        lanes: LanePolicy::default(),
        required_checks: vec![],
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: true,
            network: false,
        },
        budget: ExecutionBudget::default(),
        policy: WorkPolicy::default(),
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: 300,
    }
}

/// The scan enumerates, classifies, and records coverage — and the
/// durable surface it writes is exactly the arm ledger, the coverage
/// rows, and one `ChangeHead` observation per emitted uncovered head:
/// the enumeration's own fresh read recorded as verified evidence so
/// the dispatch side's target derivation sees the live head the arm
/// resolves to. No intents, nothing that could stand in for a host
/// write.
#[test]
fn a_scan_arms_uncovered_heads_and_stays_read_only() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let pulls = vec![
        pull(&repository, "cr-1", 1, "h-1"),
        pull(&repository, "cr-2", 2, "h-2"),
    ];
    let report = reconcile_review_coverage(
        &store,
        &config(),
        std::slice::from_ref(&repository),
        &bounds(),
        &mut || NOW,
        None,
        &mut |_| Ok(pulls.clone()),
    )
    .unwrap();
    assert_eq!(report.repositories_scanned, 1);
    assert_eq!(report.scanned, 2);
    assert_eq!(report.armed, 2);
    assert!(report.deferred.is_empty());
    assert!(report.held.is_empty());

    let arms = store.transact(|tx| tx.review_arms()).unwrap();
    assert_eq!(arms.len(), 2);
    assert!(
        arms.iter()
            .all(|a| a.source == ArmSource::Reconciler && a.state == ArmState::Pending),
        "every emit lands as an open reconciler arm: {arms:?}"
    );
    let coverage = store
        .transact(|tx| tx.review_coverage(&repository))
        .unwrap();
    assert_eq!(coverage.len(), 2);
    assert!(
        coverage.iter().all(|c| c.decision.starts_with("arm:")),
        "each uncovered head recorded its arm decision: {coverage:?}"
    );
    let observations = store.transact(|tx| tx.all_observations()).unwrap();
    assert_eq!(
        observations.len(),
        2,
        "each emitted head is recorded once as verified evidence: {observations:?}"
    );
    for pull in &pulls {
        assert!(
            observations.iter().any(|o| matches!(
                &o.fact,
                workloop_core::observation::ObservationFact::ChangeHead { change, head }
                    if change == &pull.change && head == &pull.head
            )),
            "the enumeration records the head it emitted: {:?}",
            pull.change
        );
    }
}

/// INV-007: a failed enumeration records nothing — no coverage rows,
/// no arms — and the repository is held with the reason so a later
/// pass retries it (its service position is untouched).
#[test]
fn a_failed_enumeration_holds_the_repository_and_records_nothing() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let report = reconcile_review_coverage(
        &store,
        &config(),
        std::slice::from_ref(&repository),
        &bounds(),
        &mut || NOW,
        None,
        &mut |_| {
            Err(StoreError::Internal {
                detail: "list refused".into(),
            })
        },
    )
    .unwrap();
    assert_eq!(report.repositories_scanned, 0, "nothing was serviced");
    assert_eq!(report.held.len(), 1);
    assert!(
        report.held[0].contains("list refused"),
        "the hold names the recorded reason: {:?}",
        report.held
    );
    assert!(
        store
            .transact(|tx| tx.review_coverage(&repository))
            .unwrap()
            .is_empty(),
        "no coverage row is invented for an unread repository"
    );
    assert!(store.transact(|tx| tx.review_arms()).unwrap().is_empty());
}

/// INV-002: the repository bound defers the unvisited tail as stable
/// ids; a later pass services it through the least-recently-serviced
/// ordering.
#[test]
fn the_repository_bound_defers_and_rotates_the_tail() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let other = other_repo();
    let mut bounds = bounds();
    bounds.max_repositories_per_tick = 1;

    let report = reconcile_review_coverage(
        &store,
        &config(),
        &[repository.clone(), other.clone()],
        &bounds,
        &mut || NOW,
        None,
        &mut |r| Ok(vec![pull(r, "cr-1", 1, "h-1")]),
    )
    .unwrap();
    assert_eq!(report.repositories_scanned, 1);
    assert_eq!(report.deferred.len(), 1, "one repository waited");

    // The deferred repository is never-serviced, so it leads the next
    // pass even though it sorts after the serviced one in the config
    // list.
    let report = reconcile_review_coverage(
        &store,
        &config(),
        &[repository.clone(), other.clone()],
        &bounds,
        &mut || NOW,
        None,
        &mut |r| Ok(vec![pull(r, "cr-1", 1, "h-1")]),
    )
    .unwrap();
    assert_eq!(report.repositories_scanned, 1);
    assert!(
        !store
            .transact(|tx| tx.review_coverage(&other))
            .unwrap()
            .is_empty(),
        "the deferred repository was serviced on the second pass"
    );
}

/// The adapter's coverage pass is an ambient read: before the
/// enumeration it resets to the ambient credential — no intent's
/// bound credential leaks into the listing — and installs the pass's
/// read deadline so the one remote call cannot outlast the tick.
#[test]
fn the_adapter_scan_runs_ambient_under_the_pass_read_deadline() {
    let store = SqliteStore::in_memory(2).unwrap();
    let repository = repo();
    let mut api = InMemoryGitHub::new();
    api.seed_branch(&repository, "work", "h-1");
    api.open_pull(&repository, "work", "main", "t", "b")
        .unwrap();
    let mut adapter = GitHubAdapter::for_host(host(), api);

    let config = config();
    let report = adapter
        .reconcile_review_coverage(
            &store,
            &config,
            &mut || NOW,
            Some(NOW + 30),
            std::slice::from_ref(&repository),
            &bounds(),
        )
        .unwrap();
    assert_eq!(report.repositories_scanned, 1);
    assert_eq!(report.scanned, 1, "the seeded open pull was classified");
    assert_eq!(
        adapter.client().credential_resets(),
        1,
        "the scan reset to the ambient identity before enumerating"
    );
    assert_eq!(
        adapter.client().read_deadline_calls(),
        1,
        "the pass's tick deadline bounds the enumeration call"
    );
}

/// A pull the host cannot name a live head for — merged, closed, or
/// headless — never reaches classification.
#[test]
fn observed_pull_filters_changes_with_no_usable_head() {
    let repository = repo();
    let merged = RemotePull {
        merged: true,
        ..remote_pull("cr-1", 1, "h-1")
    };
    assert!(observed_pull(&repository, &merged).is_none());
    let closed = RemotePull {
        state: PullState::Closed,
        ..remote_pull("cr-1", 1, "h-1")
    };
    assert!(observed_pull(&repository, &closed).is_none());
    let headless = RemotePull {
        head_sha: String::new(),
        ..remote_pull("cr-1", 1, "h-1")
    };
    assert!(observed_pull(&repository, &headless).is_none());
    let open = observed_pull(&repository, &remote_pull("cr-1", 1, "h-1")).unwrap();
    assert_eq!(open.change.change_request.as_str(), "cr-1");
    assert_eq!(open.head.object, "h-1");
}
