//! Review-arming ingest contract (#310, `docs/review-arming.md` §2.2):
//! the routed `pull_request` actions parse into typed events, every
//! other action is unrouted (Ok(None), zero writes), malformed
//! payloads are refused at the boundary (INV-004), and the deliver
//! path makes no host reads — a stale `head.sha` in the payload is
//! harmless evidence because the gate resolves the live head at arm
//! time (INV-013).

use std::collections::BTreeSet;

use workloop_core::arm::{ArmOutcome, ArmSource};
use workloop_core::domain::*;
use workloop_core::identity::*;
use workloop_core::store::*;
use workloop_core::work::{HostTemplate, WorkloopConfig};
use workloop_github::adapter::GitHubAdapter;
use workloop_github::arming::{PullRequestAction, PullRequestDelivery, parse_pull_request_event};
use workloop_store::sqlite::SqliteStore;

mod support;

use support::InMemoryGitHub;

const NOW: i64 = 1_700_000_000;

type Adapter = GitHubAdapter<InMemoryGitHub>;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("test-host")
}

fn repo() -> RepositoryRef {
    RepositoryRef::new(host(), RepositoryId::trusted("local-repo"))
}

fn publisher() -> HostActorRef {
    HostActorRef {
        host: host(),
        actor: HostActorId::trusted("pub-agent"),
    }
}

fn config() -> WorkloopConfig {
    WorkloopConfig {
        placement: Ok(workloop_core::placement::PlacementPolicy::default()),
        host: HostTemplate {
            adapter: AdapterId::trusted("github"),
            repository: repo(),
            contract_version: 1,
            actors: vec![RoleBinding {
                role: ActorRole::Publication,
                actor: publisher(),
                credential_ref: CredentialRef::trusted("cred-publication"),
            }],
        },
        declared_capabilities: BTreeSet::from([
            HostCapability::RepositoryRead,
            HostCapability::ChangeRequestRead,
            HostCapability::ReviewFindingsRead,
        ]),
        lanes: LanePolicy::default(),
        required_checks: vec![],
        allowed_effects: AllowedEffects {
            workspace_write: true,
            host_write: false,
            network: false,
        },
        budget: ExecutionBudget::default(),
        policy: WorkPolicy::default(),
        reviewer: workloop_core::stage::Reviewer::Both,
        review_arm_revisit_seconds: 3600,
        review_arm_debounce_seconds: 300,
    }
}

fn payload(action: &str) -> serde_json::Value {
    serde_json::json!({
        "action": action,
        "pull_request": {
            "node_id": "PR_node_1",
            "id": 42,
            "number": 7,
            "head": { "sha": "abc123def", "ref": "feature-x" },
            "base": { "ref": "main" }
        },
        "repository": { "full_name": "local-repo" },
        "sender": { "login": "alice", "id": 9, "type": "User" }
    })
}

#[test]
fn parse_pull_request_event_validation() {
    // Every routed action binds to a typed event.
    for (action, expected) in [
        ("opened", PullRequestAction::Opened),
        ("synchronize", PullRequestAction::Synchronize),
        ("reopened", PullRequestAction::Reopened),
        ("ready_for_review", PullRequestAction::ReadyForReview),
    ] {
        let event = parse_pull_request_event(&host(), &payload(action))
            .unwrap()
            .expect("a routed action parses");
        assert_eq!(event.action, expected, "action {action}");
        assert_eq!(
            event.change.change_request.as_str(),
            "PR_node_1",
            "the stable node id is the change identity"
        );
        assert_eq!(event.change.display_number, Some(7));
        assert_eq!(event.change.repository.repository.as_str(), "local-repo");
        assert_eq!(event.head.object, "abc123def");
        assert_eq!(
            event.author.as_ref().map(|a| a.actor.as_str()),
            Some("alice"),
            "sender is provenance"
        );
        assert_eq!(event.source_branch.as_deref(), Some("feature-x"));
        assert_eq!(event.target_branch.as_deref(), Some("main"));
    }
    // The numeric REST id is the fallback when node_id is absent.
    let mut p = payload("opened");
    p["pull_request"].as_object_mut().unwrap().remove("node_id");
    let event = parse_pull_request_event(&host(), &p).unwrap().unwrap();
    assert_eq!(event.change.change_request.as_str(), "42");
    // Every unrouted action produces no event and no writes.
    for action in [
        "edited",
        "closed",
        "assigned",
        "labeled",
        "converted_to_draft",
    ] {
        assert_eq!(
            parse_pull_request_event(&host(), &payload(action)).unwrap(),
            None,
            "unrouted action {action}"
        );
    }
    // Missing required fields are a refusal, not a partial bind.
    for mutate in [
        |p: &mut serde_json::Value| {
            p.as_object_mut().unwrap().remove("action");
        },
        |p: &mut serde_json::Value| {
            p.as_object_mut().unwrap().remove("pull_request");
        },
        |p: &mut serde_json::Value| {
            let pr = p["pull_request"].as_object_mut().unwrap();
            pr.remove("node_id");
            pr.remove("id");
        },
        |p: &mut serde_json::Value| {
            p["pull_request"].as_object_mut().unwrap().remove("head");
        },
        |p: &mut serde_json::Value| {
            p.as_object_mut().unwrap().remove("repository");
        },
    ] {
        let mut p = payload("opened");
        mutate(&mut p);
        assert!(
            parse_pull_request_event(&host(), &p).is_err(),
            "malformed payload must refuse"
        );
    }
    // Event-derived strings carry the bounded-input rules: oversized
    // or control-character payloads never reach durable records.
    let mut p = payload("opened");
    p["pull_request"]["node_id"] = serde_json::Value::String("x".repeat(600));
    assert!(parse_pull_request_event(&host(), &p).is_err());
    let mut p = payload("opened");
    p["repository"]["full_name"] = serde_json::Value::String("owner/repo\u{7}".into());
    assert!(parse_pull_request_event(&host(), &p).is_err());
    // An absent sender still arms — provenance may be missing.
    let mut p = payload("opened");
    p.as_object_mut().unwrap().remove("sender");
    let event = parse_pull_request_event(&host(), &p).unwrap().unwrap();
    assert_eq!(event.author, None);
}

#[test]
fn deliver_performs_no_host_reads() {
    let remote = InMemoryGitHub::new();
    let adapter = Adapter::new(remote);
    let store = SqliteStore::in_memory(1).unwrap();
    let event = parse_pull_request_event(&host(), &payload("opened"))
        .unwrap()
        .unwrap();
    let receipt = adapter
        .deliver_pull_request_event(
            &store,
            &config(),
            &PullRequestDelivery {
                event_id: "guid-1".into(),
                emitted_at: NOW,
                event,
            },
            NOW,
        )
        .unwrap();
    assert!(matches!(receipt, ArmOutcome::Recorded { .. }));
    // The arm is durable and webhook-sourced; no remote read or write
    // happened — ingest never blocks on route completeness.
    assert_eq!(adapter.client().pull_reads(), 0);
    assert!(adapter.client().writes().is_empty());
    let arm = store
        .transact(|tx| tx.open_arm(&repo(), "PR_node_1"))
        .unwrap()
        .expect("the delivered event armed durably");
    assert_eq!(arm.source, ArmSource::Webhook);
    assert_eq!(arm.event_head.object, "abc123def");
    assert_eq!(arm.resolved_head, None, "the gate owns resolved_head");
    // A redelivery under the same GUID dedupes — still no host reads.
    let event = parse_pull_request_event(&host(), &payload("opened"))
        .unwrap()
        .unwrap();
    let replay = adapter
        .deliver_pull_request_event(
            &store,
            &config(),
            &PullRequestDelivery {
                event_id: "guid-1".into(),
                emitted_at: NOW,
                event,
            },
            NOW,
        )
        .unwrap();
    assert!(matches!(replay, ArmOutcome::Duplicate { .. }));
    assert_eq!(adapter.client().pull_reads(), 0);
}
