//! The event-ingest half of review arming (#310,
//! `docs/review-arming.md` §2.2): a routed `pull_request` webhook
//! payload parses into a [`PullRequestEvent`], and
//! [`GitHubAdapter::deliver_pull_request_event`] feeds it into Core's
//! dedicated `arm_review()` entry — dedup, supersession, ordering, and
//! the producer-liveness gate live in Core (#311); this adapter only
//! validates and binds the payload.
//!
//! Local injection for contract tests: the same
//! [`workloop_core::arm::arm_review`] this calls is the
//! documented entry — a test may either parse a payload and call
//! `deliver_pull_request_event` (exercising the full boundary) or
//! inject an `ArmRequest` into `arm_review()` directly. No
//! transport is required for either path, and a delivery failure or an
//! unrouted event degrades to the coverage reconciler (#322) — this
//! path never blocks on route completeness and never reads the host.

use workloop_core::arm::{ArmOutcome, ArmRequest, ArmSource, arm_review};
use workloop_core::identity::{
    ChangeRequestId, ChangeRequestRef, CommitRevision, HostActorId, HostActorRef, HostInstanceId,
    RepositoryId, RepositoryRef,
};
use workloop_core::observation::{DeliveryId, DeliveryScope};
use workloop_core::store::{Store, StoreError};
use workloop_core::work::WorkloopConfig;

use crate::adapter::GitHubAdapter;
use crate::api::GitHubApi;

/// The `pull_request` actions that arm a review (`opened`,
/// `synchronize`, `reopened`, `ready_for_review` —
/// `docs/review-arming.md` §2.2). Every other action is unrouted: it
/// produces no arm and its coverage degrades to the reconciler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullRequestAction {
    Opened,
    Synchronize,
    Reopened,
    ReadyForReview,
}

impl PullRequestAction {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "opened" => Some(Self::Opened),
            "synchronize" => Some(Self::Synchronize),
            "reopened" => Some(Self::Reopened),
            "ready_for_review" => Some(Self::ReadyForReview),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Synchronize => "synchronize",
            Self::Reopened => "reopened",
            Self::ReadyForReview => "ready_for_review",
        }
    }
}

/// One routed `pull_request` event, already bound to typed identities:
/// the change it names, the head it asserted (evidence only — the arm
/// resolves the live head at dispatch), the action, and the sender as
/// provenance. The parser binds nothing unvalidated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestEvent {
    pub action: PullRequestAction,
    pub change: ChangeRequestRef,
    /// `pull_request.head.sha` at event time — evidence for its own
    /// revision, never the arm's dispatch target.
    pub head: CommitRevision,
    /// `sender` — recorded as provenance, never consulted by any gate.
    /// `None` when the payload carries no usable sender.
    pub author: Option<HostActorRef>,
    /// `pull_request.head.ref` — the change's source branch, recorded
    /// so the gate can distinguish a lane-published change from an
    /// adopted one. `None` when the payload omits it.
    pub source_branch: Option<String>,
    /// `pull_request.base.ref` — the change's target branch, the same
    /// evidence the adopted-binding path records.
    pub target_branch: Option<String>,
}

/// One delivered `pull_request` webhook: the transport GUID GitHub
/// assigned (`X-GitHub-Delivery` — the at-least-once dedup key), the
/// time the receiver stamped the event (GitHub payloads carry no
/// timestamp), and the parsed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestDelivery {
    pub event_id: String,
    pub emitted_at: i64,
    pub event: PullRequestEvent,
}

/// Parse a routed `pull_request` webhook payload into a typed
/// [`PullRequestEvent`]. `Ok(None)` is the unrouted outcome — an action
/// outside the arming set writes nothing and degrades to the
/// reconciler. `Err` refuses malformed payloads (missing required
/// fields, unbindable identities); every event-derived string passes
/// the same bounded validation the identity constructors enforce, and
/// nothing in the payload is executed.
///
/// `host` is the host instance the event was routed under — the
/// receiver's bound host, not a payload claim.
pub fn parse_pull_request_event(
    host: &HostInstanceId,
    payload: &serde_json::Value,
) -> Result<Option<PullRequestEvent>, String> {
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "pull_request event missing action".to_string())?;
    let Some(action) = PullRequestAction::parse(action) else {
        return Ok(None);
    };
    let pr = payload
        .get("pull_request")
        .ok_or_else(|| "pull_request event missing pull_request".to_string())?;
    // The change-request identity is the PR's stable node id — the
    // same identity RemotePull.id carries — with the numeric REST id
    // as the fallback spelling; the display number stays metadata.
    let change_id = pr
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| pr.get("id").map(|v| v.to_string()))
        .ok_or_else(|| "pull_request event names no change-request id".to_string())?;
    let repo_id = payload
        .pointer("/repository/full_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "pull_request event missing repository.full_name".to_string())?;
    let repository = RepositoryRef::new(
        host.clone(),
        RepositoryId::new(repo_id).map_err(|e| format!("pull_request event repository id: {e}"))?,
    );
    let change = ChangeRequestRef {
        repository: repository.clone(),
        change_request: ChangeRequestId::new(change_id)
            .map_err(|e| format!("pull_request event change-request id: {e}"))?,
        display_number: pr.get("number").and_then(|v| v.as_u64()),
    };
    let head_sha = pr
        .pointer("/head/sha")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "pull_request event missing pull_request.head.sha".to_string())?;
    let head = CommitRevision::new(repository, head_sha)
        .map_err(|e| format!("pull_request event head: {e}"))?;
    let author = payload
        .pointer("/sender/login")
        .and_then(|v| v.as_str())
        .and_then(|login| {
            HostActorId::new(login).ok().map(|actor| HostActorRef {
                host: host.clone(),
                actor,
            })
        });
    let branch = |key: &str| pr.pointer(key).and_then(|v| v.as_str()).map(str::to_string);
    Ok(Some(PullRequestEvent {
        action,
        change,
        head,
        author,
        source_branch: branch("/head/ref"),
        target_branch: branch("/base/ref"),
    }))
}

impl<C: GitHubApi> GitHubAdapter<C> {
    /// Route one validated `pull_request` delivery into Core's arming
    /// entry (`docs/review-arming.md` §4): the delivery's GUID dedupes
    /// the transport, and the event becomes a `webhook`-sourced
    /// [`ArmRequest`]. The method makes no host calls — the arm
    /// resolves the live head at dispatch (#311), so a stale
    /// `head.sha` in the payload is harmless evidence.
    ///
    /// This is deliberately not [`GitHubAdapter::deliver_webhook`]:
    /// that path refuses changes unattributable to a Work, while an
    /// arm for an unowned PR is exactly the case this path exists for
    /// — the binding question belongs to the gate, not ingest.
    pub fn deliver_pull_request_event(
        &self,
        store: &impl Store,
        config: &WorkloopConfig,
        delivery: &PullRequestDelivery,
        now_unix_seconds: i64,
    ) -> Result<ArmOutcome, StoreError> {
        arm_review(
            store,
            config,
            &ArmRequest {
                change: delivery.event.change.clone(),
                event_head: delivery.event.head.clone(),
                source: ArmSource::Webhook,
                author: delivery
                    .event
                    .author
                    .as_ref()
                    .map(|a| a.actor.as_str().to_string()),
                delivery: Some(DeliveryId {
                    scope: DeliveryScope::Host {
                        host: delivery.event.change.repository.host.clone(),
                    },
                    source: "github.webhook".into(),
                    event_id: delivery.event_id.clone(),
                }),
                emitted_at_unix_seconds: Some(delivery.emitted_at),
                source_branch: delivery.event.source_branch.clone(),
                target_branch: delivery.event.target_branch.clone(),
                base: None,
                target_revision: None,
            },
            now_unix_seconds,
        )
    }
}
