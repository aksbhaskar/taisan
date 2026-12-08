use serde::{Deserialize, Serialize};

use crate::identity::{
    ChangeRequestRef, CommitRevision, HostBinding, IssueRef, RepositoryRef, SourceGate,
};
use crate::observation::Outcome;

/// Monotonic position in the installation's event log. Orders the queue,
/// marks snapshot `as_of`, and anchors resume positions.
pub type EventSequence = i64;

/// A spec revision: the immutable snapshot sequence within one Work.
/// `spec = 1` is recorded at acceptance; every approved change appends a
/// new revision. Existing spec rows are never mutated.
pub type SpecRevision = u64;

/// A durable human intent; survives retries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExecutionId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InvocationId(pub String);

/// Which interface a request came through.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Origin(pub String);

/// The acting identity, stable across adapter restarts (installation config).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub external_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Automation,
}

/// What a worker is allowed to change. Host mutation is never granted
/// here — it goes through a recorded `HostActionIntent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedEffects {
    pub workspace_write: bool,
    pub host_write: bool,
    pub network: bool,
}

/// Fresh UUID-based record identity. Prefixes are debug-readable hints
/// only; no executable meaning may be parsed from them.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

/// A SHA-256 digest over tagged canonical bytes, hex-encoded.
pub fn sha256_hex(tag: &str, bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(b":");
    h.update(bytes);
    use std::fmt::Write;
    h.finalize()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The canonical issue-content digest every source identity shares —
/// spec `SourceSnapshot.content_digest`, selector proposal bindings,
/// and retained issue-snapshot bodies all compare over this one rule:
/// SHA-256 over the `s1-issue-v1` tag, one colon, and `title\nbody`.
/// The host's own `source_revision` and lifecycle `state` travel
/// separately and never enter the digest, so two adapters computing it
/// can never disagree about what "the same issue content" means.
pub fn issue_content_digest(title: &str, body: &str) -> String {
    sha256_hex("s1-issue-v1", format!("{title}\n{body}").as_bytes())
}

/// Canonical JSON encoding: object keys sorted recursively, UTF-8, no
/// insignificant whitespace. Every externally supplied payload is hashed
/// and compared over this encoding.
pub fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    fn write(v: &serde_json::Value, out: &mut Vec<u8>) {
        match v {
            serde_json::Value::Null => out.extend_from_slice(b"null"),
            serde_json::Value::Bool(b) => {
                out.extend_from_slice(if *b { b"true" } else { b"false" })
            }
            serde_json::Value::Number(_) | serde_json::Value::String(_) => {
                out.extend_from_slice(serde_json::to_string(v).expect("primitive json").as_bytes());
            }
            serde_json::Value::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write(item, out);
                }
                out.push(b']');
            }
            serde_json::Value::Object(map) => {
                out.push(b'{');
                // Sort keys explicitly — serde_json's Map only orders
                // when `preserve_order` is off, and a transitive feature
                // flip must never change the canonical bytes.
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(serde_json::to_string(k).expect("key json").as_bytes());
                    out.push(b':');
                    write(map.get(*k).expect("key from map.keys()"), out);
                }
                out.push(b'}');
            }
        }
    }
    let mut out = Vec::new();
    write(value, &mut out);
    out
}

/// Parse a JSON document into a `serde_json::Value`, refusing
/// duplicate object member names at every depth. A lenient last-wins
/// parse would let a consumer validate only the final value while the
/// document still carries the ambiguity — and a strict reader may
/// reject the whole document where a lenient one accepted it, so two
/// parsers of the same bytes can silently disagree. Every contract
/// surface that refuses repeated member names shares this parse; the
/// error names the rule, never the duplicated key.
pub fn parse_unique_members(bytes: &[u8]) -> Result<serde_json::Value, serde_json::Error> {
    serde_json::from_slice::<UniqueMembers>(bytes).map(|document| document.0)
}

/// A `serde_json::Value` whose object member names are unique at
/// every depth — see [`parse_unique_members`].
struct UniqueMembers(serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueMembers {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
    type Value = UniqueMembers;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueMembers(serde_json::Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueMembers(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueMembers(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(value)
            .map(|n| UniqueMembers(serde_json::Value::Number(n)))
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueMembers(value.into()))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueMembers(serde_json::Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueMembers(serde_json::Value::Null))
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        <UniqueMembers as serde::Deserialize>::deserialize(deserializer)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(UniqueMembers(item)) = seq.next_element::<UniqueMembers>()? {
            items.push(item);
        }
        Ok(UniqueMembers(serde_json::Value::Array(items)))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some((key, UniqueMembers(value))) = map.next_entry::<String, UniqueMembers>()? {
            if object.contains_key(&key) {
                // A member name is document content — it may carry a
                // secret — so the diagnostic names the rule and never
                // echoes it.
                return Err(serde::de::Error::custom("duplicate member name"));
            }
            object.insert(key, value);
        }
        Ok(UniqueMembers(serde_json::Value::Object(object)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Queued,
    Ready,
    Running,
    Waiting,
    Stopping,
    Paused,
    Uncertain,
    Succeeded,
    Failed,
    Cancelled,
}

impl ExecutionState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    /// Write-admission liveness: the Execution may still stand behind a
    /// `pending` host write. `stopping`/`uncertain` (stop in flight)
    /// and terminal states are non-live — the drain's admission gate
    /// refuses under them, so a `pending` intent there can never be
    /// attempted (`gate_intent_write`, `settlement_blocking_actions`).
    /// `paused` is live: a resumed parent still fires its writes.
    pub fn is_live(&self) -> bool {
        !self.is_terminal() && !matches!(self, Self::Stopping | Self::Uncertain)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingReason {
    ArtifactRecovery,
    Ci,
    HumanJudgment,
    HostWrite,
    Reconciliation,
}

/// The action an `uncertain`/`stopping` Execution wants once the writer is
/// proven stopped or prevented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredAction {
    Continue,
    /// Stop the writer, then park the Execution `paused` for repair —
    /// the recorded `repair_prerequisites` on the Execution carry the
    /// continuation.
    Pause,
    Cancel,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationState {
    Prepared,
    Running,
    Done,
    Abandoned,
    Unknown,
}

impl InvocationState {
    /// A writer whose liveness/effects are not proven finished.
    pub fn is_unresolved_writer(&self) -> bool {
        matches!(self, Self::Prepared | Self::Running | Self::Unknown)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationRole {
    Coding,
    /// A bounded correction pass; counts against the Work-wide fix
    /// account, not just the Execution budget.
    Fix,
    /// The pre-publication invariant-conformance check. Read-only: it
    /// verifies the produced artifact against the approved invariant
    /// set and never publishes — its own durable Invocation record,
    /// lifecycle, and receipts are the gate evidence, distinct from
    /// any assessment fact computed on the diff.
    InvariantCheck,
    Review,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationInput {
    pub input: serde_json::Value,
    pub resume: bool,
    pub next_execution_input: Option<serde_json::Value>,
    pub previous_execution_outcome: Option<Outcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionBudget {
    /// All Invocation creation attempts count, including `not_started`.
    pub max_invocations: u32,
    /// Every review Invocation consumes one round, including head-driven re-reviews.
    pub max_review_rounds: u32,
    /// From first dispatch (ready), not acceptance.
    pub runtime_limit_seconds: u64,
    /// Bounded artifact recovery: attempts and seconds, separate from the
    /// invocation/runtime budgets.
    pub artifact_recovery_attempts: u32,
    pub artifact_recovery_seconds: u64,
    /// Continuously unresolved `uncertain` beyond this surfaces Attention.
    pub uncertain_threshold_seconds: u64,
}

impl Default for ExecutionBudget {
    fn default() -> Self {
        Self {
            max_invocations: 10,
            max_review_rounds: 5,
            runtime_limit_seconds: 6 * 3600,
            artifact_recovery_attempts: 3,
            artifact_recovery_seconds: 30 * 60,
            uncertain_threshold_seconds: 15 * 60,
        }
    }
}

/// The immutable Work-wide recovery policy recorded at acceptance.
/// Successor Executions and configuration changes cannot reset these
/// bounds; limits compose — reaching any applicable limit prohibits
/// another automatic attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkPolicy {
    /// Bounded host-corrective dispatch: fix Invocations across the
    /// Work's whole Execution chain.
    pub max_fix_invocations: u32,
    /// Consecutive equivalent failed validations before human action is
    /// required.
    pub equivalent_failure_limit: u32,
    /// Transport retries for a failed (no-effect) host action.
    pub transport_max_retries: u32,
    /// The persisted transport retry wait schedule in seconds, indexed
    /// by retry attempt; the last entry repeats when attempts exceed
    /// the list. `recovery.transport.backoff_seconds` in the recovery
    /// policy; rows written before the schedule was tracked decode to
    /// the documented default.
    #[serde(default = "default_transport_backoff_seconds")]
    pub transport_backoff_seconds: Vec<u64>,
    /// Unknown effect outcomes are reconciled for at most this long
    /// before the stage cannot proceed.
    pub effect_reconcile_seconds: u64,
    /// No material progress for this long raises Attention — a signal,
    /// never proof of termination.
    pub no_progress_seconds: u64,
    /// Work-wide automatic-execution ceiling from first dispatch,
    /// excluding recorded human-decision waiting.
    pub automatic_time_limit_seconds: u64,
    /// Bounded review spend per change request: the maximum number of
    /// armed review passes the deferred-arm gate may record for one
    /// `(repository, change_request)` pair. `recovery.max_review_arms_per_change`
    /// in the recovery policy; rows written before the bound existed
    /// decode to the documented default.
    #[serde(default = "default_max_review_arms_per_change")]
    pub max_review_arms_per_change: u32,
}

fn default_transport_backoff_seconds() -> Vec<u64> {
    vec![10, 30, 90]
}

fn default_max_review_arms_per_change() -> u32 {
    8
}

impl Default for WorkPolicy {
    fn default() -> Self {
        Self {
            max_fix_invocations: 3,
            equivalent_failure_limit: 2,
            transport_max_retries: 3,
            transport_backoff_seconds: default_transport_backoff_seconds(),
            effect_reconcile_seconds: 600,
            no_progress_seconds: 1800,
            automatic_time_limit_seconds: 4 * 3600,
            max_review_arms_per_change: default_max_review_arms_per_change(),
        }
    }
}

/// The failure classes the recovery policy budgets. Each maps an
/// observed failure to the documented `recovery.*` budget key on the
/// Work's frozen `WorkPolicy`; the class is fixed, the configured
/// limits are per-Work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// A definite no-effect host transport failure — bounded retry
    /// with persisted backoff under `recovery.transport.*`.
    Transport,
    /// A lost response or unverified host effect — reconciled under
    /// `recovery.effect_reconcile_seconds`, never a retry.
    UnknownEffect,
    /// A failed required check or actionable review finding — bounded
    /// fix Invocations under `recovery.max_fix_invocations`.
    Repair,
    /// The same normalized failure signature recurring — bounded under
    /// `recovery.equivalent_failure_limit` (classifier key: stage,
    /// stable check id, error category, normalized diagnostics).
    EquivalentFailure,
    /// No material progress inside the window — `Attention` only under
    /// `recovery.no_progress_seconds`, never a stop or a retry.
    NoProgress,
    /// Cumulative automatic seconds reached the Work-wide ceiling —
    /// `recovery.automatic_time_limit_seconds`.
    AutomaticTime,
}

impl FailureClass {
    /// The `recovery.*` configuration key whose WorkPolicy budget this
    /// class consumes.
    pub fn budget_key(&self) -> &'static str {
        match self {
            Self::Transport => "recovery.transport.max_retries",
            Self::UnknownEffect => "recovery.effect_reconcile_seconds",
            Self::Repair => "recovery.max_fix_invocations",
            Self::EquivalentFailure => "recovery.equivalent_failure_limit",
            Self::NoProgress => "recovery.no_progress_seconds",
            Self::AutomaticTime => "recovery.automatic_time_limit_seconds",
        }
    }
}

/// The durable basis a material-progress commit was recorded under —
/// the recovery-policy progress definition. Closed vocabulary: a
/// stored value outside it is a corrupt signal, never progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterialProgressBasis {
    /// An accepted required artifact landed.
    AcceptedArtifact,
    /// A previously failing required check is valid and passing.
    CheckNowPassing,
    /// An unknown host effect reconciled to a verified result.
    UnknownEffectResolved,
}

impl MaterialProgressBasis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AcceptedArtifact => "accepted_artifact",
            Self::CheckNowPassing => "check_now_passing",
            Self::UnknownEffectResolved => "unknown_effect_resolved",
        }
    }

    /// Decode a stored basis value; anything outside the closed
    /// vocabulary is `None` — a corrupt signal, never progress.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accepted_artifact" => Some(Self::AcceptedArtifact),
            "check_now_passing" => Some(Self::CheckNowPassing),
            "unknown_effect_resolved" => Some(Self::UnknownEffectResolved),
            _ => None,
        }
    }
}

/// The Work's material-progress clock, derived from durable records:
/// `last_progress_at` is the committed timestamp of the last
/// material-progress record, or the first dispatch when the Work has
/// never progressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialProgress {
    pub work_id: WorkId,
    pub last_progress_at: i64,
    /// The recorded progress basis; `None` when `last_progress_at`
    /// anchors at first dispatch — no progress commit exists.
    pub basis: Option<MaterialProgressBasis>,
}

/// The derived progress signal: a readable clock, an absent clock, or
/// a corrupt record. `Unknown` is surfaced and never treated as
/// progress or as death.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterialProgressSignal {
    /// The durable records produce a readable clock.
    Reading(MaterialProgress),
    /// The Work never dispatched — no progress clock exists.
    NotStarted,
    /// The stored progress record is unreadable — a timestamp without
    /// its basis, or one preceding first dispatch.
    Unknown,
}

/// Durable Work-wide usage accounting. Survives restarts and successor
/// Executions; never decremented by progress.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkUsage {
    pub work_id: WorkId,
    pub fix_invocations_used: u32,
    pub transport_retries_used: u32,
    /// Consecutive equivalent failed validations. A material-progress
    /// event resets the streak; it never returns spent attempts.
    pub equivalent_failure_streak: u32,
    /// The normalized signature of the last counted failure.
    pub equivalent_signature: Option<String>,
    /// Cumulative automatic seconds excluding human-decision waiting.
    pub automatic_seconds_used: u64,
    /// The first dispatch across the whole Execution chain; anchors the
    /// automatic-time accounting.
    pub first_dispatch_unix_seconds: Option<i64>,
    /// Wall clock of the last material-progress event.
    pub last_progress_unix_seconds: Option<i64>,
    /// The basis recorded with the last material-progress commit.
    /// `None` on rows written before basis tracking or carrying an
    /// undecodable value — the derivation surfaces either as a corrupt
    /// signal, never as progress.
    #[serde(default)]
    pub last_progress_basis: Option<MaterialProgressBasis>,
    /// Total recorded human-decision waiting, subtracted from elapsed
    /// wall time when computing automatic usage.
    pub human_wait_seconds_total: u64,
    /// The "last serviced" record for each recorded change on the Work
    /// — one entry per pair, updated in place on every service. The
    /// merge-detection and merge-scan passes order by it; keeping it
    /// here instead of the append-only observation log is what lets a
    /// pass run every poll tick without unbounded growth. `None`-empty
    /// on rows written before the record existed — a pair with no
    /// entry simply sorts least-recently-serviced.
    #[serde(default)]
    pub merge_check_services: Vec<MergeCheckService>,
}

/// The durable "last serviced" record for one change on a Work: when
/// the merge-detection or merge-scan pass last serviced the pair and
/// the sequence position it consumed. A consumed detection read and a
/// consumed merge scan record the same position, so one shared
/// least-recently-serviced ordering rotates the deferred tail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCheckService {
    /// The change the service covered.
    pub change: ChangeRequestRef,
    /// The revision the service bound — the pull-reported head, the
    /// recorded merge head, or the last recorded head when the read
    /// failed or reported an unusable revision. A serviced pair always
    /// binds a truthful head.
    pub head: CommitRevision,
    /// Wall clock of the servicing pass — the coarse half of the
    /// least-recently-serviced key.
    pub observed_unix_seconds: i64,
    /// The sequence position the service consumed — the fine half of
    /// the key, so services inside one second still order instead of
    /// freezing on a constant leading set.
    pub serviced_seq: EventSequence,
}

impl WorkUsage {
    /// The pair's least-recently-serviced key
    /// `(observed, serviced_seq)`, or `None` when the pair has never
    /// been serviced. `None` sorts before every recorded service.
    pub fn merge_check_position(&self, change: &ChangeRequestRef) -> Option<(i64, EventSequence)> {
        self.merge_check_services
            .iter()
            .find(|s| s.change == *change)
            .map(|s| (s.observed_unix_seconds, s.serviced_seq))
    }

    /// Record one merge-check service for the pair, replacing any
    /// earlier record — the record is a position, not history.
    pub fn record_merge_check_service(
        &mut self,
        change: &ChangeRequestRef,
        head: &CommitRevision,
        observed_unix_seconds: i64,
        serviced_seq: EventSequence,
    ) {
        match self
            .merge_check_services
            .iter_mut()
            .find(|s| s.change == *change)
        {
            Some(service) => {
                service.head = head.clone();
                service.observed_unix_seconds = observed_unix_seconds;
                service.serviced_seq = serviced_seq;
            }
            None => self.merge_check_services.push(MergeCheckService {
                change: change.clone(),
                head: head.clone(),
                observed_unix_seconds,
                serviced_seq,
            }),
        }
    }

    pub fn new(work_id: &WorkId) -> Self {
        Self {
            work_id: work_id.clone(),
            fix_invocations_used: 0,
            transport_retries_used: 0,
            equivalent_failure_streak: 0,
            equivalent_signature: None,
            automatic_seconds_used: 0,
            first_dispatch_unix_seconds: None,
            last_progress_unix_seconds: None,
            last_progress_basis: None,
            human_wait_seconds_total: 0,
            merge_check_services: Vec::new(),
        }
    }
}

/// A typed repair prerequisite recorded when an Execution holds for a
/// repairable condition. `resume` rechecks checkable prerequisites
/// against store state newer than the pause; a prerequisite that is not
/// satisfied keeps the Execution held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RepairPrerequisite {
    /// A fresh authoritative source read matching the approved spec
    /// must exist after the pause.
    SourceRead,
    /// A capability report authorizing this capability must exist.
    Capability {
        capability: crate::identity::HostCapability,
    },
    /// A valid artifact fact for this name must exist.
    Artifact { name: String },
    /// The host must report an effect resolution for this intent.
    EffectResolution { action_id: String },
    /// The pause itself is the human decision; any resume Command
    /// satisfies it.
    OperatorDecision,
    /// A new approved spec revision is required; `resume` alone can
    /// never satisfy it.
    SpecReapproval,
}

/// Evidence lanes declared by the spec snapshot. A disabled lane is an
/// explicit policy fact and never counts as positive evidence; an
/// enabled lane needs its exact evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanePolicy {
    pub invariant_check: bool,
    pub code_review: bool,
}

impl Default for LanePolicy {
    fn default() -> Self {
        Self {
            invariant_check: true,
            code_review: true,
        }
    }
}

/// The immutable spec snapshot payload. Source snapshots carry the
/// authoritative `source_revision`/`content_digest` read the boundary
/// resolver performed before submission; they are compared against
/// fresh host observations, never assumed current.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecPayload {
    pub intent: String,
    pub sources: Vec<crate::identity::SourceSnapshot>,
    pub constraints: Vec<String>,
    /// Human-configured verification commands for the work's change.
    pub verification_argv: Vec<Vec<String>>,
    /// Named host checks that must conclude `success` on the current
    /// target before completion.
    pub required_checks: Vec<String>,
    pub lanes: LanePolicy,
}

/// A stored spec snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecSnapshot {
    pub work_id: WorkId,
    pub revision: SpecRevision,
    pub payload: SpecPayload,
    /// SHA-256 over the canonical payload bytes.
    pub digest: String,
    pub approved_by: Actor,
    pub recorded_seq: EventSequence,
}

/// Where a Work's change came from. `Lane` Work was submitted through
/// `submit`/`decide_submit` and produces host writes through recorded
/// intents. `Adopted` Work was created by the review-arm gate for a
/// change the lane did not open; it exists to carry review-round
/// evidence and write-capable stage effects refuse under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkProvenance {
    Lane,
    Adopted,
}

/// The immutable adoption record for a Work that converges an
/// already-open change request (#382): recorded at acceptance from the
/// `adopt` Command, never derived from remote evidence — the binding is
/// the coordinator-authorized provenance the open-request intent is
/// for an ordinary Work. `head`/`base` freeze the admission anchor; the
/// live head is always the latest `ChangeHead` observation on `change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeBinding {
    /// The durable identity of the adopted change request.
    pub change: crate::identity::ChangeRequestRef,
    /// The branch the change request draws its head from; the writer
    /// reservation and republish target (`work/<id>` is never used).
    pub source_branch: String,
    /// The branch the change request targets.
    pub target_branch: String,
    /// The exact head bound at admission — provenance: externally
    /// produced, operator-bound. The current head lives in `ChangeHead`
    /// observations; this field is only the immutable admission anchor.
    pub head: CommitRevision,
    /// The recorded fork point the review/fix diff compares against.
    pub base: CommitRevision,
    /// Who authorized the adoption.
    pub adopted_by: Actor,
    /// The acceptance sequence the binding was recorded at.
    pub adopted_seq: EventSequence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Work {
    pub id: WorkId,
    /// Optimistic-concurrency version; precondition for Commands.
    pub version: u64,
    /// The immutable host binding recorded at acceptance.
    pub binding: HostBinding,
    /// The current spec revision. Work only runs on `spec ==
    /// approved_spec`.
    pub spec: SpecRevision,
    /// The last explicitly approved spec revision.
    pub approved_spec: SpecRevision,
    pub source_gate: SourceGate,
    /// The immutable recovery policy recorded at acceptance.
    pub policy: WorkPolicy,
    /// Whether this Work produces lane changes or carries an adopted
    /// (unowned) change for review evidence. Rows written before
    /// provenance was tracked decode to `lane`.
    #[serde(default = "default_provenance")]
    pub provenance: WorkProvenance,
    pub created_seq: EventSequence,
    /// Set when the Work was admitted by `adopt` rather than `submit`:
    /// the immutable binding to the already-open change request this
    /// Work converges. `None` for every submitted Work — the field is
    /// absent from pre-v23 rows and decodes as `None`.
    #[serde(default)]
    pub change_binding: Option<Box<ChangeBinding>>,
}

/// The `artifact_id` prefix every adopted-head provenance row carries
/// (`adopted/<work_id>/<produced>`). The namespace can never collide
/// with a real handoff id — `<invocation_id>/<kind>` names a recorded
/// Invocation — so callers branch on the prefix to pick the
/// provenance table and the fetch source.
pub const ADOPTED_ARTIFACT_PREFIX: &str = "adopted/";

/// The coordinator-recorded provenance row for one adopted head (#382).
/// An adopted change's head is produced outside the store's handoff
/// pipeline, so review/fix dispatch binds this record instead of an
/// `ArtifactHandoff`: same shape (base/produced/manifest digest), minted
/// once per observed head inside the dispatch transaction, and carrying
/// the coordinator-derived manifest digest of `base..produced`.
/// `artifact_id` is `adopted/<work_id>/<produced>` — it can never
/// collide with a real handoff id and rows in `verification_results`,
/// keyed by real handoff ids, can never reference it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedArtifact {
    pub artifact_id: String,
    pub work_id: WorkId,
    /// The commit object the review/fix pin binds — the observed change
    /// head. Bare object id like `ArtifactHandoff::produced`, not a
    /// repository-qualified revision: every adopted row lives in the
    /// Work's bound repository.
    pub produced: String,
    /// The recorded fork point object the diff compares against.
    pub base: String,
    /// Coordinator-derived manifest digest over `base..produced` in the
    /// bound repository — the wire's binding to the reviewed artifact.
    pub manifest_digest: String,
    /// The durable sequence the row was recorded at.
    pub recorded_seq: EventSequence,
}

fn default_provenance() -> WorkProvenance {
    WorkProvenance::Lane
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Execution {
    pub id: ExecutionId,
    pub work_id: WorkId,
    /// Position within the Work's execution chain (E1 = 0).
    pub ordinal: u32,
    pub state: ExecutionState,
    pub waiting_reason: Option<WaitingReason>,
    /// For `stopping`/`uncertain`: what to do once the writer is proven
    /// stopped or prevented.
    pub desired_action: Option<DesiredAction>,
    /// Failure/cancellation detail recorded at the terminal transition.
    pub terminal_code: Option<String>,
    /// Why a `paused` Execution stopped, and how it may continue.
    pub pause_reason: Option<String>,
    /// Typed repair prerequisites a `paused`-for-repair Execution must
    /// satisfy before readmission.
    pub repair_prerequisites: Vec<RepairPrerequisite>,
    /// The evidence-backed assessment recorded at a terminal transition.
    pub outcome: Option<crate::observation::Outcome>,
    /// Queue order is the committed sequence, not wall-clock time.
    pub enqueued_seq: EventSequence,
    pub allowed_effects: AllowedEffects,
    pub input: InvocationInput,
    pub budget: ExecutionBudget,
    pub invocations_used: u32,
    pub review_rounds_used: u32,
    /// Set at first dispatch; the runtime limit anchors here.
    pub started_seq: Option<EventSequence>,
    pub started_unix_seconds: Option<i64>,
    /// Bounded artifact recovery bookkeeping while waiting(artifact_recovery).
    pub recovery_attempts_used: u32,
    pub recovery_deadline_unix_seconds: Option<i64>,
    /// Set when entering `uncertain`; Attention uses continuous duration.
    pub uncertain_since_unix_seconds: Option<i64>,
    /// Set when entering `paused`; elapsed time here counts as
    /// human-decision waiting, not automatic usage.
    pub paused_since_unix_seconds: Option<i64>,
    /// The role the next admitted Invocation runs as. `None` means
    /// `Coding`; a judgment containing `fix` dispositions sets `Fix` so
    /// the bounded fix account is charged on the next dispatch.
    pub next_role: Option<InvocationRole>,
}

/// Which budget bound a next Invocation would exceed. Exhaustion is a
/// terminal decision for the current Execution, recorded as its
/// `terminal_code`, never a caller-visible rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetLimit {
    Invocations,
    ReviewRounds,
    /// The absolute runtime deadline, `started + runtime_limit_seconds`.
    Runtime,
}

impl BudgetLimit {
    pub fn terminal_code(&self) -> &'static str {
        match self {
            Self::Invocations => "invocation_budget_exhausted",
            Self::ReviewRounds => "review_budget_exhausted",
            Self::Runtime => "runtime_budget_exhausted",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::Invocations => "invocation budget exhausted".into(),
            Self::ReviewRounds => "review round budget exhausted".into(),
            Self::Runtime => "runtime budget exhausted".into(),
        }
    }
}

impl Execution {
    /// The budget bound the next Invocation for `role` would exceed, if any.
    /// Checked before any counter increment or request emission, so
    /// `invocations_used`/`review_rounds_used` can never grow past their
    /// documented bounds.
    pub fn budget_exhaustion(&self, role: &InvocationRole) -> Option<BudgetLimit> {
        if self.invocations_used >= self.budget.max_invocations {
            return Some(BudgetLimit::Invocations);
        }
        if matches!(role, InvocationRole::Review)
            && self.review_rounds_used >= self.budget.max_review_rounds
        {
            return Some(BudgetLimit::ReviewRounds);
        }
        None
    }

    /// Whether the absolute runtime deadline has passed. The budget
    /// anchors at first dispatch and is never extended: wall time spent
    /// `paused` counts against it like any other.
    pub fn over_runtime(&self, now_unix_seconds: i64) -> bool {
        self.started_unix_seconds
            .is_some_and(|s| now_unix_seconds - s > self.budget.runtime_limit_seconds as i64)
    }

    /// Whether this Execution may receive a new Invocation request for
    /// `role`. `queued` is deliberate: admission is the `queued → ready`
    /// request-creation point this predicate gates. `paused`/`stopping`
    /// require a Command to requeue first, and `uncertain` is excluded: a
    /// new writer is never granted while the previous one is unproven.
    pub fn accepts_invocation(&self, role: &InvocationRole) -> bool {
        matches!(
            self.state,
            ExecutionState::Queued
                | ExecutionState::Ready
                | ExecutionState::Running
                | ExecutionState::Waiting
        ) && self.budget_exhaustion(role).is_none()
    }
}

/// A single worker-process start within an Execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invocation {
    pub id: InvocationId,
    pub request_id: String,
    pub execution_id: ExecutionId,
    pub role: InvocationRole,
    pub state: InvocationState,
    /// Host-observable identity — pid plus a start-time verifier so a reused
    /// pid is never mistaken for this writer.
    pub process_identity: Option<ProcessIdentity>,
    /// The write-capable descendant snapshot captured while the leader was
    /// alive and refreshed on liveness observations. A `setsid` escapee or
    /// orphan that later reparents out of the tree — and possibly out of
    /// the leader's group — stays a recorded identity that must verify
    /// stopped before the exit fact may be reported.
    #[serde(default)]
    pub descendants: Vec<ProcessIdentity>,
    pub required_artifacts: Vec<RequiredArtifact>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: i32,
    /// Opaque verifier — e.g. the `ps lstart` string — stored verbatim and
    /// re-verified before any signal, never parsed.
    pub started_at: String,
    /// The process group this identity belongs to. `None` for descendants
    /// that escaped the group (e.g. `setsid`), which is exactly why the
    /// snapshot covers them individually.
    #[serde(default)]
    pub pgid: Option<i32>,
}

/// The exact Worker adapter selected for one durable request: the
/// adapter identity, its version, the capability digest it declared, and
/// the argv it was selected by. Recorded once before launch so a later
/// `worker_argv` swap can never migrate this request to another adapter.
/// The argv is retained because a request that was bound but not yet
/// spawned must still launch through its recorded selection after a
/// restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerAdapterBinding {
    pub adapter: crate::identity::AdapterId,
    pub adapter_version: String,
    pub runtime_version: String,
    pub capability_digest: String,
    pub argv: Vec<String>,
}

/// The durable request `execution` consumes; survives a crash between the
/// `ready` commit and the spawn. The bound spec revision makes the
/// request replayable against immutable spec history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationRequest {
    /// Derived: `<execution_id>:inv:<sequence>` — the at-most-once key.
    pub request_id: String,
    pub work_id: WorkId,
    pub execution_id: ExecutionId,
    pub role: InvocationRole,
    /// The spec revision this request was recorded against.
    pub spec_revision: SpecRevision,
    pub payload: serde_json::Value,
    /// The adapter selection bound before the first launch. `None` until
    /// the supervisor captures the selection; once set it is immutable
    /// and is the only selection that may spawn this request.
    #[serde(default)]
    pub adapter_binding: Option<WorkerAdapterBinding>,
    /// The executor-placement decision bound at admission (#379):
    /// executor identity, resolved target, and the schema
    /// version/config digest the decision was made under. `None` is a
    /// request recorded before placement existed — its executor is the
    /// coordinator host's local one. Once set it is immutable and is
    /// never retargeted, including while the request stays pending.
    #[serde(default)]
    pub placement: Option<crate::placement::PlacementBinding>,
}

/// A resource a writer may change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WriteResource {
    Workspace {
        workspace_id: String,
    },
    Branch {
        repository: RepositoryRef,
        branch: String,
    },
}

impl WriteResource {
    /// Normalized reservation key in one shared key space: a versioned
    /// array encoding so values containing separators can never
    /// collide. Never parse this string for executable meaning.
    pub fn key(&self) -> String {
        match self {
            Self::Workspace { workspace_id } => {
                serde_json::json!(["v1", "workspace", workspace_id]).to_string()
            }
            Self::Branch { repository, branch } => serde_json::json!([
                "v1",
                "branch",
                repository.host.as_str(),
                repository.repository.as_str(),
                branch
            ])
            .to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReservationHolder {
    Execution { execution_id: ExecutionId },
    External { actor_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceReservation {
    pub resource_key: String,
    pub resource: WriteResource,
    pub holder: ReservationHolder,
    /// External claims carry a TTL; execution reservations have none.
    pub expires_at_unix_seconds: Option<i64>,
}

/// A durable stop intent. The descendant snapshot is recorded at intent time
/// — after the leader exits, orphans reparent and leave the process tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopIntent {
    pub invocation_id: InvocationId,
    pub identities: Vec<ProcessIdentity>,
    pub recorded_seq: EventSequence,
}

/// What a worker must export; recovered by `execution` from the workspace,
/// checkpoints, and the worker-runtime artifact store. `expected_digest`
/// pins the artifact to an exact payload when the producer declared one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredArtifact {
    pub kind: String,
    pub path: String,
    #[serde(default)]
    pub expected_digest: Option<String>,
}

/// Durable state of one artifact handoff
/// (`export_started → bundle → quarantine import → ref → acknowledged`).
/// An absent artifact has no row; an in-flight, invalid, or acknowledged
/// artifact is distinguished by `state` (+ `invalid_reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    /// `export_started` recorded; the bundle may or may not exist.
    ExportStarted,
    /// Bundle written and verified; import not yet committed.
    BundleWritten,
    /// `artifact_handoffs` row committed with the quarantine import and
    /// manifest digest; the durable ref is not yet established.
    Imported,
    /// Store row committed *and* the handoff ref resolves to `produced`
    /// — the only state that releases the workspace/bundle for
    /// retention-policy reclamation.
    Acknowledged,
    /// Handoff cannot produce a valid artifact (corrupt bundle, stale
    /// base, digest mismatch, exhausted recovery); `invalid_reason`
    /// carries the closed reason.
    Invalid,
}

/// The separate verification placement pinned on the durable handoff
/// record when the handoff is created (#379, #506). A configuration
/// reload after the row exists binds only handoffs created after it:
/// the pinned target and executor decide every later verification run,
/// so a pending remote-placed requirement can never flip to a local
/// run (or another executor) between handoff and verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationPlacement {
    pub target: crate::placement::PlacementTarget,
    /// The bound executor identity: `local` for a local target, the
    /// endpoint's identity for a remote target. Recorded even for local
    /// so the durable decision names the executor it was made under.
    pub executor: String,
}

/// One durable artifact-handoff record. `attempt` counts export/import
/// recovery attempts against the artifact-recovery bound — separate
/// from `max_invocations`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactHandoff {
    pub artifact_id: String,
    pub invocation_id: InvocationId,
    pub request_id: String,
    pub work_id: WorkId,
    pub execution_id: ExecutionId,
    /// The request-recorded base revision `produced` must descend from.
    pub base: String,
    /// The produced commit; `None` until a verified export names it.
    pub produced: Option<String>,
    /// SHA-256 of the canonical manifest, set at `imported`.
    pub manifest_digest: Option<String>,
    pub state: HandoffState,
    /// Closed reason when `state == Invalid` (`corrupt_bundle`,
    /// `stale_base`, `digest_mismatch`, `recovery_exhausted`, ...).
    pub invalid_reason: Option<String>,
    pub attempt: u32,
    /// The verification placement bound when this handoff was created.
    /// `None` only on a row written before the pin existed; the first
    /// verification pass backfills it and refuses to reinterpret an
    /// existing remote-pending marker under a changed placement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_placement: Option<VerificationPlacement>,
    pub recorded_seq: EventSequence,
}

/// What one declared verification argv did on the handed-off commit.
/// `Inconclusive` is a runner/environment failure — distinct from a
/// check that ran and failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

/// One bounded verification run: a declared argv executed on an
/// independent clean worktree of the exact produced commit. Unique per
/// `(artifact_id, requirement)` — a rerun replaces nothing; the record
/// is written once the outcome is known.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub id: String,
    pub artifact_id: String,
    /// Identity of the declared requirement (e.g. `verification_argv[0]`).
    pub requirement: String,
    pub argv: Vec<String>,
    /// The exact commit the run materialized — never a branch name.
    pub produced: String,
    /// Digest over the run environment descriptor (argv + produced).
    /// A spent-bound short-circuit that never ran enforcement carries
    /// the prefixed bound marker (`handoff::deadline_bound_marker`)
    /// instead — never a fabricated 64-hex environment digest.
    pub environment_digest: String,
    pub result: VerificationOutcome,
    pub output: String,
    pub recorded_seq: EventSequence,
}

/// A host-side source issue this Work is bound to: immutable membership
/// recorded at acceptance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkIssueRef {
    pub work_id: WorkId,
    pub issue: IssueRef,
}

/// The revision recorded on a durable request or receipt so it can be
/// replayed against immutable spec history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundRevision {
    pub spec: SpecRevision,
    pub digest: String,
}

/// A durable, immutable record of a classified failure or recovery
/// decision. Append-only; carries the usage snapshot after the decision
/// so Work-wide accounting is auditable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDecision {
    pub id: String,
    pub work_id: WorkId,
    pub execution_id: Option<ExecutionId>,
    /// e.g. `correction_required`, `transport`, `equivalent_failure`,
    /// `capability_repair`, `source_hold`, `budget`, `human_hold`,
    /// `automatic_time_limit`.
    pub classification: String,
    pub signature: Option<String>,
    pub prerequisites: Vec<RepairPrerequisite>,
    pub detail: String,
    /// JSON snapshot of `WorkUsage` after the decision.
    pub usage_after: serde_json::Value,
    pub seq: EventSequence,
}

/// One immutable review round for an exact diff target. Rounds are
/// never mutated; a changed occurrence set installs a new round and
/// bumps the evidence generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewRound {
    pub id: String,
    pub work_id: WorkId,
    pub target: crate::identity::DiffTarget,
    /// The review source identity (e.g. reviewer or collector).
    pub source: String,
    pub source_revision: Option<String>,
    /// `complete`, `partial:<reason>`, or `unavailable:<reason>`.
    pub completeness: String,
    /// Digest over the sorted occurrence identity set.
    pub set_digest: String,
    pub generation: u64,
    pub seq: EventSequence,
}

/// One finding inside a sealed round. `id` is the install-scoped stable
/// occurrence id; `source_key` is the source-supplied key. Identity is
/// never text similarity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingOccurrence {
    pub id: String,
    pub round_id: String,
    pub source_key: String,
    pub content_digest: Option<String>,
    pub severity: Option<String>,
    pub position: Option<String>,
    pub thread_id: Option<String>,
    /// The human-readable finding text from the sealed claim.
    #[serde(default)]
    pub summary: Option<String>,
}

/// An immutable, exact-set judgment over one sealed round.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundJudgment {
    pub id: String,
    pub work_id: WorkId,
    pub round_id: String,
    pub set_digest: String,
    pub decisions: Vec<crate::command::FindingDecision>,
    pub actor_id: String,
    pub seq: EventSequence,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonicalization must not depend on serde_json's map ordering:
    /// two maps built in different insertion orders canonicalize
    /// identically even if a transitive `preserve_order` feature flip
    /// changes iteration order.
    #[test]
    fn canonical_json_is_order_independent() {
        let forward = serde_json::json!({"a": 1, "b": {"x": 2, "y": 3}, "c": [4, 5]});
        let backward = serde_json::json!({"c": [4, 5], "b": {"y": 3, "x": 2}, "a": 1});
        assert_eq!(canonical_json(&forward), canonical_json(&backward));
    }
}
