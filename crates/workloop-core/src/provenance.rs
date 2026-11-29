//! Classify observed mutations of managed resources by *verified writer
//! identity* before any provenance, quarantine, or claim decision consumes
//! them.
//!
//! Writer-asserted fields — git author/committer names, a workspace's
//! declared identity, names embedded in commit messages — are evidence
//! metadata only. They never decide a class. A class is proven by one of
//! three unforgeable hooks:
//!
//! - a [`SelfEffectStamp`] the lane wrote itself, authenticated by the
//!   installation-held [`SelfEffectAuthority`] key;
//! - a [`RunRecordBinding`] tying an authenticated transport writer to a
//!   recorded Execution/Invocation;
//! - the authenticated transport identity carried by a host receipt.
//!
//! The four classes are closed:
//!
//! - [`EffectClass::Own`] — this Invocation's effect;
//! - [`EffectClass::Managed`] — a verified lane effect attributed to a
//!   different Execution, or a different Invocation of this Execution;
//! - [`EffectClass::External`] — the authenticated writer matches no
//!   lane-bound record;
//! - [`EffectClass::Unverifiable`] — no unforgeable hook exists.
//!
//! `Unverifiable` fails closed everywhere: it is treated as foreign for
//! provenance, quarantine, and claim decisions, is never read as `own` or
//! `managed`, and is surfaced rather than silently adopted.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::{ExecutionId, InvocationId, WorkId, sha256_hex};
use crate::identity::{HostActorRef, HostInstanceId};

/// The self-effect stamp format this module mints and verifies.
pub const SELF_EFFECT_FORMAT: &str = "taisan.self-effect/1";
/// The default installation-owned namespace for lane agent branches.
pub const DEFAULT_LANE_BRANCH_PREFIX: &str = "agent";
/// The commit trailer carrying a writer's self-declared identity as
/// metadata — never a classification authority.
pub const WRITER_TRAILER_KEY: &str = "Taisan-Writer-Identity";
/// The commit trailer distinguishing an operator intervention from a
/// lane-produced commit.
pub const OPERATOR_TRAILER_KEY: &str = "Taisan-Operator-Identity";

/// The four closed writer-effect classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// Proven this Invocation's effect.
    Own,
    /// Proven to belong to a different Execution — or a different
    /// Invocation of this Execution — of this installation.
    Managed,
    /// The authenticated writer matches no lane-bound record.
    External,
    /// No unforgeable verification hook exists; fails closed.
    Unverifiable,
}

impl EffectClass {
    pub fn is_own(self) -> bool {
        matches!(self, Self::Own)
    }

    pub fn is_managed(self) -> bool {
        matches!(self, Self::Managed)
    }

    /// Whether the class must be treated as foreign for every decision:
    /// `external`, and `unverifiable` by fail-closed rule.
    pub fn fails_closed(self) -> bool {
        matches!(self, Self::External | Self::Unverifiable)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Managed => "managed",
            Self::External => "external",
            Self::Unverifiable => "unverifiable",
        }
    }
}

impl fmt::Display for EffectClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The unforgeable hook a classification rests on. The writer-asserted
/// `WriterAssertions` are deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerifiedWriter {
    /// A lane-written self-effect stamp that verified.
    SelfEffect {
        execution_id: ExecutionId,
        invocation_id: InvocationId,
    },
    /// A recorded Invocation/run binding whose authenticated writer was
    /// observed.
    RunRecord {
        execution_id: ExecutionId,
        invocation_id: InvocationId,
    },
    /// An authenticated transport identity with no lane-bound record.
    AuthenticatedTransport { actor: HostActorRef },
    /// No unforgeable hook existed.
    Unverified,
}

/// One recorded lane run: the Execution/Invocation and the authenticated
/// transport writer bound to it. The binding is installation data, not a
/// claim from the observed mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecordBinding {
    pub execution_id: ExecutionId,
    pub invocation_id: InvocationId,
    pub writer: HostActorRef,
}

/// Fields a writer controls. Carried so a caller can surface them, but
/// [`classify_mutation`] never reads them for classification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterAssertions {
    #[serde(default)]
    pub git_author: Option<String>,
    #[serde(default)]
    pub git_committer: Option<String>,
    #[serde(default)]
    pub declared_workspace_identity: Option<String>,
    #[serde(default)]
    pub commit_message_identities: Vec<String>,
}

/// One observed mutation of a managed resource (branch, card/record, or
/// workspace) plus every hook that could prove its writer.
#[derive(Debug, Clone)]
pub struct ObservedMutation {
    /// The managed subject: a workspace path, branch name, record id, or
    /// a composite resource key.
    pub subject: String,
    /// Digest of the observed mutation payload the stamp binds to.
    pub effect_digest: String,
    /// A lane-written self-effect stamp, if one was found.
    pub self_effect: Option<SelfEffectStamp>,
    /// The authenticated transport identity that performed the write, if
    /// the transport proved one.
    pub authenticated_writer: Option<HostActorRef>,
    /// Writer-asserted metadata. Never consulted by the classifier.
    pub assertions: WriterAssertions,
}

/// Everything the classifier needs that comes from durable installation
/// state rather than from the observed mutation.
pub struct ClassificationContext<'a> {
    pub installation: &'a HostInstanceId,
    pub execution_id: &'a ExecutionId,
    pub invocation_id: &'a InvocationId,
    pub self_effects: &'a SelfEffectAuthority,
    pub lane_runs: &'a [RunRecordBinding],
}

/// A complete classification, including the verified writer and the
/// lane it is attributed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectClassification {
    pub class: EffectClass,
    pub execution_id: Option<ExecutionId>,
    pub invocation_id: Option<InvocationId>,
    pub writer: VerifiedWriter,
    pub reason: String,
}

impl EffectClassification {
    pub fn fails_closed(&self) -> bool {
        self.class.fails_closed()
    }
}

/// Classify one observed mutation. Order is fixed: a verified self-effect
/// stamp wins, then the authenticated writer is matched against every
/// lane-bound run, then the mutation is `external` or `unverifiable`.
/// Writer assertions are never read.
pub fn classify_mutation(
    context: &ClassificationContext<'_>,
    mutation: &ObservedMutation,
) -> EffectClassification {
    let _ = (
        &mutation.assertions.git_author,
        &mutation.assertions.git_committer,
        &mutation.assertions.declared_workspace_identity,
        &mutation.assertions.commit_message_identities,
    );

    let mut invalid_self = None;
    if let Some(stamp) = &mutation.self_effect {
        match context.self_effects.verify_mac(stamp) {
            Ok(())
                if stamp.subject == mutation.subject
                    && stamp.effect_digest == mutation.effect_digest =>
            {
                // `own` binds the stamp's full identity — Execution and
                // Invocation — matching `verify_stamp`'s bound fields; a
                // stamp minted for another Invocation of this Execution
                // is a verified lane effect but not this Invocation's.
                let own = &stamp.execution_id == context.execution_id
                    && &stamp.invocation_id == context.invocation_id;
                return EffectClassification {
                    class: if own {
                        EffectClass::Own
                    } else {
                        EffectClass::Managed
                    },
                    execution_id: Some(stamp.execution_id.clone()),
                    invocation_id: Some(stamp.invocation_id.clone()),
                    writer: VerifiedWriter::SelfEffect {
                        execution_id: stamp.execution_id.clone(),
                        invocation_id: stamp.invocation_id.clone(),
                    },
                    reason: if own {
                        "verified self-effect stamp binds this Invocation".into()
                    } else {
                        format!(
                            "verified self-effect stamp is bound to execution {} \
                             invocation {}",
                            stamp.execution_id.0, stamp.invocation_id.0
                        )
                    },
                };
            }
            Ok(()) => {
                invalid_self = Some(
                    "self-effect stamp does not bind this observed subject/digest".to_string(),
                );
            }
            Err(error) => {
                invalid_self = Some(format!("self-effect stamp did not verify: {error}"));
            }
        }
    }

    if let Some(authenticated) = &mutation.authenticated_writer {
        if authenticated.host == *context.installation
            && let Some(run) = context
                .lane_runs
                .iter()
                .find(|run| &run.writer == authenticated)
        {
            let own = &run.execution_id == context.execution_id
                && &run.invocation_id == context.invocation_id;
            return EffectClassification {
                class: if own {
                    EffectClass::Own
                } else {
                    EffectClass::Managed
                },
                execution_id: Some(run.execution_id.clone()),
                invocation_id: Some(run.invocation_id.clone()),
                writer: VerifiedWriter::RunRecord {
                    execution_id: run.execution_id.clone(),
                    invocation_id: run.invocation_id.clone(),
                },
                reason: if own {
                    "authenticated writer matches this Invocation's bound run record".into()
                } else {
                    format!(
                        "authenticated writer is bound to execution {} \
                         invocation {} in this installation",
                        run.execution_id.0, run.invocation_id.0
                    )
                },
            };
        }
        return EffectClassification {
            class: EffectClass::External,
            execution_id: None,
            invocation_id: None,
            writer: VerifiedWriter::AuthenticatedTransport {
                actor: authenticated.clone(),
            },
            reason: "authenticated writer matches no lane-bound run record".into(),
        };
    }

    EffectClassification {
        class: EffectClass::Unverifiable,
        execution_id: None,
        invocation_id: None,
        writer: VerifiedWriter::Unverified,
        reason: invalid_self
            .unwrap_or_else(|| "no unforgeable verification hook exists for this mutation".into()),
    }
}

/// How provenance consumes a classification. Only an `own` effect is
/// adopted as the current lane's; `managed` is attributed to its lane;
/// `external` and `unverifiable` fail closed and are surfaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ProvenanceDecision {
    AdoptOwn { execution_id: ExecutionId },
    AttributeOtherLane { execution_id: ExecutionId },
    Foreign { class: EffectClass, reason: String },
    HoldUnverifiable { reason: String },
}

impl ProvenanceDecision {
    pub fn adopted(&self) -> bool {
        matches!(self, Self::AdoptOwn { .. })
    }

    pub fn fails_closed(&self) -> bool {
        matches!(self, Self::Foreign { .. } | Self::HoldUnverifiable { .. })
    }
}

pub fn provenance_decision(classification: &EffectClassification) -> ProvenanceDecision {
    match classification.class {
        EffectClass::Own => ProvenanceDecision::AdoptOwn {
            execution_id: classification
                .execution_id
                .clone()
                .expect("own classification carries an execution"),
        },
        EffectClass::Managed => ProvenanceDecision::AttributeOtherLane {
            execution_id: classification
                .execution_id
                .clone()
                .expect("managed classification carries an execution"),
        },
        EffectClass::External => ProvenanceDecision::Foreign {
            class: EffectClass::External,
            reason: classification.reason.clone(),
        },
        EffectClass::Unverifiable => ProvenanceDecision::HoldUnverifiable {
            reason: classification.reason.clone(),
        },
    }
}

/// How quarantine consumes a classification. `Unverifiable` is held as
/// foreign — the same fail-closed direction as `external` — while still
/// surfacing the distinction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum QuarantineDecision {
    AdmitOwn { execution_id: ExecutionId },
    AttributeOtherLane { execution_id: ExecutionId },
    QuarantineForeign { reason: String },
    HoldUnverifiable { reason: String },
}

impl QuarantineDecision {
    pub fn adopted(&self) -> bool {
        matches!(self, Self::AdmitOwn { .. })
    }

    pub fn fails_closed(&self) -> bool {
        matches!(
            self,
            Self::QuarantineForeign { .. } | Self::HoldUnverifiable { .. }
        )
    }
}

pub fn quarantine_decision(classification: &EffectClassification) -> QuarantineDecision {
    match classification.class {
        EffectClass::Own => QuarantineDecision::AdmitOwn {
            execution_id: classification
                .execution_id
                .clone()
                .expect("own classification carries an execution"),
        },
        EffectClass::Managed => QuarantineDecision::AttributeOtherLane {
            execution_id: classification
                .execution_id
                .clone()
                .expect("managed classification carries an execution"),
        },
        EffectClass::External => QuarantineDecision::QuarantineForeign {
            reason: classification.reason.clone(),
        },
        EffectClass::Unverifiable => QuarantineDecision::HoldUnverifiable {
            reason: classification.reason.clone(),
        },
    }
}

/// A claim/rewrite decision for a lane-owned record. Only a verified
/// writer bound to the record's owning Execution may claim it; every
/// other class is refused and surfaced as attention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ClaimDecision {
    AllowOwn {
        execution_id: ExecutionId,
    },
    RefuseAttention {
        code: String,
        class: EffectClass,
        detail: String,
    },
}

impl ClaimDecision {
    pub fn allowed(&self) -> bool {
        matches!(self, Self::AllowOwn { .. })
    }
}

pub fn decide_record_claim(
    owner: &ExecutionId,
    classification: &EffectClassification,
) -> ClaimDecision {
    let refuse = |code: &str, detail: String| ClaimDecision::RefuseAttention {
        code: code.to_string(),
        class: classification.class,
        detail,
    };
    match classification.class {
        EffectClass::Own if classification.execution_id.as_ref() == Some(owner) => {
            ClaimDecision::AllowOwn {
                execution_id: owner.clone(),
            }
        }
        EffectClass::Own => refuse(
            "claim.record_owned_by_other_lane",
            "the verified writer is this installation's but not the record's owning Execution"
                .into(),
        ),
        EffectClass::Managed => refuse(
            "claim.managed_lane_record",
            format!(
                "the record is owned by execution {}; another lane cannot claim or rewrite it",
                classification
                    .execution_id
                    .as_ref()
                    .map(|e| e.0.as_str())
                    .unwrap_or("unknown")
            ),
        ),
        EffectClass::External => refuse(
            "claim.unbound_actor",
            "the authenticated writer matches no lane-bound record".into(),
        ),
        EffectClass::Unverifiable => refuse(
            "claim.unverifiable_writer",
            "no unforgeable verification hook proves the claimant".into(),
        ),
    }
}

/// An owner encoded in a lane-owned agent branch name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneBranchOwner {
    pub work_id: WorkId,
    pub execution_id: ExecutionId,
}

/// The installation-owned branch namespace for lane agent branches. The
/// namespace is derived from durable identity — prefix plus Work plus
/// Execution — never from a commit or workspace claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneBranchNamespace {
    pub prefix: String,
}

impl LaneBranchNamespace {
    pub fn new(prefix: impl Into<String>) -> Result<Self, String> {
        let prefix = prefix.into();
        if prefix != DEFAULT_LANE_BRANCH_PREFIX && !valid_branch_component(&prefix) {
            return Err("lane branch prefix is not a safe ref component".into());
        }
        if prefix.is_empty() {
            return Err("lane branch prefix must not be empty".into());
        }
        Ok(Self { prefix })
    }

    pub fn default_lane() -> Self {
        Self {
            prefix: DEFAULT_LANE_BRANCH_PREFIX.into(),
        }
    }

    /// The provable branch name for one lane.
    pub fn branch_for(&self, work_id: &WorkId, execution_id: &ExecutionId) -> String {
        format!("{}/{}/{}", self.prefix, work_id.0, execution_id.0)
    }

    /// Parse a branch name back to its durable owner, or `None` when it
    /// is outside the namespace or does not use the exact grammar.
    pub fn owner(&self, branch: &str) -> Option<LaneBranchOwner> {
        let mut parts = branch.split('/');
        if parts.next()? != self.prefix {
            return None;
        }
        let work = parts.next()?;
        let execution = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if !valid_branch_component(work) || !valid_branch_component(execution) {
            return None;
        }
        Some(LaneBranchOwner {
            work_id: WorkId(work.to_string()),
            execution_id: ExecutionId(execution.to_string()),
        })
    }
}

fn valid_branch_component(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.starts_with('.')
        && !value.ends_with(".lock")
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A named namespace violation. A foreign writer under the managed
/// namespace is a violation, never an ambiguity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BranchViolation {
    ForeignWriterInManagedNamespace {
        branch: String,
        named_owner: LaneBranchOwner,
        writer_class: EffectClass,
        writer_execution: Option<ExecutionId>,
    },
    NamespaceOwnerMismatch {
        branch: String,
        named_owner: LaneBranchOwner,
        writer_execution: Option<ExecutionId>,
    },
}

impl BranchViolation {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForeignWriterInManagedNamespace { .. } => {
                "branch.foreign_writer_in_managed_namespace"
            }
            Self::NamespaceOwnerMismatch { .. } => "branch.namespace_owner_mismatch",
        }
    }
}

/// The branch name's provable owner plus the writer classification and
/// any named violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchVerdict {
    pub classification: EffectClassification,
    pub named_owner: Option<LaneBranchOwner>,
    pub violation: Option<BranchViolation>,
}

pub fn classify_branch(
    namespace: &LaneBranchNamespace,
    branch: &str,
    classification: EffectClassification,
) -> BranchVerdict {
    let named_owner = namespace.owner(branch);
    let violation = match (&named_owner, classification.class) {
        (Some(named), EffectClass::External | EffectClass::Unverifiable) => {
            Some(BranchViolation::ForeignWriterInManagedNamespace {
                branch: branch.to_string(),
                named_owner: named.clone(),
                writer_class: classification.class,
                writer_execution: classification.execution_id.clone(),
            })
        }
        (Some(named), EffectClass::Own | EffectClass::Managed)
            if classification.execution_id.as_ref() != Some(&named.execution_id) =>
        {
            Some(BranchViolation::NamespaceOwnerMismatch {
                branch: branch.to_string(),
                named_owner: named.clone(),
                writer_execution: classification.execution_id.clone(),
            })
        }
        _ => None,
    };
    BranchVerdict {
        classification,
        named_owner,
        violation,
    }
}

/// The canonical commit identity a lane uses when it commits on a
/// writer's behalf. The writer's own identity is metadata (a trailer),
/// never the git author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitIdentity {
    pub name: String,
    pub email: String,
}

/// The canonical lane (agent-work) commit identity.
pub fn canonical_lane_identity() -> CommitIdentity {
    CommitIdentity {
        name: "taisan lane".into(),
        email: "lane@taisan.invalid".into(),
    }
}

/// The canonical operator-intervention commit identity. Distinct from the
/// lane identity so an operator commit never inherits the agent's.
pub fn canonical_operator_identity() -> CommitIdentity {
    CommitIdentity {
        name: "taisan operator".into(),
        email: "operator@taisan.invalid".into(),
    }
}

/// Append the writer's self-declared identity (or the operator identity)
/// as a commit trailer. Message bytes are preserved; the trailer value is
/// single-line and bounded so it cannot inject new trailers.
pub fn commit_message_with_writer_trailer(
    message: &str,
    declared_writer: Option<&str>,
    operator: Option<&str>,
) -> String {
    let mut trailers = Vec::new();
    if let Some(value) = declared_writer.and_then(trailer_value) {
        trailers.push(format!("{WRITER_TRAILER_KEY}: {value}"));
    }
    if let Some(value) = operator.and_then(trailer_value) {
        trailers.push(format!("{OPERATOR_TRAILER_KEY}: {value}"));
    }
    if trailers.is_empty() {
        return message.to_string();
    }
    if message.trim_end_matches('\n').is_empty() {
        return trailers.join("\n");
    }
    let mut out = message.to_string();
    // The trailer block is separated from the body by one blank line —
    // added only where the preserved bytes do not already carry it.
    if !out.ends_with('\n') {
        out.push_str("\n\n");
    } else if !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(&trailers.join("\n"));
    out
}

fn trailer_value(value: &str) -> Option<String> {
    let value: String = value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .take(256)
        .collect();
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// The installation-held key that authenticates lane self-effect stamps.
/// The key never leaves the authority: callers can mint and verify, but a
/// writer inside a workspace cannot forge a stamp without it.
#[derive(Clone)]
pub struct SelfEffectAuthority {
    key_id: String,
    key: [u8; 32],
}

impl fmt::Debug for SelfEffectAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfEffectAuthority")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// A lane-written self-effect stamp. The MAC covers the format, key id,
/// Execution, Invocation, subject, and effect digest, so a stamp copied
/// to another mutation no longer verifies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfEffectStamp {
    pub format_version: String,
    pub key_id: String,
    pub execution_id: ExecutionId,
    pub invocation_id: InvocationId,
    pub subject: String,
    pub effect_digest: String,
    pub mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfEffectRefusal {
    Format {
        found: String,
    },
    KeyId {
        found: String,
    },
    Mac,
    /// The MAC verified but a bound field names a different mutation
    /// than the caller observed — a stamp copied onto a mutation it was
    /// not minted for, not a corrupted stamp.
    Binding {
        field: &'static str,
    },
}

impl fmt::Display for SelfEffectRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format { found } => write!(f, "unsupported self-effect format {found:?}"),
            Self::KeyId { found } => {
                write!(f, "self-effect key id {found:?} is not this authority")
            }
            Self::Mac => f.write_str("self-effect MAC does not verify"),
            Self::Binding { field } => {
                write!(f, "self-effect stamp does not bind this mutation's {field}")
            }
        }
    }
}

impl std::error::Error for SelfEffectRefusal {}

impl SelfEffectAuthority {
    pub fn new(key_id: impl Into<String>, key: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            key,
        }
    }

    /// Derive a 256-bit key from installation secret bytes.
    pub fn from_secret(key_id: impl Into<String>, secret: &[u8]) -> Self {
        let mut key = [0u8; 32];
        key.copy_from_slice(&Sha256::digest(secret));
        Self {
            key_id: key_id.into(),
            key,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn stamp(
        &self,
        execution_id: &ExecutionId,
        invocation_id: &InvocationId,
        subject: &str,
        effect_digest: &str,
    ) -> SelfEffectStamp {
        let mut stamp = SelfEffectStamp {
            format_version: SELF_EFFECT_FORMAT.into(),
            key_id: self.key_id.clone(),
            execution_id: execution_id.clone(),
            invocation_id: invocation_id.clone(),
            subject: subject.to_string(),
            effect_digest: effect_digest.to_string(),
            mac: String::new(),
        };
        stamp.mac = hex(&hmac_sha256(&self.key, &mac_message(&stamp)));
        stamp
    }

    /// Verify the stamp's MAC and format/key binding. Subject and digest
    /// matching against an observed mutation is the caller's next check.
    pub fn verify_mac(&self, stamp: &SelfEffectStamp) -> Result<(), SelfEffectRefusal> {
        if stamp.format_version != SELF_EFFECT_FORMAT {
            return Err(SelfEffectRefusal::Format {
                found: stamp.format_version.clone(),
            });
        }
        if stamp.key_id != self.key_id {
            return Err(SelfEffectRefusal::KeyId {
                found: stamp.key_id.clone(),
            });
        }
        let expected = hex(&hmac_sha256(&self.key, &mac_message(stamp)));
        if constant_time_eq(expected.as_bytes(), stamp.mac.as_bytes()) {
            Ok(())
        } else {
            Err(SelfEffectRefusal::Mac)
        }
    }

    /// Verify a stamp against the exact mutation it must bind. A
    /// verified MAC with a bound-field mismatch is `Binding`, not `Mac` —
    /// the stamp is authentic but minted for a different mutation.
    pub fn verify_stamp(
        &self,
        stamp: &SelfEffectStamp,
        execution_id: &ExecutionId,
        invocation_id: &InvocationId,
        subject: &str,
        effect_digest: &str,
    ) -> Result<(), SelfEffectRefusal> {
        self.verify_mac(stamp)?;
        for (field, bound) in [
            ("execution_id", stamp.execution_id == *execution_id),
            ("invocation_id", stamp.invocation_id == *invocation_id),
            ("subject", stamp.subject == subject),
            ("effect_digest", stamp.effect_digest == effect_digest),
        ] {
            if !bound {
                return Err(SelfEffectRefusal::Binding { field });
            }
        }
        Ok(())
    }
}

/// Digest helper for a checkpoint payload a lane stamps before/after
/// writing it. Kept here so adapters and the executor agree on the tag.
pub fn checkpoint_effect_digest(bytes: &[u8]) -> String {
    sha256_hex("self-effect-checkpoint-v1", bytes)
}

fn mac_message(stamp: &SelfEffectStamp) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [
        stamp.format_version.as_str(),
        stamp.key_id.as_str(),
        stamp.execution_id.0.as_str(),
        stamp.invocation_id.0.as_str(),
        stamp.subject.as_str(),
        stamp.effect_digest.as_str(),
    ] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for (index, byte) in padded.iter().enumerate() {
        inner_pad[index] ^= byte;
        outer_pad[index] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&outer.finalize());
    mac
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            let _ = write!(output, "{byte:02x}");
            output
        },
    )
}
