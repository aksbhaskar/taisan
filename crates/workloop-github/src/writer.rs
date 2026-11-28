//! Observation classification for host-side mutations.
//!
//! The adapter observes branches, commits, and receipt effects whose
//! writer may be an agent lane, another lane of this installation, or an
//! outside actor. This module routes those observations through Core's
//! verified-writer classifier. Git author names and commit-message
//! claims are carried as assertions only; they never decide a class.

use workloop_core::domain::{ExecutionId, InvocationId};
use workloop_core::identity::{HostActorRef, HostInstanceId};
use workloop_core::provenance::{
    ClassificationContext, EffectClassification, ObservedMutation, RunRecordBinding,
    SelfEffectAuthority, SelfEffectStamp, WriterAssertions, classify_mutation,
};

/// One observed host mutation waiting for classification.
#[derive(Debug, Clone)]
pub struct HostEffectObservation {
    /// Branch name, record id, or composite subject.
    pub subject: String,
    /// Digest of the observed mutation payload.
    pub effect_digest: String,
    /// A lane self-effect stamp, if the observation carries one.
    pub self_effect: Option<SelfEffectStamp>,
    /// The identity the transport authenticated for this write, if any.
    pub authenticated_writer: Option<HostActorRef>,
    /// Git author/committer names, workspace claims, and message names.
    pub assertions: WriterAssertions,
}

/// Classify one observed host mutation against this installation's lane
/// records. A receipt without an authenticated actor and without a
/// self-effect stamp is `unverifiable`, never adopted.
pub fn classify_host_effect(
    installation: &HostInstanceId,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    lane_runs: &[RunRecordBinding],
    self_effects: &SelfEffectAuthority,
    observation: &HostEffectObservation,
) -> EffectClassification {
    classify_mutation(
        &ClassificationContext {
            installation,
            execution_id,
            invocation_id,
            self_effects,
            lane_runs,
        },
        &ObservedMutation {
            subject: observation.subject.clone(),
            effect_digest: observation.effect_digest.clone(),
            self_effect: observation.self_effect.clone(),
            authenticated_writer: observation.authenticated_writer.clone(),
            assertions: observation.assertions.clone(),
        },
    )
}

/// One recorded host-action receipt effect: the subject, its digest, the
/// transport-proven actor, and any writer assertions.
pub struct ReceiptEffect<'a> {
    pub subject: &'a str,
    pub effect_digest: &'a str,
    /// The transport-proven writer. This is not the intent's configured
    /// actor and not a git author string.
    pub authenticated_actor: Option<HostActorRef>,
    pub assertions: WriterAssertions,
}

/// Classify a recorded host-action receipt effect.
pub fn classify_receipt_effect(
    installation: &HostInstanceId,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    lane_runs: &[RunRecordBinding],
    self_effects: &SelfEffectAuthority,
    receipt: ReceiptEffect<'_>,
) -> EffectClassification {
    classify_host_effect(
        installation,
        execution_id,
        invocation_id,
        lane_runs,
        self_effects,
        &HostEffectObservation {
            subject: receipt.subject.to_string(),
            effect_digest: receipt.effect_digest.to_string(),
            self_effect: None,
            authenticated_writer: receipt.authenticated_actor,
            assertions: receipt.assertions,
        },
    )
}
