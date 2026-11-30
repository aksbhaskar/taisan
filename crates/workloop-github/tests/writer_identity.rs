//! Host observation classification by verified writer identity: an
//! authenticated receipt actor bound to a lane is `own`, another lane's
//! bound run is `managed`, an unmatched actor is `external`, and a
//! mutation carrying only a git-author claim is `unverifiable`.

use workloop_core::domain::{ExecutionId, InvocationId};
use workloop_core::identity::{HostActorId, HostActorRef, HostInstanceId};
use workloop_core::provenance::{
    EffectClass, RunRecordBinding, SelfEffectAuthority, WriterAssertions,
};
use workloop_github::writer::{
    HostEffectObservation, ReceiptEffect, classify_host_effect, classify_receipt_effect,
};

fn host() -> HostInstanceId {
    HostInstanceId::trusted("github.com")
}

fn actor(name: &str) -> HostActorRef {
    HostActorRef {
        host: host(),
        actor: HostActorId::trusted(name),
    }
}

fn execution(id: &str) -> ExecutionId {
    ExecutionId(id.into())
}

fn invocation(id: &str) -> InvocationId {
    InvocationId(id.into())
}

#[test]
fn authenticated_receipt_actor_is_classified_by_lane_binding() {
    let authority = SelfEffectAuthority::from_secret("install-key-1", b"secret");
    let current = execution("e-1");
    let current_invocation = invocation("inv-1");
    let other = execution("e-2");
    let other_invocation = invocation("inv-2");
    let current_actor = actor("publication-a");
    let other_actor = actor("publication-b");
    let outsider = actor("outside");
    let runs = vec![
        RunRecordBinding {
            execution_id: current.clone(),
            invocation_id: current_invocation.clone(),
            writer: current_actor.clone(),
        },
        RunRecordBinding {
            execution_id: other.clone(),
            invocation_id: other_invocation.clone(),
            writer: other_actor.clone(),
        },
    ];

    let own = classify_receipt_effect(
        &host(),
        &current,
        &current_invocation,
        &runs,
        &authority,
        ReceiptEffect {
            subject: "branch:work/w-1",
            effect_digest: "digest-own",
            authenticated_actor: Some(current_actor),
            assertions: WriterAssertions::default(),
        },
    );
    assert_eq!(own.class, EffectClass::Own);

    let managed = classify_receipt_effect(
        &host(),
        &current,
        &current_invocation,
        &runs,
        &authority,
        ReceiptEffect {
            subject: "branch:agent/w-2/e-2",
            effect_digest: "digest-managed",
            authenticated_actor: Some(other_actor),
            assertions: WriterAssertions::default(),
        },
    );
    assert_eq!(managed.class, EffectClass::Managed);
    assert_eq!(managed.execution_id, Some(other));

    let foreign = classify_receipt_effect(
        &host(),
        &current,
        &current_invocation,
        &runs,
        &authority,
        ReceiptEffect {
            subject: "branch:agent/w-1/e-1",
            effect_digest: "digest-external",
            authenticated_actor: Some(outsider),
            assertions: WriterAssertions::default(),
        },
    );
    assert_eq!(foreign.class, EffectClass::External);
    assert!(foreign.fails_closed());
}

#[test]
fn git_author_and_workspace_claims_are_not_verification() {
    let authority = SelfEffectAuthority::from_secret("install-key-1", b"secret");
    let current = execution("e-1");
    let current_invocation = invocation("inv-1");
    let observed = HostEffectObservation {
        subject: "commit:deadbeef".into(),
        effect_digest: "commit-digest".into(),
        self_effect: None,
        authenticated_writer: None,
        assertions: WriterAssertions {
            git_author: Some("taisan lane <lane@taisan.invalid>".into()),
            git_committer: Some("e-1/inv-1".into()),
            declared_workspace_identity: Some("ws-w-1".into()),
            commit_message_identities: vec!["e-1".into(), "own".into()],
        },
    };
    let classified = classify_host_effect(
        &host(),
        &current,
        &current_invocation,
        &[],
        &authority,
        &observed,
    );
    assert_eq!(classified.class, EffectClass::Unverifiable);
    assert!(classified.fails_closed());
    assert!(!classified.class.is_own());
    assert!(!classified.class.is_managed());
}
