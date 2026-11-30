//! Contract tests for verified-writer classification of observed host
//! effects: `own` / `managed` / `external` / `unverifiable`, the
//! fail-closed direction, lane branch namespaces, record claims, and
//! canonical commit identity.

use workloop_core::domain::{ExecutionId, InvocationId, WorkId};
use workloop_core::identity::{HostActorId, HostActorRef, HostInstanceId};
use workloop_core::provenance::*;

fn host() -> HostInstanceId {
    HostInstanceId::trusted("host-1")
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

fn authority() -> SelfEffectAuthority {
    SelfEffectAuthority::from_secret("install-key-1", b"installation secret")
}

fn mutation(subject: &str, digest: &str) -> ObservedMutation {
    ObservedMutation {
        subject: subject.into(),
        effect_digest: digest.into(),
        self_effect: None,
        authenticated_writer: None,
        assertions: WriterAssertions::default(),
    }
}

fn classification(class: EffectClass, execution_id: &ExecutionId) -> EffectClassification {
    EffectClassification {
        class,
        execution_id: Some(execution_id.clone()),
        invocation_id: Some(invocation("inv-x")),
        writer: match class {
            EffectClass::Own | EffectClass::Managed => VerifiedWriter::SelfEffect {
                execution_id: execution_id.clone(),
                invocation_id: invocation("inv-x"),
            },
            _ => VerifiedWriter::Unverified,
        },
        reason: format!("test classification: {class}"),
    }
}

#[test]
fn own_maintenance_write_observed_mid_settle_is_never_a_foreign_writer_hold() {
    let authority = authority();
    let execution = execution("e-1");
    let invocation = invocation("inv-1");
    let subject = "workspace:ws-w-1/checkpoint:settle-flush";
    let bytes = br#"{"stage":"settle","progress":7}"#;
    let digest = checkpoint_effect_digest(bytes);
    let stamp = authority.stamp(&execution, &invocation, subject, &digest);
    let mut observed = mutation(subject, &digest);
    observed.self_effect = Some(stamp);
    // A writer-controlled git author claiming someone else is ignored.
    observed.assertions.git_author = Some("ship-driver".into());

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &execution,
        invocation_id: &invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::Own);
    assert!(!classified.fails_closed());
    assert!(provenance_decision(&classified).adopted());
    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::AdoptOwn { .. }
    ));
    assert!(quarantine_decision(&classified).adopted());
    assert!(decide_record_claim(&execution, &classified).allowed());
}

#[test]
fn effect_bound_to_another_execution_run_record_is_managed_not_external() {
    let authority = authority();
    let current = execution("e-1");
    let current_invocation = invocation("inv-1");
    let other = execution("e-2");
    let other_invocation = invocation("inv-2");
    let other_actor = actor("publication-b");
    let runs = vec![RunRecordBinding {
        execution_id: other.clone(),
        invocation_id: other_invocation.clone(),
        writer: other_actor.clone(),
    }];
    let mut observed = mutation("branch:agent/w-2/e-2", "digest-2");
    observed.authenticated_writer = Some(other_actor);

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &current,
        invocation_id: &current_invocation,
        self_effects: &authority,
        lane_runs: &runs,
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::Managed);
    assert_eq!(classified.execution_id, Some(other.clone()));
    assert_ne!(classified.class, EffectClass::External);
    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::AttributeOtherLane { execution_id } if execution_id == other
    ));
    let claim = decide_record_claim(&current, &classified);
    assert!(!claim.allowed());
    assert!(matches!(
        claim,
        ClaimDecision::RefuseAttention {
            class: EffectClass::Managed,
            ..
        }
    ));
}

#[test]
fn run_record_from_another_invocation_of_this_execution_is_managed() {
    let authority = authority();
    let current = execution("e-1");
    let current_invocation = invocation("inv-1");
    let other_invocation = invocation("inv-2");
    let lane_actor = actor("publication-a");
    let runs = vec![RunRecordBinding {
        execution_id: current.clone(),
        invocation_id: other_invocation.clone(),
        writer: lane_actor.clone(),
    }];
    let mut observed = mutation("record:card-7", "digest-7");
    observed.authenticated_writer = Some(lane_actor);

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &current,
        invocation_id: &current_invocation,
        self_effects: &authority,
        lane_runs: &runs,
    };
    let classified = classify_mutation(&context, &observed);
    // The writer's run record is authentic and bound to this Execution,
    // but it belongs to another Invocation — `Own` means this
    // Invocation's effect, so the classifier must never call it own.
    assert_eq!(classified.class, EffectClass::Managed);
    assert_ne!(classified.class, EffectClass::Own);
    assert_eq!(classified.execution_id, Some(current.clone()));
    assert_eq!(classified.invocation_id, Some(other_invocation));

    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::AttributeOtherLane { .. }
    ));
    assert!(matches!(
        quarantine_decision(&classified),
        QuarantineDecision::AttributeOtherLane { .. }
    ));
    let claim = decide_record_claim(&current, &classified);
    assert!(!claim.allowed());
    assert!(matches!(
        claim,
        ClaimDecision::RefuseAttention {
            class: EffectClass::Managed,
            ..
        }
    ));
}

#[test]
fn effect_authenticated_as_no_lane_record_is_external() {
    let authority = authority();
    let execution = execution("e-1");
    let invocation = invocation("inv-1");
    let mut observed = mutation("record:card-9", "digest-9");
    observed.authenticated_writer = Some(actor("outside-actor"));
    observed.assertions.declared_workspace_identity = Some("ws-w-1".into());

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &execution,
        invocation_id: &invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::External);
    assert!(classified.fails_closed());
    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::Foreign {
            class: EffectClass::External,
            ..
        }
    ));
    assert!(matches!(
        quarantine_decision(&classified),
        QuarantineDecision::QuarantineForeign { .. }
    ));
    let claim = decide_record_claim(&execution, &classified);
    assert!(!claim.allowed());
    assert!(matches!(
        claim,
        ClaimDecision::RefuseAttention {
            ref code,
            class: EffectClass::External,
            ..
        } if code == "claim.unbound_actor"
    ));
}

#[test]
fn mutation_without_verification_hook_is_unverifiable_and_fails_closed() {
    let authority = authority();
    let execution = execution("e-1");
    let invocation = invocation("inv-1");
    let mut observed = mutation("record:card-9", "digest-9");
    // Writer-asserted fields all claim the current lane. None of them is
    // an unforgeable hook, so the class must still fail closed.
    observed.assertions.git_author = Some("taisan lane <lane@taisan.invalid>".into());
    observed.assertions.git_committer = Some("taisan lane <lane@taisan.invalid>".into());
    observed.assertions.declared_workspace_identity = Some("ws-w-1".into());
    observed.assertions.commit_message_identities = vec!["e-1/inv-1".into()];

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &execution,
        invocation_id: &invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::Unverifiable);
    assert!(classified.fails_closed());
    assert!(!classified.class.is_own());
    assert!(!classified.class.is_managed());
    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::HoldUnverifiable { .. }
    ));
    assert!(quarantine_decision(&classified).fails_closed());
    assert!(matches!(
        quarantine_decision(&classified),
        QuarantineDecision::HoldUnverifiable { .. }
    ));
    let claim = decide_record_claim(&execution, &classified);
    assert!(!claim.allowed());
    assert!(matches!(
        claim,
        ClaimDecision::RefuseAttention {
            ref code,
            class: EffectClass::Unverifiable,
            ..
        } if code == "claim.unverifiable_writer"
    ));
}

#[test]
fn forged_self_declared_identity_cannot_make_a_foreign_effect_own() {
    let authority = authority();
    let attacker = SelfEffectAuthority::from_secret("install-key-1", b"attacker key");
    let execution = execution("e-1");
    let invocation = invocation("inv-1");
    let subject = "record:card-9";
    let digest = "digest-9";
    // The attacker mints a stamp naming the victim lane, but not with the
    // installation key.
    let forged = attacker.stamp(&execution, &invocation, subject, digest);
    let mut observed = mutation(subject, digest);
    observed.self_effect = Some(forged);
    observed.authenticated_writer = Some(actor("outside-actor"));
    observed.assertions.git_author = Some("e-1/inv-1".into());
    observed.assertions.declared_workspace_identity = Some("ws-w-1".into());

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &execution,
        invocation_id: &invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::External);
    assert_ne!(classified.class, EffectClass::Own);

    // With no authenticated writer either, the forged stamp degrades to
    // unverifiable rather than own.
    observed.authenticated_writer = None;
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::Unverifiable);
}

#[test]
fn self_effect_stamp_from_another_execution_is_managed() {
    let authority = authority();
    let current = execution("e-1");
    let current_invocation = invocation("inv-1");
    let other = execution("e-2");
    let other_invocation = invocation("inv-2");
    let subject = "workspace:ws-w-2/receipt";
    let digest = "digest-2";
    let stamp = authority.stamp(&other, &other_invocation, subject, digest);
    let mut observed = mutation(subject, digest);
    observed.self_effect = Some(stamp);

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &current,
        invocation_id: &current_invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    assert_eq!(classified.class, EffectClass::Managed);
    assert_eq!(classified.execution_id, Some(other));
}

#[test]
fn self_effect_stamp_from_another_invocation_of_this_execution_is_managed() {
    let authority = authority();
    let execution = execution("e-1");
    let minting_invocation = invocation("inv-1");
    let current_invocation = invocation("inv-2");
    let subject = "workspace:ws-w-1/receipt";
    let digest = "digest-1";
    let stamp = authority.stamp(&execution, &minting_invocation, subject, digest);
    let mut observed = mutation(subject, digest);
    observed.self_effect = Some(stamp);

    let context = ClassificationContext {
        installation: &host(),
        execution_id: &execution,
        invocation_id: &current_invocation,
        self_effects: &authority,
        lane_runs: &[],
    };
    let classified = classify_mutation(&context, &observed);
    // The stamp is authentic and binds the observed subject/digest, but
    // the lane minted it under another Invocation of this Execution —
    // `verify_stamp` refuses it as a binding mismatch, so the classifier
    // must never call it this Invocation's own.
    assert_eq!(classified.class, EffectClass::Managed);
    assert_ne!(classified.class, EffectClass::Own);
    assert_eq!(classified.execution_id, Some(execution.clone()));
    assert_eq!(classified.invocation_id, Some(minting_invocation));

    // The downstream decisions follow the Managed class: adoption is
    // attributed to the other lane run, and this Invocation's claim on
    // the record is refused and surfaced — the cross-invocation effect
    // may be read as lane work but never claimed as own.
    assert!(matches!(
        provenance_decision(&classified),
        ProvenanceDecision::AttributeOtherLane { .. }
    ));
    assert!(matches!(
        quarantine_decision(&classified),
        QuarantineDecision::AttributeOtherLane { .. }
    ));
    let claim = decide_record_claim(&execution, &classified);
    assert!(!claim.allowed());
    assert!(matches!(
        claim,
        ClaimDecision::RefuseAttention {
            class: EffectClass::Managed,
            ..
        }
    ));
}

#[test]
fn self_effect_stamp_is_bound_to_its_subject_and_digest() {
    let authority = authority();
    let execution = execution("e-1");
    let invocation = invocation("inv-1");
    let stamp = authority.stamp(&execution, &invocation, "checkpoint:a", "digest-a");
    assert!(
        authority
            .verify_stamp(&stamp, &execution, &invocation, "checkpoint:a", "digest-a")
            .is_ok()
    );
    // A bound-field mismatch is `Binding`, not `Mac` — the MAC
    // verified, so the stamp is authentic but minted for a different
    // mutation.
    assert_eq!(
        authority.verify_stamp(&stamp, &execution, &invocation, "checkpoint:b", "digest-a"),
        Err(SelfEffectRefusal::Binding { field: "subject" })
    );
    assert_eq!(
        authority.verify_stamp(&stamp, &execution, &invocation, "checkpoint:a", "digest-b"),
        Err(SelfEffectRefusal::Binding {
            field: "effect_digest"
        })
    );
    assert_eq!(
        authority.verify_stamp(
            &stamp,
            &ExecutionId("e-2".into()),
            &invocation,
            "checkpoint:a",
            "digest-a"
        ),
        Err(SelfEffectRefusal::Binding {
            field: "execution_id"
        })
    );
    assert_eq!(
        authority.verify_stamp(
            &stamp,
            &execution,
            &InvocationId("inv-2".into()),
            "checkpoint:a",
            "digest-a"
        ),
        Err(SelfEffectRefusal::Binding {
            field: "invocation_id"
        })
    );
    // A tampered MAC stays `Mac` — the stamp itself is not authentic.
    let mut forged = stamp.clone();
    forged.mac = "00".repeat(32);
    assert_eq!(
        authority.verify_stamp(&forged, &execution, &invocation, "checkpoint:a", "digest-a"),
        Err(SelfEffectRefusal::Mac)
    );
}

#[test]
fn lane_owned_branch_namespace_is_provable_and_foreign_writer_is_a_named_violation() {
    let namespace = LaneBranchNamespace::default_lane();
    let work = WorkId("w-1".into());
    let own_lane = execution("e-1");
    let branch = namespace.branch_for(&work, &own_lane);
    assert_eq!(branch, "agent/w-1/e-1");
    assert_eq!(
        namespace.owner(&branch),
        Some(LaneBranchOwner {
            work_id: work.clone(),
            execution_id: own_lane.clone(),
        })
    );
    assert_eq!(namespace.owner("agent/w-1/e-1/extra"), None);
    assert_eq!(namespace.owner("work/w-1"), None);

    let own = classify_branch(
        &namespace,
        &branch,
        classification(EffectClass::Own, &own_lane),
    );
    assert!(own.violation.is_none());

    let foreign_branch = "agent/w-1/e-1";
    let foreign = classify_branch(
        &namespace,
        foreign_branch,
        classification(EffectClass::External, &execution("e-9")),
    );
    let violation = foreign.violation.expect("foreign writer is a violation");
    assert_eq!(
        violation.code(),
        "branch.foreign_writer_in_managed_namespace"
    );
    assert!(matches!(
        violation,
        BranchViolation::ForeignWriterInManagedNamespace { .. }
    ));
}

#[test]
fn claim_of_lane_owned_record_by_unbound_actor_is_refused_and_surfaced() {
    let owner = execution("e-1");
    let external = classification(EffectClass::External, &execution("e-9"));
    let decision = decide_record_claim(&owner, &external);
    assert!(!decision.allowed());
    match decision {
        ClaimDecision::RefuseAttention {
            code,
            class,
            detail,
        } => {
            assert_eq!(code, "claim.unbound_actor");
            assert_eq!(class, EffectClass::External);
            assert!(!detail.is_empty());
        }
        ClaimDecision::AllowOwn { .. } => panic!("an unbound actor must not claim a lane record"),
    }
}

#[test]
fn lane_commit_normalizes_identity_and_preserves_declared_writer_as_trailer() {
    let lane = canonical_lane_identity();
    let operator = canonical_operator_identity();
    assert_ne!(lane, operator, "operator intervenes under its own identity");
    assert!(lane.email.ends_with("@taisan.invalid"));
    assert!(operator.email.ends_with("@taisan.invalid"));

    let message = commit_message_with_writer_trailer(
        "fix the failing check\n",
        Some("alice\nTaisan-Forbidden: forged"),
        None,
    );
    assert!(message.starts_with("fix the failing check"));
    assert!(message.contains("Taisan-Writer-Identity: alice Taisan-Forbidden: forged"));
    // A newline in the self-declared name cannot inject a second trailer
    // line; it is folded into the single-line value.
    assert_eq!(
        message
            .lines()
            .filter(|line| line.starts_with("Taisan-"))
            .count(),
        1
    );
}

#[test]
fn operator_intervention_has_a_distinguishable_commit_trailer() {
    let lane_message = commit_message_with_writer_trailer("lane work", Some("writer-a"), None);
    let operator_message =
        commit_message_with_writer_trailer("operator fixup", None, Some("ops-human"));
    assert!(lane_message.contains("Taisan-Writer-Identity: writer-a"));
    assert!(!lane_message.contains("Taisan-Operator-Identity:"));
    assert!(operator_message.contains("Taisan-Operator-Identity: ops-human"));
    assert_ne!(canonical_lane_identity(), canonical_operator_identity());
}
