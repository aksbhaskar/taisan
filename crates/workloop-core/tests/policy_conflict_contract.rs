use workloop_core::policy_conflict::escalation_for_conflict;

// The allow/forbidden/escalate decision is owned by workloop-config's
// canonical scope matcher (`scope::evaluate_path`, `PathScope`) and is
// exercised there (`scope_contract.rs`). This module owns only the
// deterministic escalation record.
#[test]
fn an_established_conflict_records_the_pair() {
    let record = escalation_for_conflict("./secret/../secret/file", "secret", "secret/file");
    assert_eq!(record.path, "secret/file");
    assert_eq!(record.scoped_permission, "secret");
    assert_eq!(record.global_forbidden, "secret/file");
    assert_eq!(record.reason, record.reason.trim());
    assert!(
        record.decision_needed.contains("operator") || record.decision_needed.contains("decide")
    );
}

#[test]
fn repeated_observation_reuses_the_same_escalation_identity() {
    let first = escalation_for_conflict("secret/file", "secret", "secret/file");
    let second = escalation_for_conflict("./secret/file", "secret", "secret/file");
    assert_eq!(first.escalation_id, second.escalation_id);
    assert_eq!(first.schema_version, 1);
}
