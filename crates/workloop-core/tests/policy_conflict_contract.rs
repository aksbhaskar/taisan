use workloop_core::policy_conflict::{
    PolicyConflictResolution, escalation_for_conflict, path_matches_entry, resolve_policy_conflict,
    resolve_scope_conflict,
};

#[test]
fn a_matching_scope_and_forbidden_rule_escalates() {
    let resolution = resolve_policy_conflict(
        "./secret/../secret/file",
        &["secret".to_string()],
        &["secret/file".to_string()],
    );
    let record = match resolution {
        PolicyConflictResolution::Escalate(record) => record,
        other => panic!("expected an escalation, got {other:?}"),
    };
    assert_eq!(record.path, "secret/file");
    assert_eq!(record.scoped_permission, "secret");
    assert_eq!(record.global_forbidden, "secret/file");
    assert_eq!(record.reason, record.reason.trim());
    assert!(
        record.decision_needed.contains("operator") || record.decision_needed.contains("decide")
    );
}

#[test]
fn a_forbidden_rule_without_a_scope_is_a_plain_refusal() {
    assert!(matches!(
        resolve_policy_conflict("secret/file", &[], &["secret".to_string()]),
        PolicyConflictResolution::Forbidden { .. }
    ));
}

#[test]
fn a_scope_without_a_forbidden_match_is_allowed() {
    assert!(
        resolve_scope_conflict(
            "public/file",
            &["public".to_string()],
            &["secret".to_string()]
        )
        .is_allowed()
    );
}

#[test]
fn repeated_observation_reuses_the_same_escalation_identity() {
    let first = escalation_for_conflict("secret/file", "secret", "secret/file");
    let second = escalation_for_conflict("./secret/file", "secret", "secret/file");
    assert_eq!(first.escalation_id, second.escalation_id);
    assert_eq!(first.schema_version, 1);
}

#[test]
fn path_matching_is_prefix_safe_after_normalization() {
    assert!(path_matches_entry("./secret/../secret/file", "secret"));
    assert!(!path_matches_entry("secretive/file", "secret"));
    assert!(path_matches_entry("secret/file", "./secret/file/"));
}
